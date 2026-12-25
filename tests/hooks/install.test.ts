// Installer: every test edits a temp settings file; none touches the real ~/.claude.
import { spawnSync } from "node:child_process";
import { afterAll, describe, expect, setDefaultTimeout, test } from "bun:test";
import { existsSync, mkdirSync, readdirSync, readFileSync, rmSync, mkdtempSync, writeFileSync, statSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { Command } from "commander";
import { registerHook } from "../../src/cli/hook.ts";
import type { IO } from "../../src/cli/io.ts";
import { inNpxCache } from "../../src/version.ts";
import { checkPaths, handlerFor, install, InstallUsageError, isOurs, realSafetyEnv, settingsPath, status, uninstall, type InstallOpts, type SafetyEnv } from "../../src/hooks/install.ts";
import { UsageError } from "../../src/cli/io.ts";

setDefaultTimeout(60_000);
const dir = mkdtempSync(join(tmpdir(), "rh-inst-"));
afterAll(() => rmSync(dir, { recursive: true, force: true }));

let n = 0;
const file = (content?: string) => {
  const p = join(dir, `s${++n}.json`);
  if (content !== undefined) writeFileSync(p, content);
  return p;
};
// Simulated filesystem for the path check: path -> [uid, mode, isDir]. Default: all of /opt owned by uid 1000, mode 755.
type Fake = Record<string, [number, number, boolean?]>;
const ME = 1000;
const world = (over: Fake = {}, extra: Partial<SafetyEnv> = {}): SafetyEnv => {
  const fs: Fake = {
    "/": [0, 0o755, true], "/opt": [ME, 0o755, true], "/opt/retrohound": [ME, 0o755, true], "/opt/node": [ME, 0o755],
    "/opt/retrohound/cli.mjs": [ME, 0o644], "/work": [ME, 0o755, true], "/tmp": [0, 0o1777, true], "/tmp/x": [ME, 0o755, true], "/tmp/x/cli.mjs": [ME, 0o644], ...over,
  };
  return { platform: "linux", uid: ME, tmp: "/tmp", home: "/home/me", programDirs: [], cwd: "/work", stat: (p) => (fs[p] ? { uid: fs[p][0], mode: fs[p][1], isDir: !!fs[p][2] } : undefined), ...extra };
};
const opts = (path: string, extra: Partial<InstallOpts> = {}): InstallOpts => ({ path, mode: "block", command: "/opt/node", entry: "/opt/retrohound/cli.mjs", safety: world(), ...extra });
const read = (p: string) => JSON.parse(readFileSync(p, "utf8"));
const backups = (p: string) => readdirSync(dir).filter((f) => f.startsWith(`s${p.match(/s(\d+)\.json/)![1]}.json.retrohound-bak-`));

const USER = `{
  "permissions": {"allow": ["Bash(ls)"], "deny": ["Read(./.env)"], "defaultMode": "default"},
  "env": {"A": "1"},
  "hooks": {"PreToolUse": [{"matcher": "Bash", "hooks": [{"type": "command", "command": "other"}]}], "Stop": []},
  "model": "x"
}`;

describe("install", () => {
  test("adds one exec-form handler, timeout in seconds, other keys and hooks untouched", () => {
    const p = file(USER);
    const r = install(opts(p));
    expect(r.status).toBe("installed");
    const s = read(p), o = JSON.parse(USER);
    expect(s.permissions).toEqual(o.permissions);
    expect(s.env).toEqual(o.env);
    expect(s.model).toBe("x");
    expect(s.hooks.Stop).toEqual([]);
    expect(s.hooks.PreToolUse[0]).toEqual(o.hooks.PreToolUse[0]);
    expect(s.hooks.PreToolUse[1]).toEqual({
      matcher: "*", hooks: [{ type: "command", command: "/opt/node", args: ["/opt/retrohound/cli.mjs", "hook", "run", "--mode", "block"], timeout: 5 }],
    });
    expect(JSON.stringify(s.permissions)).toBe(JSON.stringify(o.permissions));
  });
  test("backup holds the original bytes; idempotent re-run makes no new backup or write", () => {
    const p = file(USER);
    const r = install(opts(p));
    expect(readFileSync(r.backup!, "utf8")).toBe(USER);
    if (process.platform !== "win32") expect(statSync(r.backup!).mode & 0o077).toBe(0);
    const before = readFileSync(p, "utf8");
    expect(install(opts(p)).status).toBe("unchanged");
    expect(readFileSync(p, "utf8")).toBe(before);
    expect(backups(p).length).toBe(1);
  });
  test("a different mode updates the same handler in place", () => {
    const p = file(USER);
    install(opts(p));
    expect(install(opts(p, { mode: "confirm" })).status).toBe("updated");
    expect(install(opts(p, { mode: "warn" })).status).toBe("updated");
    expect(install(opts(p, { mode: "confirm" })).status).toBe("updated");
    const h = read(p).hooks.PreToolUse.flatMap((g: any) => g.hooks).filter(isOurs);
    expect(h.length).toBe(1);
    expect(h[0].args.at(-1)).toBe("confirm");
  });
  test("--fail-closed sets onFailure block and warns", () => {
    const p = file("{}");
    const r = install(opts(p, { failClosed: true }));
    expect(read(p).hooks.PreToolUse[0].hooks[0].onFailure).toBe("block");
    expect(r.warnings.join()).toContain("BLOCKS");
  });
  test("a dry run shows the change and the reason where a real install is refused", () => {
    const p = file(), unsafe = { ...opts(p).safety!, stat: () => ({ uid: 501, mode: 0o40777 }) } as never;
    expect(() => install(opts(p, { safety: unsafe }))).toThrow(/refusing to install/);
    const r = install(opts(p, { safety: unsafe, dryRun: true }));
    expect(r.diff).toContain("retrohound");
    expect(r.warnings.join()).toMatch(/without --dry-run this stops here: refusing to install/);
    expect(install(opts(p, { safety: unsafe, dryRun: true, allowUnsafePath: true })).warnings.join()).toContain("this would install despite unsafe paths");
    expect(() => readFileSync(p)).toThrow();
  });
  test("creates a missing file; dry-run writes nothing", () => {
    const p = file();
    expect(install(opts(p, { dryRun: true })).diff).toContain("retrohound");
    expect(() => readFileSync(p)).toThrow();
    install(opts(p));
    expect(read(p).hooks.PreToolUse.length).toBe(1);
  });
  test("refuses invalid JSON and leaves it byte for byte", () => {
    const bad = '{ "permissions": { "allow": [], }, // comment\n}';
    const p = file(bad);
    expect(() => install(opts(p))).toThrow(/strict JSON/);
    expect(readFileSync(p, "utf8")).toBe(bad);
    expect(backups(p).length).toBe(0);
  });
  test("verification failure restores the original", () => {
    const p = file(USER);
    const tamper = (path: string) => writeFileSync(path, JSON.stringify({ ...read(path), permissions: { allow: ["*"] } }));
    expect(() => install(opts(p, { afterWrite: tamper }))).toThrow(/permissions.*restored/);
    expect(readFileSync(p, "utf8")).toBe(USER);
  });
});

describe("uninstall and status", () => {
  test("uninstall removes only ours and gives back the pre-install data", () => {
    const p = file(USER);
    install(opts(p));
    expect(status(p, []).installed).toBe(true);
    expect(uninstall(opts(p)).status).toBe("removed");
    expect(read(p)).toEqual(JSON.parse(USER));
    expect(JSON.stringify(read(p).permissions)).toBe(JSON.stringify(JSON.parse(USER).permissions));
    expect(uninstall(opts(p)).status).toBe("absent");
  });
  test("install then uninstall on an empty object leaves {}", () => {
    const p = file("{}");
    install(opts(p));
    uninstall(opts(p));
    expect(read(p)).toEqual({});
  });
  test("uninstall never touches someone else's hook that merely looks similar", () => {
    const other = { hooks: { PreToolUse: [{ matcher: "*", hooks: [{ type: "command", command: "node", args: ["x.js", "hook", "run"] }] }] } };
    const p = file(JSON.stringify(other));
    expect(uninstall(opts(p)).status).toBe("absent");
    expect(read(p)).toEqual(other);
  });
  test("status reports mode and allowManagedHooksOnly", () => {
    const p = file(USER);
    install(opts(p, { mode: "confirm" }));
    expect(status(p, [])).toMatchObject({ installed: true, mode: "confirm", managedHooksOnly: false });
    const managed = file(JSON.stringify({ allowManagedHooksOnly: true }));
    expect(status(p, [managed]).managedHooksOnly).toBe(true);
  });
});

describe("path safety", () => {
  const bad = (over: Fake, extra: Partial<SafetyEnv> = {}, o: Partial<InstallOpts> = {}) => checkPaths(o.command ?? "/opt/node", o.entry ?? "/opt/retrohound/cli.mjs", world(over, extra));
  test("owned by us or root, 755/644: safe; stops at the first safe root-owned dir", () => {
    expect(bad({})).toEqual([]);
    expect(bad({ "/opt": [0, 0o755, true], "/": [ME, 0o777, true] })).toEqual([]); // "/" is above the root-owned /opt: not checked
  });
  test("other owner, group-writable and world-writable are each named with the path", () => {
    expect(bad({ "/opt/retrohound/cli.mjs": [2000, 0o644] })[0]).toMatchObject({ path: "/opt/retrohound/cli.mjs", reason: expect.stringContaining("owned by uid 2000") });
    expect(bad({ "/opt/node": [ME, 0o775] })[0]!.reason).toContain("group- or world-writable");
    expect(bad({ "/opt/retrohound": [ME, 0o777, true] })[0]!.path).toBe("/opt/retrohound");
  });
  test("a parent dir that is writable by others is found above the file", () => {
    expect(bad({ "/opt": [ME, 0o775, true] }).map((f) => f.path)).toEqual(["/opt", "/opt"]); // once per file (runtime and entry)
  });
  test("sticky world-writable dir is accepted, but not owned by someone else", () => {
    expect(bad({ "/opt": [ME, 0o1777, true] })).toEqual([]);
    expect(bad({ "/opt": [2000, 0o1777, true] })[0]!.reason).toContain("owned by uid 2000");
  });
  test("entry in the temp dir, a missing file and a world-writable cwd are refused", () => {
    expect(checkPaths("/opt/node", "/tmp/x/cli.mjs", world())[0]!.reason).toContain("temp directory");
    expect(bad({}, {}, { entry: "/opt/nope.mjs" })[0]!.reason).toContain("does not exist");
    expect(bad({ "/work": [ME, 0o777, true] })[0]!.reason).toContain("world-writable");
  });
  test("Windows: profile and Program Files pass, temp and elsewhere do not (only that is checked)", () => {
    const f = { "C:\\Users\\me\\a\\bun.exe": [0, 0], "C:\\Users\\me\\a\\cli.mjs": [0, 0], "C:\\Users\\me\\AppData\\Local\\Temp\\x\\cli.mjs": [0, 0], "D:\\tools\\cli.mjs": [0, 0], "C:\\Program Files\\nodejs\\node.exe": [0, 0] } as Fake;
    const win = { platform: "win32" as const, uid: undefined, home: "C:\\USERS\\ME", tmp: "C:\\Users\\me\\AppData\\Local\\Temp", programDirs: ["C:\\Program Files"] };
    const run = (cmd: string, entry: string) => checkPaths(cmd, entry, world(f, win));
    expect(run("C:\\Program Files\\nodejs\\node.exe", "C:\\Users\\me\\a\\cli.mjs")).toEqual([]); // case-insensitive vs home
    expect(run("C:\\Users\\me\\a\\bun.exe", "C:\\Users\\me\\AppData\\Local\\Temp\\x\\cli.mjs")[0]!.reason).toContain("temp directory");
    expect(run("C:\\Users\\me\\a\\bun.exe", "D:\\tools\\cli.mjs")[0]!.reason).toContain("profile or a Program Files");
  });
  test("install refuses with nothing written; --allow-unsafe-path warns and status records it and keeps checking", () => {
    const p = file(USER);
    const unsafe = world({ "/opt/retrohound/cli.mjs": [ME, 0o666] });
    expect(() => install(opts(p, { safety: unsafe }))).toThrow(/cli\.mjs.*group- or world-writable/);
    let m = "";
    try {
      install(opts(p, { safety: world({ "/opt": [ME, 0o775, true] }) }));
    } catch (e) {
      m = (e as Error).message; // the exact path and reason, then the ways out the code supports
    }
    expect(m).toContain("/opt/node /opt/retrohound/cli.mjs");
    expect(m).toContain("\n  /opt: group- or world-writable (mode 775)\n");
    for (const way of ["chmod go-w", "under your home directory", "--allow-unsafe-path"]) expect(m).toContain(way);
    expect(readFileSync(p, "utf8")).toBe(USER);
    expect(backups(p).length).toBe(0);
    const r = install(opts(p, { safety: unsafe, allowUnsafePath: true }));
    expect(r.warnings.join()).toContain("--allow-unsafe-path");
    const s = status(p, [], unsafe);
    expect(s).toMatchObject({ installed: true, allowUnsafePath: true });
    expect(s.unsafe?.length).toBe(1);
  });
  test("Windows: a refusal gives advice that works there, not chmod", () => {
    const p = file(USER);
    const win = world({ "D:\\tools\\node.exe": [0, 0], "D:\\tools\\cli.mjs": [0, 0] }, { platform: "win32", uid: undefined, home: "C:\\Users\\me", tmp: "C:\\Temp", programDirs: ["C:\\Program Files"] });
    let m = "";
    try {
      install(opts(p, { command: "D:\\tools\\node.exe", entry: "D:\\tools\\cli.mjs", safety: win }));
    } catch (e) {
      m = (e as Error).message;
    }
    expect(m).toContain("D:\\tools\\cli.mjs: is not under your user profile or a Program Files directory");
    for (const way of ["npm install -g retrohound", "under your user profile", "--allow-unsafe-path"]) expect(m).toContain(way);
    expect(m).not.toMatch(/chmod|root|group-/);
    expect(readFileSync(p, "utf8")).toBe(USER);
  });
  test("an entry in the npx cache is refused (exit 2), even with --allow-unsafe-path; installed copies pass", () => {
    for (const e of ["/home/me/.npm/_npx/0a1b2c3d/node_modules/retrohound/dist/cli.mjs", "/Users/me/.npm/_npx/0a1b2c3d/node_modules/.bin/retrohound",
      "C:\\Users\\me\\AppData\\Local\\npm-cache\\_npx\\0a1b2c3d\\node_modules\\retrohound\\dist\\cli.mjs"]) expect(inNpxCache(e)).toBe(true);
    for (const e of ["/opt/homebrew/lib/node_modules/retrohound/dist/cli.mjs", "/usr/local/lib/node_modules/retrohound/dist/cli.mjs", "/home/me/proj/node_modules/.bin/retrohound",
      "/home/me/proj/node_modules/retrohound/dist/cli.mjs", "C:\\Users\\me\\AppData\\Roaming\\npm\\node_modules\\retrohound\\dist\\cli.mjs", "/home/me/my_npx_tools/cli.mjs"]) expect(inNpxCache(e)).toBe(false);
    const p = file(USER);
    const entry = "/home/me/.npm/_npx/0a1b2c3d/node_modules/retrohound/dist/cli.mjs";
    expect(() => install(opts(p, { entry, allowUnsafePath: true }))).toThrow(InstallUsageError);
    expect(() => install(opts(p, { entry }))).toThrow(/npx cache.*npm install -g retrohound/s);
    expect(readFileSync(p, "utf8")).toBe(USER);
  });
  test("status shows a later chmod", () => {
    const p = file("{}");
    install(opts(p));
    expect(status(p, [], world()).unsafe).toEqual([]);
    expect(status(p, [], world({ "/opt/node": [ME, 0o777] })).unsafe?.[0]?.path).toBe("/opt/node");
  });
  test("real filesystem under a temp dir: the temp-dir rule refuses", () => {
    const entry = join(dir, "cli.mjs");
    writeFileSync(entry, "");
    expect(() => install({ path: file(), mode: "log", command: process.execPath, entry })).toThrow(/temp directory/);
  });
});

test("CLI: install/status/uninstall against --settings only", async () => {
  const p = file(USER);
  const out: string[] = [];
  const io = { out: (s: string) => out.push(s), err: () => {}, isTTY: false, env: {} } as IO;
  const argv1 = process.argv[1]!;
  process.argv[1] = "/opt/cli.mjs"; // else the entry is this test file, recognised only in a checkout named retrohound
  // --allow-unsafe-path: the runner's own bun/entry paths vary by machine and CI image
  for (const argv of [["install", "--mode", "block", "--allow-unsafe-path", "--settings", p], ["status", "--settings", p], ["uninstall", "--settings", p]]) {
    const prog = new Command().exitOverride();
    registerHook(prog, async (fn) => void (await fn()), io);
    await prog.parseAsync(["hook", ...argv], { from: "user" });
  }
  process.argv[1] = argv1;
  const text = out.join("");
  expect(text).toContain("installed (mode block)");
  expect(text).toContain("removed");
  expect(read(p)).toEqual(JSON.parse(USER));
});

describe("--agent codex and antigravity (JSON hook files, command-string handlers)", () => {
  const CODEX = `{"description": "mine", "hooks": {"PreToolUse": [{"matcher": "Bash", "hooks": [{"type": "command", "command": "python3 ~/.codex/hooks/p.py", "timeout": 30}]}], "Stop": []}}`;
  const AGY = `{"safety-gate": {"enabled": false, "PreToolUse": [{"matcher": "run_command", "hooks": [{"command": "./scripts/safety-check.sh"}]}]}, "hooks": {"x": 1}}`;
  const cmd = (agent: string, mode = "block") => `/opt/node /opt/retrohound/cli.mjs hook run --agent ${agent} --mode ${mode}`;

  test("codex: one command-string handler under hooks.PreToolUse; status; uninstall gives back the same data", () => {
    const p = file(CODEX);
    expect(install(opts(p, { agent: "codex" })).status).toBe("installed");
    const s = read(p);
    expect(s.description).toBe("mine");
    expect(s.hooks.PreToolUse[0]).toEqual(JSON.parse(CODEX).hooks.PreToolUse[0]);
    expect(s.hooks.PreToolUse[1]).toEqual({ matcher: "*", hooks: [{ type: "command", command: cmd("codex"), timeout: 5 }] });
    expect(isOurs(s.hooks.PreToolUse[1].hooks[0])).toBe(true);
    expect(isOurs(s.hooks.PreToolUse[0].hooks[0])).toBe(false);
    expect(install(opts(p, { agent: "codex" })).status).toBe("unchanged");
    expect(install(opts(p, { agent: "codex", mode: "log" })).status).toBe("updated");
    expect(status(p, [], world(), "codex")).toMatchObject({ installed: true, mode: "log", managedHooksOnly: false, unsafe: [] });
    expect(uninstall(opts(p, { agent: "codex" })).status).toBe("removed");
    expect(read(p)).toEqual(JSON.parse(CODEX));
  });
  test("codex: confirm and --fail-closed are refused, a path that needs quoting too; nothing written", () => {
    const p = file(CODEX);
    expect(() => install(opts(p, { agent: "codex", mode: "confirm" }))).toThrow(/does not support ask/);
    expect(() => install(opts(p, { agent: "codex", mode: "warn" }))).toThrow(/no user warning channel/);
    expect(() => install(opts(p, { agent: "antigravity", mode: "warn" }))).toThrow(/no user warning channel/);
    expect(() => install(opts(p, { agent: "codex", failClosed: true }))).toThrow(/fail-closed/);
    const spaced = world({ "/opt/my dir": [ME, 0o755, true], "/opt/my dir/cli.mjs": [ME, 0o644] });
    expect(() => install(opts(p, { agent: "codex", entry: "/opt/my dir/cli.mjs", safety: spaced }))).toThrow(/shell quoting/);
    expect(() => install(opts(p, { agent: "codex", entry: "/opt/retrohound/cli.mjs;x" }))).toThrow();
    expect(readFileSync(p, "utf8")).toBe(CODEX);
    expect(backups(p)).toEqual([]);
  });
  test("antigravity: our own top-level `retrohound` group; other groups untouched; confirm allowed; uninstall restores", () => {
    const p = file(AGY);
    expect(install(opts(p, { agent: "antigravity", mode: "confirm" })).status).toBe("installed");
    const s = read(p), o = JSON.parse(AGY);
    expect(s["safety-gate"]).toEqual(o["safety-gate"]);
    expect(s.hooks).toEqual(o.hooks);
    expect(s.retrohound).toEqual({ PreToolUse: [{ matcher: "*", hooks: [{ type: "command", command: cmd("antigravity", "confirm"), timeout: 5 }] }] });
    expect(status(p, [], world(), "antigravity")).toMatchObject({ installed: true, mode: "confirm" });
    expect(status(p, [], world(), "codex").installed).toBe(false); // the codex root is `hooks`, which holds nothing of ours
    expect(uninstall(opts(p, { agent: "antigravity" })).status).toBe("removed");
    expect(read(p)).toEqual(o);
  });
  test("antigravity: a change to another hook group after the write is caught and the original restored", () => {
    const p = file(AGY);
    const tamper = (q: string) => writeFileSync(q, JSON.stringify({ ...read(q), "safety-gate": { enabled: true } }));
    expect(() => install(opts(p, { agent: "antigravity", afterWrite: tamper }))).toThrow(/key 'safety-gate' changed; original restored/);
    expect(readFileSync(p, "utf8")).toBe(AGY);
  });
  test("default paths per agent; no local scope outside Claude Code", () => {
    const norm = (s: string) => s.replace(/\\/g, "/");
    expect(norm(settingsPath("user", "/w", {}, "codex"))).toEndWith("/.codex/hooks.json");
    expect(norm(settingsPath("project", "/w", {}, "codex"))).toBe("/w/.codex/hooks.json");
    expect(norm(settingsPath("user", "/w", {}, "antigravity"))).toEndWith("/.gemini/config/hooks.json");
    expect(norm(settingsPath("project", "/w", {}, "antigravity"))).toBe("/w/.agents/hooks.json");
    expect(() => settingsPath("local", "/w", {}, "codex")).toThrow(/no local scope/);
    expect(norm(settingsPath("user", "/w", { CODEX_HOME: "/ch" }, "codex"))).toBe("/ch/hooks.json");
  });
  test("CLI: --agent antigravity install/status/uninstall against --settings only", async () => {
    const p = file(AGY);
    const argv1 = process.argv[1]!;
    process.argv[1] = "/opt/cli.mjs"; // a checkout or temp path may hold a space or ~, which install refuses
    const out: string[] = [];
    const io = { out: (s: string) => out.push(s), err: () => {}, isTTY: false, env: {} } as IO;
    for (const argv of [["install", "--agent", "antigravity", "--mode", "block", "--allow-unsafe-path", "--settings", p], ["status", "--agent", "antigravity", "--settings", p],
      ["uninstall", "--agent", "antigravity", "--settings", p]]) {
      const prog = new Command().exitOverride();
      registerHook(prog, async (fn) => void (await fn()), io);
      await prog.parseAsync(["hook", ...argv], { from: "user" });
    }
    process.argv[1] = argv1;
    const text = out.join("");
    expect(text).toContain("Antigravity CLI");
    expect(text).toContain("installed (mode block)");
    expect(text).toContain("removed");
    expect(read(p)).toEqual(JSON.parse(AGY));
  });
});

describe("Windows: paths with spaces for codex (PowerShell) and antigravity (cmd.exe)", () => {
  const NODE = "C:\\Program Files\\nodejs\\node.exe", CLI = "C:\\Users\\a b\\npm\\cli.mjs", PLAIN = "C:\\Users\\me\\npm\\cli.mjs";
  const SHORT: Record<string, string> = { [NODE]: "C:\\PROGRA~1\\nodejs\\node.exe", [CLI]: "C:\\Users\\AB~1\\npm\\cli.mjs" };
  const long = (p: string) => Object.keys(SHORT).find((k) => SHORT[k] === p) ?? p;
  const win = (extra: Partial<SafetyEnv> = {}): SafetyEnv => world({ [NODE]: [0, 0], [CLI]: [0, 0], [PLAIN]: [0, 0] },
    { platform: "win32", uid: undefined, home: "C:\\Users", tmp: "C:\\Temp", programDirs: ["C:\\Program Files"], short: (p) => SHORT[p], real: long, ...extra });
  const line = (agent: "codex" | "antigravity", command: string, entry: string, safety = win()) => handlerFor({ mode: "block", agent, command, entry, safety }).command;
  const tail = (agent: string) => `hook run --agent ${agent} --mode block`;

  test("codex: single quotes, with & only before a quoted program; antigravity: the 8.3 path, no quotes", () => {
    expect(line("codex", NODE, CLI)).toBe(`& '${NODE}' '${CLI}' ${tail("codex")}`);
    expect(line("codex", NODE, PLAIN)).toBe(`& '${NODE}' ${PLAIN} ${tail("codex")}`);
    expect(line("codex", PLAIN, CLI)).toBe(`${PLAIN} '${CLI}' ${tail("codex")}`);
    expect(line("antigravity", NODE, CLI)).toBe(`${SHORT[NODE]} ${SHORT[CLI]} ${tail("antigravity")}`);
    for (const a of ["codex", "antigravity"] as const) expect(line(a, PLAIN, PLAIN)).toBe(`${PLAIN} ${PLAIN} ${tail(a)}`);
  });
  test("install, re-install, status and uninstall know the new form, and replace the old unquoted one", () => {
    for (const agent of ["codex", "antigravity"] as const) {
      const p = file("{}"), root = agent === "codex" ? "hooks" : "retrohound";
      const o = opts(p, { agent, command: NODE, entry: CLI, safety: win() });
      install({ ...o, command: PLAIN, entry: PLAIN }); // the unquoted form
      expect(install(o).status).toBe("updated");
      expect(install(o).status).toBe("unchanged");
      expect(read(p)[root].PreToolUse.length).toBe(1);
      expect(status(p, [], win(), agent)).toMatchObject({ installed: true, mode: "block", unsafe: [] });
      const gone = status(p, [], win({ stat: () => undefined }), agent).unsafe!.map((f) => f.path); // the whole path is read back
      expect(gone).toEqual(agent === "codex" ? [NODE, CLI] : [SHORT[NODE]!, SHORT[CLI]!]);
      expect(uninstall(o).status).toBe("removed");
      expect(read(p)).toEqual({});
    }
  });
  test("still refused, nothing written: shell characters, no usable 8.3 name, and any space off Windows", () => {
    const p = file("{}");
    for (const c of ["'", "\u2019", '"', "%", "!", "^", "&", "|", "<", ">", "`", "$", ";", ",", "\n", "\t"]) for (const agent of ["codex", "antigravity"] as const) {
      const entry = `C:\\Users\\a b\\x${c}y\\cli.mjs`;
      expect(() => install(opts(p, { agent, command: NODE, entry, allowUnsafePath: true, safety: win({ short: (q) => SHORT[q] ?? q.replace("a b", "AB~1") }) }))).toThrow(/shell quoting/);
    }
    for (const short of [undefined, () => undefined, (q: string) => q]) expect(() => line("antigravity", NODE, CLI, win({ short }))).toThrow(/shell quoting.*8\.3 short names/);
    for (const agent of ["codex", "antigravity"] as const) expect(() => line(agent, "/opt/my node", PLAIN, world())).toThrow(/shell quoting/);
    expect(readFileSync(p, "utf8")).toBe("{}");
  });
  test("a quoted command of another tool is not ours", () => {
    for (const command of [`& '${NODE}' 'C:\\other tool\\x.js' ${tail("codex")}`, `& '${NODE}' '${CLI}' hook run --policy x`]) expect(isOurs({ type: "command", command })).toBe(false);
  });
  test.skipIf(process.platform !== "win32")("real shells: the written command starts the entry and passes args and stdin", () => {
    const d = join(dir, "sp ace");
    mkdirSync(d, { recursive: true });
    const entry = join(d, "cli.mjs");
    writeFileSync(entry, 'import { readFileSync } from "node:fs"; console.log(JSON.stringify([process.argv.slice(2).join(" "), readFileSync(0, "utf8")]));');
    const safety = realSafetyEnv();
    const run = (agent: "codex" | "antigravity", exe: string, args: string[]) =>
      JSON.parse(spawnSync(exe, [...args, line(agent, process.execPath, entry, safety)], { input: "{}", encoding: "utf8" }).stdout);
    expect(run("codex", "powershell.exe", ["-NoProfile", "-Command"])).toEqual([tail("codex"), "{}"]);
    if (safety.short!(entry)?.includes(" ") !== false) expect(() => line("antigravity", process.execPath, entry, safety)).toThrow(/shell quoting/); // no 8.3 names on this volume
    else expect(run("antigravity", "cmd.exe", ["/C"])).toEqual([tail("antigravity"), "{}"]);
  });
});

describe("validation fixes (2026-11-13)", () => {
  test("a missing parent dir is created 0700, for every agent", () => {
    for (const agent of ["claude_code", "codex", "antigravity"] as const) {
      const p = join(dir, `fresh-${agent}`, "sub", "hooks.json");
      expect(install(opts(p, { agent, mode: "log" })).status).toBe("installed");
      expect(isOurs(read(p)[agent === "antigravity" ? "retrohound" : "hooks"].PreToolUse[0].hooks[0])).toBe(true);
      if (process.platform !== "win32") expect(statSync(join(dir, `fresh-${agent}`, "sub")).mode & 0o777).toBe(0o700);
    }
    install(opts(join(dir, "fresh-dry", "settings.json"), { dryRun: true }));
    expect(existsSync(join(dir, "fresh-dry"))).toBe(false);
  });
  test("hooks that is not an object, or PreToolUse that is not an array, is refused untouched", () => {
    for (const bad of ['{"hooks": "x"}', '{"hooks": null}', '{"hooks": []}', '{"hooks": {"PreToolUse": {"matcher": "*"}}}']) {
      const p = file(bad);
      expect(() => install(opts(p))).toThrow(/refusing to touch it/);
      expect(readFileSync(p, "utf8")).toBe(bad);
    }
    expect(install(opts(file('{"hooks": "x"}'), { agent: "antigravity" })).status).toBe("installed"); // its root is `retrohound`
  });
  test.skipIf(process.platform === "win32")("a FIFO at the settings path is refused, not read", () => {
    const p = join(dir, "fifo.json");
    Bun.spawnSync(["mkfifo", p]);
    expect(() => install(opts(p))).toThrow(/not a regular file/);
    expect(() => status(p, [])).toThrow(/not a regular file/);
  });
  test("codex --fail-closed / confirm: a usage error (exit 2) through the CLI", async () => {
    expect(() => install(opts(file("{}"), { agent: "codex", failClosed: true }))).toThrow(InstallUsageError);
    let err: unknown;
    const prog = new Command().exitOverride();
    const quiet = { out: () => {}, err: () => {}, isTTY: false, env: {} } as unknown as IO;
    registerHook(prog, async (fn) => { try { await fn(); } catch (e) { err = e; } }, quiet);
    await prog.parseAsync(["hook", "install", "--agent", "codex", "--mode", "confirm", "--settings", file("{}")], { from: "user" });
    expect(err).toBeInstanceOf(UsageError);
  });
  test("CLI --dry-run says would install and prints no check line", async () => {
    const p = file("{}");
    const out: string[] = [];
    const prog = new Command().exitOverride();
    registerHook(prog, async (fn) => void (await fn()), { out: (s: string) => out.push(s), err: () => {}, isTTY: false, env: {} } as IO);
    await prog.parseAsync(["hook", "install", "--dry-run", "--allow-unsafe-path", "--settings", p], { from: "user" });
    expect(out.join("")).toStartWith("would install: ");
    expect(out.join("")).not.toContain("Check it with /hooks");
    expect(readFileSync(p, "utf8")).toBe("{}");
  });
});
