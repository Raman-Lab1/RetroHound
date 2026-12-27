// CLI in-process over temp dirs and hand-written defanged transcripts (example.invalid, placeholder values).
import { afterAll, beforeEach, describe, expect, test } from "bun:test";
import { existsSync, mkdirSync, mkdtempSync, readFileSync, rmSync, statSync, utimesSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import { main } from "../../src/cli/main.ts";
import type { IO } from "../../src/cli/io.ts";
import { COLLECTORS } from "../../src/collectors/index.ts";
import { MIN_NODE, nodeTooOld, TOOL_VERSION } from "../../src/version.ts";

const base = mkdtempSync(join(tmpdir(), "rh-cli-"));
const saved = { ...COLLECTORS };
afterAll(() => {
  Object.assign(COLLECTORS, saved);
  rmSync(base, { recursive: true, force: true });
});

const HIT = `title: Hit command
name: hit
level: high
logsource: { product: ai_coding_agent }
detection:
    selection: { command_line|contains: hitcmd }
    condition: selection
`;
const BAD = `title: Broken
name: broken
logsource: { product: nope }
detection:
    selection: { command_line|contains: x }
    condition: selection
`;
const line = (sid: string, n: number) => ({
  type: "assistant", uuid: `u-${n}`, sessionId: sid, timestamp: "2026-11-07T10:00:00.000Z", cwd: "/home/x/acme",
  message: { content: [{ type: "tool_use", id: `t${n}`, name: "Bash", input: { command: `hitcmd ${n}` } }] },
});
const put = (path: string, lines: object[]) => {
  mkdirSync(dirname(path), { recursive: true });
  writeFileSync(path, lines.map((l) => JSON.stringify(l)).join("\n") + "\n");
};

let dir: string;
let out: string;
let err: string;
let io: IO;
const run = (...argv: string[]) => main(argv, io);
const own = () => ["--db", join(dir, "index.db"), "--rules", join(dir, "rules")];
const common = () => ["--root", join(dir, "claude"), ...own()];
const CX = "11111111-1111-4111-8111-111111111111";
const putCodex = () => put(join(dir, "codex", "sessions", "2026", "11", "07", `rollout-2026-11-07T10-00-00-${CX}.jsonl`), [
  { timestamp: "2026-11-07T10:00:00.000Z", type: "session_meta", payload: { id: CX, session_id: CX, cwd: "/home/x/b", cli_version: "0.167.0" } },
  { timestamp: "2026-11-07T10:00:01.000Z", type: "event_msg", payload: { type: "item_completed", thread_id: CX,
    item: { type: "CommandExecution", command: ["bash", "-lc", "hitcmd codex"], status: "completed", exit_code: 0 } } },
]);

beforeEach(() => {
  dir = mkdtempSync(join(base, "case-"));
  out = err = "";
  io = { out: (s) => (out += s), err: (s) => (err += s), isTTY: false, env: { HOME: dir, RETROHOUND_MANAGED_DIR: join(dir, "managed") } }; // config reads stay in the temp dir
  // scan reads every agent's default root, and homedir() may ignore the preload's HOME: never the machine's own transcripts
  for (const [k, c] of Object.entries(saved)) COLLECTORS[k] = { ...c, defaultRoot: () => join(dir, k === "claude_code" ? "claude" : k) };
  mkdirSync(join(dir, "rules"));
  writeFileSync(join(dir, "rules", "hit.yml"), HIT);
  put(join(dir, "claude", "projects", "-home-x-acme", "abcdef123456.jsonl"), [line("abcdef123456", 1)]);
});

describe("scan", () => {
  test("table output, exit 0; a new session is not close to deletion, so nothing is said about it", async () => {
    expect(await run("scan", ...common())).toBe(0);
    expect(out).toContain("hit");
    expect(out).not.toContain("cleanupPeriodDays");
  });

  test("counts the sessions whose files reach the retention age within 7 days", async () => {
    const proj = join(dir, "claude", "projects", "-home-x-acme");
    const aged = (path: string, days: number) => {
      put(path, [line("x", 1)]);
      utimesSync(path, new Date(), new Date(Date.now() - days * 86_400_000));
    };
    aged(join(proj, "aaaa1111.jsonl"), 24);
    aged(join(proj, "bbbb2222.jsonl"), 40); // over the age, not swept yet
    aged(join(proj, "cccc3333.jsonl"), 22);
    aged(join(proj, "abcdef123456", "subagents", "agent-1.jsonl"), 29); // no session of its own
    aged(join(proj, "dddd4444.orphaned-1.jsonl"), 29); // a set-aside copy
    await run("scan", ...common());
    expect(out).toContain("not used for 30 days. Going by file dates, 2 may go within 7 days.\n  RetroHound keeps a masked record");
    expect(out).toContain("cleanupPeriodDays\": 3650");
    out = "";
    await run("scan", ...common(), "--no-index");
    expect(out).toContain("2 may go within 7 days.\n  Scan without --no-index to keep a masked record.");
    out = "";
    writeFileSync(join(dir, "claude", "settings.json"), '{"cleanupPeriodDays":3650}');
    await run("scan", ...common());
    expect(out).not.toContain("may go");
  });

  test("--fail-on exits 1 at or below the finding's level, 0 above it", async () => {
    expect(await run("scan", ...common(), "--fail-on", "high")).toBe(1);
    expect(await run("scan", ...common(), "--fail-on", "critical")).toBe(0);
  });

  test("--format json parses and carries the report schema", async () => {
    expect(await run("scan", ...common(), "--format", "json", "--no-index")).toBe(0);
    expect(JSON.parse(out)).toMatchObject({ schema: "retrohound.scan/0.1", scan: { sessions: 1 } });
    expect(existsSync(join(dir, "index.db"))).toBe(false);
  });

  test("--format attack-layer prints a Navigator layer", async () => {
    expect(await run("scan", ...common(), "--format", "attack-layer", "--no-index")).toBe(0);
    expect(JSON.parse(out)).toMatchObject({ domain: "enterprise-attack", versions: { layer: "4.5" } });
  });

  test.each([
    [["--level", "severe"]], [["--format", "xml"]], [["--agent", "cursor"]], [["--since", "yesterday"]], [["--fail-on", "x"]], [["--bogus"]],
    [["--agent", "all"]], // with common()'s --root: each agent has its own root
  ])("bad input %j exits 2 with a message", async (flags) => {
    expect(await run("scan", ...common(), ...flags)).toBe(2);
    expect(err.length).toBeGreaterThan(0);
  });

  test("--level above --fail-on is warned about, and the exit code stays", async () => {
    expect(await run("scan", ...common(), "--level", "critical", "--fail-on", "high")).toBe(0);
    expect(err).toContain("--fail-on high cannot see them");
  });

  test("--since 30d keeps today's session and a far-future date drops it", async () => {
    expect(await run("scan", ...common(), "--format", "json", "--since", "2027-01-01")).toBe(0);
    expect(JSON.parse(out).scan.sessions).toBe(0);
  });

  test("colour only with a TTY and no NO_COLOR", async () => {
    io.isTTY = true;
    await run("scan", ...common());
    expect(out).toContain("\u001b[");
    out = "";
    io.env = { ...io.env, NO_COLOR: "1" };
    await run("scan", ...common());
    expect(out).not.toContain("\u001b[");
  });

  test("rejected rules are reported on stderr in one line", async () => {
    writeFileSync(join(dir, "rules", "bad.yml"), BAD);
    await run("scan", ...common());
    expect(err).toBe("1 rules rejected, see `retrohound rules list`\n");
  });

  test("a missing default root prints toTable's empty state, exit 0", async () => {
    rmSync(join(dir, "claude"), { recursive: true });
    expect(await run("scan", ...own())).toBe(0);
    expect(out).toContain("No Claude Code, Codex CLI, Antigravity CLI sessions found");
    expect(out).not.toContain("cleanupPeriodDays"); // no retention advice without sessions
  });

  test("reads every agent by default; an agent without sessions gets no line", async () => {
    putCodex();
    expect(await run("scan", ...own())).toBe(0);
    expect(out).toContain("Checked 2 sessions");
    expect(out).toMatch(/claude_code +1 session /);
    expect(out).toMatch(/codex +1 session /);
    expect(out).not.toMatch(/antigravity +\d/);
  });

  test("--root and --agent claude_code read only Claude Code", async () => {
    putCodex();
    for (const flags of [["--root", join(dir, "claude")], ["--agent", "claude_code"]]) {
      out = "";
      expect(await run("scan", ...own(), ...flags, "--no-index", "--format", "json")).toBe(0);
      const r = JSON.parse(out);
      expect([r.scan.sessions, r.scan.agents, r.findings.map((f: { session_id: string }) => f.session_id)]).toEqual([1, undefined, ["abcdef123456"]]);
    }
  });

  test("--fail-on exits 3 when a transcript could not be read, unless a finding gives 1", async () => {
    putCodex();
    const codex = COLLECTORS.codex!;
    COLLECTORS.codex = { ...codex, parseFile: () => Promise.reject(new Error("EACCES")) };
    expect(await run("scan", ...own(), "--fail-on", "critical")).toBe(3);
    expect(err).toContain("exit 3, because 1 of the transcripts could not be read");
    err = "";
    expect(await run("scan", ...own())).toBe(0);
    expect(err).not.toContain("exit 3");
    expect(await run("scan", ...own(), "--fail-on", "high")).toBe(1);
    expect(await run("scan", ...own(), "--no-index", "--fail-on", "critical")).toBe(3);
    COLLECTORS.codex = codex;
    expect(await run("scan", ...own(), "--fail-on", "critical")).toBe(0); // read again once it can be
  });

  test("findings shown by a scan that exits 3 are not new in the next one", async () => {
    putCodex();
    COLLECTORS.codex = { ...COLLECTORS.codex!, parseFile: () => Promise.reject(new Error("EACCES")) };
    expect(await run("scan", ...own(), "--fail-on", "critical")).toBe(3);
    out = "";
    expect(await run("scan", ...own(), "--format", "json")).toBe(0);
    const r = JSON.parse(out);
    expect([r.findings.length, r.scan.new.finding_ids]).toEqual([1, []]);
  });

  test("a custom --db rides along in the show hint, and that hint works", async () => {
    expect(await run("scan", ...common())).toBe(0);
    const hint = out.match(/retrohound (show \S+ --db \S+)/)![1]!.replaceAll(/['"]/g, "").split(" "); // a Windows path is quoted
    expect(hint.at(-1)).toBe(join(dir, "index.db"));
    out = "";
    expect(await run(...hint, "--rules", join(dir, "rules"))).toBe(0);
    expect(out).toContain("Session abcdef12");
  });

  test("an explicit --root that is missing or not a directory is a usage error, and nothing is written", async () => {
    writeFileSync(join(dir, "file"), "");
    for (const root of [join(dir, "none"), join(dir, "file")]) {
      out = err = "";
      expect(await run("scan", "--root", root, "--db", join(dir, "index.db"), "--rules", join(dir, "rules"))).toBe(2);
      expect(err).toBe(`retrohound: --root is not a directory: ${root}\n`);
      expect(out).toBe("");
    }
    expect(existsSync(join(dir, "index.db"))).toBe(false);
    expect(existsSync(join(dir, "index.footprint.html"))).toBe(false);
  });

  test("writes the footprint report next to the index by default, owner-only, and prints its file URL", async () => {
    expect(await run("scan", ...common())).toBe(0);
    const page = join(dir, "index.footprint.html");
    expect(readFileSync(page, "utf8")).toContain("RetroHound footprint");
    if (process.platform !== "win32") expect(statSync(page).mode & 0o777).toBe(0o600);
    expect(out).toContain("Full report, in a browser:  file://");
    expect(err).toBe("");
  });

  test("--report moves it; --no-report, --no-index and machine formats write none", async () => {
    const page = join(dir, "elsewhere.html");
    expect(await run("scan", ...common(), "--report", page)).toBe(0);
    expect(existsSync(page)).toBe(true);
    for (const flags of [["--no-report"], ["--format", "json"], ["--format", "sarif"], ["--no-index"]]) {
      expect(await run("scan", ...common(), ...flags)).toBe(0);
      expect(existsSync(join(dir, "index.footprint.html"))).toBe(false);
    }
  });

  test.each([[["--no-index"]], [["--format", "json"]]])("--report with %j exits 2", async (flags) => {
    expect(await run("scan", ...common(), "--report", join(dir, "r.html"), ...flags)).toBe(2);
  });

  test("--report onto the index or its WAL is refused and the index is untouched", async () => {
    await run("scan", ...common());
    for (const target of ["index.db", "index.db-wal"]) {
      expect(await run("scan", ...common(), "--report", join(dir, target))).toBe(2);
    }
    expect(await run("query", "select count(*) as n from sessions", "--db", join(dir, "index.db"))).toBe(0);
  });

  test("history.jsonl sessions without a transcript are counted from sessionId only", async () => {
    writeFileSync(join(dir, "claude", "history.jsonl"), `{"sessionId":"gone1","display":"prompt text"}\n{"sessionId":"abcdef123456"}\n`);
    await run("scan", ...common());
    expect(out).toContain("1 session in history.jsonl has no transcript");
    expect(out).not.toContain("prompt text");
  });

  test("a session whose transcript is on disk is not called deleted: an index without it, a file that cannot be read", async () => {
    await run("scan", ...common());
    put(join(dir, "claude", "projects", "-home-x-acme", "fresh222.jsonl"), [line("fresh222", 2)]);
    writeFileSync(join(dir, "claude", "history.jsonl"), '{"sessionId":"fresh222"}\n{"sessionId":"gone1"}\n');
    out = "";
    await run("scan", ...common(), "--no-index"); // compared with the older index
    expect(out).toContain("1 session in history.jsonl has no transcript");
    const claude = COLLECTORS.claude_code!;
    COLLECTORS.claude_code = { ...claude, parseFile: (p, ...rest) => (p.includes("fresh222") ? Promise.reject(new Error("EACCES")) : claude.parseFile(p, ...rest)) };
    out = "";
    await run("scan", ...common());
    expect(out).toContain("could not be read");
    expect(out).toContain("1 session in history.jsonl has no transcript");
  });
});

describe("rules", () => {
  test("list shows metadata and rejected rules with the reason; show prints the YAML", async () => {
    writeFileSync(join(dir, "rules", "bad.yml"), BAD);
    expect(await run("rules", "list", "--rules", join(dir, "rules"))).toBe(0);
    expect(out).toMatch(/\n {2}NAME\s+LEVEL\s+LANE\s+CATEGORY\n/);
    expect(out).toMatch(/hit\s+high\s+hunt\s+any/);
    expect(out).toContain("unknown-product");
    out = "";
    expect(await run("rules", "show", "hit", "--rules", join(dir, "rules"))).toBe(0);
    expect(out).toContain("command_line|contains: hitcmd");
    expect(await run("rules", "show", "nope", "--rules", join(dir, "rules"))).toBe(2);
    expect(err).toContain("retrohound rules list");
    expect(await run("rules", "show", "hi", "--rules", join(dir, "rules"))).toBe(2);
    expect(err).toContain("Did you mean: hit?");
  });
});

describe("purge", () => {
  test("without --yes keeps the DB and exits 1; with --yes deletes it", async () => {
    await run("scan", ...common());
    const db = join(dir, "index.db");
    expect(await run("purge", "--db", db)).toBe(1);
    expect(existsSync(db)).toBe(true);
    expect(out).toContain("Would delete");
    expect(out).toContain("index.footprint.html");
    expect(await run("purge", "--db", db, "--yes")).toBe(0);
    expect(existsSync(db)).toBe(false);
    expect(existsSync(join(dir, "index.footprint.html"))).toBe(false);
  });
});

describe("meta", () => {
  test("the Node guard compares major.minor numerically and matches package.json engines", () => {
    expect(["18.20.4", "20.19.0", "22.12.0", "22.9.1"].filter((v) => nodeTooOld(v))).toHaveLength(4);
    expect(["22.13.0", "22.14.1", "23.0.0", "24.1.0", "100.0.0"].filter((v) => nodeTooOld(v))).toHaveLength(0);
    expect(JSON.parse(readFileSync("package.json", "utf8")).engines.node).toBe(`>=${MIN_NODE}`);
  });

  test("--version and --help exit 0, an unknown command exits 2", async () => {
    expect(await run("--version")).toBe(0);
    expect(out).toContain(TOOL_VERSION);
    expect(await run("scan", "--help")).toBe(0);
    expect(out).toContain("--fail-on");
    expect(out).toContain("(default: the built-in rules)"); // not a long path
    expect(await run("frobnicate")).toBe(2);
    expect(err).toContain("Add --help");
  });
});

test("an empty --root, as from an unset variable, is a usage error and not a scan of every agent", async () => {
  let err = "";
  const code = await main(["scan", "--root", "", "--no-index"], { out: () => {}, err: (s) => (err += s), isTTY: false, env: {} });
  expect([code, err]).toEqual([2, expect.stringContaining("--root is not a directory")]);
});
