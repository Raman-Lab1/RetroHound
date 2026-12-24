// `hook install|uninstall|status` (ADR 0009, R3 install algorithm). Writing a settings file is code execution, so:
// strict JSON or abort, touch only our marked handler, back up, re-check the hash, write atomically, verify that every
// other key (permissions byte for byte) is unchanged, else restore. Formatting: a changed file is rewritten with
// 2-space indent; a no-op never rewrites. Uninstall drops groups/arrays/`hooks` that become empty, so install then
// uninstall of a file that had no hooks gives back the same data (a file that did not exist ends up as `{}`).
// Codex (~/.codex/hooks.json) and Antigravity CLI (~/.gemini/config/hooks.json) files are JSON too: same algorithm.
import { execFileSync } from "node:child_process";
import { createHash } from "node:crypto";
import { closeSync, copyFileSync, existsSync, fsyncSync, mkdirSync, openSync, readdirSync, readFileSync, realpathSync, renameSync, rmSync, statSync, writeSync, chmodSync } from "node:fs";
import { homedir, tmpdir } from "node:os";
import { basename, dirname, join, win32 } from "node:path";
import type { Agent } from "./agents.ts";
import type { Mode } from "./run.ts";

export type Scope = "user" | "project" | "local";
/** The settings scopes an agent has: only Claude Code has a `local` file. */
export const scopesFor = (agent: Agent): Scope[] => (agent === "claude_code" ? ["user", "project", "local"] : ["user", "project"]);
// Codex and Antigravity hook handlers take one shell command string; no args array is documented for either.
export type Handler = { type: "command"; command: string; args?: string[]; timeout: number; onFailure?: "block" };
type Json = Record<string, any>;
export type InstallOpts = {
  path: string; mode: Mode; command: string; entry: string; failClosed?: boolean; dryRun?: boolean; agent?: Agent;
  extraRules?: string[]; // absolute dirs, passed to `hook run --extra-rules`; path-checked like the entry
  rulesDir?: string; // the shipped rules the hook loads: path-checked like an extra dir, not written to the handler
  allowUnsafePath?: boolean; safety?: SafetyEnv; // safety: test seam for the path check
  now?: Date; afterWrite?: (path: string) => void; // afterWrite: test seam, runs between write and verify
};

// --- Path safety (ADR 0009): the handler runs `command entry ...` on every tool call, so whoever can replace either
// file, or a directory above it, gets code execution in every session. Checked before install writes anything.
export type FsInfo = { uid: number; mode: number; isDir: boolean };
export type SafetyEnv = {
  platform: NodeJS.Platform; uid?: number; stat: (p: string) => FsInfo | undefined; real?: (p: string) => string;
  tmp: string; home: string; programDirs: string[]; cwd: string;
  short?: (p: string) => string | undefined; // Windows: the 8.3 form of a path, checked to be the same file
};
export type Finding = { path: string; reason: string };
/** A refusal caused by the flags or paths given: the CLI exits 2 (usage), not 3. */
export class InstallUsageError extends Error {}
export class UnsafePathError extends InstallUsageError {}
const UNSAFE_FLAG = "--allow-unsafe-path";
const EXTRA_FLAG = "--extra-rules";

const realpath = (p: string) => {
  try {
    return (process.platform === "win32" ? realpathSync.native : realpathSync)(p); // native also expands 8.3 names
  } catch {
    return p;
  }
};
/** Asks cmd.exe for the short name of the parent dir. The path goes in as the working directory, never as command text. */
const shortPath = (p: string): string | undefined => {
  try {
    const cmd = win32.join(process.env.SystemRoot ?? "C:\\Windows", "System32", "cmd.exe");
    const dir = execFileSync(cmd, ["/d", "/c", "for %I in (.) do @echo %~sI"], { cwd: win32.dirname(p), encoding: "utf8", windowsHide: true, timeout: 5000 }).trim();
    const s = win32.join(dir, win32.basename(p));
    return realpathSync.native(s) === realpathSync.native(p) ? s : undefined;
  } catch {
    return undefined;
  }
};
export const realSafetyEnv = (): SafetyEnv => ({
  platform: process.platform, uid: process.getuid?.(), real: realpath, tmp: realpath(tmpdir()), home: realpath(homedir()), cwd: process.cwd(), short: shortPath,
  programDirs: [process.env.ProgramFiles, process.env["ProgramFiles(x86)"], process.env.ProgramW6432].filter((d): d is string => !!d),
  stat: (p) => {
    try {
      const s = statSync(p);
      return { uid: s.uid, mode: s.mode, isDir: s.isDirectory() };
    } catch {
      return undefined;
    }
  },
});

const writable = (s: FsInfo) => (s.mode & 0o022) !== 0 && !(s.isDir && (s.mode & 0o1000) !== 0); // sticky dir: others cannot rename our entries
const why = (s: FsInfo, uid?: number): string | undefined =>
  s.uid !== uid && s.uid !== 0 ? `owned by uid ${s.uid}, not by you (uid ${uid}) or root`
  : writable(s) ? `group- or world-writable (mode ${(s.mode & 0o7777).toString(8)})` : undefined;

/**
 * POSIX: the path and every parent up to the first safe root-owned directory (that one included) must be ours or root's
 * and not group/world-writable. A symlink is followed; with `link`, the dirs holding the link itself are walked too
 * (whoever can write those can swap the link; a rule dir's entries are covered by the dir's own check).
 */
function posixProblems(p: string, env: SafetyEnv, link = false): Finding[] {
  const out: Finding[] = [];
  const r = (env.real ?? ((x) => x))(p);
  for (let cur = r; ; ) {
    const s = env.stat(cur);
    const bad = s ? why(s, env.uid) : "cannot be inspected";
    if (bad) out.push({ path: cur, reason: bad });
    const up = dirname(cur);
    if (up === cur || !s || (!bad && s.isDir && s.uid === 0)) break;
    cur = up;
  }
  if (!link || r === p || dirname(p) === p) return out;
  const seen = new Set(out.map((f) => f.path));
  return [...out, ...posixProblems(dirname(p), env, true).filter((f) => !seen.has(f.path))];
}

const norm = (p: string, plat: NodeJS.Platform) => (plat === "win32" ? p.replace(/\\/g, "/").toLowerCase() : p).replace(/\/+$/, "");
const under = (p: string, dir: string, plat: NodeJS.Platform) => { const a = norm(p, plat), b = norm(dir, plat); return a === b || a.startsWith(b + "/"); };

/**
 * Empty = safe. Windows: fs mode bits do not express ACLs, so only "exists, not under the temp dir, under the user profile
 * or a Program Files dir" is checked; NOT checked: owner, ACLs, whether Users/Everyone can write the file or its parents.
 */
export function checkPaths(command: string, entry: string, env: SafetyEnv = realSafetyEnv(), ruleDirs: string[] = []): Finding[] {
  const out: Finding[] = [];
  const win = env.platform === "win32";
  const real = env.real ?? ((x: string) => x);
  for (const p of [command, entry, ...ruleDirs]) {
    const r = real(p);
    if (!env.stat(r)) out.push({ path: p, reason: "does not exist or cannot be inspected" });
    else if (under(r, env.tmp, env.platform)) out.push({ path: r, reason: `is inside the temp directory (${env.tmp}), which other users or processes can write` });
    else if (!win) out.push(...posixProblems(p, env, p === command || p === entry));
    else if (![env.home, ...env.programDirs].some((d) => under(r, d, "win32"))) out.push({ path: r, reason: "is not under your user profile or a Program Files directory" });
  }
  // An extra rules dir: a file or subdir others can write lets them add or change a blocking rule. An entry that
  // resolves outside the dir (a symlink) gets the full parent walk on its target, so a writable target dir is caught.
  if (!win) for (const d of ruleDirs) for (const n of entries(d)) {
    const p = join(d, n);
    if (!under(real(p), real(d), env.platform)) {
      out.push(...posixProblems(p, env));
      continue;
    }
    const s = env.stat(p);
    const bad = s ? why(s, env.uid) : "cannot be inspected";
    if (bad) out.push({ path: p, reason: bad });
  }
  const cwd = env.stat(env.cwd);
  if (!win && cwd && (cwd.mode & 0o002) !== 0 && (cwd.mode & 0o1000) === 0) out.push({ path: env.cwd, reason: "current directory (the repo checkout) is world-writable" });
  return out;
}

const entries = (d: string): string[] => {
  try {
    return readdirSync(d, { recursive: true }) as string[];
  } catch {
    return []; // the dir itself is reported above
  }
};

const describe = (f: Finding[]) => f.map((x) => `${x.path}: ${x.reason}`).join("; ");
export type Outcome = { status: "installed" | "updated" | "unchanged" | "removed" | "absent"; path: string; backup?: string; warnings: string[]; diff: string };

const sha = (b: Buffer | string) => createHash("sha256").update(b).digest("hex");
const same = (a: unknown, b: unknown) => JSON.stringify(a) === JSON.stringify(b);

export function settingsPath(scope: Scope, cwd = process.cwd(), env = process.env, agent: Agent = "claude_code"): string {
  // Codex: learn.chatgpt.com/docs/hooks. Antigravity CLI: antigravity.google/docs/hooks. Neither has a `local` file.
  if (agent !== "claude_code" && scope === "local") throw new Error(`${agent} has no local scope; use --scope user or project`);
  if (agent === "codex") return scope === "user" ? join(env.CODEX_HOME || join(homedir(), ".codex"), "hooks.json") : join(cwd, ".codex", "hooks.json");
  if (agent === "antigravity") return scope === "user" ? join(homedir(), ".gemini", "config", "hooks.json") : join(cwd, ".agents", "hooks.json");
  if (scope === "user") return join(env.CLAUDE_CONFIG_DIR || join(homedir(), ".claude"), "settings.json");
  return join(cwd, ".claude", scope === "project" ? "settings.json" : "settings.local.json");
}

/** Where the PreToolUse groups live: Claude/Codex `hooks`; Antigravity's file is named groups, ours is `retrohound`. */
const rootOf = (agent: Agent = "claude_code") => (agent === "antigravity" ? "retrohound" : "hooks");

/** Exec form as is; a command string split on whitespace, after PowerShell's `& ` and around its '...' (see shellWord). */
function partsOf(h: any): { command: string; args: string[] } | undefined {
  if (Array.isArray(h.args)) return typeof h.command === "string" ? { command: h.command, args: h.args } : undefined;
  if (h.args !== undefined || typeof h.command !== "string") return undefined;
  const words: string[] = h.command.trim().replace(/^& /, "").match(/'[^']*'(?=\s|$)|\S+/g) ?? [];
  const [command = "", ...args] = words.map((w) => w.replace(/^'([^']*)'$/, "$1"));
  return { command, args };
}

/**
 * The marker: args hold `hook run` right after a retrohound entry (command or first arg), exec form or command string,
 * followed by exactly the flags handlerFor writes (`--mode` among them). Another tool's `cli.mjs hook run --policy x`
 * is not ours, so install does not replace it and uninstall does not delete it.
 */
export function isOurs(h: any): boolean {
  const p = h && h.type === "command" ? partsOf(h) : undefined;
  if (!p) return false;
  const i = p.args.findIndex((a: unknown, k: number) => a === "hook" && p.args[k + 1] === "run");
  const owner = i > 0 ? p.args[i - 1] : i === 0 ? p.command : "";
  if (typeof owner !== "string" || !/retrohound|(^|[\\/])(cli\.mjs|bin\.ts|entry\.ts)$/i.test(owner)) return false;
  const rest = p.args.slice(i + 2);
  for (let k = 0; k < rest.length; k++) {
    if (rest[k] === UNSAFE_FLAG) continue;
    if (!["--agent", "--mode", EXTRA_FLAG].includes(rest[k]!) || typeof rest[k + 1] !== "string") return false;
    k++; // the flag's value
  }
  return rest.includes("--mode");
}

// Paths made of these characters need no quoting in sh, cmd.exe or PowerShell.
const PLAIN = /^[\w.:/\\@+-]+$/;
const PS_QUOTABLE = /^[\w.:/\\@+~() -]+$/; // literal inside PowerShell '...'
const SHORT = /^[\w.:/\\@+~-]+$/; // PLAIN plus the ~ of an 8.3 name

/**
 * A path as the agent's shell must see it; undefined = cannot be written safely, so install refuses. On Windows:
 * - Codex uses the user's default shell, PowerShell (codex-rs core/src/session/mod.rs build_hooks_config and
 *   shell-command/src/shell_detect.rs; cmd.exe only if no PowerShell or no shell is known): '...'.
 * - Antigravity uses cmd.exe (antigravity.google/docs/hooks), and field reports show a `"` in the command reaching the
 *   program as a literal character, so no quoting is safe there: the 8.3 short path, if the volume has one.
 */
function shellWord(p: string, agent: Agent, env: SafetyEnv): string | undefined {
  if (PLAIN.test(p)) return p;
  if (env.platform !== "win32") return undefined;
  if (agent === "codex") return PS_QUOTABLE.test(p) ? `'${p}'` : undefined;
  const s = env.short?.(p);
  return s && SHORT.test(s) ? s : undefined;
}

export function handlerFor(o: Pick<InstallOpts, "mode" | "command" | "entry" | "failClosed" | "allowUnsafePath" | "agent" | "extraRules" | "safety">): Handler {
  const extra = (o.extraRules ?? []).flatMap((d) => [EXTRA_FLAG, d]);
  const args = [o.entry, "hook", "run", ...(o.agent && o.agent !== "claude_code" ? ["--agent", o.agent] : []), "--mode", o.mode, ...extra, ...(o.allowUnsafePath ? [UNSAFE_FLAG] : [])]; // flag is inert at run time; `status` reads it
  if (!o.agent || o.agent === "claude_code") return { type: "command", command: o.command, args, timeout: 5, ...(o.failClosed ? { onFailure: "block" as const } : {}) };
  if (o.failClosed) throw new InstallUsageError(`--fail-closed is not available for ${o.agent}: its hook docs define no fail-closed setting`);
  if (o.mode === "warn") throw new InstallUsageError(`${o.agent} has no user warning channel; use --mode log or block`);
  if (o.agent === "codex" && o.mode === "confirm") throw new InstallUsageError("codex does not support ask (Codex runs the tool when a hook answers ask); use --mode log or block");
  const env = o.safety ?? realSafetyEnv();
  const paths = [o.command, o.entry, ...(o.extraRules ?? [])];
  const words = new Map(paths.map((p) => [p, shellWord(p, o.agent!, env)]));
  const bad = paths.filter((p) => !words.get(p));
  const hint = o.agent === "antigravity" && env.platform === "win32" ? " A path with spaces works only on a drive with 8.3 short names; `npm install -g retrohound` normally installs to your user profile on C:, which has them." : "";
  if (bad.length) throw new UnsafePathError(`refusing to install: ${bad.join(", ")} would need shell quoting in the ${o.agent} hook command. Nothing was written. Install from a path without spaces or special characters.${hint}`);
  const line = [o.command, ...args].map((a) => words.get(a) ?? a).join(" ");
  return { type: "command", command: line.startsWith("'") ? `& ${line}` : line, timeout: 5 }; // PowerShell runs a quoted path only after `&`
}

function readSettings(path: string, root = "hooks"): { text: string | undefined; obj: Json } {
  if (!existsSync(path)) return { text: undefined, obj: {} };
  if (!statSync(path).isFile()) throw new Error(`${path} is not a regular file; refusing to touch it`); // a FIFO would hang the read
  const text = readFileSync(path, "utf8");
  let obj: unknown;
  try {
    obj = JSON.parse(text);
  } catch (e) {
    throw new Error(`${path} is not strict JSON (${(e as Error).message}); refusing to touch it`);
  }
  if (!obj || typeof obj !== "object" || Array.isArray(obj)) throw new Error(`${path} is not a JSON object; refusing to touch it`);
  const r = (obj as Json)[root];
  if (r !== undefined && (!r || typeof r !== "object" || Array.isArray(r))) throw new Error(`${path}: '${root}' is not a JSON object; refusing to touch it`);
  if (r?.PreToolUse !== undefined && !Array.isArray(r.PreToolUse)) throw new Error(`${path}: '${root}.PreToolUse' is not an array; refusing to touch it`);
  return { text, obj: obj as Json };
}

function groupsOf(obj: Json, root = "hooks"): any[] {
  const g = obj[root]?.PreToolUse;
  return Array.isArray(g) ? g : [];
}

const oursIn = (obj: Json, root?: string) => groupsOf(obj, root).flatMap((g) => (Array.isArray(g?.hooks) ? g.hooks : [])).filter(isOurs);

function withInstalled(orig: Json, h: Handler, root = "hooks"): Json {
  const obj = structuredClone(orig);
  const found = oursIn(obj, root);
  const add = () => (obj[root] = { ...obj[root], PreToolUse: [...groupsOf(obj, root), { matcher: "*", hooks: [h] }] });
  if (!found.length) {
    add();
    return obj;
  }
  const [first, ...extra] = found; // update in place; duplicates of ours are dropped
  for (const k of Object.keys(first)) delete first[k];
  Object.assign(first, h);
  const g = groupsOf(obj, root).find((x) => Array.isArray(x?.hooks) && x.hooks.includes(first));
  if (g.matcher !== "*" && g.hooks.length === 1) g.matcher = "*"; // every tool, not only the ones a narrowed matcher names
  else if (g.matcher !== "*") { // a group shared with other handlers keeps its matcher; ours moves to a group of its own
    g.hooks = g.hooks.filter((x: any) => x !== first);
    add();
  }
  return extra.length ? removeOurs(obj, root, extra) : obj;
}

function removeOurs(obj: Json, root = "hooks", only?: any[]): Json {
  const keep = (x: any) => (only ? !only.includes(x) : !isOurs(x));
  const groups = groupsOf(obj, root).map((g) => (Array.isArray(g?.hooks) ? { ...g, hooks: g.hooks.filter(keep) } : g)).filter((g) => !Array.isArray(g.hooks) || g.hooks.length);
  if (!obj[root]) return obj;
  if (groups.length) obj[root].PreToolUse = groups;
  else delete obj[root].PreToolUse;
  if (!Object.keys(obj[root]).length) delete obj[root];
  return obj;
}

function atomicWrite(path: string, data: string, mode: number): void {
  const tmp = join(dirname(path), `.${basename(path)}.rh-${process.pid}.tmp`);
  const fd = openSync(tmp, "w", mode);
  try {
    writeSync(fd, data);
    fsyncSync(fd);
  } finally {
    closeSync(fd);
  }
  renameSync(tmp, path);
}

/** Every non-`hooks` key equal to the original; `permissions` compared as serialized text. */
function verify(path: string, orig: Json, root = "hooks"): void {
  const now = JSON.parse(readFileSync(path, "utf8")) as Json;
  const keys = new Set([...Object.keys(orig), ...Object.keys(now)]);
  for (const k of keys) if (k !== root && !same(orig[k], now[k])) throw new Error(`verification failed: key '${k}' changed`);
  if (JSON.stringify(orig.permissions) !== JSON.stringify(now.permissions)) throw new Error("verification failed: permissions changed");
  if (oursIn(now, root).length > 1) throw new Error("verification failed: more than one RetroHound handler");
}

function change(o: InstallOpts, build: (orig: Json) => Json, countOurs: number): Outcome {
  const path = existsSync(o.path) ? realpathSync(o.path) : o.path;
  const root = rootOf(o.agent);
  for (let attempt = 0; attempt < 3; attempt++) {
    const { text, obj: orig } = readSettings(path, root);
    const next = build(orig);
    const warnings: string[] = [];
    if (same(next, orig) && text !== undefined) return { status: countOurs ? "unchanged" : "absent", path, warnings, diff: "" };
    const diff = `${root}.PreToolUse: ${JSON.stringify(groupsOf(orig, root))}\n  -> ${JSON.stringify(groupsOf(next, root))}`;
    if (o.dryRun) return { status: countOurs ? "updated" : "installed", path, warnings, diff };
    const mode = text === undefined ? 0o600 : statSync(path).mode & 0o777;
    const stamp = (o.now ?? new Date()).toISOString().replace(/[:.]/g, "-");
    const backup = text === undefined ? undefined : `${path}.retrohound-bak-${stamp}`;
    if (backup) {
      copyFileSync(path, backup);
      chmodSync(backup, 0o600);
    }
    // Claude Code writes settings.local.json itself: if the file moved since we read it, start over.
    if (text === undefined ? existsSync(path) : sha(readFileSync(path)) !== sha(text)) {
      if (backup) rmSync(backup, { force: true });
      continue;
    }
    if (text === undefined) mkdirSync(dirname(path), { recursive: true, mode: 0o700 }); // e.g. no .codex/ in the repo yet
    atomicWrite(path, JSON.stringify(next, null, 2) + "\n", mode);
    try {
      o.afterWrite?.(path);
      verify(path, orig, root);
    } catch (e) {
      if (text === undefined) rmSync(path, { force: true });
      else atomicWrite(path, text, mode);
      throw new Error(`${(e as Error).message}; original restored`);
    }
    return { status: countOurs ? "updated" : "installed", path, backup, warnings, diff };
  }
  throw new Error(`${path} keeps changing; giving up without writing`);
}

/** What to do about a refused path. Windows has no `chmod`: there the check is only about where the files are. */
const unsafePathFix = (platform: NodeJS.Platform): string => platform === "win32"
  ? "  - move what is listed under your user profile or Program Files, outside the temp directory: `npm install -g retrohound` normally installs under your user profile, and Node's installer uses Program Files; then run `retrohound hook install` again. Move an extra rules folder the same way;\n"
  : "  - fix each path listed: `chmod go-w <path>` for a group- or world-writable one you own; a path owned by another user or in the temp directory needs moving;\n" +
    "  - or run RetroHound with a node or bun and from an install that only you or root can write (for example under your home directory);\n";

/** npx runs packages from its cache (`<npm cache>/_npx/<hash>/...`), which `npm cache clean` deletes: the hook would break. */
export const inNpxCache = (entry: string): boolean => /(^|[\\/])_npx([\\/]|$)/.test(entry);

export function install(o: InstallOpts): Outcome {
  if (inNpxCache(o.entry)) throw new InstallUsageError(`refusing to install: RetroHound is running from the npx cache (${o.entry}), which npm deletes when it cleans its cache, and the hook would then fail on every tool call. Nothing was written. Install the package first (\`npm install -g retrohound\`, or \`npm install --save-dev retrohound\` in the project), then run \`retrohound hook install\` (or \`npx retrohound hook install\` inside that project).`);
  const h = handlerFor(o);
  const bad = checkPaths(o.command, o.entry, o.safety, [...(o.rulesDir ? [o.rulesDir] : []), ...(o.extraRules ?? [])]);
  if (bad.length && !o.allowUnsafePath) throw new UnsafePathError(
    `refusing to install: the hook would run ${o.command} ${o.entry} on every tool call, and these paths may be modifiable by others:\n${bad.map((x) => `  ${x.path}: ${x.reason}\n`).join("")}` +
    "Nothing was written. Options:\n" +
    unsafePathFix(o.safety?.platform ?? process.platform) +
    `  - or pass ${UNSAFE_FLAG} to install anyway: \`hook status\` keeps warning about these paths.`);
  const root = rootOf(o.agent);
  const out = change(o, (orig) => withInstalled(orig, h, root), oursIn(readSettings(o.path, root).obj, root).length);
  if (bad.length) out.warnings.push(`${UNSAFE_FLAG}: installed despite unsafe paths (${describe(bad)}); \`hook status\` keeps reporting this`);
  if (o.failClosed) out.warnings.push("--fail-closed: if retrohound is missing or crashes, Claude Code BLOCKS every tool call until you run `retrohound hook uninstall`");
  return out;
}

export function uninstall(o: InstallOpts): Outcome {
  if (!existsSync(o.path)) return { status: "absent", path: o.path, warnings: [], diff: "" };
  const root = rootOf(o.agent);
  const had = oursIn(readSettings(o.path, root).obj, root).length;
  const out = change(o, (orig) => removeOurs(structuredClone(orig), root), had);
  return { ...out, status: had ? "removed" : "absent" };
}

const MANAGED = ["C:\\Program Files\\ClaudeCode\\managed-settings.json", "/Library/Application Support/ClaudeCode/managed-settings.json", "/etc/claude-code/managed-settings.json"];

export type Status = { installed: boolean; mode?: string; failClosed?: boolean; managedHooksOnly: boolean; path: string; allowUnsafePath?: boolean; unsafe?: Finding[]; extraRules?: string[] };

/** `unsafe` re-runs the path check on the paths recorded in the handler, so a later chmod or file swap shows up. */
export function status(path: string, managedPaths: string[] = MANAGED, safety?: SafetyEnv, agent: Agent = "claude_code", rulesDir?: string): Status {
  const { obj } = readSettings(path, rootOf(agent));
  const h = oursIn(obj, rootOf(agent))[0];
  const p = h ? partsOf(h)! : undefined;
  const m = p ? p.args.indexOf("--mode") : -1;
  const managedHooksOnly = agent === "claude_code" && [path, ...managedPaths].some((p) => {
    try {
      return existsSync(p) && JSON.parse(readFileSync(p, "utf8")).allowManagedHooksOnly === true;
    } catch {
      return false;
    }
  });
  const extraRules = p?.args.flatMap((a, i) => (a === EXTRA_FLAG && p.args[i + 1] ? [p.args[i + 1]!] : []));
  const unsafe = p ? checkPaths(p.command, (p.args[0] === "hook" ? undefined : p.args[0]) ?? p.command, safety, [...(rulesDir ? [rulesDir] : []), ...(extraRules ?? [])]) : undefined; // entry is the command itself when args start at `hook`
  return { installed: !!h, mode: m >= 0 ? p!.args[m + 1] : undefined, failClosed: h?.onFailure === "block", managedHooksOnly, path, allowUnsafePath: p?.args.includes(UNSAFE_FLAG), unsafe, extraRules };
}
