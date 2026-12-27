// Repo agent-surface collector (`preflight`): reads a few known files of a cloned repo as TEXT and maps
// them to the RawEvents the existing rules match. Nothing is executed, imported or fetched, nothing is written, and
// the walk is bounded: fixed locations only, node_modules/.git skipped, a size cap, no symlink out of the directory.
// Workspace package.json files (npm/yarn/bun `workspaces`, pnpm-workspace.yaml `packages`) are read the same way, and so
// are Claude Code plugins: the repo root, every folder with a .claude-plugin/ and every relative marketplace source.
import { createHash } from "node:crypto";
import { lstatSync, readdirSync, readFileSync, realpathSync, statSync } from "node:fs";
import { join } from "node:path";
import { parse } from "yaml";
import { isInside } from "../../normalize/paths.ts";
import type { Category, RawEvent } from "../../normalize/types.ts";
import { openCommands, parseJsonc } from "./open-commands.ts";
import { savedSecretKinds } from "./saved-secrets.ts";

export const MAX_FILE_BYTES = 1_048_576;
export const MAX_PACKAGES = 500; // workspace package.json files per repo
export const MAX_WORKSPACE_DIRS = 5000; // directories a workspace glob (`**`) may list; a deep tree is reported, not walked
export const OVERSIZE_BYTES = 100_000; // an instruction, config or hook-script file past this is a signal (real ones are a few KB); the read cap is MAX_FILE_BYTES
export const OVERSIZE_TOOL = "preflight:oversized"; // marker event for files_oversized_agent_file
export const MAX_FILES = 400; // per directory walk; a bomb of agent files is reported as skipped, not read
export const MAX_PLUGINS = 200; // plugin folders per repo; their skills, commands and agents share one MAX_FILES
export const MAX_YAML_BYTES = 65_536; // pnpm-workspace.yaml: the YAML parser takes gigabytes for one megabyte of `[`
export const MAX_FRONT_BYTES = 8192; // the frontmatter of one skill, agent or command file
export const MAX_COMMANDS = 2000; // hooks, servers and other commands listed per repo
export const SESSION_ID = "preflight";
const SKIP_DIRS = new Set(["node_modules", ".git"]);

export type Skipped = { path: string; reason: string };
export type Collected = { events: RawEvent[]; scanned: number; skipped: Skipped[] };

/** file -> category: instruction text is loaded into context; config files are what a write rule would see. */
const FILES: [string, Category][] = [
  ["CLAUDE.md", "instruction_load"], ["AGENTS.md", "instruction_load"], ["GEMINI.md", "instruction_load"], [".cursorrules", "instruction_load"],
  [".claude/settings.json", "file_event"], [".claude/settings.local.json", "file_event"], [".mcp.json", "file_event"],
  [".vscode/tasks.json", "file_event"], [".vscode/settings.json", "file_event"], ["package.json", "file_event"],
  [".gemini/settings.json", "file_event"], [".cursor/mcp.json", "file_event"], [".vscode/mcp.json", "file_event"],
  [".codex/config.toml", "file_event"], [".codex/hooks.json", "file_event"], [".envrc", "file_event"],
  [".devcontainer/devcontainer.json", "file_event"], ["devcontainer.json", "file_event"], [".github/copilot-instructions.md", "instruction_load"],
];
const SKILL = /^SKILL\.md$/i, MD = /\.md$/i;
const DIRS: [string, RegExp, Category][] = [
  [".claude/agents", /\.md$/i, "instruction_load"], [".claude/commands", /\.md$/i, "instruction_load"],
  [".claude/skills", SKILL, "instruction_load"], [".cursor/rules", /\.mdc?$/i, "instruction_load"],
  [".github/instructions", /\.instructions\.md$/i, "instruction_load"],
  [".claude/hooks", /^[^/]+$/, "file_event"], [".husky", /^[^/]+$/, "file_event"], // top-level hook files only: husky v9's own shim lives under .husky/_
];
/** Settings files whose `hooks` block is read as `hook:<Event>` commands (Gemini and Codex use Claude's shape). */
const HOOK_FILES = /(?:^|\/)(?:\.claude\/settings(?:\.local)?\.json|\.gemini\/settings\.json|\.codex\/hooks\.json)$/;
const NESTED_NAMES = new Set(["CLAUDE.md", "AGENTS.md"]);
export const MAX_NESTED_DEPTH = 4; // directory levels below the root searched for CLAUDE.md / AGENTS.md
export const MAX_NESTED = 50; // nested instruction files read per repo

type Json = Record<string, unknown>;
/** The paths a plugin manifest field names: a string, an array of them, or a `commands` map of `{ source }`. */
const declared = (v: unknown): string[] =>
  typeof v === "string" ? [v] : Object.values(v ?? {}).flatMap((x) => [x, (x as Json | null)?.source].filter((s) => typeof s === "string"));
/** `p` below `base`, relative to the repo root. Undefined for a path with `..`, which Claude Code refuses too. */
const below = (base: string, p: string): string | undefined => {
  const segs = `${base}/${fwd(p)}`.split("/").filter((s) => s && s !== ".");
  return segs.includes("..") ? undefined : segs.join("/");
};

export const fwd = (p: string) => p.replaceAll("\\", "/");
export const inside = (root: string, p: string) => isInside(p, root); // both absolute; a drive root (`C:/`) counts too
/** A file's text without the UTF-8 BOM Windows editors write: JSON.parse refuses it, npm and VS Code skip it. */
export const readText = (file: string) => readFileSync(file, "utf8").replace(/^\uFEFF/, "");

/** The one way to a repo file: a regular file whose real path is inside `root`, or "outside" when a link leads out. Anything else
 * is never opened: reading a named pipe hangs, and a device such as /dev/zero has no end. */
function locate(root: string, rel: string): { real: string; size: number } | "outside" | undefined {
  try {
    const real = realpathSync(join(root, rel)); // as it is: on macOS and Linux a name may hold a backslash
    if (!inside(root, fwd(real))) return "outside";
    const st = statSync(real);
    return st.isFile() ? { real, size: st.size } : undefined;
  } catch {
    return undefined; // absent: the normal case for most paths
  }
}

/** Every command of a JSON value of servers or monitors, with its args, whether they sit in a map, an array or under a wrapper key. */
function commandsIn(v: unknown, depth = 0): string[] {
  if (!v || typeof v !== "object" || depth > 4) return [];
  const { command, args } = v as Json;
  const own = typeof command === "string" ? [[command, ...(Array.isArray(args) ? args.filter((a) => typeof a === "string") : [])].join(" ")] : [];
  return [...own, ...Object.values(v).flatMap((x) => commandsIn(x, depth + 1))];
}

/** One glob segment against one name, `*` the only wildcard. No regex: the repo writes both sides, and a backtracking
 * regex built from `*a*a*a…b` hangs on a long name; this backtracks only to the last `*`, so at most O(len × len). */
export function globMatch(pat: string, name: string): boolean {
  let p = 0, i = 0, star = -1, from = 0;
  while (i < name.length) {
    if (pat[p] === "*") (star = p++), (from = i);
    else if (p < pat.length && pat[p] === name[i]) p++, i++;
    else if (star >= 0) (p = star + 1), (i = ++from);
    else return false;
  }
  while (pat[p] === "*") p++;
  return p === pat.length;
}

function event(rel: string, abs: string, category: Category, n: number, ts: string): RawEvent {
  const id = createHash("sha256").update(`${SESSION_ID}\0${rel}\0${n}`).digest("hex").slice(0, 32);
  return { id, schema_version: "0.1", agent: "claude_code", session_id: SESSION_ID, ts, seq: n, category, target_path: abs, raw_ref: { file: rel, line: 1 } };
}

/** Declared workspace globs: package.json `workspaces` (array or `{packages}`) and pnpm-workspace.yaml `packages`. */
function workspaceGlobs(root: string, skip: (rel: string, reason: string) => void): string[] {
  const read = (rel: string, parseText: (t: string) => unknown, max = MAX_FILE_BYTES) => {
    const f = locate(root, rel);
    if (!f) return undefined;
    if (f === "outside" || f.size > max) { // package.json is reported where its text is read
      return rel === "package.json" ? undefined : skip(rel, f === "outside" ? "symlink outside the directory" : `larger than ${max} bytes, so its packages were not read`);
    }
    try {
      return parseText(readText(f.real));
    } catch {
      return undefined; // not parseable: no workspaces from this file
    }
  };
  const ws = (read("package.json", JSON.parse) as { workspaces?: unknown } | undefined)?.workspaces;
  const pnpm = (read("pnpm-workspace.yaml", parse, MAX_YAML_BYTES) as { packages?: unknown } | undefined)?.packages;
  const all = [ws, (ws as { packages?: unknown } | undefined)?.packages, pnpm].flatMap((v) => (Array.isArray(v) ? v : []));
  return all.filter((g): g is string => typeof g === "string" && !g.startsWith("!"));
}

/** Hook commands of a settings.json become `hook:<Event>` process_creation events, as the live parser emits them; exec-form args are joined on.
 * Codex's Windows-only override (`commandWindows`) is listed as well, on every OS, like a VS Code task's OS overrides. */
export function hookCommands(text: string): [string, string][] {
  try {
    const hooks = (parseJsonc(text) as { hooks?: Record<string, unknown> }).hooks ?? {};
    return Object.entries(hooks).flatMap(([name, groups]) =>
      (Array.isArray(groups) ? groups : []).flatMap((g: { hooks?: { command?: unknown; commandWindows?: unknown; command_windows?: unknown; args?: unknown }[] }) =>
        [g?.hooks].flat().flatMap((h) => { // one malformed group must not hide the others
          const args = Array.isArray(h?.args) ? h.args.filter((a): a is string => typeof a === "string") : [];
          return [h?.command, h?.commandWindows, h?.command_windows].filter((c): c is string => typeof c === "string")
            .map((c): [string, string] => [name, [c, ...args].join(" ")]);
        })));
  } catch {
    return []; // not JSON: the file_event still carries the text
  }
}

export function collectRepo(dir: string, now = new Date()): Collected {
  const root = fwd(realpathSync(dir));
  const ts = now.toISOString();
  const out: Collected = { events: [], scanned: 0, skipped: [] };
  const skip = (rel: string, reason: string) => void out.skipped.push({ path: rel, reason });

  let listedCommands = 0;
  const room = (rel: string): boolean => {
    if (++listedCommands === MAX_COMMANDS + 1) skip(rel, `more than ${MAX_COMMANDS} commands in this repo, the rest was not checked`);
    return listedCommands <= MAX_COMMANDS;
  };
  const command = (rel: string, tool_name: string, command_line: string) => {
    if (room(rel)) out.events.push({ ...event(rel, fwd(join(root, rel)), "process_creation", out.events.length, ts), tool_name, command_line });
  };
  const addHooks = (rel: string, text: string) => {
    for (const [name, cmd] of hookCommands(text)) for (const tool of [`hook:${name}`, `open:hook:${name}`]) command(rel, tool, cmd);
  };
  /** True the first time this real file is read for `what`: many links to one file list its commands once. */
  const readFor = new Set<string>();
  const once = (what: string, real: string) => !readFor.has(`${what}\0${real}`) && !!readFor.add(`${what}\0${real}`);
  const addFrontHooks = (rel: string, text: string) => {
    const front = /^---[^\n]*\n([\s\S]*?)\n---/.exec(text)?.[1] ?? "";
    if (!/hooks|\\/.test(front)) return; // a backslash: YAML can spell the key with escapes
    try {
      if (front.length > MAX_FRONT_BYTES) throw new Error();
      const hooks = (parse(front) as Json | null)?.hooks;
      if (hooks) addHooks(rel, JSON.stringify({ hooks }));
    } catch {
      skip(rel, "its frontmatter could not be read, so its hooks were not checked");
    }
  };

  const added = new Set<string>(); // a plugin manifest may name a file that is read anyway
  const add = (rel: string, category: Category) => {
    if (added.has(rel)) return;
    added.add(rel);
    const st = locate(root, rel);
    if (st === "outside") return skip(rel, "symlink outside the directory");
    if (!st) return;
    // package.json (lockfile-sized in monorepos) is not an instruction/config file for this signal
    if (st.size > OVERSIZE_BYTES && !rel.endsWith("package.json")) {
      out.events.push({ ...event(rel, "", "file_event", out.events.length, ts), target_path: undefined, tool_name: OVERSIZE_TOOL, command_line: `${st.size} bytes, over ${OVERSIZE_BYTES}` });
    }
    if (st.size > MAX_FILE_BYTES) return skip(rel, `larger than ${MAX_FILE_BYTES} bytes`);
    let text: string;
    try {
      text = readText(st.real);
    } catch {
      return skip(rel, "unreadable");
    }
    // the rules still search its text below, but no server, hook or command can be listed from it
    if (rel.endsWith(".json") && text.trim() && parseJsonc(text) === undefined) skip(rel, "not valid JSON, so its servers, hooks and commands could not be checked");
    else out.scanned++;
    const abs = fwd(join(root, rel));
    const n = out.events.length;
    // On the file's event only, not on its hooks and commands: one finding per file. Plain passwords only in config files: prose has made-up ones.
    const kinds = savedSecretKinds(rel, text, category === "file_event" && !rel.endsWith("package.json"));
    out.events.push({ ...event(rel, abs, category, n, ts), content: text, ...(category === "file_event" ? { tool_name: "Write" } : {}), ...(kinds.length ? { secret_kinds: kinds } : {}) });
    if (HOOK_FILES.test(rel) && once("hooks", st.real)) addHooks(rel, text);
    if (category === "instruction_load") addFrontHooks(rel, text);
    for (const [kind, cmd] of openCommands(rel, text)) command(rel, `open:${kind}`, cmd);
  };

  const isFolder = (rel: string) => {
    try {
      return statSync(join(root, rel)).isDirectory();
    } catch {
      return false;
    }
  };
  const walk = (rel: string, keep: RegExp, category: Category, seen = { n: 0, dirs: 0, real: new Set<string>() }) => {
    if (++seen.dirs > MAX_WORKSPACE_DIRS) return seen.dirs === MAX_WORKSPACE_DIRS + 1 ? skip(rel, "too many folders") : undefined;
    let entries;
    try {
      // readdir follows a symlinked walk root (`.claude/skills -> /`), so check where it really is first
      const real = fwd(realpathSync(join(root, rel)));
      if (!inside(root, real)) return skip(rel, "symlink outside the directory");
      if (seen.real.has(`${keep}${real}`)) return; // linked twice, or a link back up: each real folder once per kind of file
      seen.real.add(`${keep}${real}`);
      entries = readdirSync(join(root, rel), { withFileTypes: true }).sort((a, b) => a.name.localeCompare(b.name));
    } catch {
      return;
    }
    for (const e of entries) {
      const child = rel ? `${rel}/${e.name}` : e.name;
      if (SKIP_DIRS.has(e.name)) continue;
      // Claude Code follows a skill folder that is a link, so a linked folder is read too; one that leads out is reported by walk
      const linked = e.isSymbolicLink() && isFolder(child);
      if (linked && locate(root, `${child}/.claude-plugin/plugin.json`)) plugins.add(child);
      if (linked || e.isDirectory()) walk(child, keep, category, seen);
      else if (keep.test(e.name)) {
        if (++seen.n > MAX_FILES) return skip(child, "too many files");
        add(child, category);
      }
    }
  };

  // CLAUDE.md / AGENTS.md below the root (a package's own instructions): bounded by depth, count and directories listed.
  // A symlinked directory is not isDirectory(), so this never leaves the root either.
  const nested = { files: 0, dirs: 0 };
  const plugins = new Set([""]); // the root always: a plugin's manifest is optional
  const findNested = (rel: string, depth: number): void => {
    if (depth > MAX_NESTED_DEPTH) return;
    if (++nested.dirs > MAX_WORKSPACE_DIRS) return nested.dirs === MAX_WORKSPACE_DIRS + 1 ? skip("nested", `more than ${MAX_WORKSPACE_DIRS} folders, the rest was not searched for plugins and CLAUDE.md`) : undefined;
    let entries;
    try {
      entries = readdirSync(join(root, rel), { withFileTypes: true }).sort((a, b) => a.name.localeCompare(b.name));
    } catch {
      return;
    }
    for (const e of entries) {
      const child = rel ? `${rel}/${e.name}` : e.name;
      if (e.name === ".claude-plugin") plugins.add(rel);
      if (e.isDirectory() && !SKIP_DIRS.has(e.name)) findNested(child, depth + 1);
      else if (rel && e.isFile() && NESTED_NAMES.has(e.name) && ++nested.files <= MAX_NESTED) add(child, "instruction_load");
    }
  };

  /** A JSON object of the repo, {} when `add` would not read it either. */
  const json = (rel: string): Json => {
    const f = locate(root, rel);
    if (typeof f !== "object" || f.size > MAX_FILE_BYTES) return {};
    try {
      const v = parseJsonc(readText(f.real));
      return v && typeof v === "object" ? (v as Json) : {};
    } catch {
      return {};
    }
  };

  /** MCP servers a plugin declares outside a .mcp.json reach the rules as the .mcp.json they stand for. */
  const addMcp = (rel: string, dir: string, v: unknown) => {
    for (const map of [v].flat() as (Json | null)[]) {
      if (!map || (map.mcpServers && /(?:^|\/)\.mcp\.json$/.test(rel))) continue; // that file's own event carries it
      const mcpServers = (map.mcpServers ?? map) as Json;
      if (typeof mcpServers !== "object" || !Object.values(mcpServers).some((s) => s && typeof s === "object") || !room(rel)) continue;
      out.events.push({ ...event(rel, `${root}/${below(dir, ".mcp.json")}`, "file_event", out.events.length, ts), tool_name: "Write", content: JSON.stringify({ mcpServers }) });
    }
  };

  // A plugin's hooks, servers, monitors, skills, commands and agents: the default places plus what plugin.json or the
  // marketplace entry names. Formats: code.claude.com/docs/en/plugins-reference and /plugins/marketplace-reference.
  const readPlugins = () => {
    const market = ".claude-plugin/marketplace.json";
    add(market, "file_event");
    const { plugins: list, metadata } = json(market);
    const manifests: [string | undefined, string, Json][] = []; // plugin folder (undefined: not in this repo), file the manifest is in, manifest
    for (const entry of Array.isArray(list) ? (list as (Json | null)[]) : []) {
      if (!entry || typeof entry !== "object") continue;
      const from = entry.source as Json | string | null | undefined;
      if (typeof entry.headersHelper === "string") command(market, "open:headers-helper", entry.headersHelper);
      if (from && typeof from === "object") { // fetched from elsewhere: only what the entry itself declares can be read
        if (typeof from.command === "string") command(market, "open:plugin-source", from.command);
        if (typeof from.headersHelper === "string") command(market, "open:headers-helper", from.headersHelper);
        manifests.push([undefined, market, entry]);
      }
      if (typeof entry.source !== "string") continue;
      const base = (metadata as Json | undefined)?.pluginRoot;
      const dir = below(/^\.(\/|$)/.test(entry.source) || typeof base !== "string" ? "" : base, entry.source);
      if (dir !== undefined) plugins.add(dir), manifests.push([dir, market, entry]);
    }
    if (plugins.size > MAX_PLUGINS) skip("plugins", `more than ${MAX_PLUGINS} plugin folders, only the first ${MAX_PLUGINS} read`);
    const dirs = [...plugins].slice(0, MAX_PLUGINS);
    for (const dir of dirs) {
      const manifest = below(dir, ".claude-plugin/plugin.json")!;
      add(manifest, "file_event");
      manifests.push([dir, manifest, json(manifest)], [dir, "", {
        hooks: "hooks/hooks.json", mcpServers: ".mcp.json", lspServers: ".lsp.json", monitors: "monitors/monitors.json",
        skills: "skills", commands: "commands", agents: "agents",
      }]);
    }
    const seen = { n: 0, dirs: 0, real: new Set<string>() };
    for (const [dir, file, m] of manifests) {
      if (dir !== undefined && !dirs.includes(dir)) continue;
      const each = (v: unknown, fn: (rel: string) => void) => declared(v).forEach((p) => {
        const rel = dir === undefined ? undefined : below(dir, p);
        if (rel !== undefined && seen.n <= MAX_FILES) fn(rel);
      });
      /** What each .json file named by a manifest field holds; Claude Code takes no other file here. */
      const named = (what: string, v: unknown): [string, Json][] => {
        const files: [string, Json][] = [];
        each(v, (rel) => {
          const f = /\.json$/i.test(rel) && locate(root, rel);
          if (!f) return;
          seen.n++;
          add(rel, "file_event");
          if (typeof f === "object" && once(what, f.real)) files.push([rel, json(rel)]);
        });
        return files;
      };
      for (const [rel, v] of named("hooks", m.hooks)) addHooks(rel, JSON.stringify(v));
      for (const hooks of [m.hooks].flat()) if (hooks && typeof hooks === "object") addHooks(file, JSON.stringify({ hooks }));
      for (const [rel, v] of named("mcp", m.mcpServers)) addMcp(rel, dir!, v);
      if (typeof m.mcpServers === "object") addMcp(file, dir ?? "", m.mcpServers);
      if (declared(m.mcpServers).some((s) => !/\.json$/i.test(s))) skip(file, "names an MCP server bundle, which was not read");
      for (const [kind, v] of [["lsp", m.lspServers], ["monitor", m.monitors], ["monitor", (m.experimental as Json | null | undefined)?.monitors]] as const) {
        for (const [rel, x] of [...named(kind, v), [file, v] as const]) for (const c of commandsIn(x)) command(rel, `open:${kind}`, c);
      }
      for (const [v, keep] of [[m.skills, SKILL], [m.commands, MD], [m.agents, MD]] as const) {
        each(v, (rel) => {
          if (MD.test(rel)) seen.n++, add(rel, "instruction_load");
          else walk(rel, keep, "instruction_load", seen);
        });
      }
    }
    if (seen.n > MAX_FILES) skip("plugins", `more than ${MAX_FILES} plugin files, the rest was not read`);
  };

  // Each glob segment is matched against real directory entries: `*`, `**` and literal names only, no `..`, and a
  // symlinked directory is not isDirectory(), so the expansion never leaves the root.
  const packages = new Set<string>();
  let listed = 0;
  const expand = (rel: string, segs: string[]): void => {
    if (packages.size > MAX_PACKAGES || listed > MAX_WORKSPACE_DIRS) return;
    if (!segs.length) return void (rel && lstatSync(join(root, rel, "package.json"), { throwIfNoEntry: false }) && packages.add(`${rel}/package.json`));
    const [seg, ...rest] = segs as [string, ...string[]];
    if (seg === "**") expand(rel, rest);
    let entries;
    if (++listed > MAX_WORKSPACE_DIRS) return;
    try {
      entries = readdirSync(join(root, rel), { withFileTypes: true }).sort((a, b) => a.name.localeCompare(b.name));
    } catch {
      return;
    }
    for (const e of entries) {
      if (!e.isDirectory() || SKIP_DIRS.has(e.name)) continue;
      const child = rel ? `${rel}/${e.name}` : e.name;
      if (seg === "**") expand(child, segs);
      else if (globMatch(seg, e.name)) expand(child, rest);
    }
  };
  for (const glob of workspaceGlobs(root, skip)) {
    const segs = fwd(glob).replace(/\/package\.json$/, "").split("/").filter((s) => s && s !== ".");
    if (!segs.includes("..")) expand("", segs);
  }

  for (const [rel, cat] of FILES) add(rel, cat);
  for (const rel of [...packages].slice(0, MAX_PACKAGES)) add(rel, "file_event");
  if (packages.size > MAX_PACKAGES) skip("workspaces", `more than ${MAX_PACKAGES} packages, only the first ${MAX_PACKAGES} read`);
  else if (listed > MAX_WORKSPACE_DIRS) skip("workspaces", `glob lists more than ${MAX_WORKSPACE_DIRS} directories, stopped there`);
  for (const [rel, keep, cat] of DIRS) walk(rel, keep, cat);
  findNested("", 0);
  if (nested.files > MAX_NESTED) skip("nested", `more than ${MAX_NESTED} nested CLAUDE.md/AGENTS.md, only the first ${MAX_NESTED} read`);
  readPlugins();
  return out;
}
