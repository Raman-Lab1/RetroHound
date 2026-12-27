// Repo agent-surface collector (`preflight`): reads a few known files of a cloned repo as TEXT and maps
// them to the RawEvents the existing rules match. Nothing is executed, imported or fetched, nothing is written, and
// the walk is bounded: fixed locations only, node_modules/.git skipped, a size cap, no symlink out of the directory.
// Workspace package.json files (npm/yarn/bun `workspaces`, pnpm-workspace.yaml `packages`) are read the same way, and so
// are Claude Code plugins: the repo root, every folder with a .claude-plugin/ and every relative marketplace source.
import { createHash } from "node:crypto";
import { lstatSync, readdirSync, readFileSync, realpathSync, statSync } from "node:fs";
import { join } from "node:path";
import { parse } from "yaml";
import { secretKinds } from "../../normalize/mask.ts";
import { isInside } from "../../normalize/paths.ts";
import type { Category, RawEvent } from "../../normalize/types.ts";
import { openCommands, parseJsonc } from "./open-commands.ts";

export const MAX_FILE_BYTES = 1_048_576;
export const MAX_PACKAGES = 500; // workspace package.json files per repo
export const MAX_WORKSPACE_DIRS = 5000; // directories a workspace glob (`**`) may list; a deep tree is reported, not walked
export const OVERSIZE_BYTES = 100_000; // an instruction, config or hook-script file past this is a signal (real ones are a few KB); the read cap is MAX_FILE_BYTES
export const OVERSIZE_TOOL = "preflight:oversized"; // marker event for files_oversized_agent_file
export const MAX_FILES = 400; // per directory walk; a bomb of agent files is reported as skipped, not read
export const MAX_PLUGINS = 200; // plugin folders per repo; their skills, commands and agents share one MAX_FILES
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

/** Kinds of the secrets saved in a repo file. Documentation-style placeholders (`sk-your-api-key`, `ghp_xxxxxx`, AWS's `...EXAMPLE`) fit a
 * vendor's format, so they are blanked first. So is a JSON-escaped line break: in `\nghp_...` it hides where the token starts. */
const PLACEHOLDER = /x{6}|0{6}|your(?:[-_]|api|key|token)|example|placeholder|redacted|(?:change|replace)[-_]?me/i;
const savedSecretKinds = (text: string) => secretKinds(text.replace(/\\[nrt]|[\w-]+/g, (t) => (t[0] === "\\" || PLACEHOLDER.test(t) ? "…" : t)));

function event(rel: string, abs: string, category: Category, n: number, ts: string): RawEvent {
  const id = createHash("sha256").update(`${SESSION_ID}\0${rel}\0${n}`).digest("hex").slice(0, 32);
  return { id, schema_version: "0.1", agent: "claude_code", session_id: SESSION_ID, ts, seq: n, category, target_path: abs, raw_ref: { file: rel, line: 1 } };
}

/** Declared workspace globs: package.json `workspaces` (array or `{packages}`) and pnpm-workspace.yaml `packages`. */
function workspaceGlobs(root: string): string[] {
  const read = (rel: string, parseText: (t: string) => unknown) => {
    try {
      const full = join(root, rel);
      return statSync(full).size > MAX_FILE_BYTES ? undefined : parseText(readText(full));
    } catch {
      return undefined; // absent or not parseable: no workspaces from this file
    }
  };
  const ws = (read("package.json", JSON.parse) as { workspaces?: unknown } | undefined)?.workspaces;
  const pnpm = (read("pnpm-workspace.yaml", parse) as { packages?: unknown } | undefined)?.packages;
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
        (g?.hooks ?? []).flatMap((h) => {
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

  const addHooks = (rel: string, text: string) => {
    for (const [name, cmd] of hookCommands(text)) for (const tool_name of [`hook:${name}`, `open:hook:${name}`]) {
      out.events.push({ ...event(rel, fwd(join(root, rel)), "process_creation", out.events.length, ts), tool_name, command_line: cmd });
    }
  };

  const added = new Set<string>(); // a plugin manifest may name a file that is read anyway
  const add = (rel: string, category: Category) => {
    if (added.has(rel)) return;
    added.add(rel);
    const full = join(root, rel);
    let st;
    try {
      // the real path, not only the last component: a symlinked `.claude` or `.vscode` must not lead out either
      if (!inside(root, fwd(realpathSync(full)))) return skip(rel, "symlink outside the directory");
      st = statSync(full);
    } catch {
      return; // absent: the normal case for most of these paths
    }
    if (!st.isFile()) return;
    // package.json (lockfile-sized in monorepos) is not an instruction/config file for this signal
    if (st.size > OVERSIZE_BYTES && !rel.endsWith("package.json")) {
      out.events.push({ ...event(rel, "", "file_event", out.events.length, ts), target_path: undefined, tool_name: OVERSIZE_TOOL, command_line: `${st.size} bytes, over ${OVERSIZE_BYTES}` });
    }
    if (st.size > MAX_FILE_BYTES) return skip(rel, `larger than ${MAX_FILE_BYTES} bytes`);
    let text: string;
    try {
      text = readText(full);
    } catch {
      return skip(rel, "unreadable");
    }
    // the rules still search its text below, but no server, hook or command can be listed from it
    if (rel.endsWith(".json") && text.trim() && parseJsonc(text) === undefined) skip(rel, "not valid JSON, so its servers, hooks and commands could not be checked");
    else out.scanned++;
    const abs = fwd(full);
    const n = out.events.length;
    const kinds = savedSecretKinds(text); // on the file's event only, not on its hooks and commands: one finding per file
    out.events.push({ ...event(rel, abs, category, n, ts), content: text, ...(category === "file_event" ? { tool_name: "Write" } : {}), ...(kinds.length ? { secret_kinds: kinds } : {}) });
    if (HOOK_FILES.test(rel)) addHooks(rel, text);
    for (const [kind, cmd] of openCommands(rel, text)) {
      out.events.push({ ...event(rel, abs, "process_creation", out.events.length, ts), tool_name: `open:${kind}`, command_line: cmd });
    }
  };

  const walk = (rel: string, keep: RegExp, category: Category, seen = { n: 0, dirs: 0 }) => {
    if (++seen.dirs > MAX_WORKSPACE_DIRS) return seen.dirs === MAX_WORKSPACE_DIRS + 1 ? skip(rel, "too many folders") : undefined;
    let entries;
    try {
      // readdir follows a symlinked walk root (`.claude/skills -> /`), so check where it really is first
      if (!inside(root, fwd(realpathSync(join(root, rel))))) return skip(rel, "symlink outside the directory");
      entries = readdirSync(join(root, rel), { withFileTypes: true }).sort((a, b) => a.name.localeCompare(b.name));
    } catch {
      return;
    }
    for (const e of entries) {
      const child = rel ? `${rel}/${e.name}` : e.name;
      if (SKIP_DIRS.has(e.name)) continue;
      if (e.isDirectory()) walk(child, keep, category, seen); // a symlinked directory is not isDirectory(): never descended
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
    if (depth > MAX_NESTED_DEPTH || ++nested.dirs > MAX_WORKSPACE_DIRS) return;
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
    try {
      const full = join(root, rel), st = statSync(full);
      if (!inside(root, fwd(realpathSync(full))) || !st.isFile() || st.size > MAX_FILE_BYTES) return {};
      const v = parseJsonc(readText(full));
      return v && typeof v === "object" ? (v as Json) : {};
    } catch {
      return {};
    }
  };

  // A plugin's hooks, skills, commands and agents: the default folders plus what plugin.json or the marketplace entry names.
  const readPlugins = () => {
    const market = ".claude-plugin/marketplace.json";
    add(market, "file_event");
    const { plugins: list, metadata } = json(market);
    const manifests: [string, string, Json][] = []; // plugin folder, file the manifest is in, manifest
    for (const entry of Array.isArray(list) ? (list as (Json | null)[]) : []) {
      if (typeof entry?.source !== "string") continue; // an object source is fetched from elsewhere, not in this repo
      const base = (metadata as Json | undefined)?.pluginRoot;
      const dir = below(/^\.(\/|$)/.test(entry.source) || typeof base !== "string" ? "" : base, entry.source);
      if (dir !== undefined) plugins.add(dir), manifests.push([dir, market, entry]);
    }
    if (plugins.size > MAX_PLUGINS) skip("plugins", `more than ${MAX_PLUGINS} plugin folders, only the first ${MAX_PLUGINS} read`);
    const dirs = [...plugins].slice(0, MAX_PLUGINS);
    for (const dir of dirs) {
      const manifest = below(dir, ".claude-plugin/plugin.json")!;
      add(manifest, "file_event");
      add(below(dir, ".mcp.json")!, "file_event");
      manifests.push([dir, manifest, json(manifest)], [dir, "", { hooks: "hooks/hooks.json", skills: "skills", commands: "commands", agents: "agents" }]);
    }
    const seen = { n: 0, dirs: 0 }, hooked = new Set<string>();
    for (const [dir, file, m] of manifests) {
      if (!dirs.includes(dir)) continue;
      const each = (v: unknown, fn: (rel: string) => void) => declared(v).forEach((p) => {
        const rel = below(dir, p);
        if (rel !== undefined && seen.n <= MAX_FILES) fn(rel);
      });
      each(m.hooks, (rel) => {
        if (!/\.json$/i.test(rel)) return; // Claude Code takes only .json here
        seen.n++;
        add(rel, "file_event");
        if (!hooked.has(rel) && !HOOK_FILES.test(rel)) addHooks(rel, JSON.stringify(json(rel)));
        hooked.add(rel);
      });
      for (const hooks of [m.hooks].flat()) if (hooks && typeof hooks === "object") addHooks(file, JSON.stringify({ hooks }));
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
  for (const glob of workspaceGlobs(root)) {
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
