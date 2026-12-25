// Maps one Codex `item_completed` item (or a legacy shell call) to event fields. Pure: no file access.
import { secretKinds } from "../../normalize/mask.ts";
import { normalizeSlashes } from "../../normalize/paths.ts";
import type { RawEvent } from "../../normalize/types.ts";
import { mapToolUse } from "../claude-code/v1.ts";

type Line = Record<string, any>;
export type Fields = Partial<RawEvent>;

const CMD_FLAG = /^(?:-[a-z]{0,3}c|-command|\/c)$/i; // pwsh -Command, sh -c / -lc, cmd /c
const str = (v: unknown) => (typeof v === "string" && v ? v : undefined);

/** `file:///C:/x` (what CommandExecution.cwd holds) -> `C:/x`; anything else is a plain path. */
export function cwdOf(v: unknown): string | undefined {
  const s = str(v);
  if (!s) return undefined;
  if (!/^file:\/\//i.test(s)) return normalizeSlashes(s);
  try {
    const p = decodeURIComponent(new URL(s).pathname);
    return normalizeSlashes(/^\/[A-Za-z]:/.test(p) ? p.slice(1) : p);
  } catch {
    return undefined;
  }
}

/** The text of a content list (`[{type:"text", text}]`) or a string. */
export function textOf(content: unknown): string | undefined {
  if (typeof content === "string") return str(content);
  if (!Array.isArray(content)) return undefined;
  return str(content.flatMap((b: Line) => (typeof b?.text === "string" ? [b.text] : [])).join("\n"));
}

/** `[shell, -Command|-c|-lc, script]` -> the script; any other argv is joined. */
export function shellFields(argv: string[], cwd?: string): Fields {
  const at = argv.findIndex((a, i) => i > 0 && CMD_FLAG.test(a));
  const script = at > 0 && argv[at + 1] !== undefined ? argv.slice(at + 1).join(" ") : argv.join(" ");
  const shell = (argv[0] ?? "").split(/[\\/]/).pop()!.toLowerCase().replace(/\.exe$/, "");
  const tool = /^(?:pwsh|powershell)$/.test(shell) ? "PowerShell" : shell === "cmd" ? "cmd" : "Bash";
  const ev = mapToolUse(tool === "cmd" ? "Bash" : tool, { command: script }, cwd); // mapToolUse does not know cmd as a shell
  return { ...ev, tool_name: tool };
}

export const argvOf = (c: unknown): string[] =>
  Array.isArray(c) ? c.filter((a): a is string => typeof a === "string") : typeof c === "string" ? [c] : [];

/** An approval that was refused: the call never ran. The record does not say who refused, the user or a reviewer. */
const refused = (item: Line): Fields => (item.status === "declined" ? { outcome: "blocked", denial_kind: "declined" } : {});

function commandFields(item: Line): Fields {
  const ev = shellFields(argvOf(item.command), cwdOf(item.cwd));
  const ok = item.status === "completed" && item.exit_code === 0;
  ev.outcome = ok ? "success" : item.status === "failed" || (typeof item.exit_code === "number" && item.exit_code !== 0) ? "error" : "unknown";
  Object.assign(ev, refused(item));
  withOutput(ev, str(item.aggregated_output));
  const cwd = cwdOf(item.cwd);
  return cwd ? { ...ev, project_path: cwd } : ev;
}

function withOutput(ev: Fields, out: string | undefined) {
  if (!out) return;
  ev.tool_response = out;
  const kinds = secretKinds(out);
  if (kinds.length) ev.result_secret_kinds = kinds;
}

/** An MCP call, named as Claude Code and Codex hooks name it (`mcp__<server>__<tool>`), with the exact server and tool:
 * the name split in mapToolUse guesses when a tool name holds `__`. */
function mcpFields(item: Line): Fields | undefined {
  const server = str(item.server), tool = str(item.tool);
  if (!server || !tool) return undefined;
  const ev: Fields = { ...mapToolUse(`mcp__${server}__${tool}`, item.arguments ?? {}), mcp_server: server, mcp_tool: tool };
  const failed = item.status === "failed" || item.result?.isError === true;
  ev.outcome = failed ? "error" : item.status === "completed" ? "success" : "unknown";
  withOutput(ev, textOf(item.result?.content));
  return ev;
}

function webFields(item: Line): Fields {
  const url = str(item.action?.url);
  // A search with several queries has only the first in `query` ("<first> ..."); the rest are in action.queries.
  const searched = argvOf(item.action?.queries).join("\n");
  const ev: Fields = url ? mapToolUse("WebFetch", { url }) : mapToolUse("WebSearch", { query: searched || str(item.query) || "" });
  const hits = Array.isArray(item.results) ? item.results.map((r: Line) => [r?.title, r?.snippet].filter(str).join(" ")) : [];
  return { ...ev, outcome: "success", ...(hits.length ? { tool_response: hits.join("\n") } : {}) };
}

/** apply_patch: one file_event per changed file, shaped like Claude Code's Write so the file rules apply. `tool_input` is
 * the raw change (content, or the diff with its removed lines) plus `path`; `content` is what was written: the whole file
 * for an add, the diff's added lines for an update, nothing for a delete (its text, if any, still counts for secrets
 * through tool_input). A move (`move_path`) targets where the content lands; relative paths resolve against `cwd`. */
function fileFields(item: Line, cwd?: string): Fields[] {
  const changes = item.changes && typeof item.changes === "object" && !Array.isArray(item.changes) ? Object.entries(item.changes) : [];
  const outcome = item.status === "completed" ? "success" : item.status === "failed" ? "error" : "unknown";
  return changes.filter(([path]) => path).map(([path, c]) => {
    const change: Line = c && typeof c === "object" ? c : {};
    const ev: Fields = { ...mapToolUse("Write", { ...change, path, file_path: str(change.move_path) ?? path }, cwd), tool_name: "apply_patch", outcome, ...refused(item) };
    if (change.type === "update") {
      const lines = String(change.unified_diff ?? "").split("\n");
      const hunk = lines.findIndex((l) => l.startsWith("@@")); // `---`/`+++` headers, when present, precede the first hunk
      ev.content = str(lines.slice(Math.max(0, hunk)).filter((l) => l.startsWith("+")).map((l) => l.slice(1)).join("\n"));
    } else if (change.type === "delete") delete ev.content;
    return ev;
  });
}

/** Fields for one item (several for a multi-file patch), or undefined when the item is not an event (reasoning, a
 * finished sub-agent, unknown kinds). */
export function mapItem(item: Line, fromSubagent: boolean, cwd?: string): Fields | Fields[] | undefined {
  switch (item.type) {
    case "CommandExecution":
      return commandFields(item);
    case "McpToolCall":
      return mcpFields(item);
    case "FileChange":
      return fileFields(item, cwd);
    case "ImageView": { // the view_image tool; the record holds a path and no status
      const path = cwdOf(item.path);
      return path ? { ...mapToolUse("Read", { file_path: path }, cwd), tool_name: "view_image", outcome: "unknown" } : undefined;
    }
    case "Extension":
      return item.kind === "web.search" ? webFields(item) : undefined;
    case "UserMessage": {
      const text = textOf(item.content);
      return text ? { category: "user_prompt", text, prompt_source: fromSubagent ? "system" : "typed" } : undefined;
    }
    case "AgentMessage": {
      const text = textOf(item.content);
      return text ? { category: "assistant_message", text } : undefined;
    }
    case "SubAgentActivity":
      if (item.kind !== "started") return undefined;
      return { ...mapToolUse("Agent", { agent_thread_id: item.agent_thread_id, agent_path: item.agent_path, model: item.model }), outcome: "success" };
    default:
      return undefined;
  }
}
