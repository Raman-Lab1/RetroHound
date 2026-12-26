// An Edit's old_string is a fragment: a rule cannot tell whether it sits inside the hooks block of the settings file.
// The live hook can read the file as it is now (config paths only, 1 MiB cap) and, when the fragment overlaps a hook
// section, appends IN_HOOKS to the event's content so the enforce rule decides. The rule, not this file, blocks.
import { readFileSync, statSync } from "node:fs";
import type { RawEvent } from "../normalize/types.ts";

export const IN_HOOKS = "x-retrohound-in-hooks-block";
export const RETENTION_KEPT = "x-retrohound-retention-unchanged"; // the rule ignores it when tool_input carries it too
const CONFIG = /(?:^|\/)(?:\.claude\/settings(?:\.local)?\.json|\.gemini\/settings\.json|\.codex\/config\.toml)$/i;
const JSON_KEYS = /"(?:hooks|statusLine|apiKeyHelper|awsAuthRefresh|awsCredentialExport|otelHeadersHelper)"\s*:\s*/gi;
const TOML_HEAD = /^[ \t]*\[\[?[ \t]*([^\]\n]*?)[ \t]*\]/gm;
const TOML_HOOKS_KEY = /^[ \t]*(?:"hooks"|'hooks'|hooks)[ \t]*[.=]/gim; // root/inline/dotted spellings of the hooks table
const TOML_NOTIFY = /^[ \t]*["']?notify["']?[ \t]*=/gim;
const MAX = 1024 * 1024;

/** End (exclusive) of the JSON value starting at `i`: a string, a balanced {} or [], or a bare token. */
function valueEnd(t: string, i: number): number {
  let depth = 0, str = false;
  for (let j = i; j < t.length; j++) {
    const c = t[j]!;
    if (str) {
      if (c === "\\") j++;
      else if (c === '"') { str = false; if (!depth) return j + 1; }
    } else if (c === '"') str = true;
    else if (c === "{" || c === "[") depth++;
    else if (c === "}" || c === "]") { if (--depth <= 0) return j + 1; }
    else if (!depth && (c === "," || c === "\n")) return j;
  }
  return t.length;
}

/** [start, end) ranges of the hook-bearing parts of a settings file. */
export function hookSpans(text: string, toml: boolean): [number, number][] {
  const out: [number, number][] = [];
  // A key inside the last value is in its range already; reading each nested value again took 35 s on a hostile 512 KB file.
  const values = (keys: RegExp, end: (m: RegExpExecArray) => number) => {
    let last = 0;
    for (const m of text.matchAll(keys)) if (m.index >= last) out.push([m.index, (last = end(m))]);
  };
  if (!toml) {
    values(JSON_KEYS, (m) => valueEnd(text, m.index + m[0].length));
    return out;
  }
  // triple-quoted strings blanked (same length) so a header-like line inside one is not a header
  text = text.replace(/"""[\s\S]*?"""|'''[\s\S]*?'''/g, (m) => m.replace(/[^\n]/g, " "));
  const heads = [...text.matchAll(TOML_HEAD)];
  heads.forEach((h, k) => { if (/^(?:"hooks"|'hooks'|hooks)(?:[.\s]|$)/i.test(h[1]!)) out.push([h.index!, heads[k + 1]?.index ?? text.length]); });
  values(TOML_HOOKS_KEY, (m) => {
    const eq = text.indexOf("=", m.index), at = eq < 0 ? text.length : eq + 1;
    const v = /^[ \t]*[[{]/.exec(text.slice(at, at + 20));
    return v ? valueEnd(text, at + v[0].length - 1) : (text.indexOf("\n", at) + 1 || text.length);
  });
  values(TOML_NOTIFY, (m) => { // any table: over-marking only blocks an edit that touches a notify key
    const at = m.index + m[0].length;
    const arr = /^[ \t]*\[/.exec(text.slice(at, at + 20));
    return arr ? valueEnd(text, at + arr[0].length - 1) : (text.indexOf("\n", at) + 1 || text.length);
  });
  return out;
}

const olds = (input: string | undefined): string[] => {
  try {
    const i = JSON.parse(input ?? "{}");
    return [i.old_string, ...(Array.isArray(i.edits) ? i.edits.map((e: any) => e?.old_string) : [])].filter((s): s is string => typeof s === "string" && s !== "");
  } catch {
    return [];
  }
};

const patchInput = (e: RawEvent): Record<string, unknown> => {
  try {
    return JSON.parse(e.tool_input ?? "{}") ?? {};
  } catch {
    return {};
  }
};

/** Old side (context and removed lines) of each hunk of a Codex apply_patch update: what Edit calls old_string. */
function patchOlds(diff: string): string[] {
  const parts = diff.replace(/\n+$/, "").split(/^@@.*$/m);
  if (parts.length > 1) parts.shift(); // `---`/`+++` headers, when present, precede the first hunk
  const old = (h: string) => h.split("\n").filter((l) => l === "" || l[0] === " " || l[0] === "-").map((l) => l.slice(1)).join("\n").replace(/^\n/, "");
  return parts.map(old).filter((o) => o !== "");
}

const days = (t: string): number => Number(JSON.parse(t)?.cleanupPeriodDays); // the last duplicate key wins, as in JSON.parse

// The value a Write or apply_patch sets: the whole new file for a Write or an Add, the diff's added lines for an Update.
const newDays = (e: RawEvent): number =>
  e.tool_name === "apply_patch" && patchInput(e).type === "update"
    ? Number([...(e.content ?? "").matchAll(/cleanupperioddays\W{0,6}(\d+)/gi)].pop()?.[1])
    : days(e.content ?? "");

/** A Write (or Codex apply_patch) of Claude settings whose cleanupPeriodDays is not below the file's current value: RETENTION_KEPT appended. */
function markRetention(e: RawEvent): RawEvent {
  if (!/^(?:Write|apply_patch)$/.test(e.tool_name ?? "") || !e.target_path || !/(?:^|\/)\.claude(?:\/settings(?:\.local)?)?\.json$/i.test(e.target_path)) return e;
  try {
    if (statSync(e.target_path).size > MAX) return e;
    // NaN (no value, bad JSON) compares false: not marked, the rule decides as before
    return newDays(e) >= days(readFileSync(e.target_path, "utf8")) ? { ...e, content: `${e.content}\n${RETENTION_KEPT}` } : e;
  } catch {
    return e;
  }
}

/**
 * The event with IN_HOOKS in its content when an Edit/MultiEdit old_string (or the old side of a Codex apply_patch hunk)
 * overlaps a hook section of the current file, or a Write (or apply_patch add/delete) replaces a file that has one (a Write that keeps its hooks fires on `"hooks"` anyway; one that drops them would not).
 */
export function markHooksEdit(e: RawEvent): RawEvent {
  if (e.category === "file_event") e = markRetention(e);
  if (e.category !== "file_event" || !e.target_path || !CONFIG.test(e.target_path) || !/^(?:(?:Multi)?Edit|Write|apply_patch)$/.test(e.tool_name ?? "")) return e;
  try {
    if (statSync(e.target_path).size > MAX) return e;
    const text = readFileSync(e.target_path, "utf8");
    const spans = hookSpans(text, e.target_path.toLowerCase().endsWith(".toml"));
    const patch = e.tool_name === "apply_patch" ? patchInput(e) : undefined;
    const whole = e.tool_name === "Write" || (patch !== undefined && patch.type !== "update");
    const frags = patch ? patchOlds(String(patch.unified_diff ?? "")) : olds(e.tool_input);
    const hit = whole ? spans.length > 0 : frags.some((o) => {
      for (let at = text.indexOf(o); at >= 0; at = text.indexOf(o, at + 1)) if (spans.some(([s, end]) => at < end && at + o.length > s)) return true;
      return false;
    });
    return hit ? { ...e, content: `${e.content ?? ""}\n${IN_HOOKS}` } : e;
  } catch {
    return e; // unreadable or missing: the rule sees the event as before
  }
}
