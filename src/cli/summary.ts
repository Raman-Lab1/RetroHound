// ADR 0008 summary lines for `scan`: history window, sessions that outlived their transcripts, retention warning.
// Reads only `cleanupPeriodDays` from Claude's settings and `sessionId` from history.jsonl; never prompt text, never writes.
import { existsSync, readFileSync } from "node:fs";
import { join } from "node:path";
import { openReadOnly } from "../store/index.ts";
import { plural } from "../outputs/table.ts";

export function retentionDays(root: string): number {
  try {
    const days = (JSON.parse(readFileSync(join(root, "settings.json"), "utf8")) as { cleanupPeriodDays?: unknown }).cleanupPeriodDays;
    return typeof days === "number" && days > 0 ? days : 30;
  } catch {
    return 30; // missing or unreadable settings: Claude Code's default
  }
}

/** history.jsonl sessions that no indexed session matches: deleted before RetroHound saw them. Undefined without both files. */
function untracked(root: string, dbPath: string | undefined): number | undefined {
  const file = join(root, "history.jsonl");
  if (!dbPath || !existsSync(file)) return undefined; // no index named: nothing to compare against
  const ids = new Set<string>();
  for (const line of readFileSync(file, "utf8").split("\n")) {
    try {
      const id = (JSON.parse(line) as { sessionId?: unknown }).sessionId;
      if (typeof id === "string") ids.add(id);
    } catch {
      // blank or malformed line
    }
  }
  try {
    const db = openReadOnly(dbPath);
    try {
      const known = new Set(db.prepare("SELECT session_id FROM sessions").all().map((r) => String(r.session_id)));
      return [...ids].filter((id) => !known.has(id)).length;
    } finally {
      db.close();
    }
  } catch {
    return undefined; // --no-index: nothing to compare against
  }
}

/** The retention note (the table header already counts archived sessions), plus the history.jsonl gap when known. */
export function summaryLines(root: string, dbPath: string | undefined): string[] {
  const days = retentionDays(root);
  const missing = untracked(root, dbPath);
  return [
    ...(days <= 30 ? [
      `  History window: ${days} days, then Claude Code deletes its transcripts. To keep them longer, rotate any`,
      '  exposed secrets, then set "cleanupPeriodDays": 3650 in ~/.claude/settings.json',
    ] : [`  History window: ${days} days (cleanupPeriodDays in Claude Code settings)`]),
    ...(missing === undefined ? [] : [`  ${plural(missing, "session")} in history.jsonl ${missing === 1 ? "has" : "have"} no transcript (deleted before RetroHound indexed them)`]),
  ];
}
