// ADR 0008 summary lines for `scan`: sessions close to deletion, and sessions that were deleted before a scan saw them.
// Reads only `cleanupPeriodDays` from Claude's settings, `sessionId` from history.jsonl and file times; never prompt text, never writes.
import { existsSync, readFileSync, statSync } from "node:fs";
import { basename, join } from "node:path";
import { discover } from "../collectors/claude-code/discover.ts";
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

/** history.jsonl sessions with neither an indexed session nor a transcript on disk (one an older index lacks, or that could
 * not be read): deleted before RetroHound saw them. Undefined without both files, or when a folder could not be listed. */
function untracked(root: string, dbPath: string | undefined, onDisk: string[] | undefined): number | undefined {
  const file = join(root, "history.jsonl");
  if (!dbPath || !onDisk || !existsSync(file)) return undefined; // no index named: nothing to compare against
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
      const known = new Set([...db.prepare("SELECT session_id FROM sessions").all().map((r) => String(r.session_id)), ...onDisk.map((p) => basename(p).split(".")[0]!)]);
      return [...ids].filter((id) => !known.has(id)).length;
    } finally {
      db.close();
    }
  } catch {
    return undefined; // --no-index: nothing to compare against
  }
}

/** Sessions whose own transcript reaches the retention age within a week. Claude Code's docs only say "a session you haven't
 * used" for that long; the file time stands in for the last use (the oldest files R1 saw fit it), so the note says "may". */
function expiring(paths: string[], days: number): number {
  const limit = Date.now() - (days - 7) * 86_400_000;
  return paths.filter((p) => /^(?!agent-)[^.]+\.jsonl$/.test(basename(p)) && !p.includes("/subagents/")
    && (statSync(p, { throwIfNoEntry: false })?.mtimeMs ?? Infinity) <= limit).length;
}

/** The deletion note, only when it is close for some session, plus the history.jsonl gap when known. `kept`: this scan is stored. */
export function summaryLines(root: string, dbPath: string | undefined, kept: boolean): string[] {
  const days = retentionDays(root);
  let unlisted = false;
  const paths = discover(root, () => (unlisted = true));
  const soon = expiring(paths, days);
  const missing = untracked(root, dbPath, unlisted ? undefined : paths);
  return [
    ...(soon ? [
      `  Claude Code deletes sessions not used for ${plural(days, "day")}. Going by file dates, ${soon.toLocaleString("en-US")} may go within 7 days.`,
      `  ${kept ? "RetroHound keeps a masked record of what it scanned" : "Scan without --no-index to keep a masked record"}. To keep the originals longer, rotate any`,
      '  exposed secrets, then set "cleanupPeriodDays": 3650 in ~/.claude/settings.json',
    ] : []),
    ...(!missing ? [] : [`  ${plural(missing, "session")} in history.jsonl ${missing === 1 ? "has" : "have"} no transcript (deleted before RetroHound indexed them)`]),
  ];
}
