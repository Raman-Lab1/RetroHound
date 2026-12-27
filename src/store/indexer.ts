// Incremental, append-only indexing (ADR 0008). Reads transcripts, never changes them.
import { createHash } from "node:crypto";
import { statSync } from "node:fs";
import { readFile } from "node:fs/promises";
import { mask } from "../normalize/mask.ts";
import { isMissing, presence } from "../normalize/paths.ts";
import type { ParsedFile } from "../normalize/types.ts";
import type { FileRecord, Store } from "./index.ts";

/** `sha256` is the digest of the bytes the parser read; when absent the indexer reads the file itself. */
export type Parse = (path: string) => Promise<ParsedFile & { sha256?: string }>;
export type IndexResult = {
  indexed: number;
  skipped: number;
  gone: number;
  events: number;
  failed: { path: string; error: string }[]; // both masked: parser errors can quote the line they choked on
};

async function sha256(path: string): Promise<string> {
  return createHash("sha256").update(await readFile(path)).digest("hex");
}

/**
 * Indexes `paths`: unchanged files are skipped, the rest are re-parsed whole and committed one transaction per file.
 * A failed file keeps what it had and is retried next run. Any known file now missing is marked gone, listed or not,
 * so a scan of one project can still see it; one in a folder that cannot be opened is not missing.
 * `mark` notes that files are recorded but not yet checked against the rules. It runs before the first write, and again
 * in the transaction that records the files: a scan that starts in between clears only the first of the two.
 */
export async function indexFiles(store: Store, paths: Iterable<string>, parse: Parse, parserVersion: string, mark = () => {}): Promise<IndexResult> {
  const result: IndexResult = { indexed: 0, skipped: 0, gone: 0, events: 0, failed: [] };
  const seen = new Set<string>();
  const unchanged: string[] = [];
  // A file is recorded only with its sessions refreshed, in the last transaction: a crash before it leaves the file
  // unrecorded, so the next run re-parses it (an idempotent upsert) and repairs the session rows.
  const written: FileRecord[] = [];
  const dirty = new Set<string>();

  for (const path of paths) {
    let writing = false;
    try {
      // Stat before reading: a write landing mid-parse then shows as a change next run, not as already indexed.
      const { size, mtimeMs: mtime } = statSync(path);
      seen.add(mask(path));
      if (!store.shouldIndex(path, size, mtime, parserVersion)) {
        unchanged.push(path);
        result.skipped++;
        continue;
      }
      const known = store.getFile(path);
      const parsed = await parse(path);
      const { events } = parsed;
      const hash = known && known.size === size && known.mtime === mtime ? known.sha256 : (parsed.sha256 ?? (await sha256(path)));
      writing = true;
      if (!written.length) mark();
      store.transaction(() => {
        if (known && known.parser_version !== parserVersion) store.deleteEvents(path, false).forEach((s) => dirty.add(s));
        store.upsertEvents(path, events, false).forEach((s) => dirty.add(s));
      });
      written.push({ path, size, mtime, parser_version: parserVersion, sha256: hash });
      result.indexed++;
      result.events += events.length;
    } catch (err) {
      // Another process holds the index: every file would wait as long and then count as unreadable. The scan stops here.
      if (writing && /database (table )?is locked/i.test(String(err))) throw err;
      if (!isMissing(err)) result.failed.push({ path: mask(path), error: mask(String(err)) });
    }
  }

  const closed: string[] = [];
  // One transaction: a commit per file would put a disk sync per file on every warm scan.
  store.transaction(() => {
    if (written.length) mark();
    store.refreshSessions(dirty);
    for (const file of written) store.upsertFile(file);
    for (const path of unchanged) store.touchFile(path);
    for (const file of store.listFiles()) {
      // `seen` also covers a path that masking changed, which could not be found here.
      if (file.gone_at || seen.has(file.path)) continue;
      const is = presence(file.path);
      if (is === "closed") closed.push(file.path);
      else if (is === "gone" && store.markGone(file.path)) result.gone++;
    }
  });
  closed.forEach((path) => store.markUnread(path)); // not deleted: read again, by the rules of that day, once it opens
  return result;
}
