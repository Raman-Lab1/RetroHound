# 0008. Retention: the index outlives the agent's transcript cleanup

- Status: Accepted
- Date: 2026-11-07
- Related: 0002, 0006, 0007

## Context
Claude Code deletes transcripts, `subagents/` and `tool-results/` older than `cleanupPeriodDays` (default 30). On one
real history, 159 of 163 sessions older than the cutoff were already gone. `history.jsonl` (prompt metadata with
`sessionId`) is not swept, so it shows which sessions once existed. Large transcripts can also be trimmed in place.
Evidence of what an agent did disappears unless something keeps it.

## Options considered
- Copy raw transcripts aside. Duplicates plaintext secrets (0006, 0007). Rejected.
- Only ask users to raise `cleanupPeriodDays`. Useful, but longer plaintext retention is an exposure in itself.
- **The SQLite index is the archive: masked events and findings are never deleted because a source file went away.**
  Chosen.

## Decision
- **Append-only:** indexing never deletes events because a source file disappeared; it sets `files_indexed.gone_at`.
  RetroHound never modifies or deletes transcripts. A session split over files with one gone is re-evaluated from the
  remaining files plus the stored rows of the gone ones (masked, only ids the parse lacks), so its findings survive.
- `files_indexed` records each file's SHA-256 (recomputed when size or mtime change), `first_seen` and `last_seen`.
- Changed files are re-parsed whole and upserted by event id (0002). Set-aside copies (`.superseded-*`,
  `.orphaned-*`) map onto the original's events, so a trimmed rewrite cannot drop indexed events. Only a parser
  version change rebuilds events, and only for files still on disk.
- `scan` indexes by default, so preservation is on by default; `--no-index` and `purge` remain.
- The scan summary prints how many sessions may be deleted within 7 days (`cleanupPeriodDays`, default 30, against file
  times), the number of `history.jsonl` sessions with no transcript, and the number of sessions kept in the index after
  the agent deleted them. `src/cli/summary.ts` reads only that setting, session ids and file times, never prompt text.
- When some session is that close to deletion, `scan` suggests `"cleanupPeriodDays": 3650`, with the caveat to deal
  with secret findings first. Otherwise it says nothing. RetroHound never edits the agent's settings.
- The index also remembers which findings scan reports showed (`reported_findings`, not chained, 0015), so a scan can
  say which are new. A finding that a filter or the ignore file left out was not shown and stays new.
- A scan marks the scopes it is indexing until their findings are stored (`unchecked_scopes`, not chained). If it is
  stopped in between, the next scan of that scope finds the mark and checks every session again. The same when another
  scan of the scope finished while this one ran: the slower one may have put older findings over newer ones.
- A transcript that was indexed but cannot be read again when its session is checked counts as failed. Its stored rows and
  its earlier findings stand in for it, and the next scan reads it again whatever its size and time. In a folder that
  cannot be opened it is not gone: only a path that is not there is.
- A finding on an event whose transcript is gone, or was cut shorter, stays when the rest of its session is checked again: the stored row is
  masked and may no longer match. A transcript that comes back is read again, since the rules may have changed.
- `show` and `query` work the same on archived sessions; outputs mark them `archived`.

## Consequences
- The index grows without bound: tens of MB per year at observed volumes. `purge` covers it; a pruning option can
  come later if needed.
- Archived sessions keep masked fields only, so new raw-text rules cannot run on them (0006 reports this).
- The database is long-lived masked evidence: file mode 0600 in a 0700 directory on macOS and Linux (0002).
