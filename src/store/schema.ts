// The index schema (ADR 0002). Versioning is PRAGMA user_version plus this ordered list: a released entry
// never changes, so a schema change is a new entry at the end. An entry is SQL, or a function when SQL can't do it.
import { createChain } from "./chain.ts";
import { open, type Db } from "./sqlite.ts";

export type Migration = string | ((db: Db) => void);

export const MIGRATIONS: readonly Migration[] = [
  `
  CREATE TABLE events (
    id TEXT PRIMARY KEY, -- hash(file, line uuid ?? line_no, sub_index), stable across rewrites (0008)
    source_file TEXT NOT NULL, -- files_indexed.path; raw_file is what the parser reported
    schema_version TEXT NOT NULL,
    agent TEXT NOT NULL,
    agent_version TEXT,
    session_id TEXT NOT NULL,
    parent_session_id TEXT,
    agent_id TEXT,
    parent_tool_use_id TEXT,
    project_path TEXT,
    ts TEXT NOT NULL,
    seq INTEGER NOT NULL, -- line order per file, so not unique per session
    category TEXT NOT NULL,
    tool_name TEXT,
    command_line TEXT,
    target_path TEXT,
    url TEXT,
    domain TEXT,
    mcp_server TEXT,
    mcp_tool TEXT,
    outcome TEXT,
    permission_mode TEXT,
    prompt_source TEXT,
    entrypoint TEXT,
    attribution TEXT,
    denial_kind TEXT,
    denial_category TEXT,
    secret_kinds TEXT, -- JSON array; NULL when absent, never '[]'
    result_secret_kinds TEXT,
    secret_fps TEXT,
    text_excerpt TEXT,
    raw_file TEXT NOT NULL,
    raw_line INTEGER NOT NULL
  );
  CREATE INDEX events_session_seq ON events (session_id, seq);
  CREATE INDEX events_category ON events (category);
  CREATE INDEX events_ts ON events (ts);
  CREATE INDEX events_target_path ON events (target_path);
  CREATE INDEX events_domain ON events (domain);
  CREATE INDEX events_source_file ON events (source_file);

  CREATE TABLE sessions (
    session_id TEXT PRIMARY KEY,
    agent TEXT NOT NULL,
    project_path TEXT,
    first_ts TEXT NOT NULL,
    last_ts TEXT NOT NULL,
    event_count INTEGER NOT NULL
  );

  CREATE TABLE files_indexed (
    path TEXT PRIMARY KEY,
    size INTEGER NOT NULL,
    mtime REAL NOT NULL, -- stat mtimeMs, fractional on some filesystems
    parser_version TEXT NOT NULL,
    sha256 TEXT NOT NULL,
    first_seen TEXT NOT NULL,
    last_seen TEXT NOT NULL,
    gone_at TEXT
  );

  CREATE TABLE findings (
    id TEXT PRIMARY KEY, -- sha256(rule_id + sorted event ids) (0014)
    rule_id TEXT NOT NULL,
    level TEXT NOT NULL,
    ts TEXT NOT NULL,
    session_id TEXT NOT NULL,
    message TEXT NOT NULL,
    events TEXT NOT NULL -- JSON array of masked AgentEvents: evidence that outlives a rebuild of the events table
  );

  CREATE TABLE rule_runs (
    id INTEGER PRIMARY KEY,
    rule_set_hash TEXT NOT NULL,
    started_at TEXT NOT NULL,
    finished_at TEXT NOT NULL,
    events INTEGER NOT NULL,
    findings INTEGER NOT NULL
  );
  `,
  // 2: drop the events indexes no src/ query uses (they were ~70% of insert cost, docs/perf.md). Kept: events_session_seq
  // (sessionEvents, refreshSessions, eventStats, the archived check) and events_source_file (fileSessions, deleteEvents).
  // Dropped: category, ts, target_path, domain. `retrohound query` filters on those still work, as scans.
  `
  DROP INDEX IF EXISTS events_category;
  DROP INDEX IF EXISTS events_ts;
  DROP INDEX IF EXISTS events_target_path;
  DROP INDEX IF EXISTS events_domain;
  `,
  // 3: the hash chain (ADR 0015), seeded from the rows already present; sha256 needs JS, hence a function.
  createChain,
  // 4: what the agents' config files set up at each indexed scan (src/footprint/snapshot.ts), the last 10 scans kept.
  // Not chained, like `sessions`: it is re-read from the config files on every scan. `hash` is entryHash of the masked
  // entry, never the value. rule_runs.config_items is NULL for a scan that took no snapshot (every scan before this).
  `
  CREATE TABLE config_snapshots (
    scan_id INTEGER NOT NULL, -- rule_runs.id
    agent TEXT NOT NULL,
    kind TEXT NOT NULL,
    name TEXT NOT NULL,
    scope TEXT NOT NULL,
    source TEXT NOT NULL,
    hash TEXT NOT NULL
  );
  CREATE INDEX config_snapshots_scan ON config_snapshots (scan_id);
  ALTER TABLE rule_runs ADD COLUMN config_items INTEGER;
  `,
  // 5: which (agent, root) scopes a run evaluated, a JSON array, so a scan of one agent does not mark the others'
  // findings current (0006). Older runs have NULL: no scope matches them, and each is re-evaluated once.
  "ALTER TABLE rule_runs ADD COLUMN scope TEXT;",
  // 6: what earlier scan reports showed, for "new since the last scan". Kept apart from `findings`, whose rows are
  // deleted and written again whenever a session changes. Not chained, like `sessions`: it is not evidence. An older
  // index starts empty: nothing says which of its findings a report showed.
  `
  CREATE TABLE reported_findings (key TEXT PRIMARY KEY); -- reportKey: the finding's id and what was shown of it
  CREATE TABLE scan_reports (finished_at TEXT NOT NULL); -- also a report without findings
  -- An (agent, root) scope whose files a scan has started to record and not yet checked against the rules. A row that is
  -- still there when a scan starts means an earlier one was stopped in between: its files look unchanged by now.
  CREATE TABLE unchecked_scopes (id TEXT PRIMARY KEY, scope TEXT NOT NULL);
  -- Where a session fired a rule that a project-scoped correlation joins (0004), so a scan can join a changed session
  -- with unchanged ones. Not chained: derived from the events, like the sessions.
  CREATE TABLE step_hits (
    session_id TEXT NOT NULL,
    rule_id TEXT NOT NULL,
    project_path TEXT NOT NULL, -- of the event the rule completed on
    event_id TEXT NOT NULL, -- that event
    events TEXT NOT NULL, -- JSON array of the event ids that fired it
    PRIMARY KEY (rule_id, event_id, events)
  );
  CREATE INDEX step_hits_session ON step_hits (session_id);
  CREATE INDEX step_hits_project ON step_hits (project_path);
  -- No scope has these hits yet: without a scope each run is stale, so every scope is re-evaluated once.
  UPDATE rule_runs SET scope = NULL;
  `,
];

const versionOf = (db: Db) => Number(db.prepare("PRAGMA user_version").get()?.user_version ?? 0);

/** Applies the entries `db` has not had yet, each in its own transaction. Refuses a DB newer than `migrations`, and
 * another program's database (tables but no version): `--db` pointed at the wrong file must not get our schema. */
export function migrate(db: Db, migrations: readonly Migration[] = MIGRATIONS): void {
  while (versionOf(db) !== migrations.length) {
    db.exec("BEGIN IMMEDIATE"); // another scan may be upgrading this index: decide under the write lock
    try {
      const version = versionOf(db);
      if (version > migrations.length) {
        throw new Error(`index schema version ${version} is newer than this RetroHound supports (${migrations.length})`);
      }
      if (version === 0 && db.prepare("SELECT 1 FROM sqlite_master LIMIT 1").get()) {
        throw new Error("this database is not a RetroHound index (it has tables but no index version); left unchanged");
      }
      const next = migrations[version]; // undefined: the other scan has just applied the last one
      if (typeof next === "string") db.exec(next);
      else next?.(db);
      if (next) db.exec(`PRAGMA user_version = ${version + 1}`);
      db.exec("COMMIT");
    } catch (err) {
      db.exec("ROLLBACK");
      throw err;
    }
  }
}

const objects = (db: Db) => db.prepare("SELECT type, name, tbl_name, sql FROM sqlite_master ORDER BY type, name").all()
  .map((r) => ({ key: JSON.stringify([r.type, r.name, r.tbl_name, r.sql]), what: `${r.type} ${r.name}` }));

/** Why `db` is not an index RetroHound wrote, or undefined. Its sqlite_master must be exactly what `MIGRATIONS` create
 * up to its user_version. That refuses another program's database before anything writes to it, and a trigger, view,
 * table or constraint added by hand (a BEFORE INSERT trigger can drop evidence before the chain sees it). A version
 * newer than ours is left to `migrate`, which names it. */
export function schemaProblem(db: Db): string | undefined {
  db.exec("BEGIN"); // one read snapshot: another scan may be upgrading this index
  let version: number, have: ReturnType<typeof objects>;
  try {
    [version, have] = [versionOf(db), objects(db)];
  } finally {
    db.exec("COMMIT");
  }
  if (version > MIGRATIONS.length) return undefined;
  const mem = open(":memory:");
  let want: ReturnType<typeof objects>;
  try {
    migrate(mem, MIGRATIONS.slice(0, version));
    want = objects(mem);
  } finally {
    mem.close();
  }
  const odd = have.find((o) => !want.some((w) => w.key === o.key));
  const gone = want.find((w) => !have.some((o) => o.key === w.key));
  if (!odd && !gone) return undefined;
  return `${odd ? `${odd.what} is not as RetroHound creates it` : `${gone!.what} is missing`}: this database is not a RetroHound index, `
    + `or its schema was changed outside RetroHound`;
}
