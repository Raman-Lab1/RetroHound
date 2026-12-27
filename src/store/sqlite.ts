// The only file allowed to touch bun:sqlite / node:sqlite (ADR 0002). Rules for callers:
// plain positional `?` params only (Node 22.13 reads numbered `?N` params as named and cannot bind them), explicit
// BEGIN/COMMIT around batches, no integers above 2^53, and no booleans or
// undefined as params (Node throws where Bun would not; SqlValue keeps them out, so map optional fields to null).
// Rows from Node have a null prototype: read fields, don't compare whole rows.
import { spawnSync } from "node:child_process";
import { accessSync, constants, existsSync, statSync } from "node:fs";
import { createRequire } from "node:module";
import { dirname } from "node:path";
import { pathToFileURL } from "node:url";

export type SqlValue = string | number | bigint | Uint8Array | null;
export type Row = Record<string, SqlValue>;
export type RunResult = { changes: number | bigint; lastInsertRowid: number | bigint };

export type Statement = {
  run(...params: SqlValue[]): RunResult;
  get(...params: SqlValue[]): Row | undefined; // undefined when no row matches, on both engines
  all(...params: SqlValue[]): Row[];
};

export type Db = {
  prepare(sql: string): Statement;
  exec(sql: string): void; // may hold several statements
  close(): void;
};

type Engine = {
  prepare(sql: string): {
    run(...params: SqlValue[]): RunResult;
    get(...params: SqlValue[]): Row | null | undefined;
    all(...params: SqlValue[]): Row[];
    finalize?(): void; // Bun only
  };
  exec(sql: string): unknown;
  close(): void;
};
type EngineClass = new (path: string, options?: object | number) => Engine;

const require = createRequire(import.meta.url);

// SQLITE_OPEN_READONLY | SQLITE_OPEN_URI. With `{ readonly: true }` it depends on how SQLite was built whether Bun takes a URI:
// it does on macOS, and did not on Linux.
const BUN_READ_ONLY = 0x01 | 0x40;

// What SQLite says when a WAL index has no -wal/-shm beside it and they cannot be created.
const NO_SHM = /unable to open|readonly|disk I\/O|shm/i;

function engine(): EngineClass {
  if (process.versions.bun) return (require("bun:sqlite") as { Database: EngineClass }).Database;
  const m = require("node:sqlite") as { Database?: EngineClass; DatabaseSync: EngineClass };
  return m.Database ?? m.DatabaseSync; // DEP0210 rename
}

const patient = (db: Engine, wait: boolean): Engine => {
  if (wait) db.exec("PRAGMA busy_timeout = 30000"); // both engines default to 0: "database is locked" at once
  return db;
};

/** Opens `path` read-only. `name` is what a second open must use: the path, or a URI that reads it as immutable. */
function connectReadOnly(path: string, wait: boolean): { db: Engine; name: string } {
  const Sqlite = engine();
  const readOnly = process.versions.bun ? BUN_READ_ONLY : { readOnly: true };
  let db: Engine | undefined;
  try {
    db = patient(new Sqlite(path, readOnly), wait);
    // The open is lazy: the failure shows on the first read. Finalize the probe, or Bun's close() leaves a zombie
    // connection and the writer's close can no longer remove -wal/-shm.
    const probe = db.prepare("SELECT 1 FROM sqlite_master LIMIT 1");
    probe.get();
    probe.finalize?.();
    return { db, name: path };
  } catch (e) {
    db?.close();
    if (!NO_SHM.test(String((e as Error)?.message))) throw e; // SQLITE_BUSY or locked: a live WAL, an immutable open would read it stale
    // A WAL index in a read-only folder has no writer, so an immutable open reads it as it is. That open ignores -wal:
    // when changes wait in one, it would show the index as it was before them.
    const changes = statSync(`${path}-wal`, { throwIfNoEntry: false })?.size;
    if (!changes) {
      try {
        const name = `${pathToFileURL(path).href}?immutable=1`;
        return { db: new Sqlite(name, readOnly), name };
      } catch {
        // a missing file, or Node before 22.15, which takes no URI
      }
    }
    if (!existsSync(path) || writable(dirname(path))) throw e;
    throw new Error(`cannot read ${path} in a read-only folder. Copy it${changes ? ` and ${path}-wal, which holds its latest changes,` : ""} to a folder you can write to, and pass the copy with --db`);
  }
}

function writable(dir: string): boolean {
  try {
    accessSync(dir, constants.W_OK);
    return true;
  } catch {
    return false;
  }
}

/** Opens `path`, creating it unless `readonly`. Writes through a readonly handle throw, and so does a missing file.
 * `wait`: up to 30 s for another process's lock. For our own index only: another program's database may stay locked. */
export function open(path: string, { readonly = false, wait = false }: { readonly?: boolean; wait?: boolean } = {}): Db {
  const db = readonly ? connectReadOnly(path, wait).db : patient(new (engine())(path), wait);
  const prepared: ReturnType<Engine["prepare"]>[] = [];
  return {
    prepare(sql) {
      const s = db.prepare(sql);
      prepared.push(s);
      return {
        run: (...params) => s.run(...params),
        get: (...params) => s.get(...params) ?? undefined,
        all: (...params) => s.all(...params),
      };
    },
    exec(sql) {
      db.exec(sql);
    },
    close() {
      for (const s of prepared) s.finalize?.(); // Bun holds the file open past close() otherwise
      db.close();
    },
  };
}

// Reads [path, sql, maxRows] on stdin; writes {rows} or {error}. Cells are made JSON-safe: a blob becomes "<blob>".
const CHILD = `const [p, sql, max] = JSON.parse(require("node:fs").readFileSync(0, "utf8"));
const cell = (v) => (typeof v === "bigint" ? Number(v) : v instanceof Uint8Array ? "<blob>" : v);
try {
  const db = process.versions.bun ? new (require("bun:sqlite").Database)(p, ${BUN_READ_ONLY}) : new (require("node:sqlite").DatabaseSync)(p, { readOnly: true });
  const rows = [];
  for (const r of db.prepare(sql).iterate()) {
    rows.push(Object.fromEntries(Object.entries(r).map(([k, v]) => [k, cell(v)])));
    if (rows.length >= max) break;
  }
  process.stdout.write(JSON.stringify({ rows }));
} catch (e) {
  process.stdout.write(JSON.stringify({ error: String(e && e.message) }));
}`;

/**
 * Runs one statement over a read-only open of `path` in a child process, stopping at `maxRows` rows; null when it
 * takes over `ms` and is killed. SQLite has no interrupt either driver exposes, and a worker's terminate() cannot stop
 * a thread inside sqlite3_step (it spins on, and Node then never exits), so a process is the only thing that ends it.
 * Throws the SQLite error message.
 */
export function queryInChild(path: string, sql: string, maxRows: number, ms: number): Row[] | null {
  const { db, name } = connectReadOnly(path, false); // here, so that the child needs no copy of the fallback
  db.close();
  const r = spawnSync(process.execPath, ["-e", CHILD], { input: JSON.stringify([name, sql, maxRows]), timeout: ms, killSignal: "SIGKILL", encoding: "utf8", maxBuffer: 64 << 20 });
  if ((r.error as NodeJS.ErrnoException | undefined)?.code === "ETIMEDOUT") return null;
  let out: { rows?: Row[]; error?: string };
  try {
    out = JSON.parse(r.stdout);
  } catch {
    throw new Error(r.error?.message ?? `no result (exit ${r.status ?? r.signal})`);
  }
  if (!out.rows) throw new Error(out.error ?? "no result");
  return out.rows;
}
