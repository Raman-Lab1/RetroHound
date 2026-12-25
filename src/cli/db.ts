// Index helpers for commands that read one. Not in io.ts: the live hook loads that file on every tool call.
import { existsSync } from "node:fs";
import { resolve } from "node:path";
import { arg, term } from "../outputs/table.ts";
import { defaultDbPath } from "../store/index.ts";
import { self } from "../version.ts";
import { UsageError } from "./io.ts";

/** ` --db <path>` for a command to copy; empty for the default index. */
export const dbFlag = (db: string) => (resolve(db) === resolve(defaultDbPath()) ? "" : ` --db ${arg(term(db))}`);

export function requireIndex(db: string): void {
  if (!existsSync(db)) throw new UsageError(`no index at ${db}: nothing has been scanned into it yet. Run this first:\n  ${self()} scan${dbFlag(db)}`);
}
