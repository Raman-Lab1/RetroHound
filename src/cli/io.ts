import type { Command } from "commander";
import { fstatSync, writeSync } from "node:fs";
// Shared CLI plumbing: the injectable IO and the one error type that maps to exit code 2 (bad input).
export type IO = { out: (s: string) => void; err: (s: string) => void; isTTY: boolean; errTTY?: boolean; env: Record<string, string | undefined>;
  /** Waits for stdout to drain; false when the reader went away before taking everything. Absent: always delivered. */
  delivered?: () => Promise<boolean> };

/** How a subcommand module (query, show) hooks into the program; `run` records its exit code. */
export type Registrar = (program: Command, run: (fn: () => number | Promise<number>) => Promise<void>, io: IO) => void;

export class UsageError extends Error {}

// The reader went away (`| head`): nothing left to print to, but the command still finishes and keeps its exit code.
// Node reports EPIPE as an 'error' event on stdout, which crashes the process unless something listens.
let closed = false;
let written: Promise<void> = Promise.resolve(); // settles once the last write did, and with it every earlier one
const ignoreEpipe = (e: Error) => {
  if ((e as { code?: string }).code !== "EPIPE") throw e;
  closed = true;
};

/** Writes all of `s` or throws. Node's stdout writes once to a file and takes a short write (a full disk, a size limit) for
 * a whole one. */
export function writeAll(fd: number, s: string, write: (fd: number, b: Buffer) => number = writeSync): void {
  for (let b = Buffer.from(s); b.length; ) {
    const n = write(fd, b);
    if (n <= 0) throw new Error("the output could not be written: is the disk full?");
    b = b.subarray(n);
  }
}
const toFile = (): boolean => {
  try {
    return fstatSync(process.stdout.fd).isFile();
  } catch {
    return false; // no stdout, or one that is not a descriptor
  }
};

export function processIO(): IO {
  const file = toFile();
  if (!process.stdout.listeners("error").includes(ignoreEpipe)) process.stdout.on("error", ignoreEpipe);
  return {
    out: (s) => {
      if (!s) return;
      if (file) return writeAll(process.stdout.fd, s);
      written = new Promise((done) => {
        try {
          process.stdout.write(s, () => done());
        } catch (e) {
          done();
          ignoreEpipe(e as Error); // a synchronous EPIPE
        }
      });
    },
    err: (s) => void process.stderr.write(s),
    isTTY: Boolean(process.stdout.isTTY),
    errTTY: Boolean(process.stderr.isTTY),
    env: process.env,
    // The 'error' event can come a tick after the write's callback. An empty write cannot stand in for the last one: Bun
    // calls its callback before the earlier writes are done.
    delivered: () => written.then(() => new Promise((done) => setImmediate(() => done(!closed)))),
  };
}

export const useColor = (io: IO) => io.isTTY && !io.env.NO_COLOR;

/** `30d`, `12h` or an ISO date/time, as the ISO timestamp sessions are compared against. */
export function parseSince(v: string, now = Date.now()): string {
  const rel = /^(\d+)([dh])$/.exec(v);
  if (rel) return new Date(now - Number(rel[1]) * (rel[2] === "d" ? 86_400_000 : 3_600_000)).toISOString();
  const t = Date.parse(v);
  if (Number.isNaN(t)) throw new UsageError(`bad --since '${v}' (expected e.g. 30d, 12h or 2026-11-01)`);
  return new Date(t).toISOString();
}

export function oneOf<T extends string>(what: string, value: string, allowed: readonly T[]): T {
  const found = allowed.find((a) => a === value.toLowerCase());
  if (!found) throw new UsageError(`unknown ${what} '${value}' (expected ${allowed.join(" | ")})`);
  return found;
}
