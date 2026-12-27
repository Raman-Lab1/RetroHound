// The status line of a long scan: one line on stderr that rewrites itself and is erased at the end.
import type { IO } from "./io.ts";

/** Prints only for a person who is waiting: stderr is a terminal, not CI, and the scan already took a second. */
export function progress(io: IO, now: () => number = Date.now) {
  const on = io.errTTY && !io.env.CI && io.env.TERM !== "dumb";
  let next = now() + 1000;
  let shown = false;
  return {
    step(what: string, done: number, total: number): void {
      if (!on || now() < next) return;
      next = now() + 100;
      shown = true;
      io.err(`\r\x1b[K${what}: ${done.toLocaleString("en-US")} of ${total.toLocaleString("en-US")}`);
    },
    clear(): void {
      if (shown) io.err("\r\x1b[K");
      shown = false;
    },
  };
}
