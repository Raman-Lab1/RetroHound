// The status line of a long scan: only for a person at a terminal, only after a second, and gone at the end.
import { afterAll, expect, test } from "bun:test";
import { mkdtempSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { writeDemo } from "../../scripts/demo-history.ts";
import type { IO } from "../../src/cli/io.ts";
import { main } from "../../src/cli/main.ts";
import { progress } from "../../src/cli/progress.ts";
import { runScan } from "../../src/scan.ts";

const root = mkdtempSync(join(tmpdir(), "rh-progress-"));
afterAll(() => rmSync(root, { recursive: true, force: true }));
writeDemo(root);

/** What reaches stderr when a step comes at each of `times` (ms after the start), and then the end. */
function shown(io: Partial<IO>, times: number[]): string[] {
  const err: string[] = [];
  let t = 0;
  const bar = progress({ out: () => {}, err: (s) => err.push(s), isTTY: false, errTTY: true, env: { TERM: "xterm" }, ...io }, () => t);
  for (t of times) bar.step("Reading", t, 5000);
  bar.clear();
  return err;
}

test("it starts after a second, rewrites one line at most ten times a second and erases it", () => {
  expect(shown({}, [0, 999, 1000, 1050, 1100])).toEqual(["\r\x1b[KReading: 1,000 of 5,000", "\r\x1b[KReading: 1,100 of 5,000", "\r\x1b[K"]);
  expect(shown({}, [0, 500])).toEqual([]);
});

test("nothing in a pipe, in CI or on a terminal that cannot erase", () => {
  for (const io of [{ errTTY: false }, { errTTY: undefined }, { env: { CI: "true", TERM: "xterm" } }, { env: { TERM: "dumb" } }]) expect(shown(io, [0, 2000, 4000])).toEqual([]);
});

test("a scan reports every transcript and session it goes through, and a quick one prints nothing", async () => {
  for (const noIndex of [true, false]) {
    const seen: string[] = [];
    await runScan({ root, noIndex, dbPath: join(root, "i.db"), onProgress: (what, done, total) => seen.push(`${what} ${done}/${total}`) });
    expect(seen).toEqual(noIndex ? ["Reading claude_code sessions 0/1", "Checking sessions 0/1"]
      : ["Reading claude_code transcripts 0/2", "Reading claude_code transcripts 1/2", "Reading claude_code sessions 0/1", "Checking claude_code sessions 0/1"]);
  }
  let err = "";
  expect(await main(["scan", "--root", root, "--no-index"], { out: () => {}, err: (s) => (err += s), isTTY: false, errTTY: true, env: { TERM: "xterm" } })).toBe(0);
  expect(err).toBe("");
});
