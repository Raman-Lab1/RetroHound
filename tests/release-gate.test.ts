// The release workflow's check, run here with a stand-in for `gh`: a tag off main or without a passed CI stops the release.
import { afterAll, expect, test } from "bun:test";
import { chmodSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { delimiter, join } from "node:path";
import { parse } from "yaml";

const bin = mkdtempSync(join(tmpdir(), "rh-release-"));
afterAll(() => rmSync(bin, { recursive: true, force: true }));
const { permissions, jobs } = parse(readFileSync(join(import.meta.dir, "..", ".github", "workflows", "release.yml"), "utf8"));

test("only the publish job can mint the publish credential, and it waits for the check", () => {
  expect(permissions).toEqual({});
  expect(jobs.publish).toMatchObject({ needs: "check", permissions: { contents: "read", "id-token": "write" } });
  expect(jobs.check.permissions).toEqual({ contents: "read", actions: "read" });
  for (const { uses } of [...jobs.check.steps, ...jobs.publish.steps]) if (uses) expect(uses).toMatch(/@[0-9a-f]{40}$/);
});

test.skipIf(process.platform === "win32")("the check passes only for a commit on main whose CI passed", () => {
  // answers what `gh api ... --jq` prints for the two questions; an empty answer stands for a request that failed
  writeFileSync(join(bin, "gh"), '#!/bin/sh\ncase "$2" in */compare/main...abc) a=$PLACE;; *ci.yml/runs?head_sha=abc*) a=$CI_RUN;; esac\n[ -n "$a" ] || exit 1\necho "$a"\n');
  chmodSync(join(bin, "gh"), 0o755);
  const run = (PLACE: string, CI_RUN: string) => {
    const r = Bun.spawnSync(["bash", "-e", "-c", jobs.check.steps[0].run], { env: { PATH: bin + delimiter + process.env.PATH, PLACE, CI_RUN, GITHUB_REPOSITORY: "o/r", GITHUB_SHA: "abc", GITHUB_REF_NAME: "v1" } });
    return [r.exitCode === 0, /::error::.*/.exec(r.stdout.toString())?.[0] ?? ""];
  };
  for (const place of ["identical", "behind"]) expect(run(place, "success")).toEqual([true, ""]);
  for (const place of ["ahead", "diverged"]) expect(run(place, "success")).toEqual([false, expect.stringContaining(`not on main (${place})`)]);
  for (const ci of ["failure", "cancelled", "in_progress", "missing"]) expect(run("behind", ci)).toEqual([false, expect.stringContaining(`for commit abc: ${ci}`)]);
  for (const [place, ci] of [["", "success"], ["behind", ""]] as const) expect(run(place, ci)[0]).toBe(false);
});
