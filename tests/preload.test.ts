import { expect, test } from "bun:test";
import { spawnSync } from "node:child_process";
import { homedir } from "node:os";
import { COLLECTORS } from "../src/collectors/index.ts";
import { defaultLogPath } from "../src/hooks/run.ts";
import { defaultDbPath } from "../src/store/index.ts";

test("no default path in a test reaches the machine's own home folder, in this process or a child", () => {
  const slashes = (p: string) => p.replaceAll("\\", "/");
  const home = slashes(homedir());
  expect(home).toContain("rh-test-env-");
  for (const p of [defaultDbPath(), defaultLogPath(), ...Object.values(COLLECTORS).map((c) => c.defaultRoot())]) expect(slashes(p)).toStartWith(home);
  expect(slashes(spawnSync("node", ["-p", "require('os').homedir()"], { encoding: "utf8" }).stdout.trim())).toBe(home);
});
