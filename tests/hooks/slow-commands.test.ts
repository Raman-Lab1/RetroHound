// The agent drops a hook that runs over 5 s and goes ahead with the call, so no input may make the shipped rules slow:
// a command just under the 64 KB limit, and a settings file whose hook keys are nested. Harmless words only.
import { expect, test } from "bun:test";
import { mkdtempSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { hookSpans } from "../../src/hooks/context.ts";
import { loadEnforceRules, runHook } from "../../src/hooks/run.ts";
import { DEFAULT_RULES_DIR } from "../../src/version.ts";

const cpuMs = (fn: () => void) => {
  const t = process.cpuUsage();
  fn();
  const u = process.cpuUsage(t);
  return (u.user + u.system) / 1000;
};

test("a command padded to just under 64 KB is decided well inside the hook's 5 s", () => {
  const dir = mkdtempSync(join(tmpdir(), "rh-slow-"));
  const rules = loadEnforceRules(DEFAULT_RULES_DIR);
  try {
    for (const pad of ["bun cp ", "node .mcp.json ", "git push ", "git -C a ", "cp hooks.json ", "scp .env ", "sed -i ", "cp` ", "[mv", "write ", ".mcp.json ", "node write "]) {
      const command = `git push --force origin main\n: ${pad.repeat(Math.floor(65_000 / pad.length))}`;
      const stdin = JSON.stringify({ session_id: "s1", cwd: "/home/x/acme", hook_event_name: "PreToolUse", tool_name: "Bash", tool_input: { command } });
      let would: string | undefined;
      const ms = cpuMs(() => (would = runHook(stdin, "block", rules, join(dir, "log.jsonl")).would));
      expect([pad, would, ms < 3000 || ms]).toEqual([pad, "deny", true]);
    }
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
}, 60_000);

test("nested hook keys in a settings file are read once", () => {
  for (const [text, toml] of [['"hooks":{'.repeat(60_000), false], ["hooks = [\n".repeat(60_000), true], ["notify = [\n".repeat(60_000), true]] as const) {
    let spans: [number, number][] = [];
    expect(cpuMs(() => (spans = hookSpans(text, toml)))).toBeLessThan(2000);
    expect(spans[0]).toEqual([0, text.length]);
  }
  expect(hookSpans('{"hooks":{"a":1},"x":2,"statusLine":"y"}', false)).toEqual([[1, 16], [23, 39]]); // side by side: both
});
