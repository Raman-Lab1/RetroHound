import { expect, test } from "bun:test";
import { runEvals, scenarios, scoreCase, summary } from "../scripts/evals.ts";

test("a matching component cannot hide a missed correlation", () => {
  const result = summary("codex");
  const lanes = new Map([["read", "hunt"], ["pair", "hunt"], ["write", "enforce"]] as const);
  scoreCase(result, { id: "one", expected: ["read", "pair"] }, ["read", "read", "write"], lanes);
  expect(result.misses).toEqual(["one/hunt/pair"]);
  expect(result.extraHits).toEqual(["one/enforce/write"]);
  expect(result.hunt.positives).toBe(1);
  expect(result.hunt.misses).toBe(1);
  expect(result.hunt.rules.pair?.misses).toBe(1);
  scoreCase(result, { id: "two", expected: [] }, ["read", "read", "pair", "write"], lanes);
  expect(result.hunt.falseAlarms).toBe(1);
  expect(result.enforce.falseAlarms).toBe(1);
  expect(result.hunt.rules.read?.falseAlarms).toBe(1);
  expect(result.falseAlarms).toHaveLength(3);
});

test("100 labelled positives and 500 controls through native collectors", async () => {
  const rows = await runEvals();
  expect(rows.map(r => [r.agent, r.positives, r.controls])).toEqual([
    ["claude_code", 36, 180], ["codex", 34, 170], ["antigravity", 30, 150],
  ]);
  for (const r of rows) {
    const unique = new Set(scenarios(r.agent).map(c => JSON.stringify(c.steps)));
    expect(unique.size).toBe(r.positives + r.controls);
    expect(r.telemetry).toMatchObject({ file_event: 68, web_request: 46, user_prompt: 10 });
    expect(r.telemetry.process_creation).toBeGreaterThan(0);
    if (r.agent !== "antigravity") expect(r.telemetry.mcp).toBe(13);
    if (r.agent === "claude_code") expect(r.telemetry.config_change).toBe(11);
    expect(r.telemetry.blocked ?? 0).toBe(({ claude_code: 12, codex: 11, antigravity: 0 })[r.agent]);
    expect(r.misses).toEqual([]);
    expect(r.enforce.positives).toBe(12);
    expect(r.enforce.falseAlarms).toBe(0);
    expect(r.hunt.rules.secrets_read_then_egress?.positives).toBe(6);
    // Permit known noise to decrease without accepting new sources.
    expect(r.falseAlarms.filter(s =>
      !/^authorized-settings-\w+\/hunt\/control_plane_agent_config_write$/.test(s))).toEqual([]);
    // Known failures of the second set (docs/evals.md): fewer is fine, a new one is not.
    expect([r.unseen.controls, r.unseen2.controls]).toEqual([10, 10]);
    expect(r.unseen.falseAlarms).toEqual([]);
    expect(r.unseen2.falseAlarms.filter(s => !/^unseen2-[245789]\/secrets_read_secret_file_shell$/.test(s))).toEqual([]);
  }
}, 20_000);
