import { expect, test } from "bun:test";
import { readdirSync } from "node:fs";
import { ruleMap } from "../scripts/rule-map.ts";

test("the rule map covers every shipped fixture folder and links ASI tags", () => {
  const rows = ruleMap();
  const folders = readdirSync("rules/tests", { withFileTypes: true }).filter((d) => d.isDirectory());
  expect(rows.map((r) => r.name).sort()).toEqual(folders.map((d) => d.name).sort());
  expect(rows.filter((r) => r.missing.length)).toEqual([]);
  const row = rows.find((r) => r.name === "secrets_read_then_mcp_payload")!;
  expect(row.category).toBe("correlation");
  expect(row.source).toStartWith("rules/ai_coding_agent/correlation/");
  expect(row.fixtures).toBe("rules/tests/secrets_read_then_mcp_payload");
  expect(row.asi).toContain("ASI01");
});
