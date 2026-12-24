// Offline inventory. A correlation can span many events, so fixture lines are not scenario counts.
import { existsSync } from "node:fs";
import { loadRuleDir } from "../src/cli/rules.ts";

export function ruleMap() {
  const { rules, rejected } = loadRuleDir("rules/ai_coding_agent");
  if (rejected.length || !rules.length) throw new Error("Cannot map incomplete rules. Run retrohound rules test.");
  return rules.filter((r) => !r.silenced).map((r) => {
    if (!r.name) throw new Error(`Unnamed rule in ${r.path}`);
    const dir = `rules/tests/${r.name}`;
    return {
      name: r.name,
      category: r.kind === "correlation" ? "correlation" : r.category ?? "any",
      lane: r.lane,
      source: r.path.replaceAll("\\", "/"),
      fixtures: dir,
      missing: ["positive.jsonl", "negative.jsonl"].filter((file) => !existsSync(`${dir}/${file}`)),
      asi: r.tags.filter((tag) => /^owasp_agentic\.asi(0[1-9]|10)$/.test(tag))
        .map((tag) => tag.slice("owasp_agentic.".length).toUpperCase()).sort(),
    };
  });
}

if (import.meta.main) console.log(JSON.stringify(ruleMap(), null, 2));
