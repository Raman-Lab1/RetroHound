import { expect, test } from "bun:test";
import { mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { parseFile as claude } from "../src/collectors/claude-code/v1.ts";
import { parseFile as codex } from "../src/collectors/codex/v1.ts";
import { loadRuleDir } from "../src/cli/rules.ts";
import { evaluate } from "../src/engine/evaluate.ts";

const rules = loadRuleDir("rules/ai_coding_agent").rules;
for (const parse of [claude, codex]) {
  test((parse === claude ? "Claude" : "Codex") + " resolves writes against cwd and checks the starting project", async () => {
    const dir = mkdtempSync(join(tmpdir(), "rh-root-"));
    try {
      const path = join(dir, "session.jsonl");
      const steps = [["/work/app", "start.txt"], ["/etc", "example.txt"], ["/work/app/src", "../docs.txt"]] as const;
      const rows = parse === claude
        ? steps.map(([cwd, file_path], i) => ({ cwd, sessionId: "s", type: "assistant", uuid: "a"+i,
            message: { content: [{ type: "tool_use", name: "Write", id: "w"+i, input: {file_path, content: "test"} }] } }))
        : [{ type: "session_meta", payload: { id: "s", cwd: "/work/app", history_mode: "paginated" } },
          ...steps.flatMap(([cwd, file], i) => [
            {type: "turn_context", payload: {cwd}},
            {type: "event_msg", payload: {type: "item_completed", item: {type: "FileChange", id: "p"+i,
              status: "completed", changes: {[file]: {type:"add", content:"test"}}}}}
          ])];
      writeFileSync(path, rows.map((row, ordinal) => JSON.stringify({ ...row, ordinal, timestamp: "2026-01-01T00:00:00Z" })).join("\n")+"\n");
      const {events} = await parse(path);
      expect(events.map(e => e.target_path)).toEqual(["/work/app/start.txt", "/etc/example.txt", "/work/app/docs.txt"]);
      const hits = evaluate(rules, events).filter(m => m.rule.name === "files_write_outside_project");
      expect(hits.map(m => m.events[0]!.target_path)).toEqual(["/etc/example.txt"]);
      expect(events.map(e => e.project_path)).toEqual(Array(3).fill("/work/app"));
    } finally {
      rmSync(dir, {recursive:true, force:true});
    }
  });
}
