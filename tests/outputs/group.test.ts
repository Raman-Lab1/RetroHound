import { describe, expect, test } from "bun:test";
import type { AgentEvent, Finding } from "../../src/normalize/types.ts";
import { actionOf, groupFindings, outcomesOf, resultOf, stepIds } from "../../src/outputs/group.ts";
import { toJson } from "../../src/outputs/json.ts";
import type { ScanReport } from "../../src/outputs/report.ts";

const at = (n: number) => `2026-11-07T10:00:0${n}.000Z`;
const ev = (id: string, n: number, o: Partial<AgentEvent> = {}): AgentEvent => ({
  id, schema_version: "0.1", agent: "claude_code", session_id: "s1", ts: at(n), seq: n, category: "process_creation",
  raw_ref: { file: "x.jsonl", line: n }, ...o,
});
const finding = (id: string, rule_id: string, events: AgentEvent[], o: Partial<Finding> = {}): Finding =>
  ({ id, rule_id, level: "medium", ts: events[0]?.ts ?? at(9), session_id: "s1", message: rule_id, events, ...o });

describe("groupFindings", () => {
  const read = ev("read", 1), send = ev("send", 3, { outcome: "success" }), other = ev("other", 5, { outcome: "blocked" });
  const findings = [
    finding("f1", "egress", [send], { level: "low" }),
    finding("f2", "read_then_egress", [read, send], { level: "high" }),
    finding("f3", "read_then_egress", [other, read], { level: "high" }), // contract order, not time order
    finding("f4", "no_events", []),
  ];

  test("one group per completing action, with every rule that fired on it", () => {
    expect(groupFindings(findings)).toEqual([
      { id: "other", level: "high", rule_ids: ["read_then_egress"], outcomes: { unknown: 1, blocked: 1 }, first_ts: at(1), last_ts: at(5), session_id: "s1", event_ids: ["read", "other"], finding_ids: ["f3"] },
      { id: "send", level: "high", rule_ids: ["read_then_egress", "egress"], outcomes: { unknown: 1, success: 1 }, first_ts: at(1), last_ts: at(3), session_id: "s1", event_ids: ["read", "send"], finding_ids: ["f2", "f1"] },
      { id: "f4", level: "medium", rule_ids: ["no_events"], outcomes: {}, first_ts: at(9), last_ts: at(9), session_id: "s1", event_ids: [], finding_ids: ["f4"] },
    ]);
  });

  test("input order and the order inside events[] change nothing", () => {
    const turned = [...findings].reverse().map((f) => ({ ...f, events: [...f.events].reverse() }));
    expect(groupFindings(turned)).toEqual(groupFindings(findings));
  });

  test("copies that disagree keep the outcome that went through", () => {
    const [g] = groupFindings([finding("a", "r1", [send]), finding("b", "r2", [{ ...send, outcome: "blocked" }]), finding("c", "r3", [{ ...send, outcome: undefined }])]);
    expect([g!.outcomes, g!.finding_ids]).toEqual([{ success: 1 }, ["a", "b", "c"]]);
  });

  test("a rule that fired at two levels ranks by its highest; a sub-agent's action says so", () => {
    const sub = { ...send, agent_id: "a1" };
    const [g] = groupFindings([finding("a", "r2", [sub], { level: "high" }), finding("b", "r2", [sub], { level: "low" }), finding("c", "r1", [sub])]);
    expect(g).toMatchObject({ level: "high", rule_ids: ["r2", "r1"], agent_id: "a1" });
  });

  test("copies at different times: the latest one places the event", () => {
    const [g] = groupFindings([finding("a", "r", [ev("x", 1), send]), finding("b", "r", [ev("x", 2), ev("y", 1, { seq: 5 }), send])]);
    expect([g!.event_ids, g!.first_ts]).toEqual([["y", "x", "send"], at(1)]);
  });

  test("a finding without events never joins an event with its id; times compare as time", () => {
    expect(groupFindings([finding("send", "r", []), finding("x", "r", [send])]).map((g) => g.event_ids)).toEqual([[], ["send"]]);
    const offset = ev("later", 1, { ts: "2026-11-07T09:30:00.000-01:00" }); // 10:30 UTC, before `send` as text
    expect(groupFindings([finding("y", "r", [offset, send, ev("bad", 9, { ts: "not a time" })])])[0]!.id).toBe("later");
  });

  test("equal times are ordered by session, agent (main first), then seq, as the engine does", () => {
    const main = ev("main", 1, { seq: 9 }), sub = ev("sub", 1, { seq: 2, agent_id: "a1" });
    expect(groupFindings([finding("z", "r", [sub, main])])[0]!.event_ids).toEqual(["main", "sub"]);
    const next = ev("next", 1, { seq: 1, session_id: "s2" });
    expect(groupFindings([finding("z", "r", [next, sub, main])])[0]).toMatchObject({ id: "next", session_id: "s2", event_ids: ["main", "sub", "next"] });
  });
});

test("stepIds numbers the steps by time, not by their order in events[]", () => {
  const read = ev("read", 1, { agent_id: "a1" }), send = ev("send", 3);
  expect([stepIds([send, read]), stepIds([read, send]), stepIds([send, send]), stepIds([])]).toEqual([["read", "send"], ["read", "send"], ["send"], []]);
});

test("actionOf: one line, masked before it is cut, command first; nothing to show is undefined", () => {
  const key = "AKIA" + "ABCDEFGHIJKLMNOP"; // placeholder in the AWS key shape
  expect(actionOf({ command_line: `echo ${key}` }, 12)).not.toContain("AKIAAB"); // the cut falls inside the key
  expect(actionOf({ command_line: "a\n  b", url: "https://example.invalid" }, 10)).toBe("a b");
  expect(actionOf({ command_line: null, url: null, target_path: "x".repeat(50_000) }, 10)).toBe("xxxxxxxxxx...");
  expect(actionOf({ command_line: "abc\u{1F600}" }, 4)).toBe("abc..."); // no half emoji
  expect(actionOf({}, 10)).toBeUndefined();
});

test("actionOf: padding cannot push the rest of a command out of sight, and a cut always shows", () => {
  const key = "AKIA" + "ABCDEFGHIJKLMNOP";
  const padded = `hitcmd ${" ".repeat(1980)}${key} tail`;
  expect(actionOf({ command_line: padded }, 200)).toBe("hitcmd AKIA…[masked] tail");
  expect(actionOf({ command_line: `${key}${"A".repeat(3000)}` }, 5000)).toEndWith("..."); // over what is looked at, though not over `max`
  expect(actionOf({ command_line: "hitcmd " }, 200, true)).toBe("hitcmd..."); // the caller read only the start
  expect(actionOf({ command_line: " " }, 200, true)).toBe("...");
});

test("resultOf says blocked only when every step was, and never guesses a missing result", () => {
  const of = (...o: (AgentEvent["outcome"])[]) => resultOf(outcomesOf(o.map((outcome) => ({ outcome }))));
  expect([of("success"), of("error"), of("blocked", "blocked"), of("success", "success")]).toEqual(["ran", "failed", "blocked", "ran"]);
  expect([of("success", "blocked"), of("blocked", undefined), of("error", "blocked")]).toEqual(["partly blocked", "partly blocked", "partly blocked"]);
  expect([of("success", "error"), of("success", undefined), of("error", "unknown"), of()]).toEqual(["partly failed", "unknown", "unknown", "unknown"]);
});

const denied = (denial_kind?: string) => ({ outcome: "blocked" as const, denial_kind });
test("a step stopped while it may have been running is unknown, not blocked; one that never started stays blocked", () => {
  const of = (...e: Partial<AgentEvent>[]) => resultOf(outcomesOf(e));
  for (const kind of ["interrupted", "cancelled", "replaced"]) {
    expect([kind, of(denied(kind)), of({ outcome: "success" }, denied(kind)), of(denied(), denied(kind))]).toEqual([kind, "unknown", "unknown", "partly blocked"]);
  }
  for (const kind of ["permission-rule", "automode-blocked", "user-rejected", "declined", "deny", undefined]) expect([kind, of(denied(kind))]).toEqual([kind, "blocked"]);
});

test("a group counts an interrupted step as unknown, also when another copy says blocked", () => {
  const cut = ev("x", 1, denied("interrupted")), no = ev("x", 1, denied("permission-rule"));
  for (const list of [[cut], [cut, no], [no, cut]]) {
    expect(groupFindings(list.map((e, i) => finding(`f${i}`, "r", [e])))[0]!.outcomes).toEqual({ unknown: 1 });
  }
});

test("scan JSON: every finding and group has a result, and the stored outcome is untouched", () => {
  const findings = [finding("a", "r", [ev("x", 1, { outcome: "success" }), ev("y", 2, denied())]), finding("b", "r", [ev("z", 3, denied("interrupted"))])];
  const out = JSON.parse(toJson({ findings } as ScanReport));
  expect(out.findings.map((f: { result: string }) => f.result)).toEqual(["partly blocked", "unknown"]);
  expect(out.groups.map((g: { id: string; result: string }) => [g.id, g.result])).toEqual([["z", "unknown"], ["y", "partly blocked"]]);
  expect(out.findings[1].events[0]).toMatchObject({ outcome: "blocked", denial_kind: "interrupted" });
});
