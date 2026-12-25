// Hostile tests for groupFindings, written from its spec (v3) and not from its code. The failure to hunt for is a merge of
// two different incidents, or a group that leaves something out: a real attack would then hide behind a harmless repeat.
import { describe, expect, test } from "bun:test";
import { groupFindings, type FindingGroup } from "../../src/outputs/group.ts";
import type { AgentEvent, Finding } from "../../src/normalize/types.ts";

type Ev = Partial<AgentEvent>;
const T = (n: number) => new Date(Date.UTC(2026, 0, 1, 10) + n * 1000).toISOString();
const ev = (id: string, o: Ev = {}): AgentEvent => ({
  id, schema_version: "0.1", agent: "claude_code", session_id: "s1", ts: T(0), seq: 1, category: "process_creation",
  tool_name: "Bash", project_path: "/work/a", command_line: "curl https://example.invalid/a", raw_ref: { file: "x.jsonl", line: 1 }, ...o,
});
const read = (id: string, o: Ev = {}) => ev(id, { category: "file_access", tool_name: "Read", command_line: undefined, target_path: "/work/a/.env", ...o });
const f = (id: string, events: AgentEvent[], o: Partial<Finding> = {}): Finding => ({
  id, rule_id: "r1", level: "high", ts: T(0), session_id: "s1", message: "same message", events, ...o,
});
const parts = (gs: FindingGroup[]) => gs.map((g) => [...g.finding_ids].sort()).sort((a, b) => (a[0]! < b[0]! ? -1 : 1));

let seed = 1;
const rnd = (n: number) => (seed = (seed * 48271) % 2147483647) % n;
const pick = <X>(...xs: X[]) => xs[rnd(xs.length)]!;
function shuffle<X>(list: readonly X[]): X[] {
  const a = [...list];
  for (let i = a.length - 1; i > 0; i--) {
    const j = rnd(i + 1);
    [a[i], a[j]] = [a[j]!, a[i]!];
  }
  return a;
}
const shuffleAll = (list: Finding[]) => shuffle(list).map((x) => ({ ...x, events: shuffle(x.events) }));

describe("different actions stay apart", () => {
  // Each pair of calls differed when it ran, and is identical (or nearly) once masked and stored.
  const alike = (name: string, o: Ev): [string, Ev, Ev] => [name, o, o];
  test.each<[string, Ev, Ev]>([
    alike("the same command twice", {}),
    ["another session", {}, { session_id: "s2" }],
    ["other projects", {}, { project_path: "/work/b" }],
    alike("no project", { project_path: undefined }),
    alike("GIT_ASKPASS=/usr/lib/git-askpass and =/tmp/x/other.sh", { command_line: "GIT_ASKPASS=…[masked] git push" }),
    ["two secrets behind one mask", { command_line: "deploy sk-…[masked]", secret_fps: ["sk_key/aaaa"] }, { command_line: "deploy sk-…[masked]", secret_fps: ["sk_key/bbbb"] }],
    alike("secret kinds without fingerprints", { secret_kinds: ["high_entropy"] }),
    alike("heredocs whose bodies were moved out", { command_line: "cat > x.txt <<EOF" }),
    alike("an mcp post with body hello and body other", { category: "web_request", tool_name: "mcp__http__post", url: "https://example.invalid/" }),
    alike("a Grep for TODO and one for password", { category: "file_access", tool_name: "Grep", target_path: "/work/a/.env" }),
    alike("two writes to one file", { category: "file_event", tool_name: "Write", target_path: "/work/a/x" }),
    alike("rm -rf data in /work/a/x and in /work/a/y", { command_line: "rm -rf data" }),
  ])("%s", (_, a, b) => expect(parts(groupFindings([f("f1", [ev("e1", a)]), f("f2", [ev("e2", b)])]))).toEqual([["f1"], ["f2"]]));

  test("one read, then two different sends", () => {
    const r = read("e0"), ok = ev("e1", { ts: T(1), seq: 2 }), drop = ev("e2", { ts: T(2), seq: 3, command_line: "curl https://drop.example.invalid" });
    const groups = groupFindings([f("f0", [r]), f("f1", [r, ok]), f("f2", [r, drop])]);
    expect(groups.map((g) => [g.id, g.finding_ids, g.event_ids])).toEqual([["e2", ["f2"], ["e0", "e2"]], ["e1", ["f1"], ["e0", "e1"]], ["e0", ["f0"], ["e0"]]]);
  });
  test("a read and a sub-agent's two sends in one second: seq does not compare across streams", () => {
    const r = read("READ", { seq: 900 }), web = ev("SEND_WEB", { agent_id: "a1", seq: 5 }), mcp = ev("SEND_MCP", { agent_id: "a1", seq: 6, category: "mcp" });
    expect(parts(groupFindings([f("f1", [r, web]), f("f2", [r, mcp])]))).toEqual([["f1"], ["f2"]]);
  });
  test("ids that differ only in odd characters", () => {
    const names = ["a", "A", "a ", "a\0", "\u00e9", "e\u0301", "\ud800", "\ud801", "a\u200b", "", "1", "01", "undefined", "null"];
    expect(groupFindings(names.map((n, i) => f(`f${i}`, [ev(n)])))).toHaveLength(names.length);
  });
  test("findings without events: alone, and never joined to an event of the same id", () => {
    const list = [f("x", [], { ts: T(7), session_id: "s7" }), f("y", []), f("f1", [ev("x", { ts: T(7) })]), f("e:x", []), f("f2", [ev("f:y")])];
    const groups = groupFindings(list);
    expect(parts(groups)).toEqual([["e:x"], ["f1"], ["f2"], ["x"], ["y"]]);
    expect(groups.find((g) => g.finding_ids[0] === "x")).toEqual({
      id: "x", level: "high", rule_ids: ["r1"], outcomes: {}, first_ts: T(7), last_ts: T(7), session_id: "s7", event_ids: [], finding_ids: ["x"],
    });
    // Two groups now tie on level, time and id: their order must still not come from the input.
    for (let i = 0; i < 20; i++) expect(groupFindings(shuffle(list))).toEqual(groups);
  });
});

describe("event order: the action is the latest, event_ids run from first to last", () => {
  test.each<[string, Ev, Ev]>([
    ["out of time order: a child's seq is lower", { ts: T(5), seq: 900 }, { ts: T(6), seq: 2, agent_id: "a1" }],
    ["half a second is later than none", { ts: "2026-01-01T10:00:00Z", seq: 9 }, { ts: "2026-01-01T10:00:00.500Z" }],
    ["a time zone offset", { ts: "2026-01-01T12:00:00+05:30", seq: 9 }, { ts: "2026-01-01T10:00:00Z" }],
    ["equal times: session before agent and seq", { session_id: "s1", agent_id: "a9", seq: 9 }, { session_id: "s2" }],
    ["equal times: no agent is first, before seq", { seq: 900 }, { agent_id: "a1", seq: 5 }],
    ["equal times: agent before seq", { agent_id: "a1", seq: 9 }, { agent_id: "a2", seq: 1 }],
    ["equal times: the higher seq, as a number", { seq: 9 }, { seq: 10 }],
    ["one time written in two ways: the higher seq", { ts: "2026-01-01T10:00:00Z", seq: 3 }, { ts: "2026-01-01T10:00:00.000Z", seq: 4 }],
    ["everything equal: the higher id", {}, {}],
    ["an unparsable time is the earliest", { ts: "zzz", seq: 99, session_id: "s9" }, { ts: T(0) }],
    ["an empty time is the earliest", { ts: "", seq: 99 }, { ts: "1969-12-31T00:00:00Z" }],
    ["two unparsable times: the higher seq", { ts: "zzz", seq: 1 }, { ts: "", seq: 2 }],
  ])("%s", (_, early, late) => {
    const [a, b] = [ev("e1", early), ev("e2", late)];
    for (const events of [[a, b], [b, a]]) {
      const groups = groupFindings([f("f1", events)]);
      expect(groups).toHaveLength(1);
      expect(groups[0]).toMatchObject({ id: "e2", event_ids: ["e1", "e2"], first_ts: a.ts, last_ts: b.ts });
    }
  });
  test("an unparsable time between good ones does not upset the order", () => {
    const [g] = groupFindings([f("f1", [ev("e9", { ts: T(3) }), ev("e5", { ts: "not a time", seq: 50 }), ev("e1", { ts: T(1) })])]);
    expect(g!.event_ids).toEqual(["e5", "e1", "e9"]);
  });
});

describe("nothing is left out or misstated", () => {
  test("every field", () => {
    const send = ev("e5", { ts: "2026-01-01T10:00:30.500Z", outcome: "blocked", session_id: "child" });
    const first = read("e1", { ts: "2026-01-01T15:29:00+05:30", outcome: "success" }); // 09:59:00Z, but the largest as text
    expect(groupFindings([
      f("f4", [send], { rule_id: "a-low", level: "low", ts: "2026-01-01T10:00:30.500Z" }),
      f("f3", [send, read("e2")], { rule_id: "z-crit", level: "critical", ts: "2026-01-01T10:00:30Z" }),
      f("f2", [first, send], { rule_id: "m-high", ts: first.ts }),
      f("f1", [send], { rule_id: "b-low", level: "low", ts: "2026-01-01T10:00:30Z" }),
      f("f0", [send], { rule_id: "b-low", level: "low", ts: T(40) }),
    ])).toEqual([{
      id: "e5", level: "critical", rule_ids: ["z-crit", "m-high", "a-low", "b-low"], outcomes: { success: 1, unknown: 1, blocked: 1 },
      first_ts: first.ts, last_ts: send.ts, session_id: "child", event_ids: ["e1", "e2", "e5"], finding_ids: ["f2", "f1", "f3", "f4", "f0"],
    }]);
  });
  test("a send that went through shows beside the blocked hook that came after it", () => {
    const send = ev("SEND", { outcome: "success" }), hook = ev("HOOK", { ts: T(1), tool_name: "hook:Stop", outcome: "blocked" });
    const [g, ...rest] = groupFindings([f("f1", [hook], { rule_id: "r2" }), f("f2", [send, hook])]);
    expect(rest).toEqual([]);
    expect(g).toMatchObject({ id: "HOOK", event_ids: ["SEND", "HOOK"], finding_ids: ["f1", "f2"], rule_ids: ["r1", "r2"] });
    expect(g!.outcomes).toEqual({ success: 1, blocked: 1 });
  });
  test("copies of one event that disagree: success, then error, then unknown, then blocked, counted once", () => {
    const rank = ["success", "error", "unknown", undefined, "blocked"] as const;
    const last = ev("e9", { ts: T(9), outcome: "error" });
    for (const [i, best] of rank.entries()) for (const worse of rank.slice(i)) {
      const list = [f("f1", [ev("e1", { outcome: worse }), last]), f("f2", [ev("e1", { outcome: best }), last])];
      const want = best === "error" ? { error: 2 } : { error: 1, [best ?? "unknown"]: 1 };
      for (const l of [list, [...list].reverse()]) expect(groupFindings(l).map((g) => g.outcomes)).toEqual([want]);
    }
  });
  test("copies in different groups agree too: a send stored early as unknown shows the success another finding recorded", () => {
    const list = [f("f1", [ev("send")]), f("f2", [ev("send", { outcome: "success" }), ev("hook", { ts: T(1), outcome: "blocked" })])];
    for (const l of [list, [...list].reverse()])
      expect(Object.fromEntries(groupFindings(l).map((g) => [g.id, g.outcomes]))).toEqual({ send: { success: 1 }, hook: { success: 1, blocked: 1 } });
  });
  test("groups: highest level, then newest as time, then id", () => {
    const one = (id: string, level: Finding["level"], ts: string) => f(`f-${id}`, [ev(id, { ts })], { level });
    const list = [
      one("info", "informational", T(99)), one("low", "low", T(98)), one("old", "high", "2026-01-01T10:00:05Z"), one("tie-b", "high", "2026-01-01T10:00:05.500Z"),
      one("tie-a", "high", "2026-01-01T10:00:05.500Z"), one("med", "medium", T(97)), one("crit", "critical", T(0)),
    ];
    expect(groupFindings(list).map((g) => g.id)).toEqual(["crit", "tie-a", "tie-b", "old", "med", "low", "info"]);
  });
  test("no findings, no groups", () => expect(groupFindings([])).toEqual([]));
});

describe("invariants", () => {
  test("random input: every id once, together only with the same action, any order, nothing mutated", () => {
    const time = (e: AgentEvent) => (Number.isNaN(Date.parse(e.ts)) ? -Infinity : Date.parse(e.ts));
    const key = (e: AgentEvent) => [time(e), e.session_id, e.agent_id ?? "", e.seq, e.id];
    const later = (a: AgentEvent, b: AgentEvent) => {
      const x = key(a), y = key(b), i = x.findIndex((v, n) => v !== y[n]);
      return i >= 0 && x[i]! > y[i]!;
    };
    for (let round = 0; round < 200; round++) {
      const events = Array.from({ length: 10 }, (_, i) => ev(`e${i}`, {
        ts: pick(T(0), T(1), T(2), "2026-01-01T10:00:01.500Z", "bad"), seq: rnd(4), session_id: pick("s1", "s1", "s2"), agent_id: pick(undefined, "a1", "a2"), outcome: pick("success", "blocked", undefined),
      }));
      const list = Array.from({ length: 25 }, (_, i) => f(`f${i}`, shuffle(events).slice(0, rnd(4)), {
        rule_id: pick("r1", "r2", "r3"), level: pick("low", "high", "critical"), ts: T(rnd(4)),
      }));
      const before = structuredClone(list);
      const groups = groupFindings(list);
      expect(list).toEqual(before);
      expect(groups.flatMap((g) => g.finding_ids).sort()).toEqual(list.map((x) => x.id).sort());
      const act = (x: Finding) => (x.events.length ? `event ${x.events.reduce((a, b) => (later(b, a) ? b : a)).id}` : `finding ${x.id}`);
      expect(groups).toHaveLength(new Set(list.map(act)).size);
      for (const g of groups) {
        const mine = list.filter((x) => g.finding_ids.includes(x.id));
        expect(new Set(mine.map(act)).size).toBe(1);
        expect([...g.event_ids].sort()).toEqual([...new Set(mine.flatMap((x) => x.events.map((e) => e.id)))].sort());
        expect([...g.rule_ids].sort()).toEqual([...new Set(mine.map((x) => x.rule_id))].sort());
        expect(Object.values(g.outcomes).reduce((a, b) => a + b, 0)).toBe(g.event_ids.length);
      }
      expect(groupFindings(shuffleAll(list))).toEqual(groups);
    }
  });
  test("copies that disagree on time, session and seq: input order still changes nothing", () => {
    const list = [
      f("f1", [ev("e1", { ts: T(1) }), ev("e2", { ts: T(2) })]), f("f2", [ev("e2", { ts: T(5), session_id: "s2", seq: 4 })]),
      f("f3", [ev("e2", { ts: "bad", session_id: "s3" })]), f("f4", [ev("e2", { ts: "2026-01-01T10:00:05Z", session_id: "s2", seq: 4 })]),
    ];
    const first = groupFindings(list);
    for (let i = 0; i < 60; i++) expect(groupFindings(shuffleAll(list))).toEqual(first);
  });
  test("names that exist on every object", () => {
    const names = ["__proto__", "constructor", "hasOwnProperty", "toString"];
    const groups = groupFindings(names.map((n) => f(n, [ev(n, { session_id: n })], { rule_id: n })));
    expect(groups.map((g) => [g.id, g.rule_ids, g.session_id, g.event_ids, g.finding_ids, g.outcomes])).toEqual(names.map((n) => [n, [n], n, [n], [n], { unknown: 1 }]));
  });
  test("150,000 findings, half of them on one action, and one finding with 150,000 events", () => {
    const n = 75_000, hot = ev("hot");
    const list = Array.from({ length: 2 * n }, (_, i) => f(`f${i}`, [i < n ? hot : ev(`e${i}`)]));
    list.push(f("wide", Array.from({ length: 2 * n }, (_, i) => ev(`w${i}`, { ts: T(i) }))));
    const start = performance.now();
    const groups = groupFindings(list);
    expect(performance.now() - start).toBeLessThan(10_000); // about a second when linear
    expect(groups).toHaveLength(n + 2);
    expect(groups.find((g) => g.id === "hot")!.finding_ids).toHaveLength(n);
    expect([groups[0]!.id, groups[0]!.event_ids.length]).toEqual([`w${2 * n - 1}`, 2 * n]);
  }, 30_000);
});
