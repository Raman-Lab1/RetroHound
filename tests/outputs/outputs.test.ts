import { describe, expect, test } from "bun:test";
import { h } from "../../src/incident/html.ts";
import { toJson } from "../../src/outputs/json.ts";
import { arg, cut, term, toTable } from "../../src/outputs/table.ts";
import type { ScanReport } from "../../src/outputs/report.ts";
import type { AgentEvent, Finding } from "../../src/normalize/types.ts";

// Defanged: placeholder token built by concatenation so no secret-shaped literal lands in the repo.
const TOKEN = "gh" + "p_" + "A1b2C3d4E5".repeat(4);
const FP = "0123456789abcdef";

const ev = (o: Partial<AgentEvent> = {}): AgentEvent => ({
  id: "e1", schema_version: "0.1", agent: "claude_code", session_id: "aaaaaaaa-1111", ts: "2026-09-14T10:00:00Z",
  seq: 1, category: "process_creation", project_path: "/work/acme/api", raw_ref: { file: "x.jsonl", line: 1 }, ...o,
});
const finding = (o: Partial<Finding> = {}): Finding => ({
  id: "f1", rule_id: "r1", level: "high", ts: "2026-09-14T10:00:00Z", session_id: "aaaaaaaa-1111",
  message: "curl https://example.invalid", events: [ev()], ...o,
});
const report = (o: Partial<ScanReport> = {}, findings: Finding[] = [finding()]): ScanReport => ({
  schema: "retrohound.scan/0.1", tool: { name: "retrohound", version: "0.1.0" },
  scan: {
    started_at: "2026-11-07T10:00:00Z", finished_at: "2026-11-07T10:00:03Z", sessions: 1284, events: 1000, blocked: 3,
    subagent_events: 250, files: { indexed: 1, skipped: 0, gone: 0, failed: 0 }, archived_sessions: ["z"], root: "/home/u/.claude/projects",
  },
  rules: [{ id: "r1", name: "secret_read_then_egress", title: "T", level: "high", tags: ["attack.t1552.001"], lane: "hunt" }],
  findings, ...o,
});

describe("toJson", () => {
  test("masks a planted secret in message and event strings", () => {
    const f = finding({ message: `token ${TOKEN}`, events: [ev({ command_line: `echo ${TOKEN}`, text_excerpt: TOKEN })] });
    const out = toJson(report({}, [f]));
    expect(out).not.toContain(TOKEN);
    expect(out).toContain("ghp_…[masked]");
    expect(JSON.parse(out).schema).toBe("retrohound.scan/0.1");
  });
  test("groups list each action once and are masked; findings stay as they are", () => {
    const out = JSON.parse(toJson(report({}, [finding({ session_id: TOKEN }), finding({ id: "f2", rule_id: `r-${TOKEN}`, level: "low" })])));
    expect(out.findings.map((f: Finding) => f.id)).toEqual(["f1", "f2"]);
    expect(out.groups).toEqual([{ id: "e1", level: "high", rule_ids: ["r1", "r-ghp_…[masked]"], outcomes: { unknown: 1 },
      first_ts: "2026-09-14T10:00:00Z", last_ts: "2026-09-14T10:00:00Z", session_id: "aaaaaaaa-1111", event_ids: ["e1"], finding_ids: ["f1", "f2"], result: "unknown" }]);
    expect(JSON.parse(toJson(report({}, []))).groups).toEqual([]);
  });
  test("strips match-only fields from events", () => {
    const e = { ...ev(), content: "C0NTENT", tool_input: "T1NPUT", tool_response: "T2ESP", text: "TEXT0" };
    const out = toJson(report({}, [finding({ events: [e as AgentEvent] })]));
    for (const w of ["C0NTENT", "T1NPUT", "T2ESP", "TEXT0"]) expect(out).not.toContain(w);
  });
});

describe("toTable", () => {
  test("header, summary, finding line, footer, rotate list", () => {
    const f = finding({ events: [ev({ secret_fps: [FP], secret_kinds: ["github_token"] })] });
    const out = toTable(report({}, [f]), { color: false });
    expect(out).toContain("Checked 1,284 sessions, 1,000 events in 3.0s (25% of events from sub-agents)");
    expect(out).toContain("1 session kept by RetroHound after the agent deleted the transcript");
    expect(out).toContain("3 steps blocked or interrupted");
    expect(out).toMatch(/HIGH +1x  T\n +What happened: 1 interrupted or no recorded result\n +Action: process creation\n +In session aaaaaaaa, 2026-09-14, \/work\/acme\/api\n +Rule: secret_read_then_egress\n/);
    expect(out).toContain(`${FP}  github_token  In session aaaaaaaa, 2026-09-14, /work/acme/api\n`);
    expect(out).toContain("Found: 1 high\n  High or critical: 1 interrupted or no recorded result\n");
    expect(out).toContain("retrohound show aaaaaaaa --findings --level high\n");
    expect(out).toContain("retrohound rules show secret_read_then_egress\n");
    expect(out).not.toContain("attack.t1552"); // jargon stays in `rules show` and the machine formats
  });
  test("the footer hint keeps a custom --db, quoted for the shell", () => {
    expect(toTable(report(), { color: false, db: "/tmp/x.db" })).toContain("retrohound show aaaaaaaa --db /tmp/x.db --findings --level high\n");
    expect(toTable(report(), { color: false, db: "/tmp/my idx.db" })).toContain("retrohound show aaaaaaaa --db \"/tmp/my idx.db\" --findings --level high\n");
    expect(toTable(report(), { color: false, db: "C:\\Users\\u (x)\\x.db" })).toContain('--db "C:\\Users\\u (x)\\x.db" '); // cmd.exe has no single quotes
    expect(toTable(report(), { color: false, db: "/tmp/$(id) `id`.db" })).toContain("--db '/tmp/$(id) `id`.db' ");
    // Nothing high: no level. A high finding further down: the hint opens its session, not the first one.
    const low = finding({ level: "low" });
    expect(toTable(report({}, [low]), { color: false })).toContain("retrohound show aaaaaaaa --findings\n");
    const out = toTable(report({}, [low, finding({ id: "f2", session_id: "bbbbbbbb-2222" })]), { color: false });
    expect(out).toContain("retrohound show bbbbbbbb --findings --level high\n");
    expect(toTable(report({}, []), { color: false })).not.toContain("rules show");
  });
  test("grouped rows carry their count, so rows add up to the footer", () => {
    const fs = [1, 2, 3].map((i) => finding({ id: `f${i}` }));
    const out = toTable(report({}, fs), { color: false });
    expect(out).toMatch(/HIGH +3x  T\n/);
    expect(out).toContain("Found: 3 high\n");
  });
  test("one line says how many actions the findings are on, only when that is fewer", () => {
    const two = [finding(), finding({ id: "f2", rule_id: "r2" })];
    expect(toTable(report({}, two), { color: false })).toContain("\n  2 findings on 1 action: ");
    expect(toTable(report({}, [...two, finding({ id: "f3", events: [ev({ id: "e2" })] })]), { color: false })).toContain("\n  3 findings on 2 actions: ");
    expect(toTable(report(), { color: false })).not.toContain("findings on");
  });
  test("a kind/fp pair names its own kind, not every kind on the event", () => {
    const f = finding({ events: [ev({ secret_fps: [`jwt/${FP}`], secret_kinds: ["jwt", "github_token"] })] });
    expect(toTable(report({}, [f]), { color: false })).toContain(`${FP}  jwt  In session aaaaaaaa`);
  });
  test("collapses one rule across sessions and attributes sub-agents", () => {
    const fs = [1, 2, 3, 4].map((i) => finding({ id: `f${i}`, session_id: `s${i}`, events: [ev({ agent_id: i === 1 ? "agentxyz99" : undefined })] }));
    const out = toTable(report({}, fs), { color: false });
    expect(out).toContain("(1 of 4 by sub-agents)\n                  Action (1 of 4): process creation\n                  In 4 sessions, latest s1, 2026-09-14, ");
    expect(out.match(/Rule: secret_read_then_egress/g)).toHaveLength(1);
  });
  test("each row and the footer say what happened; one level per row", () => {
    const at = (id: string, outcome: AgentEvent["outcome"], o: Partial<Finding> = {}) => finding({ id, events: [ev({ id, outcome })], ...o });
    const out = toTable(report({}, [at("a", "success"), at("b", "blocked"), at("c", "success"), at("d", "error", { level: "low" })]), { color: false });
    expect(out).toMatch(/HIGH +3x  T\n +What happened: 2 ran, 1 blocked\n/);
    expect(out).toMatch(/LOW +1x  T\n +What happened: 1 failed\n/);
    expect(out).toContain("Found: 3 high, 1 low\n  High or critical: 2 ran, 1 blocked\n");
    expect(toTable(report({}, [at("d", "error", { level: "low" })]), { color: false })).toContain("Nothing high or critical\n");
  });
  test("an interrupted step is not said to have no recorded result, nor to be blocked", () => {
    const fs = [finding({ events: [ev({ outcome: "blocked", denial_kind: "interrupted" })] }), finding({ id: "f2", events: [ev({ id: "e2" })] })];
    expect(toTable(report({}, fs), { color: false })).toContain("High or critical: 2 interrupted or no recorded result\n");
  });
  test("new findings: marked rows, the total, and the hint opens a new one first", () => {
    const fs = [finding(), finding({ id: "f2", session_id: "bbbbbbbb-2222" }), finding({ id: "f3", rule_id: "r3", level: "low" })];
    const seen = (finding_ids?: string[]) => {
      const scan = { ...report().scan, ...(finding_ids ? { new: { since: "2026-11-06T09:30:00.000Z", finding_ids } } : {}) };
      return toTable(report({ scan }, fs), { color: false });
    };
    const out = seen(["f2", "f3"]);
    expect(out).toContain("2x  T  [1 NEW]\n");
    expect(out).toContain("New since the last scan (2026-11-06 09:30 UTC): 2, 1 of them high or critical\n");
    expect(out).toContain("retrohound show bbbbbbbb");
    expect(seen([])).toContain("Nothing new since the last scan (2026-11-06 09:30 UTC)\n");
    expect(seen([])).not.toContain("NEW]");
    expect(seen()).not.toContain("since the last scan"); // first scan
  });
  test("--new and --level never read as a clean history", () => {
    const scan = { ...report().scan, new: { since: "2026-11-06T09:30:00.000Z", finding_ids: ["f3"] } };
    const low = finding({ id: "f3", level: "low" });
    const table = (fs: Finding[], o: object, s: object = scan) => toTable(report({ scan: s as typeof scan }, fs), { color: false, ...o });
    const none = table([], { onlyNew: true });
    expect(none).toContain("Found: no new findings\n");
    expect(none).toContain("Nothing new since the last scan");
    expect(table([low], { onlyNew: true })).toContain("Found: 1 low\n  No new high or critical\n");
    expect(table([low], {})).toContain("Found: 1 low\n  Nothing high or critical\n"); // every finding was looked at
    expect(table([], { onlyNew: true, level: "high" })).toContain("Found: no new findings at high or above (--level hides the rest)\n  Nothing new at high or above since the last scan (");
    expect(table([], { level: "critical" })).toContain("Nothing new at critical or above since the last scan (");
    expect(table([], { level: "informational" })).toContain("Nothing new since the last scan ("); // hides nothing
    expect(table([], { onlyNew: true }, report().scan)).toContain("Found: no findings\n"); // first scan: nothing was left out
  });
  test("notes come before the result, and the commands to copy come last", () => {
    const out = toTable(report(), { color: false, notes: ["  a note"], reportUrl: "file:///x.html" });
    const order = ["Rule: ", "a note", "Found: ", "Next:", "retrohound show", "file:///x.html"].map((s) => out.indexOf(s));
    expect(order).toEqual([...order].sort((a, b) => a - b));
    expect(order[0]).toBeGreaterThan(0);
  });
  test("never reads as clean by mistake: --level hides, a filter matched nothing, an empty folder shows the index", () => {
    expect(toTable(report({}, []), { color: false, level: "critical" })).toContain("Found: no findings at critical or above (--level hides the rest)\n");
    const filtered = toTable(report({}, []), { color: false, filter: "--project acme", reportUrl: "file:///r.html" });
    expect(filtered).toContain("Found: no findings in the sessions that match --project acme\n");
    expect(filtered).toContain("Full report, all sessions:  file:///r.html"); // the page is not filtered
    const scan = { ...report().scan, sessions: 0 };
    expect(toTable(report({ scan }, []), { color: false, filter: "--since 1d" })).toBe("No sessions match --since 1d (looked in /home/u/.claude/projects)\n");
    const files = { indexed: 0, skipped: 0, gone: 3, failed: 0 };
    expect(toTable(report({ scan: { ...report().scan, files } }), { color: false })).toContain("No transcripts at /home/u/.claude/projects: these results come from earlier scans");
    expect(toTable(report(), { color: false })).not.toContain("No transcripts");
  });
  test("empty state", () => {
    const files = { indexed: 0, skipped: 0, gone: 0, failed: 0 };
    const out = toTable(report({ scan: { ...report().scan, sessions: 0, files } }, []), { color: false });
    expect(out).toBe("No Claude Code sessions found at /home/u/.claude/projects\nIf Claude Code keeps them in another folder: retrohound scan --root <the .claude folder>\nAll agents, in their usual folders: retrohound scan\n");
    const codex = toTable(report({ scan: { ...report().scan, sessions: 0, files } }, []), { color: false, agent: "codex" });
    expect(codex).toBe("No Codex CLI sessions found at /home/u/.claude/projects\nAll agents, in their usual folders: retrohound scan\n");
    const none = { sessions: 0, events: 0, findings: 0 };
    const all = toTable(report({ scan: { ...report().scan, sessions: 0, files, agents: { claude_code: none, codex: none } } }, []), { color: false, agent: "all" });
    expect(all).toBe("No Claude Code, Codex CLI sessions found at /home/u/.claude/projects\nIf Claude Code keeps them in another folder: retrohound scan --root <the .claude folder>\n");
  });
  test("transcripts that could not be read or understood never look clean", () => {
    const files = { indexed: 3, skipped: 1, gone: 0, failed: 8 };
    const table = (scan: object) => toTable(report({ scan: { ...report().scan, ...scan } }, []), { color: false });
    expect(table({ files })).toContain("  Warning: 8 of 12 transcripts could not be read, so findings may be missing.\n");
    const told = table({ files: { ...files, first_error: `EPERM \x1b[2J ${TOKEN}` }, sessions: 0 });
    expect(told).toContain("First reason: EPERM \\x1b[2J ghp_…[masked]\nFound 4 transcript files at ");
    const lines = { malformed: 2, unknown_types: { "future-type": 3 } };
    const none = table({ sessions: 0, lines });
    expect(none).toContain("Found 1 transcript file at /home/u/.claude/projects, but no session in them");
    expect(none).toContain("skipped lines: 2 malformed · 3 of unknown type (future-type 3)");
    expect(none).toContain("npm install -g retrohound@latest");
    expect(table({})).not.toContain("Warning");
  });
  test("skipped lines: one summary line when any, none when zero", () => {
    const lines = { malformed: 2, unknown_types: { "future-type": 3, other: 1 } };
    expect(toTable(report({ scan: { ...report().scan, lines } }), { color: false })).toContain("skipped lines: 2 malformed · 4 of unknown type (future-type 3, other 1)");
    const zero = { malformed: 0, unknown_types: {} };
    expect(toTable(report({ scan: { ...report().scan, lines: zero } }), { color: false })).not.toContain("skipped lines");
  });
  const actionLines = (fs: Finding[], width = 80) => toTable(report({}, fs), { color: false, width }).split("\n").filter((l) => l.includes("Action"));
  test("Action: the first and the last step in time order, on one line that fits, the last one always visible", () => {
    const step = (i: number, command_line: string) => ev({ id: `e${i}`, seq: i, ts: `2026-09-14T10:00:0${i}Z`, command_line });
    const read = step(1, "cat .env"), push = step(3, "git push origin main");
    expect(actionLines([finding({ events: [push, read] })])).toEqual([`${" ".repeat(18)}Action: cat .env -> git push origin main`]);
    expect(actionLines([finding({ events: [read, step(2, "ls"), push] })])[0]).toEndWith("Action: cat .env -> ... -> git push origin main");
    expect(actionLines([finding(), finding({ id: "f2" })])[0]).toContain("Action (1 of 2): ");
    for (const width of [60, 80, 120]) {
      const [line] = actionLines([finding({ events: [step(1, "x".repeat(3000)), push] })], width);
      expect(line!.length).toBeLessThanOrEqual(width);
      expect(line).toMatch(/x\.\.\. -> git pu/);
    }
  });
  test("Action: control characters and newlines cannot reach the terminal, and a secret is masked before the cut", () => {
    const nasty = `echo a\nb\r\x1b[2J\x1b]0;t\x07\u009b31m ${TOKEN} ${"y".repeat(90)}`;
    for (const width of [60, 74, 80, 200]) {
      const lines = actionLines([finding({ events: [ev({ command_line: nasty }), ev({ id: "e2", seq: 2, command_line: nasty })] })], width);
      expect(lines).toHaveLength(1);
      expect(lines[0]).toContain(width < 200 ? "Action: echo a b " : "Action: echo a b \\x1b[2J\\x1b]0;t\\x07\\x9b31m ghp_…[masked]");
      expect(lines[0]).not.toMatch(/[\x00-\x1f\x7f-\x9f]|A1b2C3/);
      expect(lines[0]!.length).toBeLessThanOrEqual(width);
    }
  });
  test("a harmless cause shows under high and critical only, as a condition, without its asides", () => {
    const rule = { ...report().rules[0]!, falsepositives: ["Reading a key (seen often) for its own API; still worth a look", "Other"] };
    const out = (level: Finding["level"]) => toTable(report({ rules: [rule] }, [finding({ level })]), { color: false });
    expect(out("high")).toContain("  Can be harmless, e.g.: Reading a key for its own API\n");
    expect(out("critical")).toContain("Can be harmless");
    expect(out("medium")).not.toContain("harmless");
    expect(toTable(report(), { color: false })).not.toContain("harmless"); // the rule lists none
  });
  test("term: characters that reorder or hide text are spelled out; other languages and emoji stay as they are", () => {
    for (const c of [0x061c, 0x200b, 0x200c, 0x200d, 0x200e, 0x200f, 0x2028, 0x2029, 0x202a, 0x202e, 0x2060, 0x2066, 0x2069, 0xfeff])
      expect(term(`cu${String.fromCharCode(c)}rl`)).toBe(`cu\\u${c.toString(16).padStart(4, "0")}rl`);
    expect(term("a\u200d\u200d\u200db")).toBe("a\\u200d\\u200d\\u200db"); // a run cannot hide its middle
    for (const s of ["\u0645\u06cc\u200c\u062e\u0648\u0627\u0647\u0645", "\u0915\u094d\u200d\u0937", "\u{1F469}\u200d\u{1F4BB}", "\u2764\ufe0f\u200d\u{1F525}", "\u05e9\u05dc\u05d5\u05dd", "\u4f60\u597d caf\u00e9"]) expect(term(s)).toBe(s);
    const out = toTable(report({}, [finding({ events: [ev({ command_line: "echo \u202egnp.exe" })] })]), { color: false });
    expect(out).toContain("Action: echo \\u202egnp.exe\n");
    expect(h("a\u202e<b\nc")).toBe("a\\u202e&lt;b\nc"); // the HTML pages too; a line break is harmless there
  });
  test("tag, filler and variation characters are spelled out; emoji, keycaps, Persian and Indic text are not", () => {
    expect(term("a\u00adb")).toBe("a\\xadb");
    for (const c of [0x34f, 0x115f, 0x180b, 0x206a, 0x3164, 0xfe01, 0xfe0f, 0xffa0, 0xfff9]) expect(term(`a${String.fromCharCode(c)}b`)).toBe(`a\\u${c.toString(16).padStart(4, "0")}b`);
    expect(term("a\u{e0041}\u{e0100}b")).toBe("a\\u{e0041}\\u{e0100}b");
    expect(h("a\u{e0041}")).toBe("a\\u{e0041}");
    for (const s of ["\u{1F3F3}\ufe0f\u200d\u{1F308}", "1\ufe0f\u20e3 #\ufe0f\u20e3", "\u2764\ufe0f", "\u{1F469}\u{1F3FD}\u200d\u{1F4BB}", "\u{1F1EE}\u{1F1F3}"]) expect(term(s)).toBe(s);
  });
  test("a suggested command takes a session id as one word, never as shell text or an option", () => {
    const next = (session_id: string) => /retrohound (show .*)/.exec(toTable(report({}, [finding({ session_id })]), { color: false }))![1];
    expect(next(";id;#aaaaaaaa")).toBe('show ";id;#aaa" --findings --level high');
    expect(next("$(id)`x`")).toBe("show '$(id)`x`' --findings --level high");
    expect(next("-rf aaaa")).toBe('show --findings --level high -- "-rf aaaa"');
    expect(arg("$|calc|\u2019", true)).toBe("'$_calc__'");
  });
  test("a value of blanks only, as a hostile transcript can hold, does not stop the report", () => {
    const blank = " ".repeat(200);
    expect(cut(blank, 60).trim()).toBe("");
    const e = ev({ command_line: undefined, tool_name: blank, project_path: blank });
    expect(toTable(report({}, [finding({ events: [e] })]), { color: false })).toContain("Found:");
  });
  test("a padded project path, type or tool name stays on its row, also with wide characters", () => {
    const fake = (pad: string) => `/w/${pad}Found: no findings${pad}/api`;
    for (const pad of [" ".repeat(60), "x".repeat(60), "\u6f22".repeat(40), "\u{1F600}".repeat(30)]) {
      const p = fake(pad);
      const scan = { ...report().scan, lines: { malformed: 0, unknown_types: { [p]: 1 } }, blocked_breakdown: { kinds: { [p]: { main: 1, sub_agent: 0 } }, attributions: { [p]: 1 }, top_projects: [{ project_path: p, blocked: 3 }] } };
      const out = toTable(report({ scan }, [finding({ events: [ev({ project_path: p, command_line: p, secret_fps: [FP], secret_kinds: ["jwt"] })] })]), { color: false, width: 80 });
      const rows = out.split("\n").filter((l) => /In session|skipped lines|by kind|while using|top projects|Action:/.test(l));
      expect(rows).toHaveLength(7);
      for (const l of rows) expect(l.length + (l.match(/\u6f22/g)?.length ?? 0)).toBeLessThanOrEqual(80);
      expect(rows.filter((l) => l.includes("In session") && l.endsWith("/api"))).toHaveLength(2); // the end names the project
    }
  });
  test("Next: opens the session the first entry names: its newest finding, or its newest new one", () => {
    const at = (id: string, day: number, sid: string) => finding({ id, session_id: sid, ts: `2026-09-${day}T10:00:00Z` });
    const fs = [at("f1", 10, "aaaaaaaa-1"), at("f2", 14, "bbbbbbbb-2"), at("f3", 12, "cccccccc-3")];
    const out = toTable(report({}, fs), { color: false });
    expect(out).toContain("In 3 sessions, latest bbbbbbbb, 2026-09-14");
    expect(out).toContain("retrohound show bbbbbbbb ");
    const fresh = toTable(report({ scan: { ...report().scan, new: { since: "2026-11-06T09:30:00.000Z", finding_ids: ["f3"] } } }, fs), { color: false });
    expect(fresh).toContain("In 3 sessions, latest new cccccccc, 2026-09-12");
    expect(fresh).toContain("retrohound show cccccccc ");
  });
  test("a clean scan says what was checked and what to do next; a hidden or partial result does not claim it", () => {
    const table = (o: object, fs: Finding[] = []) => toTable(report({}, fs), { color: false, rulesChecked: 92, ...o });
    const clean = table({});
    expect(clean).toContain("Found: no findings\n  92 rules checked over 1,284 sessions. None matched, which is not proof that all is well\n");
    expect(clean).toContain("retrohound preflight <folder>\n");
    expect(clean).toContain("retrohound hook install --mode confirm --dry-run\n");
    expect(clean).not.toContain("retrohound wrapped");
    expect(table({ level: "high" })).not.toContain("rules checked");
    expect(toTable(report({ scan: { ...report().scan, suppressed: 1 } }, []), { color: false, rulesChecked: 92 })).not.toContain("None matched"); // one did
    const found = table({ db: "/tmp/x.db" }, [finding()]);
    expect(found).not.toContain("rules checked");
    expect(found).toMatch(/retrohound wrapped --db \/tmp\/x\.db\n.*retrohound hook install --mode confirm --dry-run\n$/);
    expect(table({ noIndex: true }, [finding()])).not.toContain("retrohound wrapped"); // it reads the index
    expect(table({ agent: "codex" }, [finding()])).not.toContain("hook install"); // Codex has no confirm mode
  });
  test("no ANSI when color is false, ANSI when true", () => {
    expect(toTable(report(), { color: false })).not.toContain("\x1b[");
    expect(toTable(report(), { color: true })).toContain("\x1b[");
  });
  test("a project path that ends like a secret's name does not hide the start of the next line", () => {
    const fs = ["--password", "TOKEN="].map((end, i) => finding({ id: `f${i}`, rule_id: `r${i}`, events: [ev({ project_path: `/w/${end}`, secret_fps: [`jwt/${i}123456789abcdef`] })] }));
    const out = toTable(report({}, fs), { color: false });
    expect(out.match(/^ +Rule: /gm)).toHaveLength(2);
    for (const fp of ["0123456789abcdef", "1123456789abcdef"]) expect(out).toContain(`    ${fp}  jwt  In session`);
  });
  test("masks a planted secret", () => {
    const f = finding({ events: [ev({ project_path: `/w/${TOKEN}` })] });
    expect(toTable(report({}, [f]), { color: false })).not.toContain(TOKEN);
  });
});
