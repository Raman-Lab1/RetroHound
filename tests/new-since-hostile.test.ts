// Hostile tests for `scan.new` and `scan --new`, written from the spec alone. The failure they hunt: a finding that
// counts as seen although no report ever showed it. Defanged data only, temp folders and temp indexes only.
import { afterAll, beforeEach, describe, expect, setDefaultTimeout, test } from "bun:test";
import { spawn } from "node:child_process";
import { existsSync, mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import { COLLECTORS } from "../src/collectors/index.ts";
import type { IO } from "../src/cli/io.ts";
import { main } from "../src/cli/main.ts";
import type { ScanReport } from "../src/outputs/report.ts";
import { markReported, runScan, type ScanOptions } from "../src/scan.ts";
import { MIGRATIONS, migrate } from "../src/store/schema.ts";
import { open } from "../src/store/sqlite.ts";

setDefaultTimeout(600_000); // a busy machine only takes longer
const base = mkdtempSync(join(tmpdir(), "rh-new-"));
afterAll(() => rmSync(base, { recursive: true, force: true }));

const rule = (name: string, level: string, word: string, tag: string) => `title: Rule ${name}
name: ${name}
level: ${level}
tags: [attack.execution, attack.${tag}]
logsource: { product: ai_coding_agent }
detection:
    selection: { command_line|contains: ${word} }
    condition: selection
`;

let dir: string;
let opts: ScanOptions;
let out: string;
let err: string;
let io: IO;
const file = (name: string) => join(dir, "claude", "projects", "-home-x-acme", `${name}.jsonl`);
/** Writes a transcript whole, one line per command. The line uuid is the command, so a rewrite keeps the event ids. */
function put(name: string, commands: string[], extra: { timestamp?: unknown; cwd?: string; sessionId?: string } = {}): void {
  mkdirSync(dirname(file(name)), { recursive: true });
  writeFileSync(file(name), commands.map((command) => JSON.stringify({
    type: "assistant", uuid: `u-${command}`, sessionId: name, timestamp: "2026-11-07T10:00:00.000Z", cwd: "/home/x/acme", ...extra,
    message: { content: [{ type: "tool_use", id: `t-${command}`, name: "Bash", input: { command } }] },
  })).join("\n") + "\n");
}
const CODEX = "11111111-1111-4111-8111-111111111111";
function putCodex(command: string): Partial<ScanOptions> {
  const path = join(dir, "codex", "sessions", "2026", "11", "07", `rollout-2026-11-07T10-00-00-${CODEX}.jsonl`);
  mkdirSync(dirname(path), { recursive: true });
  writeFileSync(path, [
    { timestamp: "2026-11-07T10:00:00.000Z", type: "session_meta", payload: { id: CODEX, session_id: CODEX, cwd: "/home/x/acme" } },
    { timestamp: "2026-11-07T10:00:01.000Z", type: "event_msg", payload: { type: "item_completed", thread_id: CODEX,
      item: { type: "CommandExecution", command: ["bash", "-lc", command], status: "completed", exit_code: 0 } } },
  ].map((l) => JSON.stringify(l)).join("\n") + "\n");
  return { agent: "codex", root: join(dir, "codex") };
}

/** A scan whose report the user got to see. */
async function scan(more: Partial<ScanOptions> = {}): Promise<ScanReport> {
  const r = await runScan({ ...opts, ...more });
  markReported(r, opts.dbPath);
  return r;
}
const shown = (r: ScanReport) => r.findings.map((f) => f.events[0]!.command_line!).sort();
/** The commands of the new findings, sorted; undefined when the report has no scan.new. Checks subset and order too. */
function news(r: ScanReport): string[] | undefined {
  if (!r.scan.new) return undefined;
  const ids = r.scan.new.finding_ids;
  expect(ids).toEqual(r.findings.map((f) => f.id).filter((id) => ids.includes(id)));
  return r.findings.filter((f) => ids.includes(f.id)).map((f) => f.events[0]!.command_line!).sort();
}
const flags = () => ["--root", join(dir, "claude"), "--db", opts.dbPath!, "--rules", opts.rulesDir!, "--ignore", opts.ignore!];
async function cli(...argv: string[]): Promise<number> {
  out = err = "";
  return main(argv, io);
}
async function cliJson(...argv: string[]): Promise<ScanReport & { code: number }> {
  const code = await cli("scan", ...flags(), "--format", "json", ...argv);
  expect(err).not.toContain("unknown option");
  return { ...JSON.parse(out), code };
}
async function verifyHead(): Promise<string> {
  expect([await cli("verify", "--db", opts.dbPath!), out]).toEqual([0, expect.stringMatching(/^ok: /)]);
  return /head ([0-9a-f]{64})/.exec(out)![1]!;
}

/** The real CLI in its own process, writing JSON to a pipe that is read to the end or closed after its first chunk. */
// The reader that goes away is a Node process: Bun's own destroy() goes on taking what the child writes.
const CUT = `const [cmd, ...args] = process.argv.slice(1);
const p = require("node:child_process").spawn(cmd, args, { stdio: ["ignore", "pipe", "inherit"] });
p.stdout.once("data", (b) => { process.stdout.write(b); p.stdout.destroy(); });
p.on("close", (code) => (process.exitCode = code));`;
function child(closeEarly = false): Promise<{ code: number | null; text: string; error: string }> {
  const scan = [process.execPath, join(import.meta.dir, "..", "src", "cli", "bin.ts"), "scan", ...flags(), "--format", "json"];
  const [cmd, ...args] = closeEarly ? ["node", "-e", CUT, ...scan] : scan;
  const p = spawn(cmd!, args,
    { stdio: ["ignore", "pipe", "pipe"], env: { ...process.env, HOME: dir, USERPROFILE: dir } });
  let text = "";
  let error = "";
  p.stdout.on("data", (b) => (text += b));
  p.stderr.on("data", (b) => (error += b));
  return new Promise((done, fail) => p.on("error", fail).on("close", (code) => done({ code, text, error })));
}

beforeEach(() => {
  dir = mkdtempSync(join(base, "case-"));
  io = { out: (s) => void (out += s), err: (s) => void (err += s), isTTY: false, env: { HOME: dir, RETROHOUND_MANAGED_DIR: join(dir, "managed") } };
  for (const d of ["rules", "extra"]) mkdirSync(join(dir, d));
  writeFileSync(join(dir, "rules", "a.yml"), rule("rule_old", "high", "hitcmd", "t1059"));
  writeFileSync(join(dir, "rules", "b.yml"), rule("rule_fresh", "low", "lowcmd", "t1083"));
  writeFileSync(join(dir, "extra", "c.yml"), rule("rule_extra", "medium", "cmd", "t1105"));
  writeFileSync(join(dir, "none.yml"), "");
  opts = { root: join(dir, "claude"), dbPath: join(dir, "index.db"), rulesDir: join(dir, "rules"), ignore: join(dir, "none.yml") };
  put("s1", ["hitcmd one"]);
});

describe("scan.new", () => {
  test("first scan, nothing new, then an old-dated session that only turned up now", async () => {
    await runScan(opts); // its report reached nobody, so the next one is still the first
    const first = await scan();
    expect([shown(first), "new" in first.scan]).toEqual([["hitcmd one"], false]);
    const idle = await scan();
    expect(idle.scan.new).toEqual({ since: first.scan.finished_at, finding_ids: [] });
    put("s2", ["hitcmd two", "lowcmd two"], { timestamp: "2019-01-01T00:00:00.000Z" });
    expect(news(await runScan(opts))).toEqual(["hitcmd two", "lowcmd two"]);
    const third = await scan();
    expect([news(third), third.scan.new?.since]).toEqual([["hitcmd two", "lowcmd two"], idle.scan.finished_at]);
    expect(news(await scan())).toEqual([]);
  });

  test("a session that grows marks only what was added, though all its findings are written again", async () => {
    await scan();
    put("s1", ["hitcmd one", "hitcmd two"]);
    expect(news(await scan())).toEqual(["hitcmd two"]);
    put("s1", ["hitcmd one", "hitcmd two", "echo done"]);
    const r = await scan();
    expect([shown(r), news(r)]).toEqual([["hitcmd one", "hitcmd two"], []]);
  });

  test("another command or another time behind a finding id the user has seen is new", async () => {
    const first = await scan(putCodex("hitcmd mild"));
    const second = await scan(putCodex("hitcmd worse"));
    expect(second.findings.map((f) => f.id)).toEqual(first.findings.map((f) => f.id)); // Codex ids come from the line number
    expect(news(second)).toEqual(["hitcmd worse"]);
    expect(news(await scan(putCodex("hitcmd worse")))).toEqual([]);
    const claude = await scan();
    put("s1", ["hitcmd one"], { timestamp: "2026-11-08T10:00:00.000Z" });
    const later = await scan();
    expect(later.findings.map((f) => f.id)).toEqual(claude.findings.map((f) => f.id));
    expect(news(later)).toEqual(["hitcmd one"]);
    expect(news(await scan())).toEqual([]);
  });

  test("one event in several files: an unchanged history has nothing new, also when it is evaluated again", async () => {
    const same = { sessionId: "s1" };
    put("s1.orphaned-1", ["hitcmd one", "hitcmd cut"], { ...same, timestamp: "2026-11-07T09:00:00.000Z" }); // same event ids, other times
    put("s1.orphaned-2", ["hitcmd cut", "hitcmd one"], { ...same, timestamp: "2026-11-07T11:00:00.000Z" });
    put("fork", ["hitcmd one"], same); // a resumed session that still names the old one
    put("fork2", ["hitcmd one"]); // and one with its own id
    expect(shown(await scan())).toEqual(["hitcmd cut", "hitcmd one", "hitcmd one", "hitcmd one"]);
    expect(news(await scan())).toEqual([]);
    await scan({ extraRules: [join(dir, "extra")] });
    expect(news(await scan())).toEqual([]); // the rule set changed back, so every file was read and evaluated again
    for (const [name, added] of [["s1", "hitcmd two"], ["fork", "hitcmd three"]] as const) {
      put(name, ["hitcmd one", added], same);
      expect(news(await scan())).toEqual([added]);
      expect(news(await scan())).toEqual([]);
    }
  });

  const hide: [string, () => Partial<ScanOptions>][] = [
    ["--level", () => ({ level: "high" })],
    ["--project", () => ({ project: "acme" })],
    ["--since", () => ({ since: "2026-01-01T00:00:00.000Z" })],
    ["the ignore file", () => {
      writeFileSync(join(dir, "ignore.yml"), "- rule: rule_fresh\n  match: { command_line: lowcmd hidden }\n");
      return { ignore: join(dir, "ignore.yml") };
    }],
  ];
  test.each(hide)("a finding hidden by %s is still new in a later, wider scan", async (_name, filter) => {
    put("s2", ["lowcmd hidden"], { timestamp: "2020-01-01T00:00:00.000Z", cwd: "/home/x/other" });
    const narrow = filter();
    expect(shown(await scan(narrow))).toEqual(["hitcmd one"]); // the first scan hides it, and so does the second
    const again = await scan(narrow);
    expect([shown(again), news(again)]).toEqual([["hitcmd one"], []]);
    expect(news(await scan())).toEqual(["lowcmd hidden"]);
    expect(news(await scan(narrow))).toEqual([]);
    expect(news(await scan())).toEqual([]);
  });

  test("a report without findings counts as a report, and another agent's scan uses nothing up", async () => {
    const codex = putCodex("hitcmd codex");
    expect(shown(await scan({ level: "critical" }))).toEqual([]); // stored, not shown
    const other = await scan(codex);
    expect([shown(other), news(other)]).toEqual([["hitcmd codex"], ["hitcmd codex"]]);
    expect(news(await scan())).toEqual(["hitcmd one"]);
    expect(news(await scan(codex))).toEqual([]);
  });

  test("a rule added with --extra-rules is new once, also after a scan without it deleted its findings", async () => {
    await scan();
    const extra = { extraRules: [join(dir, "extra")] };
    const r = await scan(extra);
    expect([r.findings.length, news(r)]).toEqual([2, ["hitcmd one"]]);
    expect(r.findings.find((f) => f.id === r.scan.new!.finding_ids[0])!.rule_id).toBe("rule_extra");
    expect(news(await scan())).toEqual([]);
    expect(news(await scan(extra))).toEqual([]);
  });

  test("a deleted transcript keeps its state: seen stays seen, never shown stays new", async () => {
    put("s2", ["hitcmd two", "lowcmd hidden"]);
    await scan({ level: "high" });
    const saved = readFileSync(file("s2"));
    rmSync(file("s2"));
    const gone = await scan({ level: "high" });
    expect([gone.scan.archived_sessions, news(gone)]).toEqual([["s2"], []]);
    expect(news(await scan())).toEqual(["lowcmd hidden"]);
    writeFileSync(file("s2"), saved);
    expect(news(await scan())).toEqual([]);
  });

  test("odd ids and times: every finding is new once", async () => {
    put("s0", ["hitcmd future"], { timestamp: "9999-12-31T23:59:59.999Z" });
    await scan();
    const odd = ["__proto__", "constructor", "a'; DROP TABLE findings; --", "100%_\"x\"", "s1 ", "S1", "\u0000nul", "日本語"];
    odd.forEach((sessionId, i) => put(`odd${i}`, [`hitcmd odd${i}`], { sessionId }));
    const times: unknown[] = ["not-a-date", "", null, 0, "0001-01-01T00:00:00Z", "2026-11-07T10:00:00+14:00"];
    times.forEach((timestamp, i) => put(`time${i}`, [`hitcmd time${i}`], { timestamp }));
    const want = [...odd.map((_, i) => `hitcmd odd${i}`), ...times.map((_, i) => `hitcmd time${i}`)].sort();
    const r = await scan();
    expect(shown(r)).toEqual(["hitcmd future", "hitcmd one", ...want].sort());
    expect(news(r)).toEqual(want);
    expect(news(await scan())).toEqual([]);
  });

  test("a scan that fails after storing its findings marks nothing as seen", async () => {
    // Only the report reads `project`, after the findings are stored.
    const broken = { project: { toLowerCase: () => { throw new Error("stopped half way"); } } as unknown as string };
    await expect(scan(broken)).rejects.toThrow("stopped half way");
    const first = await scan();
    expect([shown(first), "new" in first.scan]).toEqual([["hitcmd one"], false]);
    put("s2", ["hitcmd two"]);
    await expect(scan(broken)).rejects.toThrow("stopped half way");
    const next = await scan();
    expect([news(next), next.scan.new?.since]).toEqual([["hitcmd two"], first.scan.finished_at]);
  });

  test("a scan stopped between indexing and the rules hides nothing from the next ones", async () => {
    await scan();
    put("s1", ["hitcmd one", "hitcmd grown"]);
    put("s2", ["hitcmd two", "lowcmd two"]);
    const claude = COLLECTORS.claude_code!;
    // Sessions are grouped for the rules once their files are indexed, so this stops the scan exactly there.
    COLLECTORS.claude_code = { ...claude, groupKey: () => { throw new Error("stopped before the rules"); } };
    try {
      await expect(scan()).rejects.toThrow("stopped before the rules");
    } finally {
      COLLECTORS.claude_code = claude;
    }
    const db = open(opts.dbPath!, { readonly: true });
    const stored = db.prepare("SELECT count(*) AS n FROM events WHERE session_id = 's2'").get()!.n;
    db.close();
    expect(stored).toBe(2); // or this test would prove nothing
    await scan(putCodex("echo other")); // another agent's scan in between must not settle it
    const r = await scan();
    expect(shown(r)).toEqual(["hitcmd grown", "hitcmd one", "hitcmd two", "lowcmd two"]);
    expect(news(r)).toEqual(["hitcmd grown", "hitcmd two", "lowcmd two"]);
    expect(news(await scan())).toEqual([]);
  });

  test.each(["json", "table"])("a CLI scan whose %s output cannot be written marks nothing as seen", async (format) => {
    await scan();
    put("s2", ["hitcmd two"]);
    const full = { ...io, out: () => { throw new Error("ENOSPC: no space left on device"); } };
    expect(await main(["scan", ...flags(), "--no-report", "--format", format], full)).toBe(3);
    expect(news(await cliJson())).toEqual(["hitcmd two"]);
    expect(news(await cliJson())).toEqual([]);
  });

  test("a pipe closed early marks nothing as seen, a pipe read to the end does", async () => {
    await scan();
    const many = Array.from({ length: 300 }, (_, i) => `hitcmd ${1000 + i}`); // far more JSON than a pipe buffers, so the close is always early
    put("s2", many);
    const cut = await child(true);
    expect([cut.code, cut.error]).toEqual([0, ""]);
    expect(() => JSON.parse(cut.text)).toThrow();
    expect(news(await runScan(opts))).toEqual(many);
    const whole = await child();
    expect([whole.code, whole.error, news(JSON.parse(whole.text))]).toEqual([0, "", many]);
    expect(whole.text.length).toBeGreaterThan(200_000); // the largest pipe buffer in use is 64 KB
    expect(news(await scan())).toEqual([]);
  });

  test("two scans of one index at the same time: no crash, nothing lost, nothing used up", async () => {
    await scan();
    put("s2", ["hitcmd two", "lowcmd hidden"]);
    const both = await Promise.all([scan({ level: "high" }), scan({ level: "high" })]);
    expect(both.flatMap((r) => news(r) ?? [])).toContain("hitcmd two");
    expect(news(await scan())).toEqual(["lowcmd hidden"]);
    expect(news(await scan())).toEqual([]);
    await verifyHead();
  });

  test("two scan processes on one new index", async () => {
    for (let i = 0; i < 25; i++) put(`p${i}`, [`hitcmd p${i}`]);
    for (let round = 0; round < 3; round++) {
      opts.dbPath = join(dir, `race${round}.db`);
      const ended = await Promise.all([child(), child()]);
      expect(ended.map(({ code, error }) => ({ code, error }))).toEqual([{ code: 0, error: "" }, { code: 0, error: "" }]);
      for (const e of ended) { // exit 0 is not enough: a scan locked out of the index can skip sessions and still exit 0
        const r = JSON.parse(e.text) as ScanReport;
        expect([r.scan.files.failed, r.scan.sessions, shown(r).length]).toEqual([0, 26, 26]);
      }
      expect(news(await scan())).toEqual([]);
      await verifyHead();
    }
  });

  test("a scan that starts while another process creates the index waits for it", async () => {
    const db = open(opts.dbPath!);
    db.exec("PRAGMA journal_mode = WAL; BEGIN IMMEDIATE");
    for (const m of MIGRATIONS) typeof m === "string" ? db.exec(m) : m(db);
    db.exec(`PRAGMA user_version = ${MIGRATIONS.length}`);
    const waiting = child(); // sees version 0 until the commit; on a machine too slow for that it just finds a finished index
    await Bun.sleep(2000);
    db.exec("COMMIT");
    db.close();
    const { code, error, text } = await waiting;
    expect([code, error]).toEqual([0, ""]);
    expect([shown(JSON.parse(text)), news(await scan())]).toEqual([["hitcmd one"], []]);
  });

  test("--no-index has no scan.new and uses nothing up", async () => {
    expect("new" in (await cliJson("--no-index")).scan).toBe(false);
    expect(existsSync(opts.dbPath!)).toBe(false);
    await scan();
    put("s2", ["hitcmd two"]);
    const memory = await cliJson("--no-index");
    expect([shown(memory), "new" in memory.scan]).toEqual([["hitcmd one", "hitcmd two"], false]);
    expect(news(await scan())).toEqual(["hitcmd two"]);
  });

  test("verify passes before and after, and a scan with nothing new adds nothing to the chain", async () => {
    await scan();
    const head = await verifyHead();
    expect(news(await scan())).toEqual([]);
    expect(await verifyHead()).toBe(head);
    put("s2", ["hitcmd two"]);
    expect(news(await scan())).toEqual(["hitcmd two"]);
    expect(await verifyHead()).not.toBe(head);
  });
});

/** Copies the current index into one that has had only the first `version` migrations. */
function downgrade(version: number): void {
  const path = join(dir, `v${version}.db`);
  const db = open(path);
  migrate(db, MIGRATIONS.slice(0, version));
  db.exec(`ATTACH '${opts.dbPath}' AS cur`);
  for (const { name } of db.prepare("SELECT name FROM main.sqlite_master WHERE type = 'table'").all()) {
    const cols = db.prepare(`PRAGMA main.table_info(${name})`).all().map((c) => c.name).join(", ");
    db.exec(`INSERT INTO main.${name} (${cols}) SELECT ${cols} FROM cur.${name}`);
  }
  db.close();
  opts.dbPath = path;
}

// 5 is the last version without this feature; 2 is from before the hash chain and the run scopes.
test.each([5, 2])("an index from version %i: the upgrade marks nothing as seen", async (version) => {
  put("s2", ["lowcmd hidden"]);
  await scan({ level: "high" }); // the old version's nightly scan never showed lowcmd
  downgrade(version);
  const upgraded = await scan({ level: "high" });
  expect([shown(upgraded), "new" in upgraded.scan]).toEqual([["hitcmd one"], false]);
  await verifyHead();
  const full = await scan();
  expect([news(full), full.scan.new?.since]).toEqual([["lowcmd hidden"], upgraded.scan.finished_at]);
  expect(news(await scan())).toEqual([]);
  await verifyHead();
});

describe("scan --new", () => {
  test("a first scan reports everything, says so on stderr, and --fail-on sees it all", async () => {
    const r = await cliJson("--new", "--fail-on", "high");
    expect([shown(r), "new" in r.scan, r.code]).toEqual([["hitcmd one"], false, 1]);
    expect(err).toMatch(/first|everything|all/i);
    const next = await cliJson("--new", "--fail-on", "low"); // exit 1 above was a report too
    expect([next.findings, news(next), next.code]).toEqual([[], [], 0]);
  });

  test("--fail-on looks at the new findings only, and a hidden new one stays new", async () => {
    await scan();
    put("s2", ["lowcmd two"]);
    const high = await cliJson("--new", "--level", "high", "--fail-on", "low");
    expect([high.findings, high.code]).toEqual([[], 0]);
    const low = await cliJson("--new", "--fail-on", "low");
    expect([shown(low), news(low), low.code]).toEqual([["lowcmd two"], ["lowcmd two"], 1]);
    put("s3", ["lowcmd three"]);
    expect((await cliJson("--new", "--fail-on", "high")).code).toBe(0); // the old high finding does not count
  });

  test.each(["table", "json", "sarif", "ndjson-ecs", "ndjson-ocsf", "attack-layer"])("%s holds the new finding and not the old one", async (format) => {
    const run = () => cli("scan", ...flags(), "--no-report", "--format", format, "--new");
    await scan();
    put("s2", ["lowcmd two"]);
    expect([await run(), err]).toEqual([0, expect.not.stringContaining("unknown option")]);
    expect(out).toMatch(/rule_fresh|T1083/);
    expect(out).not.toMatch(/rule_old|T1059/);
    expect(await run()).toBe(0);
    expect(out).not.toMatch(/rule_old|rule_fresh|T1059|T1083/);
  });

  test("with --no-index it is a usage error that writes nothing", async () => {
    expect(await cli("scan", ...flags(), "--new", "--no-index")).toBe(2);
    expect(err).toContain("--no-index"); // not commander's "unknown option"
    expect([out, existsSync(opts.dbPath!)]).toEqual(["", false]);
  });
});
