// "New since the last scan" through the CLI, over temp dirs and hand-written transcripts. Defanged data only.
import { afterAll, beforeEach, expect, test } from "bun:test";
import { spawn } from "node:child_process";
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join, resolve } from "node:path";
import { main } from "../src/cli/main.ts";
import { COLLECTORS } from "../src/collectors/index.ts";
import type { ScanReport } from "../src/outputs/report.ts";
import { markReported, runScan } from "../src/scan.ts";
import { openStore, reportKey } from "../src/store/index.ts";
import { MIGRATIONS } from "../src/store/schema.ts";
import { open } from "../src/store/sqlite.ts";

const base = mkdtempSync(join(tmpdir(), "rh-new-"));
const saved = { ...COLLECTORS };
afterAll(() => {
  Object.assign(COLLECTORS, saved);
  rmSync(base, { recursive: true, force: true });
});

const rule = (name: string, level: string) => `title: ${name}
name: ${name}
level: ${level}
logsource: { product: ai_coding_agent }
detection:
    selection: { command_line|contains: ${name}cmd }
    condition: selection
`;
const cmd = (uuid: string, command: string, second = 0) => ({
  type: "assistant", uuid, sessionId: "s1", timestamp: `2026-11-07T10:00:0${second}.000Z`, cwd: "/home/x/acme",
  message: { content: [{ type: "tool_use", id: `t-${uuid}`, name: "Bash", input: { command } }] },
});
const put = (path: string, lines: object[]) => {
  mkdirSync(dirname(path), { recursive: true });
  writeFileSync(path, lines.map((l) => JSON.stringify(l)).join("\n") + "\n");
};

let dir: string, db: string, file: string, err: string;
const run = async (...argv: string[]) => {
  let out = "";
  err = "";
  const code = await main(argv, { out: (s) => (out += s), err: (s) => (err += s), isTTY: false, env: {} });
  return { code, out };
};
const common = () => ["--root", join(dir, "claude"), "--rules", join(dir, "rules")];
const scan = async (...argv: string[]) => {
  const { code, out } = await run("scan", ...common(), "--db", db, "--format", "json", ...argv);
  return { code, report: JSON.parse(out) as ScanReport };
};
const commands = (r: ScanReport) => r.findings.map((f) => f.events[0]!.command_line);
const fresh = (r: ScanReport) => r.scan.new?.finding_ids.map((id) => r.findings.find((f) => f.id === id)?.events[0]!.command_line);

beforeEach(() => {
  dir = mkdtempSync(join(base, "case-"));
  db = join(dir, "index.db");
  // Never the machine's own transcripts: on Windows the preload's HOME does not move homedir().
  for (const [k, c] of Object.entries(saved)) COLLECTORS[k] = { ...c, defaultRoot: () => join(dir, k === "claude_code" ? "claude" : k) };
  file = join(dir, "claude", "projects", "-home-x-acme", "s1.jsonl");
  mkdirSync(join(dir, "rules"));
  writeFileSync(join(dir, "rules", "hit.yml"), rule("hit", "high"));
  writeFileSync(join(dir, "rules", "low.yml"), rule("low", "low"));
  put(file, [cmd("a", "hitcmd 1", 1), cmd("b", "lowcmd 1", 2)]);
});

test("absent on the first scan, [] when nothing changed, then only what a grown session added", async () => {
  const first = (await scan()).report;
  expect(first.scan).not.toHaveProperty("new");
  expect((await scan()).report.scan.new).toEqual({ since: first.scan.finished_at, finding_ids: [] });
  put(file, [cmd("a", "hitcmd 1", 1), cmd("b", "lowcmd 1", 2), cmd("d", "hitcmd 3", 4), cmd("c", "hitcmd 2", 3)]);
  const grown = (await scan()).report;
  expect(commands(grown)).toEqual(["hitcmd 1", "lowcmd 1", "hitcmd 2", "hitcmd 3"]);
  expect(fresh(grown)).toEqual(["hitcmd 2", "hitcmd 3"]); // in findings order
  expect(fresh((await scan()).report)).toEqual([]);
});

test("a finding left out by --level, --project, --since or the ignore file stays new until a report shows it", async () => {
  const ignore = join(dir, "ignore.yml");
  writeFileSync(ignore, "- rule: low\n  project_path: /home/x/acme\n");
  await scan("--project", "elsewhere");
  await scan("--since", "2027-01-01");
  expect(fresh((await scan("--level", "high")).report)).toEqual(["hitcmd 1"]);
  expect(fresh((await scan("--ignore", ignore)).report)).toEqual([]);
  expect(fresh((await scan()).report)).toEqual(["lowcmd 1"]);
});

test("another agent's findings stay new until a report shows them, and --agent all counts the same", async () => {
  putCodex("hitcmd codex");
  await runScan({ agent: "codex", rulesDir: join(dir, "rules"), dbPath: db }); // indexed, but its report was never written out
  expect((await scan()).report.scan).not.toHaveProperty("new");
  expect(fresh((await scan()).report)).toEqual([]); // the index holds the Codex finding, this report does not
  const all = await view("all");
  expect([all.findings.length, all.scan.new!.finding_ids]).toEqual([3, all.findings.filter((f) => f.events[0]!.agent === "codex").map((f) => f.id)]);
  expect(fresh(await view("codex"))).toEqual([]);
});

test("a scan that fails, or whose output fails, marks nothing as seen", async () => {
  await expect(main(["scan", ...common(), "--db", db], { out: () => { throw new Error("disk full"); }, err: () => {}, isTTY: false, env: {} })).resolves.toBe(3);
  expect((await scan("--level", "critical")).report.scan.new).toBeUndefined(); // still the first report, and one without findings
  await main(["scan", ...common(), "--db", db], { out: () => { throw new Error("disk full"); }, err: () => {}, isTTY: false, env: {} });
  expect(fresh((await scan()).report)).toEqual(["hitcmd 1", "lowcmd 1"]);
});

test("--new reports only the new findings, --fail-on looks at those, and stderr says what is left out", async () => {
  const first = await scan("--new", "--fail-on", "high");
  expect([first.code, commands(first.report)]).toEqual([1, ["hitcmd 1", "lowcmd 1"]]);
  expect(err).toContain("no earlier scan is recorded in this index");
  const none = await scan("--new", "--fail-on", "high");
  expect([none.code, none.report.findings, none.report.rules]).toEqual([0, [], []]);
  expect(err).toContain("scan without --new to see all");
  put(file, [cmd("a", "hitcmd 1", 1), cmd("b", "lowcmd 1", 2), cmd("c", "hitcmd 2", 3)]);
  const one = await scan("--new", "--fail-on", "high");
  expect([one.code, commands(one.report)]).toEqual([1, ["hitcmd 2"]]);
  expect(commands((await scan()).report)).toEqual(["hitcmd 1", "lowcmd 1", "hitcmd 2"]);
});

test("the scan table says that --new left findings out", async () => {
  await scan();
  expect((await run("scan", ...common(), "--db", db, "--new")).out).toContain("Found: no new findings\n");
  expect((await run("scan", ...common(), "--db", db)).out).toContain("Found: 1 high, 1 low\n");
});

test("--new with --no-index is a usage error; --no-index has no scan.new and records nothing", async () => {
  expect((await run("scan", ...common(), "--db", db, "--no-index", "--new")).code).toBe(2);
  expect(err).toContain("--new cannot be used with --no-index");
  expect((await scan("--no-index")).report.scan).not.toHaveProperty("new");
  expect((await scan()).report.scan).not.toHaveProperty("new");
});

test("a new rule's findings are new; re-evaluating everything makes nothing else new", async () => {
  await scan();
  writeFileSync(join(dir, "rules", "extra.yml"), rule("hitcmd 1 #", "low").replace("contains: hitcmd 1 #cmd", "endswith: 'cmd 1'").replaceAll("hitcmd 1 #", "extra"));
  const r = (await scan()).report;
  expect(r.scan.new!.finding_ids.map((id) => r.findings.find((f) => f.id === id)!.rule_id)).toEqual(["extra", "extra"]);
});

test("a deleted transcript's findings are not new again, and purge starts over", async () => {
  await scan();
  rmSync(file);
  const r = (await scan()).report;
  expect([commands(r), fresh(r)]).toEqual([["hitcmd 1", "lowcmd 1"], []]);
  await run("purge", "--db", db, "--yes");
  put(file, [cmd("a", "hitcmd 1", 1)]);
  expect((await scan()).report.scan).not.toHaveProperty("new");
});

test("an event in a transcript and its set-aside copy is not new on every scan, also when either is touched", async () => {
  const copy = `${file}.superseded-1`;
  put(copy, [cmd("a", "hitcmd 1", 1), cmd("b", "lowcmd 1", 2)]);
  expect((await scan()).report.findings.length).toBe(2);
  expect(fresh((await scan()).report)).toEqual([]);
  for (const touched of [copy, file]) {
    put(touched, [cmd("a", "hitcmd 1", 1), cmd("b", "lowcmd 1", 2), { type: "user", uuid: `x-${touched.length}`, sessionId: "s1", timestamp: "2026-11-07T10:00:09.000Z", message: { content: "hi" } }]);
    expect(fresh((await scan()).report)).toEqual([]);
  }
});

test("the same id with another command or time is new; a result that arrives later is not", async () => {
  const r = await runScan({ root: join(dir, "claude"), rulesDir: join(dir, "rules"), dbPath: db });
  const f = r.findings[0]!;
  const other = (o: object) => reportKey({ ...f, events: [{ ...f.events[0]!, ...o }] });
  expect(other({ outcome: "blocked" })).toBe(reportKey(f));
  for (const o of [{ command_line: "hitcmd 9" }, { ts: "2026-11-07T10:00:05.000Z" }, { category: "mcp" }]) expect(other(o)).not.toBe(reportKey(f));
  put(file, [cmd("a", "hitcmd 1", 1)]);
  markReported(r, db);
  put(file, [cmd("a", "hitcmd changed", 1)]); // the same line id with another command behind it
  expect(fresh((await scan()).report)).toEqual(["hitcmd changed"]);
});

const CX = "11111111-1111-4111-8111-111111111111", AG = "00000000-0000-4000-8000-000000000001";
const codexFile = () => join(dir, "codex", "sessions", "2026", "11", "07", `rollout-2026-11-07T10-00-00-${CX}.jsonl`);
const putCodex = (...commands: string[]) => put(codexFile(), [
  { timestamp: "2026-11-07T10:00:00.000Z", type: "session_meta", payload: { id: CX, session_id: CX, cwd: "/home/x/b", cli_version: "0.167.0" } },
  ...commands.map((c, i) => ({ timestamp: `2026-11-07T10:00:0${i + 1}.000Z`, type: "event_msg", payload: { type: "item_completed", thread_id: CX,
    item: { type: "CommandExecution", command: ["bash", "-lc", c], status: "completed", exit_code: 0 } } })),
]);
const view = async (agent: string) =>
  JSON.parse((await run("scan", "--agent", agent, "--rules", join(dir, "rules"), "--db", db, "--format", "json")).out) as ScanReport;
/** A real process that scans every agent and is killed when `agent`'s parser is first called. */
const killed = (agent: string) => new Promise<unknown>((done) => {
  const src = (p: string) => JSON.stringify(new URL(`../src/${p}`, import.meta.url).href);
  writeFileSync(join(dir, "killed.ts"), `const { COLLECTORS } = await import(${src("collectors/index.ts")});
    const { runScan } = await import(${src("scan.ts")});
    const dir = process.argv.at(-1), roots = { claude_code: "claude" };
    for (const [k, c] of Object.entries(COLLECTORS)) COLLECTORS[k] = { ...c, defaultRoot: () => dir + "/" + (roots[k] ?? k) };
    COLLECTORS.${agent} = { ...COLLECTORS.${agent}, parseFile: () => { process.kill(process.pid, "SIGKILL"); return new Promise(() => {}); } };
    await runScan({ agent: "all", dbPath: dir + "/index.db", rulesDir: dir + "/rules" });
    console.log("finished");`);
  let out = "";
  const c = spawn(process.execPath, [join(dir, "killed.ts"), dir], { env: { ...process.env, HOME: dir, USERPROFILE: dir } });
  c.stdout.on("data", (d) => (out += d));
  c.stderr.on("data", (d) => (out += d));
  c.on("close", () => done(out));
});
const marksLeft = () => {
  const d = open(db);
  try {
    return Number(d.prepare("SELECT count(*) AS c FROM unchecked_scopes").get()?.c);
  } finally {
    d.close();
  }
};

test("a scan of all agents killed before the rules ran: single-agent scans after it still show every finding", async () => {
  putCodex("hitcmd codex 1");
  put(join(dir, "antigravity", "brain", AG, ".system_generated", "logs", "transcript_full.jsonl"), [
    { step_index: 0, source: "MODEL", type: "PLANNER_RESPONSE", status: "DONE", created_at: "2026-11-07T10:00:00Z", tool_calls: [{ name: "run_command", args: { CommandLine: "ls" } }] }]);
  const first = await view("all");
  put(file, [cmd("a", "hitcmd 1", 1), cmd("b", "lowcmd 1", 2), cmd("c", "hitcmd 2", 3)]);
  putCodex("hitcmd codex 1", "hitcmd codex 2");
  put(join(dir, "antigravity", "brain", AG, ".system_generated", "logs", "transcript_full.jsonl"), [
    { step_index: 0, source: "MODEL", type: "PLANNER_RESPONSE", status: "DONE", created_at: "2026-11-07T10:00:00Z", tool_calls: [{ name: "run_command", args: { CommandLine: "hitcmd agy" } }] }]);
  expect(await killed("antigravity")).toBe(""); // Claude's and Codex's files are recorded by now, their findings are not
  expect(marksLeft()).toBeGreaterThan(0);

  const claude = await view("claude_code");
  expect(claude.scan.new!.since).toBe(first.scan.finished_at); // the killed scan is not an earlier report
  expect(fresh(claude)).toEqual(["hitcmd 2"]);
  expect(fresh(await view("codex"))).toEqual([expect.stringContaining("hitcmd codex 2")]);
  expect(fresh(await view("all"))).toEqual(["hitcmd agy"]);
  expect(marksLeft()).toBe(0);
  expect((await run("verify", "--db", db)).code).toBe(0);

  let parsed = 0;
  for (const [k, c] of Object.entries(COLLECTORS)) COLLECTORS[k] = { ...c, parseFile: (p) => (parsed++, c.parseFile(p)) };
  const calm = await view("all");
  expect([parsed, calm.scan.new!.finding_ids, marksLeft()]).toEqual([0, [], 0]); // nothing is read again
}, 60_000);

test("a transcript deleted after a killed scan stored its events still gets its findings, recorded or not", async () => {
  await view("all");
  put(file.replace("s1", "s2"), [{ ...cmd("a", "hitcmd s2", 5), sessionId: "s2" }]);
  putCodex("ls");
  expect(await killed("codex")).toBe(""); // s2's file was recorded
  rmSync(file.replace("s1", "s2"));
  expect(fresh(await view("claude_code"))).toEqual(["hitcmd s2"]);

  // Stopped earlier still: s3's events are stored, but neither its file nor its session is.
  const s3 = file.replace("s1", "s3");
  put(s3, [{ ...cmd("a", "hitcmd s3", 6), sessionId: "s3" }]);
  const claude = COLLECTORS.claude_code!, store = openStore(db);
  store.markUnchecked(`claude_code:${resolve(claude.defaultRoot())}`);
  const { events } = await claude.parseFile(s3);
  store.transaction(() => store.upsertEvents(s3, events, false));
  store.close();
  rmSync(s3);
  expect(fresh(await view("claude_code"))).toEqual(["hitcmd s3"]);
  expect((await run("verify", "--db", db)).code).toBe(0);
}, 60_000);

test("scans of a new index at the same time each report every session", async () => {
  for (let i = 2; i <= 7; i++) put(file.replace("s1", `s${i}`), [{ ...cmd("a", "hitcmd 1", 1), sessionId: `s${i}` }]);
  const child = () => new Promise<string>((done) => {
    const c = spawn(process.execPath, [join(import.meta.dir, "../src/cli/bin.ts"), "scan", ...common(), "--db", db, "--format", "json"],
      { env: { ...process.env, HOME: dir, USERPROFILE: dir } });
    let out = "";
    c.stdout.on("data", (d) => (out += d));
    c.stderr.on("data", (d) => (out += d));
    c.on("close", () => done(out));
  });
  for (const out of await Promise.all([child(), child(), child()])) {
    const r = JSON.parse(out) as ScanReport;
    expect([r.scan.sessions, r.findings.length, r.scan.files.failed]).toEqual([7, 8, 0]);
  }
  expect(fresh((await scan()).report)).toEqual([]);
}, 60_000);

test("a transcript that cannot be read is counted with its reason, masked and on one line", async () => {
  expect((await scan("--no-index")).report.scan.files).not.toHaveProperty("first_error");
  const key = "sk" + "-ant-" + "A1b2C3d4E5".repeat(4);
  COLLECTORS.claude_code = { ...COLLECTORS.claude_code!, parseFile: () => Promise.reject(new Error(`cannot read\n  it ${key}`)) };
  for (const mode of [["--no-index"], []]) {
    const { files } = (await scan(...mode)).report.scan;
    expect([files.indexed, files.failed]).toEqual([0, 1]);
    expect(files.first_error).toMatch(/^Error: cannot read it \S/);
    expect(files.first_error).not.toContain(key);
  }
});

test("an index from before this version: verify asks for a scan, the first scan after it is a first scan, then verify passes", async () => {
  await scan();
  const old = open(db);
  old.exec(`DROP TABLE reported_findings; DROP TABLE scan_reports; DROP TABLE unchecked_scopes; DROP TABLE step_hits; PRAGMA user_version = ${MIGRATIONS.length - 1}`);
  old.close();
  expect((await run("verify", "--db", db)).code).toBe(2);
  expect((await run("show", "s1", "--db", db)).code).toBe(0); // read-only: still works on the old index
  const r = (await scan()).report;
  expect(commands(r)).toEqual(["hitcmd 1", "lowcmd 1"]);
  expect(r.scan).not.toHaveProperty("new");
  expect(fresh((await scan()).report)).toEqual([]);
  expect((await run("verify", "--db", db)).code).toBe(0);
});
