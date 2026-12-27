// A scan must not look clean because something went wrong: a transcript that cannot be read again, two scans at once, a
// format that leaves findings out, an index another process holds. Hand-written transcripts, defanged data only.
import { afterAll, beforeEach, expect, test } from "bun:test";
import { chmodSync, copyFileSync, mkdirSync, mkdtempSync, renameSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import { writeAll } from "../src/cli/io.ts";
import { main } from "../src/cli/main.ts";
import { COLLECTORS } from "../src/collectors/index.ts";
import { normalizeSlashes } from "../src/normalize/paths.ts";
import type { ScanReport } from "../src/outputs/report.ts";
import { toTable } from "../src/outputs/table.ts";
import { runScan, type ScanOptions } from "../src/scan.ts";
import { verifyChain } from "../src/store/chain.ts";
import { openReadOnly, openStore } from "../src/store/index.ts";
import { indexFiles } from "../src/store/indexer.ts";
import { open } from "../src/store/sqlite.ts";

const base = mkdtempSync(join(tmpdir(), "rh-clear-"));
const saved = { ...COLLECTORS };
afterAll(() => {
  Object.assign(COLLECTORS, saved);
  rmSync(base, { recursive: true, force: true });
});

const rule = (name: string, o: { level?: string; field?: string; tags?: string } = {}) => `title: ${name}
name: ${name}
level: ${o.level ?? "high"}
${o.tags ? `tags: [${o.tags}]\n` : ""}logsource: { product: ai_coding_agent }
detection: { selection: { ${o.field ?? "command_line"}|contains: ${name}cmd }, condition: selection }
`;
const cmd = (id: string, command: string, second: number, extra: object = {}, input: object = {}) => ({
  type: "assistant", uuid: id, sessionId: "s1", timestamp: `2026-11-07T10:00:0${second}.000Z`, cwd: "/home/x/acme", ...extra,
  message: { content: [{ type: "tool_use", id: `t-${id}`, name: "Bash", input: { command, ...input } }] },
});
const put = (path: string, lines: object[]) => {
  mkdirSync(dirname(path), { recursive: true });
  writeFileSync(path, lines.map((l) => JSON.stringify(l)).join("\n") + "\n");
};
const SUB = { isSidechain: true, agentId: "a1" };
const CX = "11111111-1111-4111-8111-111111111111";

let dir: string, opts: ScanOptions, file: string, sub: string, parsed: string[], broken: Set<string>;
const addRule = (name: string, o?: Parameters<typeof rule>[1]) => writeFileSync(join(dir, "rules", `${name}.yml`), rule(name, o));
const commands = (r: ScanReport) => r.findings.map((f) => f.events[0]!.command_line);
const scan = async (o: Partial<ScanOptions> = {}) => {
  parsed = [];
  return runScan({ ...opts, ...o });
};

beforeEach(() => {
  dir = mkdtempSync(join(base, "case-"));
  parsed = [];
  broken = new Set();
  for (const [k, c] of Object.entries(saved)) COLLECTORS[k] = { ...c, defaultRoot: () => join(dir, k), parseFile: (p) => {
    parsed.push(p);
    return broken.has(p) ? Promise.reject(new Error("EBUSY: resource busy or locked, read")) : c.parseFile(p);
  } };
  // with forward slashes, as `discover` gives them to `parseFile` on Windows too: `broken` and `parsed` compare them
  file = normalizeSlashes(join(dir, "claude_code", "projects", "-home-x-acme", "s1.jsonl"));
  sub = normalizeSlashes(join(dirname(file), "s1", "subagents", "agent-a1.jsonl"));
  mkdirSync(join(dir, "rules"));
  addRule("hit");
  addRule("low", { level: "low" });
  opts = { dbPath: join(dir, "index.db"), rulesDir: join(dir, "rules") };
});

test("a transcript that cannot be read again keeps its findings, is counted, and is read on the next scan", async () => {
  addRule("raw", { field: "tool_input" }); // seen only in the raw text, not in the stored rows
  put(file, [cmd("a", "hitcmd one", 1), cmd("b", "ls", 2, {}, { description: "rawcmd" })]);
  put(sub, [cmd("c", "ls", 3, SUB)]);
  expect(commands(await scan())).toEqual(["hitcmd one", "ls"]);

  put(sub, [cmd("c", "ls", 3, SUB), cmd("d", "hitcmd sub", 4, SUB)]);
  broken.add(file);
  const bad = await scan();
  expect(commands(bad)).toEqual(["hitcmd one", "ls", "hitcmd sub"]);
  expect(bad.scan.files).toEqual({ indexed: 1, skipped: 0, gone: 0, failed: 1, first_error: expect.stringContaining("EBUSY") });
  expect((await scan()).scan.files.failed).toBe(1); // still unreadable: still said, not "unchanged"

  broken.clear();
  const good = await scan();
  expect([commands(good), good.scan.files.failed, parsed]).toEqual([["hitcmd one", "ls", "hitcmd sub"], 0, expect.arrayContaining([file])]);
  await scan();
  expect(parsed).toEqual([]); // and then it is quiet again
  const db = openReadOnly(opts.dbPath);
  expect(verifyChain(db)).toMatchObject({ ok: true });
  db.close();
});

test("new rules reach a transcript that could not be read when they were first run", async () => {
  put(file, [cmd("a", "extracmd", 1), cmd("b", "ls", 2, {}, { description: "rawcmd" })]);
  expect(commands(await scan())).toEqual([]);
  addRule("extra");
  addRule("raw", { field: "tool_input" });
  broken.add(file);
  const bad = await scan();
  expect([commands(bad), bad.scan.files.failed]).toEqual([["extracmd"], 1]); // from the stored rows; the raw text has to wait
  broken.clear();
  expect(commands(await scan())).toEqual(["extracmd", "ls"]);
});

test("a finding that is no longer true still goes when another file of its session cannot be read", async () => {
  put(file, [cmd("a", "ls", 1)]);
  put(sub, [cmd("c", "hitcmd sub", 3, SUB)]);
  await scan();
  put(sub, [cmd("c", "ls", 3, SUB)]);
  broken.add(file);
  expect(commands(await scan())).toEqual([]);
});

/** A scan of all agents that reads the Claude Code transcript as it is now, and goes on to the rest only when told. */
async function slowScan() {
  put(join(dir, "codex", "sessions", "2026", "11", "07", `rollout-2026-11-07T10-00-00-${CX}.jsonl`), [
    { timestamp: "2026-11-07T10:00:00.000Z", type: "session_meta", payload: { id: CX, session_id: CX, cwd: "/home/x/b", cli_version: "0.167.0" } }]);
  let reached = () => {}, release = () => {};
  const atCodex = new Promise<void>((r) => (reached = r)), go = new Promise<void>((r) => (release = r));
  const codex = COLLECTORS.codex!;
  COLLECTORS.codex = { ...codex, parseFile: async (p) => (reached(), await go, codex.parseFile(p)) };
  const done = scan({ agent: "all" });
  await atCodex;
  return { finish: () => (release(), done) };
}

test("a slow scan that writes over a newer one's findings: the next scan has them all", async () => {
  put(file, [cmd("a", "hitcmd one", 1)]);
  const slow = await slowScan();
  put(file, [cmd("a", "hitcmd one", 1), cmd("b", "lowcmd two", 2), cmd("c", "hitcmd three", 3)]);
  expect(commands(await scan({ level: "high" }))).toEqual(["hitcmd one", "hitcmd three"]);
  await slow.finish();

  expect(commands(await scan())).toEqual(["hitcmd one", "lowcmd two", "hitcmd three"]);
  await scan();
  expect(parsed).toEqual([]); // the check of everything happens once
});

test("the same when the slow scan is stopped after writing its findings, before it records its run", async () => {
  put(file, [cmd("a", "hitcmd one", 1)]);
  const slow = await slowScan();
  put(file, [cmd("a", "hitcmd one", 1), cmd("b", "hitcmd two", 2)]);
  expect(commands(await scan())).toEqual(["hitcmd one", "hitcmd two"]);
  const db = open(opts.dbPath!);
  db.exec("CREATE TRIGGER stop BEFORE INSERT ON rule_runs BEGIN SELECT RAISE(ABORT, 'stopped here'); END");
  await expect(slow.finish()).rejects.toThrow("stopped here");
  db.exec("DROP TRIGGER stop");
  db.close();
  expect(commands(await scan())).toEqual(["hitcmd one", "hitcmd two"]);
});

test("attack-layer counts as seen only the findings it shows", async () => {
  addRule("tagged", { tags: "attack.t1059" });
  put(file, [cmd("a", "hitcmd one", 1), cmd("b", "taggedcmd", 2)]);
  const cli = async (...argv: string[]) => {
    let out = "";
    await main(["scan", "--root", join(dir, "claude_code"), "--rules", opts.rulesDir!, "--db", opts.dbPath!, ...argv], { out: (s) => (out += s), err: () => {}, isTTY: false, env: {} });
    return JSON.parse(out);
  };
  const layer = await cli("--format", "attack-layer");
  expect(layer.techniques.map((t: { techniqueID: string }) => t.techniqueID)).toEqual(["T1059"]);
  expect(commands(await cli("--format", "json", "--new"))).toEqual(["hitcmd one"]);
});

test("an index another process holds stops the scan at the first file, but a busy transcript does not", async () => {
  const files = ["s1", "s2", "s3"].map((s) => file.replace("s1", s));
  files.forEach((f, i) => put(f, [cmd(`a${i}`, "ls", 1, { sessionId: `s${i + 1}` })]));
  const parse = COLLECTORS.claude_code!.parseFile;
  const store = openStore(opts.dbPath);
  try {
    // what SQLite throws after its 30 s wait
    await expect(indexFiles(store, files, parse, "1", () => { throw new Error("database is locked"); })).rejects.toThrow("database is locked");
    expect(parsed).toEqual([files[0]!]);
    broken.add(files[0]!);
    expect(await indexFiles(store, files, parse, "1")).toMatchObject({ indexed: 2, failed: [{ error: expect.stringContaining("EBUSY") }] });
  } finally {
    store.close();
  }
});

test("files recorded after another scan cleared the marks are still marked as unchecked", async () => {
  const files = ["s1", "s2"].map((s) => file.replace("s1", s));
  files.forEach((f, i) => put(f, [cmd(`a${i}`, "ls", 1, { sessionId: `s${i + 1}` })]));
  const store = openStore(opts.dbPath);
  try {
    const parse = COLLECTORS.claude_code!.parseFile;
    await indexFiles(store, files, (p) => {
      if (p === files[1]) store.clearUnchecked(store.unchecked("x")); // a quicker scan, done while this one still reads
      return parse(p);
    }, "1", () => void store.markUnchecked("x"));
    expect(store.unchecked("x")).toHaveLength(1);
  } finally {
    store.close();
  }
});

test("output to a file is written whole, or the command fails", () => {
  const got: string[] = [];
  writeAll(1, "h\u00e9llo world", (_fd, b) => (got.push(b.subarray(0, 2).toString("latin1")), Math.min(2, b.length))); // a disk that takes 2 bytes at a time
  expect(Buffer.from(got.join(""), "latin1").toString()).toBe("h\u00e9llo world");
  expect(() => writeAll(1, "x", () => 0)).toThrow("disk full");
});

// Windows has no such mode, and root opens everything.
const withModes = test.skipIf(process.platform === "win32" || process.getuid?.() === 0);
/** Runs `fn` while `path` has `mode`, and gives it back after. */
async function closed(path: string, mode: number, fn: () => Promise<void>) {
  chmodSync(path, mode);
  try {
    await fn();
  } finally {
    chmodSync(path, 0o700);
  }
}

withModes("a transcript without read permission: its findings stay, it is counted in both modes, and new raw-text rules reach it later", async () => {
  put(file, [cmd("a", "hitcmd one", 1), cmd("b", "ls", 2, {}, { description: "rawcmd" })]);
  put(sub, [cmd("c", "ls", 3, SUB)]);
  expect(commands(await scan())).toEqual(["hitcmd one"]);
  await closed(file, 0, async () => {
    put(sub, [cmd("c", "ls", 3, SUB), cmd("d", "ls", 4, SUB)]);
    addRule("raw", { field: "tool_input" });
    const bad = await scan();
    expect([commands(bad), bad.scan.files.failed]).toEqual([["hitcmd one"], 1]);
    expect((await scan({ noIndex: true })).scan.files).toMatchObject({ failed: 1, first_error: expect.stringContaining("EACCES") });
  });
  const good = await scan();
  expect([commands(good), good.scan.files.failed]).toEqual([["hitcmd one", "ls"], 0]);
});

withModes("every agent's unreadable transcript counts as failed, with and without an index", async () => {
  const files = { claude_code: file, codex: join(dir, "codex", "sessions", "2026", "11", "07", `rollout-2026-11-07T10-00-00-${CX}.jsonl`),
    antigravity: join(dir, "antigravity", "brain", "c1", ".system_generated", "logs", "transcript_full.jsonl") };
  for (const [agent, path] of Object.entries(files)) {
    put(path, [{}]);
    await closed(path, 0, async () => {
      for (const noIndex of [true, false]) expect([agent, noIndex, (await scan({ agent, noIndex })).scan.files.failed]).toEqual([agent, noIndex, 1]);
    });
  }
});

withModes("a folder that lists its transcripts but does not let them be opened is not a clean scan", async () => {
  put(file, [cmd("a", "hitcmd one", 1)]);
  await closed(dirname(file), 0o600, async () => {
    for (const noIndex of [true, false]) expect((await scan({ noIndex })).scan.files).toMatchObject({ indexed: 0, failed: 1 });
  });
  expect(commands(await scan())).toEqual(["hitcmd one"]);
});

withModes("a closed folder does not make its transcripts deleted, and rules added meanwhile reach them once it opens", async () => {
  put(file, [cmd("a", "hitcmd one", 1), cmd("b", "ls", 2, {}, { description: "rawcmd" })]);
  await scan();
  await closed(dirname(file), 0, async () => {
    addRule("raw", { field: "tool_input" });
    const bad = await scan();
    expect([commands(bad), bad.scan.files.gone, bad.scan.files.failed]).toEqual([["hitcmd one"], 0, 1]);
    const store = openStore(opts.dbPath);
    expect(store.listSessions().map((x) => x.archived)).toEqual([false]);
    store.close();
  });
  expect(commands(await scan())).toEqual(["hitcmd one", "ls"]);
});

test("a transcript that was moved away and comes back is checked by the rules added meanwhile", async () => {
  put(file, [cmd("a", "ls", 2, {}, { description: "rawcmd" })]);
  await scan();
  renameSync(file, `${file}.away`);
  addRule("raw", { field: "tool_input" });
  expect((await scan()).scan.files.gone).toBe(1);
  renameSync(`${file}.away`, file);
  expect(commands(await scan())).toEqual(["ls"]);
});

test("a raw-text finding of a deleted sub-agent transcript stays when the main one grows", async () => {
  addRule("raw", { field: "tool_input" });
  put(file, [cmd("a", "ls", 1)]);
  put(sub, [cmd("c", "ls sub", 2, SUB, { description: "rawcmd" })]);
  expect(commands(await scan())).toEqual(["ls sub"]);
  rmSync(sub);
  put(file, [cmd("a", "ls", 1), cmd("b", "ls", 3)]);
  expect(commands(await scan())).toEqual(["ls sub"]);
});

test("a finding stays when its line is cut out of a transcript that is still there", async () => {
  addRule("raw", { field: "tool_input" }); // seen only in the raw text, not in the stored rows
  put(file, [cmd("a", "hitcmd one", 1), cmd("b", "ls", 2, {}, { description: "rawcmd" }), cmd("c", "ls", 3)]);
  expect(commands(await scan())).toEqual(["hitcmd one", "ls"]);
  put(file, [cmd("c", "ls", 3)]);
  expect(commands(await scan())).toEqual(["hitcmd one", "ls"]);
  put(file, [cmd("d", "ls", 4, { sessionId: "s2" })]); // nothing of the session is left
  expect(commands(await scan())).toEqual(["hitcmd one", "ls"]);
  expect((await scan({ onlyNew: true })).scan.files.failed).toBe(0);
});

withModes("a transcript folder that cannot be opened counts as unread, for every agent; a missing one does not", async () => {
  put(file, [cmd("a", "ls", 1)]);
  expect((await scan({ agent: "all" })).scan.files.failed).toBe(0); // no Codex or Antigravity folder at all
  const folders = { claude_code: dirname(sub), codex: join(dir, "codex", "sessions", "2026"), antigravity: join(dir, "antigravity", "brain", "c1") };
  for (const [agent, folder] of Object.entries(folders)) {
    mkdirSync(folder, { recursive: true });
    chmodSync(folder, 0);
    try {
      for (const noIndex of [true, false]) {
        const { files } = (await scan({ agent, noIndex })).scan;
        expect([agent, files.failed, files.first_error]).toEqual([agent, 1, expect.stringContaining("EACCES")]);
      }
    } finally {
      chmodSync(folder, 0o700);
    }
    expect((await scan({ agent })).scan.files.failed).toBe(0);
  }
});

withModes("an index that cannot be written: the error says so and what to do, and names no other cause", async () => {
  put(file, [cmd("a", "hitcmd one", 1)]);
  await scan();
  const ro = join(dir, "ro");
  mkdirSync(ro);
  copyFileSync(opts.dbPath!, join(ro, "index.db"));
  await closed(ro, 0o500, async () => {
    for (const db of ["index.db", "new.db", "sub/new.db"]) {
      let err = "";
      const code = await main(["scan", "--root", join(dir, "claude_code"), "--rules", opts.rulesDir!, "--db", join(ro, db)], { out: () => {}, err: (s) => (err += s), isTTY: false, env: {} });
      expect([code, err]).toEqual([3, expect.stringMatching(/^retrohound: cannot write the index .*read-only\. Pass a file you can write to with --db .*--no-index\)\n$/)]);
    }
  });
});

test("a transcript of which no line is understood counts as unread, is said and is read again; an empty or uneventful one does not", async () => {
  const codexFile = join(dir, "codex", "sessions", "2026", "11", "07", `rollout-2026-11-07T10-00-00-${CX}.jsonl`);
  const antigravityFile = join(dir, "antigravity", "brain", "c1", ".system_generated", "logs", "transcript_full.jsonl");
  const quiet = { claude_code: { type: "call-started", toolUseId: "t1" }, codex: { type: "session_meta", payload: { id: CX } }, antigravity: { type: "SYSTEM_MESSAGE" } };
  for (const [agent, path] of Object.entries({ claude_code: file, codex: codexFile, antigravity: antigravityFile })) {
    const failed = async (noIndex: boolean) => (await scan({ agent, noIndex })).scan;
    put(path, [{ type: "brand-new" }, { type: "other", text: "x" }]);
    writeFileSync(path, "not json\n", { flag: "a" });
    for (const noIndex of [true, false, false]) { // the second indexed scan reads it again
      const s = await failed(noIndex);
      expect([agent, parsed.includes(normalizeSlashes(path)), s.files]).toEqual([agent, true, { indexed: 0, skipped: 0, gone: 0, failed: 1, first_error: expect.stringContaining("none of its lines (3) is in a format") }]);
      expect({ ...s.lines!.unknown_types, malformed: s.lines!.malformed } as object).toEqual({ "brand-new": 1, other: 1, malformed: 1 }); // the names help to report it
    }
    for (const lines of [[quiet[agent as keyof typeof quiet]], [quiet[agent as keyof typeof quiet], { type: "brand-new" }]]) {
      put(path, lines);
      for (const noIndex of [true, false]) expect([agent, (await failed(noIndex)).files.failed]).toEqual([agent, 0]);
    }
    writeFileSync(path, "\n");
    for (const noIndex of [true, false]) expect([agent, (await failed(noIndex)).files.failed]).toEqual([agent, 0]);
  }
});

test("when no transcript could be read, the table says so and not that there are none", async () => {
  put(file, [{ type: "brand-new" }]);
  const out = toTable(await scan({ noIndex: true }), { color: false });
  expect(out).toContain("could not be read");
  expect(out).not.toContain("sessions found at");
});

test("a transcript that turns into an unknown format keeps its findings, and --fail-on exits 3 for it", async () => {
  put(file, [cmd("a", "lowcmd one", 1)]);
  expect(commands(await scan())).toEqual(["lowcmd one"]);
  put(file, [{ type: "brand-new" }]);
  const bad = await scan();
  expect([commands(bad), bad.scan.files.failed]).toEqual([["lowcmd one"], 1]);
  const code = await main(["scan", "--root", join(dir, "claude_code"), "--rules", opts.rulesDir!, "--db", opts.dbPath!, "--format", "json", "--fail-on", "high"], { out: () => {}, err: () => {}, isTTY: false, env: {} });
  expect(code).toBe(3);
});
