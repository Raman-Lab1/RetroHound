// A scan must not look clean because something went wrong: a transcript that cannot be read again, two scans at once, a
// format that leaves findings out, an index another process holds. Hand-written transcripts, defanged data only.
import { afterAll, beforeEach, expect, test } from "bun:test";
import { chmodSync, mkdirSync, mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import { main } from "../src/cli/main.ts";
import { COLLECTORS } from "../src/collectors/index.ts";
import type { ScanReport } from "../src/outputs/report.ts";
import { runScan, type ScanOptions } from "../src/scan.ts";
import { verifyChain } from "../src/store/chain.ts";
import { openReadOnly, openStore } from "../src/store/index.ts";
import { indexFiles } from "../src/store/indexer.ts";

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
  file = join(dir, "claude_code", "projects", "-home-x-acme", "s1.jsonl");
  sub = join(dirname(file), "s1", "subagents", "agent-a1.jsonl");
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

test("a slow scan that writes over a newer one's findings: the next scan has them all", async () => {
  put(file, [cmd("a", "hitcmd one", 1)]);
  put(join(dir, "codex", "sessions", "2026", "11", "07", `rollout-2026-11-07T10-00-00-${CX}.jsonl`), [
    { timestamp: "2026-11-07T10:00:00.000Z", type: "session_meta", payload: { id: CX, session_id: CX, cwd: "/home/x/b", cli_version: "0.167.0" } }]);
  let reached = () => {}, release = () => {};
  const atCodex = new Promise<void>((r) => (reached = r)), go = new Promise<void>((r) => (release = r));
  const codex = COLLECTORS.codex!;
  COLLECTORS.codex = { ...codex, parseFile: async (p) => (reached(), await go, codex.parseFile(p)) };
  const slow = scan({ agent: "all" });
  await atCodex; // the slow scan has read the Claude transcript by now
  put(file, [cmd("a", "hitcmd one", 1), cmd("b", "lowcmd two", 2), cmd("c", "hitcmd three", 3)]);
  expect(commands(await scan({ level: "high" }))).toEqual(["hitcmd one", "hitcmd three"]);
  release();
  await slow;

  expect(commands(await scan())).toEqual(["hitcmd one", "lowcmd two", "hitcmd three"]);
  await scan();
  expect(parsed).toEqual([]); // the check of everything happens once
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

// Windows has no such mode, and root opens every folder.
test.skipIf(process.platform === "win32" || process.getuid?.() === 0)("a transcript folder that cannot be opened counts as unread, for every agent; a missing one does not", async () => {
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
