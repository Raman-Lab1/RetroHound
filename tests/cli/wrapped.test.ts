// `wrapped` over an index built by a real scan, driven through its registrar on a bare commander Program.
import { afterAll, describe, expect, test } from "bun:test";
import { existsSync, mkdirSync, mkdtempSync, readFileSync, rmSync, symlinkSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { Command } from "commander";
import type { IO } from "../../src/cli/io.ts";
import { main } from "../../src/cli/main.ts";
import { loadRuleDir } from "../../src/cli/rules.ts";
import { registerWrapped } from "../../src/cli/wrapped.ts";
import { DEFAULT_RULES_DIR } from "../../src/version.ts";

const base = mkdtempSync(join(tmpdir(), "rh-wr-"));
afterAll(() => rmSync(base, { recursive: true, force: true }));

const RULE = `title: Hit command
id: 0b6c7a52-0000-4000-8000-00000000a11d
name: hit
level: high
logsource: { product: ai_coding_agent }
detection:
    selection: { command_line|contains: hitcmd }
    condition: selection
`;
const CWD = "/home/zelda/secretproj";
const row = (n: number, command: string, extra: object = {}) => ({
  type: "assistant", uuid: `u-${n}`, sessionId: "sess1111", timestamp: `2026-11-07T10:00:0${n}.000Z`, cwd: CWD,
  message: { content: [{ type: "tool_use", id: `t${n}`, name: "Bash", input: { command } }] }, ...extra,
});

const denied = (n: number, kind: string) => ({ type: "user", uuid: `r-${n}`, sessionId: "sess1111", timestamp: `2026-11-07T10:00:0${n}.500Z`, cwd: CWD,
  toolDenialKind: kind, message: { role: "user", content: [{ type: "tool_result", tool_use_id: `t${n}`, is_error: true, content: "no" }] } });
const ok = (n: number) => ({ type: "user", uuid: `r-${n}`, sessionId: "sess1111", timestamp: `2026-11-07T10:00:0${n}.500Z`, cwd: CWD,
  message: { role: "user", content: [{ type: "tool_result", tool_use_id: `t${n}`, content: "ok" }] } });
const HIT = [row(1, `hitcmd https://example.invalid/x ${CWD}/a.txt`), ok(1), row(2, "ls", { agentId: "a1" })];

async function setup(lines: object[] = HIT, rule = RULE) {
  const dir = mkdtempSync(join(base, "c-"));
  const db = join(dir, "i.db");
  const rules = join(dir, "rules");
  mkdirSync(rules);
  writeFileSync(join(rules, "hit.yml"), rule);
  const proj = join(dir, "claude", "projects", "-home-zelda-secretproj");
  mkdirSync(proj, { recursive: true });
  writeFileSync(join(proj, "sess1111.jsonl"), lines.map((l) => JSON.stringify(l)).join("\n") + "\n");
  const io: IO = { out: () => {}, err: () => {}, isTTY: false, env: {} };
  const scan = (...more: string[]) => main(["scan", "--root", join(dir, "claude"), "--db", db, "--no-report", ...more], io);
  await scan("--rules", rules);
  return { dir, db, rules, scan };
}

async function wrapped(argv: string[]) {
  let out = "";
  let err = "";
  let code = -1;
  const io: IO = { out: (s) => (out += s), err: (s) => (err += s), isTTY: false, env: {} };
  const program = new Command().exitOverride();
  registerWrapped(program, async (fn) => void (code = await fn()), io);
  await program.parseAsync(["node", "rh", "wrapped", ...argv]);
  return { out, err, code };
}

describe("wrapped command", () => {
  const card = async (c: { dir: string; db: string; rules: string }, ...more: string[]) => {
    const r = await wrapped(["--db", c.db, "--rules", c.rules, "--out", join(c.dir, "w.html"), ...more]);
    return r.out.split("\n\nwrote ")[0]!.split("\n");
  };
  test("findings: one headline, facts, real dates, and a custom rule without its title", async () => {
    const c = await setup();
    expect(await card(c)).toEqual(["I checked 1 AI coding agent session: 1 high-risk finding.", "2026-11-07",
      "- Top finding: a custom rule (high, 1 time)", "- 1 command finished", "Check yours: npx retrohound scan"]);
    const html = readFileSync(join(c.dir, "w.html"), "utf8");
    expect(html).toContain("<h1>I checked 1 AI coding agent session: 1 high-risk finding.</h1>");
    expect(html).not.toContain("Hit command");
  });
  test("without --since every session counts, however old", async () => {
    const c = await setup(HIT.map((l) => ({ ...l, timestamp: "2019-03-01T10:00:00.000Z" })));
    expect((await card(c)).slice(0, 2)).toEqual(["I checked 1 AI coding agent session: 1 high-risk finding.", "2019-03-01"]);
  });
  test("a shipped rule appears by its title", async () => {
    const c = await setup([row(1, "git push --force origin main"), ok(1)]);
    await c.scan();
    const out = (await card({ ...c, rules: DEFAULT_RULES_DIR })).join("\n");
    const { title } = loadRuleDir(DEFAULT_RULES_DIR).rules.find((r) => out.includes(r.title))!;
    expect(out).toContain(`- Top finding: ${title} (`);
  });
  test("clean history: how many rules were checked, and that it proves nothing", async () => {
    const c = await setup([row(1, "ls"), ok(1), row(2, "ls", { timestamp: "2026-11-09T10:00:00.000Z" })]);
    expect(await card(c)).toEqual(["I checked 1 AI coding agent session: no rule matched.", "2026-11-07 to 2026-11-09",
      "- 1 rule was checked", "- 1 command finished", "- This is not proof that nothing happened", "Check yours: npx retrohound scan"]);
    const other = await wrapped(["--db", c.db, "--out", join(c.dir, "w.html")]); // not the rules of the last scan
    expect(other.out).not.toMatch(/rules? (was|were) checked/);
    expect(other.err).toContain("used other rules");
  });
  test("medium or low only: nothing high-risk, and how many smaller findings", async () => {
    const c = await setup([row(1, "hitcmd a"), ok(1), row(2, "hitcmd b"), ok(2)], RULE.replace("level: high", "level: medium"));
    expect(await card(c)).toEqual(["I checked 1 AI coding agent session: nothing high-risk found, 2 smaller findings.", "2026-11-07",
      "- Top finding: a custom rule (medium, 2 times)", "- 2 commands finished", "- 1 rule was checked", "Check yours: npx retrohound scan"]);
  });
  test("a finding the ignore file hides is not counted, and the card says so", async () => {
    const c = await setup();
    const file = join(c.dir, "ignore.yml");
    writeFileSync(file, `- rule: hit\n  project_path: ${CWD}\n`);
    expect((await card(c, "--ignore", file))[0]).toBe("I checked 1 AI coding agent session: no rule matched, not counting 1 finding my ignore file hides.");
  });
  test("blocked and rejected commands did not run; an interrupted one is neither finished nor stopped", async () => {
    const c = await setup([row(1, "ls"), ok(1), row(2, "ls"), denied(2, "automode-blocked"), row(3, "ls"), denied(3, "user-rejected"), row(4, "ls"), denied(4, "interrupted")]);
    expect(await card(c)).toContain("- 1 command finished, 2 steps were stopped before they ran");
  });
  test("zero sessions: a usage error (exit 2) and no card", async () => {
    const { dir, db, rules } = await setup();
    const file = join(dir, "e.html");
    await expect(wrapped(["--db", db, "--rules", rules, "--out", file, "--since", "2030-01-01"])).rejects.toThrow(/no sessions in the index for --since 2030-01-01.*Leave --since out/);
    expect(existsSync(file)).toBe(false);
  });
  // project, user name, host and command of the only finding
  const DETAILS = ["secretproj", "zelda", "example.invalid", "hitcmd"];
  const PRIVATE = [...DETAILS, "sess1111", "hit command", "anon-"]; // and the session, a custom rule's title, hashes
  test.each(["", "--anonymize", "--anonymize --show-details", "--show-details --anonymize"])("hides every detail with '%s'", async (flags) => {
    const { dir, db } = await setup();
    for (const name of ["w.html", "w.svg"]) {
      const file = join(dir, name);
      const r = await wrapped(["--db", db, "--rules", join(dir, "rules"), "--out", file, ...flags.split(" ").filter(Boolean)]);
      expect([r.code, r.err]).toEqual([0, ""]);
      const shown = (readFileSync(file, "utf8") + r.out.split("\n\nwrote ")[0]).toLowerCase();
      expect(PRIVATE.filter((d) => shown.includes(d))).toEqual([]);
      expect(shown).not.toContain("hidden");
    }
  });
  test("--show-details puts them on the page and warns", async () => {
    const { dir, db } = await setup();
    const file = join(dir, "d.html");
    const r = await wrapped(["--db", db, "--rules", join(dir, "rules"), "--out", file, "--show-details"]);
    const page = readFileSync(file, "utf8");
    expect(DETAILS.filter((d) => !page.includes(d))).toEqual([]);
    expect(r.err).toContain("WARNING: --show-details");
    expect(r.out).not.toContain("are left out");
    expect(DETAILS.filter((d) => r.out.split("\n\nwrote ")[0]!.includes(d))).toEqual([]); // the text to paste stays private
  });
  test("--out into a missing folder exits 2", async () => {
    const { dir, db } = await setup();
    await expect(wrapped(["--db", db, "--out", join(dir, "none", "s.html")])).rejects.toThrow(/does not exist/);
  });
  test.skipIf(process.platform === "win32")("--out that is a link is refused and its target is left alone", async () => { // Windows needs a privilege to make one
    const { dir, db } = await setup();
    const mine = join(dir, "mine.txt"), out = join(dir, "wrapped.html");
    writeFileSync(mine, "keep");
    symlinkSync(mine, out);
    await expect(wrapped(["--db", db, "--out", out])).rejects.toThrow(/is a link/);
    expect(readFileSync(mine, "utf8")).toBe("keep");
  });

  test(".png exits 2 with a note", async () => {
    const { db } = await setup();
    const r = await wrapped(["--db", db, "--out", "x.png"]);
    expect(r.code).toBe(2);
    expect(r.err).toContain("PNG");
  });
});
