// query and show over an index built by a real scan of hand-written defanged transcripts.
import { afterAll, beforeEach, describe, expect, test } from "bun:test";
import { Database } from "bun:sqlite";
import { spawn } from "node:child_process";
import { chmodSync, existsSync, mkdirSync, mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import type { IO } from "../../src/cli/io.ts";
import { main } from "../../src/cli/main.ts";
import { COLLECTORS } from "../../src/collectors/index.ts";
import { arg } from "../../src/outputs/table.ts";

const base = mkdtempSync(join(tmpdir(), "rh-qs-"));
afterAll(() => rmSync(base, { recursive: true, force: true }));

const HIT = `title: Hit command
id: 0b6c7a52-0000-4000-8000-00000000a11d
name: hit
level: high
logsource: { product: ai_coding_agent }
detection:
    selection: { command_line|contains: hitcmd }
    condition: selection
`;
const line = (sid: string, n: number, extra: object = {}) => ({
  type: "assistant", uuid: `u-${n}`, sessionId: sid, timestamp: `2026-11-07T10:00:0${n}.000Z`, cwd: "/home/x/acme",
  message: { content: [{ type: "tool_use", id: `t${n}`, name: "Bash", input: { command: n === 1 ? "hitcmd https://example.invalid/x" : "ls" } }] },
  ...extra,
});
const put = (path: string, lines: object[]) => {
  mkdirSync(dirname(path), { recursive: true });
  writeFileSync(path, lines.map((l) => JSON.stringify(l)).join("\n") + "\n");
};

let dir: string;
let db: string;
let out: string;
let err: string;
let io: IO;
const run = (...argv: string[]) => main(argv, io);
const scan = () => run("scan", "--root", join(dir, "claude"), "--db", db, "--rules", join(dir, "rules"), "--no-report");

beforeEach(async () => {
  dir = mkdtempSync(join(base, "case-"));
  db = join(dir, "index.db");
  out = err = "";
  io = { out: (s) => (out += s), err: (s) => (err += s), isTTY: false, env: {} };
  mkdirSync(join(dir, "rules"));
  writeFileSync(join(dir, "rules", "hit.yml"), HIT);
  const proj = join(dir, "claude", "projects", "-home-x-acme");
  put(join(proj, "abcd1111.jsonl"), [line("abcd1111", 1), line("abcd1111", 2, { agentId: "a1" })]);
  put(join(proj, "abcd2222.jsonl"), [line("abcd2222", 3)]);
  await scan();
  out = "";
});

describe("query", () => {
  test("table and json output of a SELECT", async () => {
    expect(await run("query", "SELECT session_id, event_count FROM sessions ORDER BY session_id", "--db", db)).toBe(0);
    expect(out).toContain("abcd1111");
    expect(out).toContain("(2 rows)");
    out = "";
    expect(await run("query", "SELECT count(*) AS n FROM events", "--db", db, "--format", "json")).toBe(0);
    expect(JSON.parse(out)).toEqual([{ n: 3 }]);
  });

  test.each([
    "INSERT INTO sessions VALUES ('x','claude_code',NULL,'a','b',0)",
    "DELETE FROM events",
    "DROP TABLE events",
    "WITH x AS (SELECT 1) DELETE FROM events", // passes the SELECT/WITH check: the read-only handle refuses it
  ])("write attempt fails and changes nothing: %s", async (sql) => {
    expect(await run("query", sql, "--db", db)).toBe(2);
    expect(err).toMatch(sql.startsWith("WITH") ? /query failed/ : /only a SELECT or WITH/);
    out = "";
    await run("query", "SELECT count(*) AS n FROM events", "--db", db, "--format", "json");
    expect(JSON.parse(out)).toEqual([{ n: 3 }]);
  });

  test("strings are masked again on output", async () => {
    // A secret-shaped value that reached a DB cell some other way must still not print.
    const key = "AKIA" + "ABCDEFGHIJKLMNOP";
    expect(await run("query", `SELECT '${key}' AS k`, "--db", db, "--format", "json")).toBe(0);
    expect(out).not.toContain(key);
  });

  test("VACUUM INTO is refused before it can write a copy of the index", async () => {
    const copy = join(dir, "copy.db");
    expect(await run("query", `VACUUM INTO '${copy}'`, "--db", db)).toBe(2);
    expect(err).toContain("only a SELECT or WITH");
    expect(existsSync(copy)).toBe(false);
    // A trailing statement is never compiled, so it cannot write either.
    expect(await run("query", `SELECT 1; VACUUM INTO '${copy}'`, "--db", db)).toBe(0);
    expect(existsSync(copy)).toBe(false);
  });

  test("evidence searches may mention attach or pragma", async () => {
    out = "";
    expect(await run("query", "SELECT count(*) AS n FROM events WHERE command_line LIKE '%tmux attach%'", "--db", db, "--format", "json")).toBe(0);
    expect(JSON.parse(out)).toEqual([{ n: 0 }]);
    out = "";
    expect(await run("query", "SELECT count(*) AS n FROM pragma_table_info('events')", "--db", db, "--format", "json")).toBe(0);
    expect(JSON.parse(out)[0].n).toBeGreaterThan(0);
  });

  test("a reader that closes early (`| head`) ends the command quietly with its own exit code", async () => {
    const sql = "WITH RECURSIVE n(x) AS (SELECT 1 UNION ALL SELECT x + 1 FROM n LIMIT 100000) SELECT x FROM n";
    const child = spawn(process.execPath, ["src/cli/bin.ts", "query", sql, "--db", db, "--format", "json"]);
    let stderr = "";
    child.stderr.on("data", (d) => (stderr += d));
    child.stdout.once("data", () => child.stdout.destroy());
    const code = await new Promise((done) => child.on("close", done));
    expect({ code, stderr }).toEqual({ code: 0, stderr: "" });
  }, 30_000);

  test("a missing index and a bad format exit 2", async () => {
    expect(await run("query", "SELECT 1", "--db", join(dir, "none.db"))).toBe(2);
    expect(await run("query", "SELECT 1", "--db", db, "--format", "csv")).toBe(2);
  });
});

describe("show", () => {
  test("a level has the colour the scan table gives it: only critical is bold", async () => {
    io.isTTY = true;
    await run("show", "abcd1111", "--db", db, "--rules", join(dir, "rules"));
    expect(out).toContain("      \x1b[31mHIGH\x1b[39m  ");
  });

  test("an 8-char-style prefix shows the timeline with the finding at its primary event", async () => {
    expect(await run("show", "abcd1", "--db", db, "--rules", join(dir, "rules"))).toBe(0);
    expect(out).toContain("Session abcd1111");
    expect(out).toContain("[sub-agent a1]");
    expect(out).toMatch(/> 10:00:01  Bash  hitcmd .*\[interrupted or no recorded result\]\n {6}HIGH  Hit command \(hit\)\n/);
    expect(out).toContain("Only the flagged steps, in full: retrohound show abcd1111 --db ");
    expect(out).not.toContain("archived");
  });

  test("an ambiguous prefix lists the matches and exits 2; an unknown one exits 2", async () => {
    expect(await run("show", "abcd", "--db", db)).toBe(2);
    expect(err).toContain("abcd1111");
    expect(err).toContain("abcd2222");
    err = "";
    expect(await run("show", "zzz", "--db", db)).toBe(2);
    expect(err).toMatch(/no session starts with 'zzz'\. Latest sessions with findings:\n {2}abcd1111 {2}2026-11-07 {2}\/home\/x\/acme\n$/);
    err = "";
    expect(await run("show", "abcd1", "--db", join(dir, "none.db"))).toBe(2);
    expect(err).toMatch(/no index at .*\n {2}retrohound scan --db /);
    writeFileSync(join(dir, "text.db"), "plain text");
    expect(await run("show", "abcd1", "--db", join(dir, "text.db"))).toBe(3);
    expect(err).toContain(`${join(dir, "text.db")} is not a RetroHound index`);
  });

  test("a session whose transcripts are gone is marked archived", async () => {
    rmSync(join(dir, "claude", "projects"), { recursive: true });
    mkdirSync(join(dir, "claude", "projects"));
    await scan();
    out = "";
    expect(await run("show", "abcd1", "--db", db)).toBe(0);
    expect(out).toContain("[archived: transcript deleted by Claude Code");
  });

  describe("--findings", () => {
    // Eight events; hitcmd at 1, 3 and 7. The last carries a placeholder key that must print masked.
    const KEY = "AKIA" + "ABCDEFGHIJKLMNOP";
    const cmds = ["ls n0", "hitcmd n1", "ls n2", "hitcmd n3", "ls n4", "ls n5", "ls n6", `hitcmd n7 ${KEY}`];
    const kept = () => out.split("\n\n")[0]!.split("\n").slice(2).map((l) => l.match(/n\d|--|No findings/)?.[0]).filter(Boolean);
    beforeEach(async () => {
      put(join(dir, "claude", "projects", "-home-x-acme", "eeee3333.jsonl"), cmds.map((command, n) => ({
        type: "assistant", uuid: `e-${n}`, sessionId: "eeee3333", timestamp: `2026-11-07T11:00:0${n}.000Z`, cwd: "/home/x/acme",
        message: { content: [{ type: "tool_use", id: `e${n}`, name: "Bash", input: { command } }] },
      })));
      await scan();
      out = "";
    });
    const show = (...a: string[]) => run("show", "eeee", "--db", db, "--rules", join(dir, "rules"), ...a);

    test("without the flag every event prints, with no separator", async () => {
      expect(await show()).toBe(0);
      expect(kept()).toEqual(["n0", "n1", "n2", "n3", "n4", "n5", "n6", "n7"]);
    });

    test("bare flag prints only the marked lines, one -- per gap", async () => {
      expect(await show("--findings")).toBe(0);
      expect(out).toContain("8 events, 3 findings");
      expect(kept()).toEqual(["n1", "--", "n3", "--", "n7"]);
      expect(out).toMatch(/Bash  \[interrupted or no recorded result\]\n {6}HIGH  Hit command \(hit\)\n {6}hitcmd n1\n/);
      expect(out).toContain(`retrohound rules show hit --rules ${arg(join(dir, "rules"))}\n`);
    });

    test("context windows that overlap merge into one block", async () => {
      expect(await show("--findings", "1")).toBe(0);
      expect(kept()).toEqual(["n0", "n1", "n2", "n3", "n4", "--", "n6", "n7"]);
    });

    test("a session with no findings prints one line and exits 0; a bad count exits 2", async () => {
      expect(await run("show", "abcd2", "--db", db, "--rules", join(dir, "rules"), "--findings", "2")).toBe(0);
      expect(kept()).toEqual(["No findings"]);
      expect(await show("--findings", "-1")).toBe(2);
      expect(await show("--findings", "x")).toBe(2);
      expect(err).toContain("whole number");
    });

    test("a finding over two steps marks both, with what happened to all of them; a session over midnight shows the date", async () => {
      const part = (name: string, cmd: string) => `title: ${name}\nname: ${name}\nlogsource: { product: ai_coding_agent }\ndetection:\n    selection: { command_line|contains: ${cmd} }\n    condition: selection\n`;
      writeFileSync(join(dir, "rules", "pair.yml"), `${part("p_first", "onecmd")}---\n${part("p_second", "twocmd")}---\ntitle: One then two\nname: pair\nlevel: high\ncorrelation:\n    type: temporal_ordered\n    rules: [p_first, p_second]\n    group-by: [session_id]\n    timespan: 1h\n`);
      const step = (n: number, ts: string, command: string, failed: boolean) => [
        { type: "assistant", uuid: `p-${n}`, sessionId: "7777bbbb", timestamp: ts, cwd: "/home/x/acme", message: { content: [{ type: "tool_use", id: `p${n}`, name: "Bash", input: { command } }] } },
        { type: "user", uuid: `r-${n}`, sessionId: "7777bbbb", timestamp: ts, cwd: "/home/x/acme", message: { content: [{ type: "tool_result", tool_use_id: `p${n}`, is_error: failed, content: "x" }] } },
      ];
      put(join(dir, "claude", "projects", "-home-x-acme", "7777bbbb.jsonl"), [...step(1, "2026-11-07T23:59:00.000Z", "onecmd", false), ...step(2, "2026-11-08T00:01:00.000Z", "twocmd", true)]);
      // the first step by a sub-agent, which sorts after the main agent: numbered by time all the same
      put(join(dir, "claude", "projects", "-home-x-gamma", "6666eeee.jsonl"), [
        ...step(5, "2026-11-08T11:00:00.000Z", "onecmd", false).map((l) => ({ ...l, agentId: "a1" })), ...step(6, "2026-11-08T11:01:00.000Z", "twocmd", false),
      ].map((l) => ({ ...l, sessionId: "6666eeee", cwd: "/home/x/gamma" })));
      await scan();
      out = "";
      expect(await run("show", "6666", "--db", db, "--rules", join(dir, "rules"), "--findings")).toBe(0);
      expect(out).toContain("[sub-agent a1]  [ran]\n      HIGH  One then two (pair), step 1 of 2");
      const index = new Database(db); // stored under another session of the project: its steps here are marked too
      index.run("UPDATE findings SET session_id = '6666eeee' WHERE session_id = '7777bbbb'");
      index.close();
      out = "";
      expect(await run("show", "7777", "--db", db, "--rules", join(dir, "rules"), "--findings")).toBe(0);
      expect(out).toContain("> 11-07 23:59:00  Bash  [ran]\n      HIGH  One then two (pair), step 1 of 2, all steps: partly failed\n      onecmd\n");
      expect(out).toContain("> 11-08 00:01:00  Bash  [failed]\n      HIGH  One then two (pair), step 2 of 2, all steps: partly failed\n      twocmd\n");
    });

    test("output stays masked", async () => {
      expect(await show("--findings")).toBe(0);
      expect(out).toMatch(/HIGH .*\n {6}hitcmd n7 /);
      expect(out).not.toContain(KEY);
    });

    test("plain show keeps the one-line form, cut at 60 characters", async () => {
      expect(await show()).toBe(0);
      expect(out.split("\n").slice(2, 5)).toEqual([
        "  11:00:00  Bash  ls n0  [interrupted or no recorded result]",
        "> 11:00:01  Bash  hitcmd n1  [interrupted or no recorded result]",
        "      HIGH  Hit command (hit)",
      ]);
      expect(out).not.toContain("rotate:");
    });
  });

  describe("--level and finding blocks", () => {
    // A low and a high finding; the high command is longer than 100 characters with a placeholder key past column 100.
    const KEY = "AKIA" + "ABCDEFGHIJKLMNOP";
    const LONG = `hitcmd m2 ${"pad ".repeat(30)}--key ${KEY} tail-end`;
    const cmds = ["ls m0", "lowcmd m1", LONG, "ls m3"];
    beforeEach(async () => {
      writeFileSync(join(dir, "rules", "low.yml"), HIT.replace("a11d", "a11e").replace("name: hit", "name: note").replace("level: high", "level: low").replace("hitcmd", "lowcmd"));
      put(join(dir, "claude", "projects", "-home-x-acme", "ffff4444.jsonl"), cmds.map((command, n) => ({
        type: "assistant", uuid: `f-${n}`, sessionId: "ffff4444", timestamp: `2026-11-07T12:00:0${n}.000Z`, cwd: "/home/x/acme",
        message: { content: [{ type: "tool_use", id: `f${n}`, name: "Bash", input: { command } }] },
      })));
      await scan();
      out = "";
    });
    const show = (...a: string[]) => run("show", "ffff", "--db", db, "--rules", join(dir, "rules"), ...a);

    test("--level high drops lower marks and their lines; the header counts both", async () => {
      expect(await show("--findings")).toBe(0);
      expect(out).toContain("4 events, 2 findings\n");
      expect(out).toContain("LOW  Hit command (note)\n      lowcmd m1\n");
      out = "";
      expect(await show("--findings", "--level", "high")).toBe(0);
      expect(out).toContain("4 events, 1 finding at high or above (2 in all)\n");
      expect(out).not.toContain("m1");
      expect(out).not.toContain("(note)");
      expect(out).toContain("HIGH  Hit command (hit)");
      out = "";
      expect(await show("--findings", "--level", "CRITICAL")).toBe(0); // any case; hidden is not the same as none
      expect(out).toContain("No findings at critical or above. 2 findings below that");
      out = "";
      expect(await show("--level", "high")).toBe(0); // the plain timeline keeps every line, only the mark goes
      expect(out).toContain("lowcmd m1  [interrupted or no recorded result]\n");
      expect(out).not.toContain("(note)");
    });

    test("a command that ends in a secret flag does not mask the start of the next line", async () => {
      put(join(dir, "claude", "projects", "-home-x-acme", "9999aaaa.jsonl"), [`hitcmd p0 ${KEY} --password`, "hitcmd p1 API_TOKEN=", "hitcmd p2"].map((command, n) => ({
        type: "assistant", uuid: `g-${n}`, sessionId: "9999aaaa", timestamp: `2026-11-07T13:00:0${n}.000Z`, cwd: "/home/x/acme",
        message: { content: [{ type: "tool_use", id: `g${n}`, name: "Bash", input: { command } }] },
      })));
      await scan();
      out = "";
      expect(await run("show", "9999", "--db", db, "--rules", join(dir, "rules"), "--findings")).toBe(0);
      expect(out).toMatch(/--password\n {6}rotate: aws_access_key [0-9a-f]{16}\n> 13:00:01 /);
      expect(out).toContain("API_TOKEN=\n> 13:00:02 ");
      expect(out).not.toContain(KEY);
    });

    test("a bad level exits 2 with a usage error", async () => {
      expect(await show("--level", "urgent")).toBe(2);
      expect(err).toContain("unknown level 'urgent'");
    });

    test("a flagged command prints whole, masked, with the fingerprint of the key to rotate", async () => {
      expect(await show("--findings")).toBe(0);
      expect(LONG.indexOf(KEY)).toBeGreaterThan(100);
      expect(out).toContain("tail-end\n"); // past the 60-character cut of the plain timeline
      expect(out).toMatch(/\n {6}rotate: aws_access_key [0-9a-f]{16}\n/);
      expect(out).not.toContain(KEY);
      expect(await show("--findings", "--level", "low")).toBe(0);
      out = "";
      expect(await show()).toBe(0);
      expect(out).not.toContain("tail-end");
      expect(out).not.toContain("rotate:");
      expect(out).not.toContain(KEY);
    });
  });

  test.skipIf(process.platform === "win32")("show only reads: it works on a read-only copy of the index", async () => {
    for (const s of ["", "-wal", "-shm"]) if (existsSync(db + s)) chmodSync(db + s, 0o444);
    try {
      expect(await run("show", "abcd1", "--db", db, "--rules", join(dir, "rules"))).toBe(0);
      expect(out).toContain("Session abcd1111");
    } finally {
      for (const s of ["", "-wal", "-shm"]) if (existsSync(db + s)) chmodSync(db + s, 0o644);
    }
  });
});

describe("scan summary (Claude Code)", () => {
  test("--root <config>/projects reads settings.json and history.jsonl from the config dir; --no-index uses --db", async () => {
    writeFileSync(join(dir, "claude", "settings.json"), JSON.stringify({ cleanupPeriodDays: 5 }));
    writeFileSync(join(dir, "claude", "history.jsonl"), ["abcd1111", "gone0000"].map((sessionId) => JSON.stringify({ sessionId })).join("\n"));
    expect(await run("scan", "--root", join(dir, "claude", "projects"), "--db", db, "--rules", join(dir, "rules"), "--no-index")).toBe(0);
    expect(out).toContain("not used for 5 days. Going by file dates, 2 may go within 7 days.");
    expect(out).toContain("1 session in history.jsonl has no transcript");
  });

  test("the default root follows CLAUDE_CONFIG_DIR", () => {
    const was = process.env.CLAUDE_CONFIG_DIR;
    process.env.CLAUDE_CONFIG_DIR = join(dir, "claude");
    try {
      expect(COLLECTORS.claude_code!.defaultRoot()).toBe(join(dir, "claude"));
    } finally {
      if (was === undefined) delete process.env.CLAUDE_CONFIG_DIR;
      else process.env.CLAUDE_CONFIG_DIR = was;
    }
  });
});
