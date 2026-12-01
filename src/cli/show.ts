// `retrohound show <session-id>`: the masked timeline of one session, findings marked at their primary event.
// Works on archived sessions identically: it reads only the index (ADR 0008).
import { existsSync } from "node:fs";
import pc from "picocolors";
import { fpKinds, mask } from "../normalize/mask.ts";
import { term } from "../outputs/table.ts";
import { LEVELS, type AgentEvent, type Finding, type Level } from "../normalize/types.ts";
import { DEFAULT_RULES_DIR } from "../scan.ts";
import { defaultDbPath, openReadOnly, rowToEvent, rowToFinding, rowToSession, SESSION_SELECT } from "../store/index.ts";
import { oneOf, UsageError, useColor, type IO, type Registrar } from "./io.ts";
import { EXTRA_HELP, loadRuleDir, repeat } from "./rules.ts";

const detail = (e: AgentEvent, max?: number) => term((e.command_line ?? e.url ?? e.target_path ?? e.text_excerpt ?? "").replace(/\s+/g, " ").slice(0, max));
const AGENT_NAMES: Record<string, string> = { claude_code: "Claude Code", codex: "Codex", antigravity: "Antigravity" };
const agentOf = (e: AgentEvent) => (e.agent_id ? `sub:${term(e.agent_id.slice(0, 8))}` : "main");

type Colors = ReturnType<typeof pc.createColors>;
const flags = (marks: Finding[], names: Map<string, string>, c: Colors, pre: string) =>
  marks.map((f) => c.bold(c.red(`${pre}${f.level.toUpperCase()} ${names.get(f.rule_id) ?? f.rule_id}`)));

function eventLine(e: AgentEvent, marks: Finding[], names: Map<string, string>, c: Colors): string {
  // Transcript text is shown with control characters as \xNN, so it cannot drive the terminal.
  const cols = [term(e.ts.slice(11, 19)), agentOf(e).padEnd(12), term(e.category).padEnd(16), term(e.tool_name ?? "-").padEnd(10), detail(e, 100), term(e.outcome ?? "")];
  return `  ${cols.join(" ").trimEnd()}${flags(marks, names, c, "  <== ").join("")}`;
}

/** A flagged event in `--findings` mode: what fired, the whole stored (masked) command, and the keys to rotate. */
function eventBlock(e: AgentEvent, marks: Finding[], names: Map<string, string>, c: Colors): string {
  const cols = [term(e.ts.slice(11, 19)), agentOf(e).padEnd(12), term(e.category).padEnd(16), term(e.tool_name ?? "-").padEnd(10), term(e.outcome ?? "")];
  // Fingerprints and pattern names only, as in the scan table's rotate list: never event text.
  const fps = (e.secret_fps ?? []).map((v) => fpKinds(v, e.secret_kinds)).map(([fp, kinds]) => term(`${kinds.join(",") || "secret"} ${fp}`));
  // The label is `rotate:` because the final mask reads `secrets: <kind>` as an assignment and hides the kind.
  return [`  ${cols.join(" ").trimEnd()}  ${flags(marks, names, c, "").join("  ")}`, `      ${detail(e)}`, ...(fps.length ? [`      rotate: ${fps.join(", ")}`] : [])].join("\n");
}

/** `--findings [context]`: undefined when absent, 0 when given bare, else a non-negative integer. */
function contextOf(v: string | boolean | undefined): number | undefined {
  if (v === undefined || v === false) return undefined;
  const n = v === true ? 0 : Number(v);
  if (!Number.isInteger(n) || n < 0) throw new UsageError(`--findings takes a whole number of context lines, not '${term(String(v))}'`);
  return n;
}

function showSession(prefix: string, dbPath: string, rulesDir: string, io: IO, extras: string[] = [], context?: number, level?: Level): number {
  if (!existsSync(dbPath)) throw new UsageError(`no index at ${dbPath}, run \`retrohound scan\` first`);
  const db = openReadOnly(dbPath); // show never writes, so it also reads an evidence copy on read-only media
  try {
    const hits = db.prepare(`${SESSION_SELECT} WHERE substr(s.session_id, 1, length(?)) = ? ORDER BY s.first_ts, s.session_id`)
      .all(prefix, prefix).map(rowToSession);
    if (hits.length === 0) throw new UsageError(`no session starts with '${prefix}'`);
    if (hits.length > 1) {
      io.err(`'${prefix}' is ambiguous, it matches ${hits.length} sessions:\n${hits.map((s) => term(`  ${s.session_id}  ${s.first_ts}  ${s.project_path ?? "-"}`)).join("\n")}\n`);
      return 2;
    }
    const s = hits[0]!;
    const c = pc.createColors(useColor(io));
    const all = db.prepare("SELECT * FROM findings WHERE session_id = ? ORDER BY ts, id").all(s.session_id).map(rowToFinding);
    const findings = level ? all.filter((f) => LEVELS.indexOf(f.level) >= LEVELS.indexOf(level)) : all;
    const events = db.prepare("SELECT * FROM events WHERE session_id = ? ORDER BY ts, seq, id").all(s.session_id).map(rowToEvent);
    const marks = (e: AgentEvent) => findings.filter((f) => f.events[0]?.id === e.id);
    // Findings store the rule id (a uuid); show the name when the rule is still loaded.
    const names = new Map(loadRuleDir(rulesDir, extras).rules.map((r) => [r.id, r.name ?? r.title]));
    const head = `  Session ${term(s.session_id)}${s.archived ? `  [archived: transcript deleted by ${AGENT_NAMES[s.agent] ?? "the agent"}, kept by the index]` : ""}\n  ${term(s.project_path ?? "-")}  ${term(s.first_ts)} .. ${term(s.last_ts)}  ${s.event_count} events, ${findings.length} findings${level ? ` at ${level} or above (${all.length} in all)` : ""}\n`;
    // With --findings a flagged event prints as a block; context lines and the plain timeline keep the one-line form.
    let lines = events.map((e) => (context !== undefined && marks(e).length ? eventBlock : eventLine)(e, marks(e), names, c));
    if (context !== undefined) {
      // Keep each marked line and `context` lines either side; overlapping windows merge, a gap prints one `--`.
      const hit = events.map((e) => marks(e).length > 0);
      const keep = hit.map((_, i) => hit.slice(Math.max(0, i - context), i + context + 1).includes(true));
      const kept: string[] = [];
      lines.forEach((l, i) => {
        if (!keep[i]) return;
        if (kept.length && !keep[i - 1]) kept.push("  --");
        kept.push(l);
      });
      lines = kept.length ? kept : ["  No findings in this session."];
    }
    // Masked line by line: term() leaves no newline inside a value, and a command that ends in `--password` or
    // `TOKEN=` must not take the next line's first word (the `rotate:` label, a timestamp) for its secret.
    io.out((head + lines.join("\n") + "\n").split("\n").map(mask).join("\n"));
    return 0;
  } finally {
    db.close();
  }
}

export const registerShow: Registrar = (program, run, io) => {
  program.command("show <session-id>").description("Timeline of one session with findings highlighted (an unambiguous id prefix works)")
    .option("--db <path>", "index database", defaultDbPath())
    .option("--rules <dir>", "rules directory, for rule names", DEFAULT_RULES_DIR)
    .option("--extra-rules <dir>", EXTRA_HELP, repeat)
    .option("--findings [context]", "print only the lines with a finding, plus [context] lines around each (default 0)")
    .option("--level <level>", `hide findings below this level (${LEVELS.join("|")})`)
    .action((id: string, f: { db: string; rules: string; extraRules?: string[]; findings?: string | boolean; level?: string }) =>
      run(() => showSession(id, f.db, f.rules, io, f.extraRules, contextOf(f.findings), f.level ? oneOf<Level>("level", f.level, LEVELS) : undefined)));
};
