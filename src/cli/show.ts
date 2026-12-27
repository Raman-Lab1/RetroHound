// `retrohound show <session-id>`: the masked timeline of one session, findings marked at their primary event.
// Works on archived sessions identically: it reads only the index (ADR 0008).
import pc from "picocolors";
import { fpKinds, mask } from "../normalize/mask.ts";
import { command, cut, LABEL, paint, plural, resultWords, ruleFlags, term } from "../outputs/table.ts";
import { outcomesOf, resultOf, stepIds } from "../outputs/group.ts";
import { LEVELS, type AgentEvent, type Finding, type Level } from "../normalize/types.ts";
import { DEFAULT_RULES_DIR } from "../scan.ts";
import { self } from "../version.ts";
import { defaultDbPath, openReadOnly, rowToEvent, rowToFinding, rowToSession, SESSION_SELECT, type SessionRow } from "../store/index.ts";
import { dbFlag, requireIndex } from "./db.ts";
import { oneOf, UsageError, useColor, type IO, type Registrar } from "./io.ts";
import { EXTRA_HELP, loadRuleDir, repeat } from "./rules.ts";

const detail = (e: AgentEvent, max = Infinity) => {
  const s = (e.command_line ?? e.url ?? e.target_path ?? e.text_excerpt ?? "").replace(/\s+/g, " ");
  return term(s.length > max ? `${s.slice(0, max)}...` : s);
};
const when = (ts: string) => term(ts.slice(0, 16).replace("T", " "));
const AGENT_NAMES: Record<string, string> = { claude_code: "Claude Code", codex: "Codex", antigravity: "Antigravity" };
type Colors = ReturnType<typeof pc.createColors>;
type Names = Map<string, { name: string; title: string }>;

/** What happened, in the words of the scan table. */
const words = (es: AgentEvent[]) => resultWords(resultOf(outcomesOf(es)));
/** The tool, or the kind of event when no tool ran (a prompt, a settings change). */
const toolOf = (e: AgentEvent) => cut(term(e.tool_name ?? `(${e.category.replaceAll("_", " ")})`), 60);
const placeOf = (s: SessionRow) => cut(term(s.project_path ?? "-"), 60, true);
const whoOf = (e: AgentEvent) => (e.agent_id ? ` [sub-agent ${term(e.agent_id.slice(0, 8))}]` : "");

/** `HIGH  title (rule)`; a finding over several steps also says which one this is and what happened to all of them. */
const flags = (e: AgentEvent, marks: Finding[], names: Names, c: Colors) => marks.map((f) => {
  const { name, title } = names.get(f.rule_id) ?? { name: f.rule_id, title: f.message };
  const ids = stepIds(f.events);
  const steps = ids.length > 1 ? `, step ${ids.indexOf(e.id) + 1} of ${ids.length}, all steps: ${words(f.events)}` : "";
  return `      ${paint(c, f.level, LABEL[f.level])}  ${term(title.replace(/\s+/g, " ").trim())} (${term(name)})${steps}`;
});

function eventLine(e: AgentEvent, marks: Finding[], names: Names, c: Colors, time: string): string {
  // Transcript text is shown with control characters as \xNN, so it cannot drive the terminal.
  const result = e.outcome || marks.length ? `  [${words([e])}]` : "";
  return [`${marks.length ? "> " : "  "}${time}  ${toolOf(e)}${whoOf(e)}  ${detail(e, 60)}`.trimEnd() + result, ...flags(e, marks, names, c)].join("\n");
}

/** A flagged event in `--findings` mode: what happened, what fired, the whole stored (masked) command, and the keys to rotate. */
function eventBlock(e: AgentEvent, marks: Finding[], names: Names, c: Colors, time: string): string {
  // Fingerprints and pattern names only, as in the scan table's rotate list: never event text.
  const fps = (e.secret_fps ?? []).map((v) => fpKinds(v, e.secret_kinds)).map(([fp, kinds]) => term(`${kinds.join(",") || "secret"} ${fp}`));
  // The label is `rotate:` because the final mask reads `secrets: <kind>` as an assignment and hides the kind.
  return [`> ${time}  ${toolOf(e)}${whoOf(e)}  [${words([e])}]`, ...flags(e, marks, names, c), ...(detail(e) ? [`      ${detail(e)}`] : []),
    ...(fps.length ? [`      rotate: ${fps.join(", ")}`] : [])].join("\n");
}

/** Under the timeline: the next command to copy. `top`: the rule of the highest finding shown. */
function hint(id: string, db: string, rules: string, top: string | undefined, onlyFindings: boolean): string[] {
  if (!top) return [];
  return ["", onlyFindings
    ? `  What a finding means, and harmless causes: ${self()} ${command("rules show", top, rules)}`
    : `  Only the flagged steps, in full: ${self()} ${command("show", id.slice(0, 8), `${dbFlag(db)}${rules} --findings`)}`];
}

/** `--findings [context]`: undefined when absent, 0 when given bare, else a non-negative integer. */
function contextOf(v: string | boolean | undefined): number | undefined {
  if (v === undefined || v === false) return undefined;
  const n = v === true ? 0 : Number(v);
  if (!Number.isInteger(n) || n < 0) throw new UsageError(`--findings takes a whole number of context lines, not '${term(String(v))}'`);
  return n;
}

function showSession(prefix: string, dbPath: string, rulesDir: string, io: IO, extras: string[] = [], context?: number, level?: Level): number {
  requireIndex(dbPath);
  const db = openReadOnly(dbPath); // show never writes, so it also reads an evidence copy on read-only media
  try {
    const list = (ss: SessionRow[]) => ss.map((s) => mask(`  ${cut(term(s.session_id), 60)}  ${term(s.first_ts.slice(0, 10))}  ${placeOf(s)}`)).join("\n");
    const hits = db.prepare(`${SESSION_SELECT} WHERE substr(s.session_id, 1, length(?)) = ? ORDER BY s.first_ts, s.session_id`)
      .all(prefix, prefix).map(rowToSession);
    if (hits.length === 0) {
      const recent = db.prepare(`${SESSION_SELECT} WHERE s.session_id IN (SELECT session_id FROM findings) ORDER BY s.last_ts DESC LIMIT 5`).all().map(rowToSession);
      throw new UsageError(`no session starts with '${term(prefix)}'. ${recent.length ? `Latest sessions with findings:\n${list(recent)}` : "No session in this index has findings."}`);
    }
    if (hits.length > 1) {
      io.err(`'${prefix}' is ambiguous, it matches ${hits.length} sessions. Type more of the id:\n${list(hits)}\n`);
      return 2;
    }
    const s = hits[0]!;
    const c = pc.createColors(useColor(io));
    // a finding can span sessions of one project: also those stored under another session with a step in this one
    const all = db.prepare("SELECT * FROM findings WHERE session_id = ? OR instr(events, ?) ORDER BY ts, id")
      .all(s.session_id, `"session_id":${JSON.stringify(s.session_id)}`).map(rowToFinding);
    const findings = level ? all.filter((f) => LEVELS.indexOf(f.level) >= LEVELS.indexOf(level)) : all;
    const events = db.prepare("SELECT * FROM events WHERE session_id = ? ORDER BY ts, seq, id").all(s.session_id).map(rowToEvent);
    // every step of a finding is marked: the send that follows a secret read matters as much as the read
    const byEvent = new Map<string, Finding[]>();
    for (const f of findings) for (const id of stepIds(f.events)) byEvent.set(id, [...(byEvent.get(id) ?? []), f]);
    const marks = (e: AgentEvent) => byEvent.get(e.id) ?? [];
    const days = s.first_ts.slice(0, 10) !== s.last_ts.slice(0, 10); // over midnight: the time alone is ambiguous
    const time = (e: AgentEvent) => term(e.ts.slice(days ? 5 : 11, 19).replace("T", " "));
    // Findings store the rule id (a uuid); show the name when the rule is still loaded.
    const names = new Map(loadRuleDir(rulesDir, extras).rules.map((r) => [r.id, { name: r.name ?? r.id, title: r.title }]));
    const head = `  Session ${cut(term(s.session_id), 60)}${s.archived ? `  [archived: transcript deleted by ${AGENT_NAMES[s.agent] ?? "the agent"}, kept by the index]` : ""}\n  ${placeOf(s)}  ${when(s.first_ts)} to ${when(s.last_ts)} UTC  ${plural(s.event_count, "event")}, ${plural(findings.length, "finding")}${level ? ` at ${level} or above (${all.length} in all)` : ""}\n`;
    // With --findings a flagged event prints as a block; context lines and the plain timeline keep the one-line form.
    let lines = events.map((e) => (context !== undefined && marks(e).length ? eventBlock : eventLine)(e, marks(e), names, c, time(e)));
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
      lines = kept.length ? kept : [all.length && level ? `  No findings at ${level} or above. ${plural(all.length, "finding")} below that: leave --level out to see them.` : "  No findings in this session."];
    }
    const top = findings.reduce<Finding | undefined>((a, f) => (a && LEVELS.indexOf(a.level) >= LEVELS.indexOf(f.level) ? a : f), undefined);
    lines.push(...hint(s.session_id, dbPath, ruleFlags(rulesDir, extras), top && (names.get(top.rule_id)?.name ?? top.rule_id), context !== undefined));
    // Masked line by line: term() leaves no newline inside a value, and a command that ends in `--password` or
    // `TOKEN=` must not take the next line's first word (the `rotate:` label, a timestamp) for its secret.
    io.out((head + lines.join("\n") + "\n").split("\n").map(mask).join("\n"));
    return 0;
  } finally {
    db.close();
  }
}

export const registerShow: Registrar = (program, run, io) => {
  program.command("show <session-id>").description("Show what the agent did in one session, with findings marked. The scan prints the ids; the first characters are enough")
    .option("--db <path>", "index database", defaultDbPath())
    .option("--rules <dir>", "rules directory, for rule names", DEFAULT_RULES_DIR)
    .option("--extra-rules <dir>", EXTRA_HELP, repeat)
    .option("--findings [context]", "only the flagged steps, in full, with [context] steps around each (default 0)")
    .option("--level <level>", `hide findings below this level (${LEVELS.join("|")})`)
    .action((id: string, f: { db: string; rules: string; extraRules?: string[]; findings?: string | boolean; level?: string }) =>
      run(() => showSession(id, f.db, f.rules, io, f.extraRules, contextOf(f.findings), f.level ? oneOf<Level>("level", f.level, LEVELS) : undefined)));
};
