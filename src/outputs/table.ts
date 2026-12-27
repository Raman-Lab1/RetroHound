// Human table for `scan` (ADR 0008). Never prints values: secrets appear only as fingerprints.
import pc from "picocolors";
import { LEVELS, type AgentEvent, type Finding, type Level } from "../normalize/types.ts";
import { fpKinds, mask } from "../normalize/mask.ts";
import { groupFindings, outcomesOf, resultOf, type Result } from "./group.ts";
import type { ScanReport } from "./report.ts";
import { self } from "../version.ts";

type Colors = ReturnType<typeof pc.createColors>;
/** A transcript- or repo-controlled value made safe for a terminal or CI log: C0/C1 controls (ESC, BEL, CR, LF, ...)
 * shown as \\xNN, so no CSI/OSC sequence runs and no `::workflow-command` line starts. Output only: rules see raw values. */
export const term = (s: string) => s.replace(/[\x00-\x1f\x7f-\x9f]/g, (c) => `\\x${c.charCodeAt(0).toString(16).padStart(2, "0")}`);
const short = (id: string) => term(id.slice(0, 8));
const rank = (l: Level) => LEVELS.indexOf(l);
const isSerious = (f: Finding) => rank(f.level) >= rank("high");
const n = (x: number) => x.toLocaleString("en-US");
/** `2 findings`, `1 finding`. */
export const plural = (k: number, word: string) => `${n(k)} ${word}${k === 1 ? "" : "s"}`;
export const LABEL: Record<Level, string> = { informational: "INFO", low: "LOW", medium: "MEDIUM", high: "HIGH", critical: "CRITICAL" };
const paint = (c: Colors, l: Level, s: string) =>
  ({ informational: c.dim, low: c.blue, medium: c.yellow, high: c.red, critical: (x: string) => c.bold(c.red(x)) })[l](s);

/** A result as the scan table and `show` say it: "unknown" also covers a step that was interrupted. */
export const resultWords = (r: Result) => (r === "unknown" ? "interrupted or no recorded result" : r);
const RESULTS: Result[] = ["ran", "partly failed", "partly blocked", "failed", "blocked", "unknown"];
/** What happened to these findings, in plain words: `3 ran, 1 blocked`. */
function whatHappened(fs: Finding[]): string {
  const results = fs.map((f) => resultOf(outcomesOf(f.events)));
  return RESULTS.map((r) => [results.filter((x) => x === r).length, resultWords(r)] as const)
    .filter(([k]) => k).map(([k, word]) => `${n(k)} ${word}`).join(", ");
}

/** Lines the parser skipped this run (unknown line types are reported, not fatal). Silent when none. */
function skippedLines(lines: ScanReport["scan"]["lines"]): string[] {
  const types = Object.entries(lines?.unknown_types ?? {}).sort((a, b) => b[1] - a[1]);
  const unknown = types.reduce((k, [, v]) => k + v, 0);
  if (!lines || (!lines.malformed && !unknown)) return [];
  const top = types.slice(0, 5).map(([t, v]) => `${term(t)} ${v}`).join(", ") + (types.length > 5 ? ", …" : "");
  return [`  skipped lines: ${lines.malformed} malformed · ${unknown} of unknown type${unknown ? ` (${top})` : ""}`];
}

/** What the agent's own guard blocked, under the blocked count. Silent when nothing was blocked. */
function blockedLines(b: ScanReport["scan"]["blocked_breakdown"]): string[] {
  if (!b) return [];
  const top = (m: Record<string, number>) => {
    const all = Object.entries(m);
    return all.slice(0, 5).map(([k, v]) => `${term(k)} ${v}`).join(" · ") + (all.length > 5 ? " · …" : "");
  };
  const kinds = Object.entries(b.kinds).map(([k, { main, sub_agent }]) => `${term(k)} ${main + sub_agent}${sub_agent ? ` (${sub_agent} sub-agent)` : ""}`);
  return [
    `    by kind: ${kinds.join(" · ")}`,
    ...(b.categories ? [`    reason given: ${top(b.categories)}`] : []),
    ...(b.attributions ? [`    while using: ${top(b.attributions)}`] : []),
    `    top projects: ${b.top_projects.slice(0, 3).map((p) => `${term(p.project_path)} ${p.blocked}`).join(" · ")}`,
  ];
}

/** One session: its id, date and project. Several: how many, and the latest one to open first. */
function whereOf(es: Pick<AgentEvent, "session_id" | "ts" | "project_path">[]): string {
  const last = es.reduce((a, b) => (b.ts > a.ts ? b : a));
  const sessions = new Set(es.map((e) => e.session_id)).size;
  const at = `${short(last.session_id)}, ${term(last.ts.slice(0, 10))}, ${term(last.project_path ?? "unknown project")}`;
  return sessions > 1 ? `In ${n(sessions)} sessions, latest ${at}` : `In session ${at}`;
}

/** One block per rule: what it is, what happened, where, and the rule name `rules show` takes. */
function findingLines(report: ScanReport, c: Colors): string[] {
  const rules = new Map(report.rules.map((r) => [r.id, r]));
  const fresh = new Set(report.scan.new?.finding_ids);
  const rows = new Map<string, Finding[]>(); // one level per row, so the rows add up to the footer
  for (const f of report.findings) {
    const key = `${f.level} ${f.rule_id}`;
    rows.get(key)?.push(f) ?? rows.set(key, [f]);
  }
  return [...rows.values()].sort((a, b) => rank(b[0]!.level) - rank(a[0]!.level)).flatMap((fs) => {
    const { level, rule_id } = fs[0]!;
    const rule = rules.get(rule_id);
    const isNew = fs.filter((f) => fresh.has(f.id)).length;
    const subs = fs.filter((f) => f.events[0]?.agent_id).length;
    return [
      `  ${paint(c, level, LABEL[level].padEnd(8))} ${`${fs.length}x`.padStart(5)}  ${term((rule?.title ?? rule_id).replace(/\s+/g, " ").trim())}${isNew ? c.bold(`  [${n(isNew)} NEW]`) : ""}`,
      `                  What happened: ${whatHappened(fs)}${subs ? ` (${n(subs)} of ${n(fs.length)} by sub-agents)` : ""}`,
      `                  ${whereOf(fs.map((f) => ({ ...f.events[0], session_id: f.session_id, ts: f.ts })))}`,
      `                  Rule: ${term(rule?.name ?? rule_id)}`,
    ];
  });
}

/** Secrets worth rotating, one line per fingerprint. One that was only in a step's output has none (0007): counted. */
function rotateLines(report: ScanReport): string[] {
  const seen = new Map<string, { kinds: Set<string>; events: AgentEvent[] }>();
  for (const f of report.findings) for (const e of f.events) for (const [fp, kinds] of (e.secret_fps ?? []).map((v) => fpKinds(v, e.secret_kinds))) {
    const s = seen.get(fp) ?? { kinds: new Set(), events: [] };
    kinds.forEach((k) => s.kinds.add(k));
    s.events.push(e);
    seen.set(fp, s);
  }
  const read = new Map(report.findings.flatMap((f) => f.events).filter((e) => e.result_secret_kinds?.length).map((e) => [e.id, e.result_secret_kinds!]));
  const shown = !read.size ? [] : ["", `  ${plural(read.size, "flagged step")} showed a secret in the output (${[...new Set([...read.values()].flat())].join(", ")}): replace it${seen.size ? " too" : ""}. There is no fingerprint to list.`];
  if (!seen.size) return shown;
  const rows = [...seen].map(([fp, s]) => `    ${fp}  ${[...s.kinds].join(",") || "secret"}  ${whereOf(s.events)}`);
  return ["", "  Rotate these secrets (create new ones, revoke the old). Listed by fingerprint, never by value:", ...rows, ...shown];
}

export const AGENT_LABEL: Record<string, string> = { claude_code: "Claude Code", codex: "Codex CLI", antigravity: "Antigravity CLI" };
/** One word of a copyable hint. Double quotes where they are enough: cmd.exe does not know single ones. */
export const arg = (p: string) =>
  /^[\w./~:-]+$/.test(p) ? p : /^(?!.*\\$)[\p{L}\p{N}_./~:\\ ()&,@+=#-]+$/u.test(p) ? `"${p}"` : `'${p.replace(/'/g, `'\\''`)}'`;

/** Counts by level, what happened to the serious ones, and what is new. Says so when an option left
 * findings out, so an empty result does not read as clean. */
function verdictLines({ scan, findings }: ScanReport, c: Colors, { level, onlyNew, filter }: TableOptions): string[] {
  const counts = LEVELS.slice().reverse()
    .map((l) => [l, findings.filter((f) => f.level === l).length] as const).filter(([, k]) => k)
    .map(([l, k]) => paint(c, l, `${n(k)} ${l}`));
  const serious = findings.filter(isSerious);
  const fresh = findings.filter((f) => scan.new?.finding_ids.includes(f.id));
  const freshSerious = fresh.filter(isSerious).length;
  const since = scan.new && `since the last scan (${term(scan.new.since.slice(0, 16).replace("T", " "))} UTC)`;
  const actions = groupFindings(findings).length;
  const at = level && level !== "informational" ? ` at ${level} or above` : "";
  const chosen = filter ? ` in the sessions that match ${term(filter)}` : "";
  const newOnly = onlyNew && scan.new; // the first scan reports everything
  return [
    `  Found: ${counts.join(", ") || (newOnly ? "no new findings" : "no findings")}${at && `${at} (--level hides the rest)`}${chosen}`,
    ...(findings.length ? [`  ${serious.length ? `High or critical: ${whatHappened(serious)}` : newOnly ? "No new high or critical" : "Nothing high or critical"}`] : []),
    ...(since ? [fresh.length ? c.bold(`  New ${since}: ${n(fresh.length)}${freshSerious ? `, ${n(freshSerious)} of them high or critical` : ""}`) : `  Nothing new${at}${chosen} ${since}`] : []),
    ...(actions < findings.length ? [`  ${n(findings.length)} findings on ${plural(actions, "action")}: one action can match several rules`] : []),
  ];
}

/** The finding to open first (highest level, then new ones) as commands to copy, and the report page. */
function nextLines(report: ScanReport, opts: TableOptions): string[] {
  const fresh = new Set(report.scan.new?.finding_ids);
  const top = report.findings.slice().sort((a, b) => rank(b.level) - rank(a.level) || Number(fresh.has(b.id)) - Number(fresh.has(a.id)))[0];
  const db = opts.db ? ` --db ${arg(term(opts.db))}` : "";
  const level = !top || rank(top.level) < rank("medium") ? "" : ` --level ${isSerious(top) ? "high" : "medium"}`;
  const steps = [
    ...(top ? [
      opts.noIndex ? `    See what the agent did:     scan without --no-index, then ${self()} show ${short(top.session_id)} --findings${level}`
        : `    See what the agent did:     ${self()} show ${short(top.session_id)}${db} --findings${level}`,
      `    What the finding means:     ${self()} rules show ${arg(term(report.rules.find((r) => r.id === top.rule_id)?.name ?? top.rule_id))}`,
    ] : []),
    ...(opts.reportUrl ? [`    Full report, ${opts.filter ? "all sessions" : "in a browser"}:  ${opts.reportUrl}`] : []),
  ];
  return steps.length ? ["", "  Next:", ...steps] : [];
}

/** `agent`: the --agent value; `db`: the --db path when it is not the default, so the hint's command finds the same index;
 * `level`: the --level value; `onlyNew`: --new was given; `filter`: the options that chose sessions; `notes`: lines printed above the result;
 * `noIndex`: nothing was stored, so `show` has nothing to read. */
type TableOptions = { color: boolean; agent?: string; db?: string; level?: Level; onlyNew?: boolean; filter?: string; notes?: string[]; reportUrl?: string; noIndex?: boolean };

/** A scan that could not read some files must not look clean. Undefined when all were read. */
export function unreadWarning(scan: ScanReport["scan"]): string | undefined {
  const { indexed, skipped, failed, first_error } = scan.files as ScanReport["scan"]["files"] & { first_error?: string };
  if (!failed) return undefined;
  return mask(`Warning: ${n(failed)} of ${plural(indexed + skipped + failed, "transcript")} could not be read, so findings may be missing.${first_error ? ` First reason: ${term(first_error)}` : ""}`);
}

function emptyState({ scan }: ScanReport, opts: TableOptions): string {
  const warning = unreadWarning(scan);
  const head = warning ? `${warning}\n` : "";
  if (opts.filter) return head + mask(`No sessions match ${term(opts.filter)} (looked in ${term(scan.root)})\n`);
  const agent = opts.agent ?? "claude_code";
  const found = scan.files.indexed + scan.files.skipped;
  if (found) return head + mask([`Found ${plural(found, "transcript file")} at ${term(scan.root)}, but no session in them that RetroHound understands.`,
    ...skippedLines(scan.lines), "A newer version may read them: npm install -g retrohound@latest", ""].join("\n"));
  if (warning) return head + mask([...skippedLines(scan.lines), ""].join("\n")); // transcripts are there, none could be read
  const names = scan.agents ? Object.keys(scan.agents) : [agent];
  const elsewhere = names.includes("claude_code") ? `If Claude Code keeps them in another folder: ${self()} scan --root <the .claude folder>\n` : "";
  const all = scan.agents ? "" : `All agents, in their usual folders: ${self()} scan\n`;
  return head + mask(`No ${names.map((a) => AGENT_LABEL[a] ?? a).join(", ")} sessions found at ${term(scan.root)}\n${elsewhere}${all}`);
}

export function toTable(report: ScanReport, opts: TableOptions): string {
  const { scan } = report;
  if (scan.sessions === 0) return emptyState(report, opts);
  const c = pc.createColors(opts.color);
  const secs = ((Date.parse(scan.finished_at) - Date.parse(scan.started_at)) / 1000).toFixed(1);
  const pct = scan.events ? Math.round((scan.subagent_events / scan.events) * 100) : 0;
  const archived = scan.archived_sessions.length;
  const read = scan.files.indexed + scan.files.skipped + scan.files.failed;
  const warning = unreadWarning(scan);
  const lines = [
    `  Checked ${plural(scan.sessions, "session")}${scan.new ? " (earlier scans included)" : ""}, ${plural(scan.events, "event")} in ${secs}s (${pct}% of events from sub-agents)`,
    ...(warning ? [`  ${c.bold(c.yellow(warning))}`] : []),
    ...(read ? [] : [`  No transcripts at ${term(scan.root)}: these results come from earlier scans, kept in the index`]),
    ...Object.entries(scan.agents ?? {}).filter(([, k]) => k.sessions).map(([a, k]) => `    ${a.padEnd(12)} ${plural(k.sessions, "session")} · ${plural(k.events, "event")} · ${plural(k.findings, "finding")}`),
    ...(archived ? [`  ${plural(archived, "session")} kept by RetroHound after the agent deleted the transcript`] : []),
    ...skippedLines(scan.lines),
    ...(scan.suppressed ? [`  ${plural(scan.suppressed, "finding")} suppressed by your ignore file`] : []),
    ...(report.findings.length ? ["", ...findingLines(report, c)] : []),
    ...rotateLines(report),
    "",
    ...(scan.blocked ? [`  ${plural(scan.blocked, "step")} blocked or interrupted`] : []),
    ...blockedLines(scan.blocked_breakdown),
    ...(opts.notes ?? []),
    "  " + "-".repeat(45),
    ...verdictLines(report, c, opts),
    ...nextLines(report, opts),
  ];
  // Masked line by line, as in show.ts: a value that ends in `--password` or `TOKEN=` must not take the next line's first word for its secret.
  return lines.map(mask).join("\n") + "\n";
}
