// Human table for `scan` (ADR 0008). Never prints values: secrets appear only as fingerprints.
import pc from "picocolors";
import { LEVELS, type AgentEvent, type Finding, type Level } from "../normalize/types.ts";
import { fpKinds, mask } from "../normalize/mask.ts";
import { ACTION_READ, actionOf, groupFindings, outcomesOf, resultOf, stepIds, type Result } from "./group.ts";
import type { ScanReport } from "./report.ts";
import { DEFAULT_RULES_DIR, self } from "../version.ts";

type Colors = ReturnType<typeof pc.createColors>;
const spell = (c: string) => {
  const hex = c.codePointAt(0)!.toString(16);
  return hex.length > 4 ? `\\u{${hex}}` : hex.length > 2 ? `\\u${hex.padStart(4, "0")}` : `\\x${hex.padStart(2, "0")}`;
};
/** Bidirectional controls, line separators and every invisible character, which can make a command read as another or carry
 * hidden text, shown as \\uNNNN, for a page or a terminal. The joiners U+200C and U+200D spell words in Persian and Indic scripts
 * and build emoji, and U+FE0F colours an emoji: they stay after a visible non-ASCII character (a joiner also needs one behind it)
 * and in a keycap; next to ASCII they only hide. Output only: rules see raw values. */
export const visible = (s: string) => s.replace(HIDDEN, spell);
/** A transcript- or repo-controlled value made safe for a terminal or CI log: also C0/C1 controls (ESC, BEL, CR, LF, ...), as
 * \\xNN, so no CSI/OSC sequence runs and no `::workflow-command` line starts. */
export const term = (s: string) => visible(s).replace(/[\x00-\x1f\x7f-\x9f]/g, spell);
const SEEN = String.raw`[^\x00-\x9f\p{Cf}\p{DI}]`;
const HIDDEN = new RegExp(String.raw`[\u2028\u2029\ufff9-\ufffb]|(?![\u200c\u200d\ufe0f])\p{DI}`
  + String.raw`|(?<!${SEEN}\ufe0f?)[\u200c\u200d]|[\u200c\u200d](?!${SEEN})|(?<!${SEEN})\ufe0f(?!(?<=[0-9#*]\ufe0f)\u20e3)`, "gu");
const short = (id: string) => term(id.slice(0, 8));
const rank = (l: Level) => LEVELS.indexOf(l);
const isSerious = (f: Finding) => rank(f.level) >= rank("high");
const n = (x: number) => x.toLocaleString("en-US");
/** `2 findings`, `1 finding`. */
export const plural = (k: number, word: string) => `${n(k)} ${word}${k === 1 ? "" : "s"}`;
export const LABEL: Record<Level, string> = { informational: "INFO", low: "LOW", medium: "MEDIUM", high: "HIGH", critical: "CRITICAL" };
export const paint = (c: Colors, l: Level, s: string) =>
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
function skippedLines(lines: ScanReport["scan"]["lines"], width = 100): string[] {
  const types = Object.entries(lines?.unknown_types ?? {}).sort((a, b) => b[1] - a[1]);
  const unknown = types.reduce((k, [, v]) => k + v, 0);
  if (!lines || (!lines.malformed && !unknown)) return [];
  const top = types.slice(0, 5).map(([t, v]) => `${term(t)} ${v}`).join(", ") + (types.length > 5 ? ", …" : "");
  return ["  " + cut(`skipped lines: ${lines.malformed} malformed · ${unknown} of unknown type${unknown ? ` (${top})` : ""}`, width - 2)];
}

/** What the agent's own guard blocked, under the blocked count. Silent when nothing was blocked. */
function blockedLines(b: ScanReport["scan"]["blocked_breakdown"], width: number): string[] {
  if (!b) return [];
  const top = (m: Record<string, number>) => {
    const all = Object.entries(m);
    return all.slice(0, 5).map(([k, v]) => `${term(k)} ${v}`).join(" · ") + (all.length > 5 ? " · …" : "");
  };
  const kinds = Object.entries(b.kinds).map(([k, { main, sub_agent }]) => `${term(k)} ${main + sub_agent}${sub_agent ? ` (${sub_agent} sub-agent)` : ""}`);
  return [
    `by kind: ${kinds.join(" · ")}`,
    ...(b.categories ? [`reason given: ${top(b.categories)}`] : []),
    ...(b.attributions ? [`while using: ${top(b.attributions)}`] : []),
    `top projects: ${b.top_projects.slice(0, 3).map((p) => `${cut(term(p.project_path), 40, true)} ${p.blocked}`).join(" · ")}`,
  ].map((l) => "    " + cut(l, width - 4));
}

const newest = <T extends { ts: string }>(xs: T[]) => xs.reduce((a, b) => (b.ts > a.ts ? b : a));
/** One session: its id, date and project. Several: how many, and the latest one to open first. */
function whereOf(es: Pick<AgentEvent, "session_id" | "ts" | "project_path">[], room: number, last = newest(es)): string {
  const sessions = new Set(es.map((e) => e.session_id)).size;
  const head = `${sessions > 1 ? `In ${n(sessions)} sessions, latest ${es.some((e) => e.ts > last.ts) ? "new " : ""}` : "In session "}${short(last.session_id)}, ${term(last.ts.slice(0, 10))}, `;
  return head + cut(term(last.project_path ?? "unknown project"), Math.max(10, room - head.length), true);
}

/** One entry per rule and level, highest first, then those with new findings. `top`: the finding the entry names, its newest
 * new one if any. `Next:` opens the first entry's. */
function entriesOf(report: ScanReport): { fs: Finding[]; isNew: number; top: Finding }[] {
  const fresh = new Set(report.scan.new?.finding_ids);
  const rows = new Map<string, Finding[]>(); // one level per row, so the rows add up to the footer
  for (const f of report.findings) {
    const key = `${f.level} ${f.rule_id}`;
    rows.get(key)?.push(f) ?? rows.set(key, [f]);
  }
  return [...rows.values()].map((fs) => {
    const added = fs.filter((f) => fresh.has(f.id));
    return { fs, isNew: added.length, top: newest(added.length ? added : fs) };
  }).sort((a, b) => rank(b.top.level) - rank(a.top.level) || Number(b.isNew > 0) - Number(a.isNew > 0));
}

const INDENT = " ".repeat(18);
/** Columns `s` takes, or a little more: a wide character counts double (one above U+FFFF already has length 2). */
const columns = (s: string) => s.length + (s.match(/[\u1100-\u115f\u2e80-\ua4cf\ua960-\ua97f\uac00-\ud7a3\uf900-\ufaff\ufe30-\ufe6f\uff00-\uff60\uffe0-\uffe6]|\p{Emoji_Presentation}/gu)?.length ?? 0);
/** `s` cut to `max` columns, spaces collapsed, so that padding cannot wrap it into a row of its own. `end`: keep the end, which
 * names the project in a path. */
export function cut(s: string, max: number, end = false): string {
  const flat = end ? mask(s.replace(/\s+/g, " ")) : "";
  let out = s;
  for (let k = max - 3; columns(mask(out)) > max && k > 0; k--) // half a `[masked]` grows back in the last mask
    out = end ? `...${flat.slice(-k).replace(/^[\udc00-\udfff]/, "")}` : actionOf({ command_line: s }, k) ?? ""; // only blanks
  return out;
}

/** The steps behind a finding on one line, masked, with control characters as \\xNN: the first and the last, which completed
 * it. Both stay visible: a long first step cannot push the last one off the line. */
function actionLine(f: Finding, of: number, width: number): string[] {
  const steps = stepIds(f.events).map((id) => f.events.find((e) => e.id === id)!)
    .map((e) => term(actionOf(e, ACTION_READ) ?? e.tool_name ?? e.category.replaceAll("_", " ")));
  if (!steps.length) return [];
  const label = `${INDENT}Action${of > 1 ? ` (1 of ${n(of)})` : ""}: `;
  const arrow = steps.length > 2 ? " -> ... -> " : " -> ";
  const room = Math.max(20, width - label.length);
  if (steps.length === 1) return [label + cut(steps[0]!, room)];
  const both = room - arrow.length;
  const last = cut(steps.at(-1)!, Math.max(Math.floor(both / 2), both - columns(steps[0]!)));
  return [label + cut(steps[0]!, both - columns(last)) + arrow + last];
}

/** The first harmless cause of a serious rule, without its asides, as an example only: it may not fit this action. */
function harmlessLine(cause: string | undefined, width: number): string[] {
  const s = term((cause ?? "").replace(/\s*\([^)]*\)/g, "").split(/[;.] /)[0]!.replace(/\s+/g, " ").trim().replace(/\.$/, ""));
  const label = `${INDENT}Can be harmless, e.g.: `;
  return s ? [label + cut(s, Math.max(20, width - label.length))] : [];
}

/** One block per rule: what it is, what happened, the action, where, and the rule name `rules show` takes. */
function findingLines(report: ScanReport, c: Colors, width: number): string[] {
  const rules = new Map(report.rules.map((r) => [r.id, r]));
  const at = (f: Finding) => ({ ...f.events[0], session_id: f.session_id, ts: f.ts });
  return entriesOf(report).flatMap(({ fs, isNew, top }) => {
    const { level, rule_id } = top;
    const rule = rules.get(rule_id);
    const subs = fs.filter((f) => f.events[0]?.agent_id).length;
    return [
      `  ${paint(c, level, LABEL[level].padEnd(8))} ${`${fs.length}x`.padStart(5)}  ${term((rule?.title ?? rule_id).replace(/\s+/g, " ").trim())}${isNew ? c.bold(`  [${n(isNew)} NEW]`) : ""}`,
      `${INDENT}What happened: ${whatHappened(fs)}${subs ? ` (${n(subs)} of ${n(fs.length)} by sub-agents)` : ""}`,
      ...actionLine(top, fs.length, width),
      `${INDENT}${whereOf(fs.map(at), width - INDENT.length, at(top))}`,
      ...(isSerious(top) ? harmlessLine(rule?.falsepositives?.[0], width) : []),
      `${INDENT}Rule: ${term(rule?.name ?? rule_id)}`,
    ];
  });
}

/** Secrets worth rotating, one line per fingerprint. One that was only in a step's output has none (0007): counted. */
function rotateLines(report: ScanReport, width: number): string[] {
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
  const rows = [...seen].map(([fp, s]) => {
    const head = `    ${fp}  ${[...s.kinds].join(",") || "secret"}  `;
    return head + whereOf(s.events, width - head.length);
  });
  return ["", "  Rotate these secrets (create new ones, revoke the old). Listed by fingerprint, never by value:", ...rows, ...shown];
}

export const AGENT_LABEL: Record<string, string> = { claude_code: "Claude Code", codex: "Codex CLI", antigravity: "Antigravity CLI" };
/** One word of a copyable hint. Double quotes where they are enough: cmd.exe does not know single ones. On Windows the rest loses
 * what cmd.exe or PowerShell could still act on (PowerShell also ends a string at a curly quote): safe to paste, though it may name nothing. */
export const arg = (p: string, windows = process.platform === "win32") =>
  /^[\w./~:-]+$/.test(p) ? p : /^(?!.*\\$)[\p{L}\p{N}_./~:\\ ()&,@+=#;|<>'^*?[\]{}-]+$/u.test(p) ? `"${p}"`
    : windows ? `'${p.replace(/[&|<>^%'"\u2018-\u201f]/g, "_")}'` : `'${p.replace(/'/g, `'\\''`)}'`;
/** `verb value flags` to paste, the value safe whatever a transcript put in it: one that starts with `-` goes last, after `--`. */
export const command = (verb: string, value: string, flags = "") =>
  (value.startsWith("-") ? `${verb}${flags} -- ${arg(term(value))}` : `${verb} ${arg(term(value))}${flags}`);

const flag = (name: string, path?: string) => (path ? ` --${name} ${arg(term(path))}` : "");
/** The rule folders a command was given, for a hint to pass on: without them the next command does not know the same rules. */
export const ruleFlags = (rules?: string, extras: string[] = []) =>
  flag("rules", rules === DEFAULT_RULES_DIR ? undefined : rules) + extras.map((d) => flag("extra-rules", d)).join("");

/** Counts by level, what happened to the serious ones, and what is new. Says so when an option left
 * findings out, so an empty result does not read as clean. */
function verdictLines({ scan, findings }: ScanReport, c: Colors, { level, onlyNew, filter, rulesChecked }: TableOptions): string[] {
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
    ...(rulesChecked && !findings.length && !at && !newOnly && !scan.suppressed
      ? [`  ${plural(rulesChecked, "rule")} checked over ${plural(scan.sessions, "session")}. None matched, which is not proof that all is well`] : []),
    ...(since ? [fresh.length ? c.bold(`  New ${since}: ${n(fresh.length)}${freshSerious ? `, ${n(freshSerious)} of them high or critical` : ""}`) : `  Nothing new${at}${chosen} ${since}`] : []),
    ...(actions < findings.length ? [`  ${n(findings.length)} findings on ${plural(actions, "action")}: one action can match several rules`] : []),
  ];
}

/** The finding to open first (highest level, then new ones) as commands to copy, and the report page. */
function nextLines(report: ScanReport, opts: TableOptions): string[] {
  const top = entriesOf(report)[0]?.top;
  const id = top?.session_id.slice(0, 8) ?? "";
  const db = flag("db", opts.db);
  const rules = ruleFlags(opts.rules, opts.extraRules);
  const ignore = flag("ignore", opts.ignore);
  // the hook command is for Claude Code: no use to someone who has no sessions of it
  const claude = report.scan.agents ? report.scan.agents.claude_code?.sessions : (opts.agent ?? "claude_code") === "claude_code";
  const level = !top || rank(top.level) < rank("medium") ? "" : ` --level ${isSerious(top) ? "high" : "medium"}`;
  const steps = [
    ...(top ? [
      opts.noIndex ? `    See what the agent did:     scan without --no-index, then ${self()} ${command("show", id, `${rules} --findings${level}`)}`
        : `    See what the agent did:     ${self()} ${command("show", id, `${db}${rules} --findings${level}`)}`,
      `    What the finding means:     ${self()} ${command("rules show", report.rules.find((r) => r.id === top.rule_id)?.name ?? top.rule_id, rules)}`,
    ] : []),
    ...(opts.reportUrl ? [`    Full report, ${opts.filter ? "all sessions" : "in a browser"}:  ${opts.reportUrl}`] : []),
    ...(!top ? [`    Check a repo you cloned:    ${self()} preflight <folder>${rules}${ignore}`]
      : opts.noIndex ? [] : [`    A summary card to share:    ${self()} wrapped${db}${rules}${ignore}`]),
    ...(claude ? [`    Preview the ask-first hook: ${self()} hook install --mode confirm --dry-run${ruleFlags(undefined, opts.extraRules)}`] : []),
  ];
  return ["", "  Next:", ...steps];
}

/** `agent`: the --agent value; `db`: the --db path when it is not the default, so the hint's command finds the same index;
 * `rules`, `extraRules`, `ignore`: as given to the scan, for the hints;
 * `level`: the --level value; `onlyNew`: --new was given; `filter`: the options that chose sessions; `notes`: lines printed above the result;
 * `noIndex`: nothing was stored, so `show` has nothing to read; `width`: the terminal's; `rulesChecked`: how many rules can report. */
type TableOptions = { color: boolean; agent?: string; db?: string; rules?: string; extraRules?: string[]; ignore?: string; level?: Level; onlyNew?: boolean; filter?: string; notes?: string[]; reportUrl?: string; noIndex?: boolean; width?: number; rulesChecked?: number };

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
  const width = opts.width || 100;
  const lines = [
    `  Checked ${plural(scan.sessions, "session")}${scan.new ? " (earlier scans included)" : ""}, ${plural(scan.events, "event")} in ${secs}s (${pct}% of events from sub-agents)`,
    ...(warning ? [`  ${c.bold(c.yellow(warning))}`] : []),
    ...(read ? [] : [`  No transcripts at ${term(scan.root)}: these results come from earlier scans, kept in the index`]),
    ...Object.entries(scan.agents ?? {}).filter(([, k]) => k.sessions).map(([a, k]) => `    ${a.padEnd(12)} ${plural(k.sessions, "session")} · ${plural(k.events, "event")} · ${plural(k.findings, "finding")}`),
    ...(archived ? [`  ${plural(archived, "session")} kept by RetroHound after the agent deleted the transcript`] : []),
    ...skippedLines(scan.lines, width),
    ...(scan.suppressed ? [`  ${plural(scan.suppressed, "finding")} suppressed by your ignore file`] : []),
    ...(report.findings.length ? ["", ...findingLines(report, c, width)] : []),
    ...rotateLines(report, width),
    "",
    ...(scan.blocked ? [`  ${plural(scan.blocked, "step")} blocked or interrupted`] : []),
    ...blockedLines(scan.blocked_breakdown, width),
    ...(opts.notes ?? []),
    "  " + "-".repeat(45),
    ...verdictLines(report, c, opts),
    ...nextLines(report, opts),
  ];
  // Masked line by line, as in show.ts: a value that ends in `--password` or `TOKEN=` must not take the next line's first word for its secret.
  return lines.map(mask).join("\n") + "\n";
}
