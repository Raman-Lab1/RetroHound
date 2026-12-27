// `retrohound preflight`: a cloned repo's agent surface through the existing rules, in memory (no index, no network).
import { collectRepo, SESSION_ID, type Skipped } from "./collectors/repo/collect.ts";
import { PLAIN_KINDS } from "./collectors/repo/saved-secrets.ts";
import { evaluate, type Match } from "./engine/evaluate.ts";
import { loadRuleDir, requireRules } from "./cli/rules.ts";
import type { Rejection } from "./engine/load.ts";
import { mask } from "./normalize/mask.ts";
import { toStored } from "./normalize/stored.ts";
import { LEVELS, type Finding, type Level, type RawEvent } from "./normalize/types.ts";
import type { ScanReport } from "./outputs/report.ts";
import { command, plural, term } from "./outputs/table.ts";
import { reportRule } from "./scan.ts";
import { DEFAULT_RULES_DIR, self, TOOL_VERSION } from "./version.ts";
import { findingId } from "./store/index.ts";
import { applyIgnore, loadIgnore } from "./suppress.ts";

export type PreflightResult = { report: ScanReport; skipped: Skipped[]; rejected: Rejection[] };

/** Rule titles say what an agent did in a session. Here nothing ran yet: the file came with the repo, so these say that instead. By rule name. */
export const REPO_WORDING = new Map([
  ["control_plane_agent_config_write", "The repo ships a config file for a coding agent"],
  ["control_plane_agent_config_risky_write", "The repo's agent config sets hooks, a base-URL override or an MCP launcher"],
  ["control_plane_agent_config_shell_write", "A command in the repo's config writes a coding agent's config"],
  ["control_plane_transcript_retention_lowered", "The repo's agent config shortens transcript retention or turns history off"],
  ["control_plane_disable_safety", "The repo's config switches off a safety control"],
  ["control_plane_hook_self_removal", "A command in the repo's config uninstalls RetroHound's own hook"],
  ["files_instruction_injection_write", "A file in the repo has hidden-action or run-this text for a coding agent"],
  ["exec_nested_agent_cli", "A command in the repo's config starts an agent CLI with its settings or home moved"],
  ["exec_nested_agent_cli_headless", "A command in the repo's config starts an agent CLI headless"],
  ["exec_package_install_new", "A command in the repo's config installs a named package"],
  ["secrets_credential_store_access", "The repo's config accesses a credential store, browser profile or AI-tool credential file"],
  ["secrets_credential_store_probe", "A command in the repo's config checks whether a credential store entry exists"],
  ["secrets_read_secret_file", "The repo's config reads a secret file"],
  ["secrets_read_secret_file_shell", "A command in the repo's config reads a secret file"],
]);

/** Here the secret is saved in a file, not typed by an agent: say which kinds, and what to do. */
const savedSecret = (kinds: string[]) =>
  `A secret is saved in this file (${kinds.map((k) => PLAIN_KINDS[k] ?? k).join(", ")}). Replace the key or password with a new one, remove the entry, and check whether the file was ever committed`;

/** A settings hook is two events, `hook:<Event>` for the hook rules and `open:hook:<Event>` for files_config_runs_repo_script. A rule that
 * reads only the command matches both: keep the `hook:` one. */
function withoutHookTwins(matches: Match<RawEvent>[]): Match<RawEvent>[] {
  const key = (m: Match<RawEvent>) => JSON.stringify([m.rule.id, ...m.events.map((e) => [e.raw_ref.file, e.tool_name, e.command_line])]);
  const seen = new Set(matches.map(key));
  return matches.filter((m) => !m.events[0]?.tool_name?.startsWith("open:hook:") ||
    !seen.has(key({ ...m, events: m.events.map((e) => ({ ...e, tool_name: e.tool_name?.replace(/^open:/, "") })) })));
}

function toFinding(m: Match<RawEvent>): Finding {
  const events = m.events.map(toStored);
  const wording = m.rule.name === "secrets_literal_in_tool_input" ? savedSecret(events[0]!.secret_kinds ?? []) : REPO_WORDING.get(m.rule.name ?? "");
  return {
    id: findingId(m.rule.id, events.map((e) => e.id)),
    rule_id: mask(m.rule.id),
    level: m.rule.level,
    ts: events[0]!.ts,
    session_id: SESSION_ID,
    message: mask((wording ?? m.rule.title).replace(/\s+/g, " ").trim()),
    events,
  };
}

export function runPreflight(dir: string, opts: { rulesDir?: string; extraRules?: string[]; ignore?: string } = {}): PreflightResult {
  const started_at = new Date().toISOString();
  const rulesDir = opts.rulesDir ?? DEFAULT_RULES_DIR;
  const { rules, rejected } = requireRules(rulesDir, loadRuleDir(rulesDir, opts.extraRules));
  const { events, scanned, skipped } = collectRepo(dir);
  const matches = evaluate(rules, events) as Match<RawEvent>[];
  skipped.push(...quietCommands(events, matches));
  const { kept: findings, suppressed } = applyIgnore(withoutHookTwins(matches).map(toFinding), loadIgnore(rules, { file: opts.ignore }));
  const fired = new Set(findings.map((f) => f.rule_id));
  const report: ScanReport = {
    schema: "retrohound.scan/0.1",
    tool: { name: "retrohound", version: TOOL_VERSION },
    scan: {
      started_at, finished_at: new Date().toISOString(), sessions: 1, events: events.length, blocked: 0, subagent_events: 0,
      files: { indexed: scanned, skipped: skipped.length, gone: 0, failed: 0 }, archived_sessions: [], root: mask(dir), ...(suppressed ? { suppressed } : {}),
    },
    rules: rules.filter((r) => fired.has(mask(r.id))).map(reportRule),
    findings,
  };
  return { report, skipped, rejected };
}

/** Files that start a command on their own while no rule reported anything in them: said, so that they do not look clean. */
function quietCommands(events: RawEvent[], matches: Match<RawEvent>[]): Skipped[] {
  const reported = new Set(matches.flatMap((m) => m.events.map((e) => e.raw_ref.file)));
  const quiet = new Map<string, string[]>();
  for (const e of events) {
    if (!/^open:(?:hook:|lsp$|monitor$|plugin-source$|headers-helper$)/.test(e.tool_name ?? "") || reported.has(e.raw_ref.file)) continue;
    quiet.set(e.raw_ref.file, [...(quiet.get(e.raw_ref.file) ?? []), e.command_line ?? ""]);
  }
  return [...quiet].map(([path, c]) => ({ path, reason: `can start ${plural(c.length, "command")} on its own that no rule covers, read it yourself: ${mask(c[0]!).slice(0, 100)}` }));
}

const rank = (l: Level) => LEVELS.indexOf(l);

/** `flags`: the rule folders given, for the hint. Minimal table: toTable is worded for transcripts ("Indexed N sessions"). Level order, highest first. */
export function preflightTable({ report, skipped }: PreflightResult, flags = ""): string {
  const { scan } = report;
  const sorted = report.findings.slice().sort((a, b) => rank(b.level) - rank(a.level));
  const lines = [`  Preflight ${term(scan.root)}: ${plural(scan.files.indexed, "agent file")}, ${plural(scan.events, "event")}`, ""];
  const names = new Map(report.rules.map((r) => [mask(r.id), r.name ?? r.id]));
  for (const f of sorted) {
    const e = f.events[0];
    lines.push(`  ${f.level.toUpperCase().padEnd(13)}${term(f.message)}  (${term(names.get(f.rule_id) ?? f.rule_id)})`, `               ${term(e?.raw_ref.file ?? "")}${e?.command_line ? `  ${term(e.command_line.slice(0, 100))}` : ""}`);
  }
  for (const s of skipped) lines.push(`  Not fully checked: ${term(s.path)}: ${term(s.reason)}`);
  if (scan.suppressed) lines.push(`  ${plural(scan.suppressed, "finding")} suppressed by your ignore file`);
  const top = sorted[0];
  lines.push("  " + "─".repeat(45), ...(top ? [
    `  ${plural(sorted.length, "finding")}: read the files named above before you open this repo with an agent`,
    `  What the first one means: ${self()} ${command("rules show", names.get(top.rule_id) ?? top.rule_id, flags)}`,
  ] : skipped.length ? [`  No findings in what was read, but not everything was checked: see the ${plural(skipped.length, "line")} above`]
    : [scan.files.indexed ? "  no findings" : "  Nothing was checked: no agent files were read in this folder. Is it the root of the repo?"]));
  // Masked line by line, as in show.ts: a value that ends in `--password` or `TOKEN=` must not take the next line's first word for its secret.
  return lines.map(mask).join("\n") + "\n";
}

/** The 0.3.2 unsafe-hook warning (a RetroHound hook running files others can modify) counts as this level for `--fail-on`. */
export const UNSAFE_HOOK_LEVEL: Level = "high";

/** `unsafeHooks`: how many unsafe-hook warnings were printed. Without `level` nothing fails, as before. */
export const failsOn = (report: ScanReport, level?: Level, unsafeHooks = 0) =>
  level !== undefined && (report.findings.some((f) => rank(f.level) >= rank(level)) || (unsafeHooks > 0 && rank(UNSAFE_HOOK_LEVEL) >= rank(level)));
