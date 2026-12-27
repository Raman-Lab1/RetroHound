// RetroHound CLI. `main` returns the exit code so tests run in-process: 0 ok, 1 findings at or above
// --fail-on (or purge refused), 2 bad input, 3 runtime failure (or --fail-on and transcripts that could not be read).
import { existsSync, lstatSync, readdirSync, rmSync, statSync } from "node:fs";
import { Command, CommanderError } from "commander";
import { COLLECTORS } from "../collectors/index.ts";
import { markReported, runScan, type ScanOptions } from "../scan.ts";
import { DEFAULT_RULES_DIR, TOOL_VERSION } from "../version.ts";
import { LEVELS, type Level } from "../normalize/types.ts";
import { inLayer, toAttackLayer } from "../outputs/attack.ts";
import { toJson } from "../outputs/json.ts";
import { toNdjson } from "../outputs/ndjson.ts";
import { toSarif } from "../outputs/sarif.ts";
import { toTable, unreadWarning } from "../outputs/table.ts";
import { defaultDbPath, looksLikeIndex } from "../store/index.ts";
import { defaultLogPath } from "../hooks/run.ts";
import { oneOf, parseSince, processIO, UsageError, useColor, type IO } from "./io.ts";
import { registerGitSecrets } from "./gitjoin.ts";
import { registerHook } from "./hook.ts";
import { registerIncident } from "./incident.ts";
import { registerVerify } from "./verify.ts";
import { registerMcp } from "./mcp.ts";
import { registerPreflight } from "./preflight.ts";
import { progress } from "./progress.ts";
import { registerQuery } from "./query.ts";
import { registerShow } from "./show.ts";
import { registerWrapped } from "./wrapped.ts";
import { EXTRA_HELP, listRules, repeat, showRule } from "./rules.ts";
import { testRules } from "./rules-test.ts";
import { registerConvert } from "./convert.ts";
import { retentionDays, summaryLines } from "./summary.ts";
import { defaultReportPath, writeFootprint } from "./footprint.ts";
import { basename, dirname, join, resolve } from "node:path";

type ScanFlags = {
  since?: string; agent?: string; project?: string; rules: string; extraRules?: string[]; level?: string; format: string;
  index: boolean; failOn?: string; db?: string; root?: string; ignore?: string; maskEntropy?: boolean; new?: boolean;
  report?: string | false; // undefined: next to the index; false: --no-report
};

const AGENTS = Object.keys(COLLECTORS);
const DB_FILES = ["", "-wal", "-shm", "-journal"]; // the index and SQLite's side files
const FORMATS = ["table", "json", "sarif", "ndjson-ecs", "ndjson-ocsf", "attack-layer"] as const;

async function scanCommand(f: ScanFlags, io: IO): Promise<number> {
  // a --root folder belongs to one agent: without --agent that is Claude Code
  const agent = oneOf("agent", f.agent ?? (f.root === undefined ? "all" : "claude_code"), [...AGENTS, "all"]);
  if (agent === "all" && f.root) throw new UsageError("--root cannot be used with --agent all: each agent is read from its own default root");
  // An explicit root that is not a directory is a typo, not "no sessions": fail before the index or report is written.
  if (f.root !== undefined && !statSync(f.root, { throwIfNoEntry: false })?.isDirectory()) throw new UsageError(`--root is not a directory: ${f.root}`);
  const format = oneOf("format", f.format, FORMATS);
  const level = f.level ? oneOf<Level>("level", f.level, LEVELS) : undefined;
  const failOn = f.failOn ? oneOf<Level>("level", f.failOn, LEVELS) : undefined;
  if (level && failOn && LEVELS.indexOf(level) > LEVELS.indexOf(failOn))
    io.err(`--level ${level} hides findings below ${level}, so --fail-on ${failOn} cannot see them. Leave --level out to fail on them.\n`);
  if (f.new && !f.index) throw new UsageError("--new cannot be used with --no-index: the index holds what earlier scans reported");
  if (typeof f.report === "string") {
    if (!f.index || format !== "table") throw new UsageError("--report needs the index and the table format: it is built from the index after the scan");
    const db = resolve(f.db ?? defaultDbPath());
    if (DB_FILES.some((s) => resolve(f.report as string) === db + s)) throw new UsageError("--report would overwrite the index");
  }
  const opts: ScanOptions = {
    agent, root: f.root, dbPath: f.db, rulesDir: f.rules, extraRules: f.extraRules, project: f.project, level, noIndex: !f.index,
    since: f.since ? parseSince(f.since) : undefined, ignore: f.ignore, maskEntropy: f.maskEntropy, onlyNew: f.new,
  };
  let rejected = 0;
  let rulesChecked = 0;
  const bar = progress(io);
  const report = await runScan({ ...opts, onRejected: (r, k) => ((rejected = r.length), (rulesChecked = k)), onProgress: bar.step }).finally(bar.clear);
  if (rejected) io.err(`${rejected} rules rejected, see \`retrohound rules list\`\n`);
  const warning = format === "table" ? undefined : unreadWarning(report.scan); // the table shows it itself
  if (warning) io.err(`${warning}\n`);
  if (f.new) {
    io.err(report.scan.new ? `--new: findings reported by earlier scans (last: ${report.scan.new.since}) are left out; scan without --new to see all\n`
      : "--new: no earlier scan is recorded in this index, so all findings are reported\n");
  }
  if (format === "json") io.out(toJson(report) + "\n");
  else if (format === "sarif") io.out(toSarif(report) + "\n");
  else if (format === "ndjson-ecs") io.out(toNdjson(report, "ecs")); // ends with its own newline
  else if (format === "ndjson-ocsf") io.out(toNdjson(report, "ocsf"));
  else if (format === "attack-layer") io.out(toAttackLayer(report) + "\n");
  else {
    // settings.json and history.jsonl sit in the config dir, also when --root names its projects dir
    const given = (agent === "claude_code" && f.root) || COLLECTORS.claude_code!.defaultRoot();
    const root = basename(resolve(given)) === "projects" ? dirname(resolve(given)) : given;
    // the retention summary reads Claude Code's own settings, so it needs sessions of that agent
    const claudeSessions = agent === "claude_code" ? report.scan.sessions : report.scan.agents?.claude_code?.sessions;
    let reportUrl: string | undefined;
    const summary = claudeSessions ? summaryLines(root, f.db, f.index) : [];
    if (f.index && f.report !== false) {
      const dbPath = f.db ?? defaultDbPath();
      try {
        reportUrl = writeFootprint({
          dbPath, out: f.report || defaultReportPath(dbPath), rulesDir: f.rules, extraRules: f.extraRules,
          retentionDays: existsSync(root) ? retentionDays(root) : undefined, env: io.env,
        });
      } catch (e) {
        io.err(`retrohound: footprint report not written: ${(e as Error).message}\n`); // the scan itself succeeded
      }
    }
    const filter = [f.since && `--since ${f.since}`, f.project && `--project ${f.project}`].filter(Boolean).join(" ");
    const db = f.index && f.db && resolve(f.db) !== resolve(defaultDbPath()) ? f.db : undefined; // `show` needs the same index
    io.out(toTable(report, { color: useColor(io), agent, db, rules: f.rules, extraRules: f.extraRules, ignore: f.ignore, level, onlyNew: f.new, filter, notes: summary, reportUrl, noIndex: !f.index, rulesChecked,
      width: io.isTTY ? process.stdout.columns : undefined }));
  }
  const shown = format === "attack-layer" ? { ...report, findings: inLayer(report) } : report;
  if (f.index && (await io.delivered?.()) !== false) markReported(shown, f.db); // last: only what the reader got counts as seen
  if (!failOn) return 0;
  if (report.findings.some((x) => LEVELS.indexOf(x.level) >= LEVELS.indexOf(failOn))) return 1;
  if (!report.scan.files.failed) return 0;
  io.err(`--fail-on: exit 3, because ${report.scan.files.failed} of the transcripts could not be read and may hold findings\n`);
  return 3;
}

/** The hook log, rules caches and fingerprint key in the data dir; only regular files by those names, never a symlink or anything else. */
export function dataFiles(dir = dirname(defaultLogPath())): string[] {
  if (!existsSync(dir)) return [];
  return readdirSync(dir).filter((n) => n === "hook-log.jsonl" || /^fp\.key(\.\d+\.tmp)?$/.test(n) || /^rules-cache-[0-9a-f]+\.json$/.test(n))
    .map((n) => join(dir, n)).filter((p) => lstatSync(p).isFile());
}

function purgeCommand(f: { db?: string; yes?: boolean; all?: boolean }, io: IO): number {
  const path = f.db ?? defaultDbPath();
  const have = existsSync(path);
  if (!have && !(f.all && dataFiles().length)) return io.out(`Nothing to delete: ${path} does not exist.\n`), 0;
  if (have && !looksLikeIndex(path)) throw new UsageError(`${path} is not a RetroHound index; purge deletes only an index`);
  const page = defaultReportPath(path); // built from the index, so it goes with it; a --report elsewhere is the user's
  // The hook's own record is not part of the index: say it stays rather than widen what purge deletes.
  const extra = f.all ? dataFiles() : [];
  const kept = !f.all && existsSync(defaultLogPath()) ? `Kept: the hook log ${defaultLogPath()}, which purge does not delete.\n` : "";
  if (!f.yes) {
    if (have) io.out(`Would delete the index ${path} (${statSync(path).size} bytes)${existsSync(page) ? ` and its footprint report ${page}` : ""}.\n`);
    if (extra.length) io.out(`--all would also delete: ${extra.join(", ")}\n`);
    io.out("It may hold the only copy of evidence Claude Code has since deleted. Re-run with --yes to delete it.\n" + kept);
    return 1;
  }
  if (have) for (const suffix of DB_FILES) rmSync(path + suffix, { force: true });
  if (have) io.out(`Deleted ${path}\n`);
  if (existsSync(page)) rmSync(page), io.out(`Deleted ${page}\n`);
  for (const p of extra) rmSync(p), io.out(`Deleted ${p}\n`);
  io.out(kept);
  return 0;
}

/** Help shows the long default paths by a short name. */
function shortDefaults(c: Command): void {
  for (const o of c.options) {
    if (o.defaultValue === defaultDbPath()) o.defaultValueDescription = "~/.retrohound/index.db";
    if (o.defaultValue === DEFAULT_RULES_DIR) o.defaultValueDescription = "the built-in rules";
  }
  c.commands.forEach(shortDefaults);
}

export function buildProgram(io: IO, setCode: (n: number) => void): Command {
  const program = new Command("retrohound").version(TOOL_VERSION).description("Find what your AI coding agents did that you would not want repeated.");
  program.exitOverride().configureOutput({ writeOut: io.out, writeErr: io.err });
  program.showHelpAfterError("Add --help to the command to see how to use it."); // subcommands inherit it
  program.addHelpText("after", `
Start here:
  retrohound scan                           what your agent did that needs a look
  retrohound show <session-id> --findings   the flagged steps of one session
  retrohound rules show <rule>              what a finding means`);
  const run = async (fn: () => number | Promise<number>) => setCode(await fn());

  program.command("scan").description("Look for risky actions in your agent's past sessions (start here)")
    .option("--since <when>", "only sessions active since: 30d, 12h or a date")
    .option("--agent <agent>", `agent to scan (${AGENTS.join(" | ")} | all); default: all, or claude_code with --root`)
    .option("--project <path>", "report only sessions whose project path contains this; all are still indexed")
    .option("--rules <dir>", "rules directory", DEFAULT_RULES_DIR)
    .option("--extra-rules <dir>", EXTRA_HELP, repeat)
    .option("--level <level>", `hide findings below this level (${LEVELS.join("|")})`)
    .option("--format <format>", "table, json, sarif, ndjson-ecs, ndjson-ocsf or attack-layer (ATT&CK Navigator)", "table")
    .option("--no-index", "do not store anything on disk")
    .option("--report <file>", "where to write the offline footprint report (default: <index name>.footprint.html next to the index)")
    .option("--no-report", "do not write the footprint report")
    .option("--new", "report only findings that no earlier scan of this index reported")
    .option("--fail-on <level>", "exit 1 when any finding is at or above this level, 3 when transcripts could not be read")
    .option("--db <path>", "index database", defaultDbPath())
    .option("--root <dir>", "the agent's data dir: Claude config dir or its projects dir (default $CLAUDE_CONFIG_DIR or ~/.claude), $CODEX_HOME or ~/.codex, ~/.gemini/antigravity-cli")
    .option("--ignore <file>", "ignore file (default ~/.retrohound/ignore.yml; a repo's own file is only read when passed here)")
    .option("--mask-entropy", "also mask and flag (secret kind high_entropy) unnamed random-looking strings; noisy, off by default")
    .showHelpAfterError("To scan another folder use --root <dir>. All options: retrohound scan --help")
    .addHelpText("after", `
Examples:
  retrohound scan --since 7d --level high   recent serious findings only
  retrohound scan --agent claude_code       one agent only`)
    .action((f: ScanFlags) => run(() => scanCommand(f, io)));

  registerShow(program, run, io);

  const rules = program.command("rules").description("See what RetroHound looks for: list, show, test, convert");
  rules.command("list").description("List rules and any that were rejected, with the reason")
    .option("--rules <dir>", "rules directory", DEFAULT_RULES_DIR)
    .option("--extra-rules <dir>", EXTRA_HELP, repeat)
    .action((f: { rules: string; extraRules?: string[] }) => run(() => listRules(f.rules, io, f.extraRules)));
  rules.command("show <rule>").description("Explain one rule: what it finds, harmless causes, and its YAML")
    .option("--rules <dir>", "rules directory", DEFAULT_RULES_DIR)
    .option("--extra-rules <dir>", EXTRA_HELP, repeat)
    .action((rule: string, f: { rules: string; extraRules?: string[] }) => run(() => showRule(f.rules, rule, io, f.extraRules)));

  rules.command("test [dir]").description("Check every rule has positive/negative tests that pass (for CI and your own rules)")
    .option("--tests <dir>", "tests directory (default: <rules dir>/../tests, per rules dir)")
    .option("--extra-rules <dir>", EXTRA_HELP, repeat)
    .action((dir: string | undefined, f: { tests?: string; extraRules?: string[] }) => run(() => testRules(dir ?? DEFAULT_RULES_DIR, f.tests, io, f.extraRules)));
  registerConvert(rules, run, io);

  registerIncident(program, run, io);
  registerVerify(program, run, io);
  registerWrapped(program, run, io);
  registerPreflight(program, run, io);
  registerMcp(program, run, io);
  registerHook(program, run, io);
  registerGitSecrets(program, run, io);
  registerQuery(program, run, io);
  program.command("purge").description("Delete RetroHound's stored data (it may be the only copy of deleted sessions)")
    .option("--db <path>", "index database", defaultDbPath())
    .option("--yes", "actually delete; without it purge only says what it would delete, and exits 1")
    .option("--all", "also delete the hook log, rules caches and fingerprint key (fp.key) in ~/.retrohound; secret fingerprints differ afterwards")
    .action((f: { db?: string; yes?: boolean; all?: boolean }) => run(() => purgeCommand(f, io)));
  shortDefaults(program);
  return program;
}

export async function main(argv: string[], io: IO = processIO()): Promise<number> {
  let code = 0;
  const program = buildProgram(io, (n) => (code = n));
  try {
    await program.parseAsync(argv, { from: "user" });
    return code;
  } catch (e) {
    if (e instanceof CommanderError) return e.exitCode === 0 ? 0 : 2; // commander already printed its message
    if (e instanceof UsageError) return io.err(`retrohound: ${e.message}\n`), 2;
    const { message } = e as Error; // SQLite's own words name no file
    const path = argv.includes("--db") ? argv[argv.indexOf("--db") + 1] : defaultDbPath();
    io.err(`retrohound: ${message}${/not a database|unable to open database/.test(message) ? `: ${path} is not a RetroHound index. Check the --db path` : ""}\n`);
    return 3;
  }
}
