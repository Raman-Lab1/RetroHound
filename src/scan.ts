// The scan pipeline (ADR 0006, 0008): discover -> parse -> index -> evaluate -> findings. It evaluates per
// session, never per file: a session is its main transcript plus its sub-agent files (and set-aside copies), and
// event_count correlations must see all of them at once (ADR 0004). Zero network, nothing raw is persisted.
import { createHash } from "node:crypto";
import { basename, dirname, resolve } from "node:path";
import { COLLECTORS, type Collector } from "./collectors/index.ts";
import { crossSession, evaluateSession, evaluateSteps, type Match, type Step } from "./engine/evaluate.ts";
import { coldStartCutoff, FIRST_SEEN_FIELDS, firstSeenOf, setFirstSeen, type FirstSeen } from "./engine/first-seen.ts";
import { snapshotConfig } from "./footprint/snapshot.ts";
import { isMissing } from "./normalize/paths.ts";
import { type Rejection, type Rule } from "./engine/load.ts";
import { loadSources, requireRules, ruleSources } from "./cli/rules.ts";
import { mask, maskEntropy, setKeepKey, setMaskEntropy } from "./normalize/mask.ts";
import { toStored } from "./normalize/stored.ts";
import { LEVELS, type Finding, type Level, type ParsedFile, type RawEvent } from "./normalize/types.ts";
import type { BlockedBreakdown, ReportRule, ScanReport } from "./outputs/report.ts";
import { findingId, openReadOnly, openStore, reportKey, touches, type Store } from "./store/index.ts";
import type { StepHit } from "./store/steps.ts";
import { indexFiles } from "./store/indexer.ts";
import { applyIgnore, loadIgnore, type Ignore } from "./suppress.ts";

/** Claude Code parser version; each collector carries its own (src/collectors/index.ts). Bump it there. */
export const PARSER_VERSION = COLLECTORS.claude_code!.parserVersion;
import { DEFAULT_RULES_DIR, TOOL_VERSION } from "./version.ts";
export { DEFAULT_RULES_DIR, TOOL_VERSION } from "./version.ts";

export type ScanOptions = {
  agent?: string; // a key of COLLECTORS, or "all" (every collector, each at its default root); default claude_code
  root?: string; // the agent's data dir (Claude: config dir or its projects dir); default per collector; not with "all"
  dbPath?: string;
  rulesDir?: string;
  extraRules?: string[]; // loaded on top of rulesDir; a missing dir or a reused id/name is a UsageError
  since?: string; // ISO date or time: sessions that ended before it are left out
  project?: string; // substring of the session's project path
  level?: Level; // findings below it are left out
  ignore?: string; // --ignore file; else ~/.retrohound/ignore.yml (suppress.ts: a repo's own file is never implicit)
  noIndex?: boolean; // parse and evaluate everything, write nothing
  onlyNew?: boolean; // report only findings no earlier report of this index held; everything on its first scan or with noIndex
  maskEntropy?: boolean; // also mask and flag unnamed high-entropy strings (mask.ts); off by default, noisy
  onProgress?: (what: string, done: number, total: number) => void; // called before each transcript read and session checked
  onRejected?: (rejected: Rejection[]) => void; // called once with the rules the loader refused, so callers need not load them again
};

/** Hands out `items` and reports each one to onProgress. */
type Each = <T>(what: string, items: T[]) => Iterable<T>;
type Sess = { id: string; agent: string; project_path?: string; last_ts: string; events: number; archived: boolean };
type Job = { c: Collector; root: string; paths: string[] };
/** What one job evaluates: its rule-run check and record are per scope (0006), or another agent's scan would mark it current. */
// `--root ~/.claude` and `~/.claude/projects` name the same data, so they share a scope.
const scopeOf = (j: Job) => {
  const r = resolve(j.root);
  return `${j.c.agent}:${basename(r) === "projects" ? dirname(r) : r}`;
};
const BLOCKED_FIELDS = ["session_id", "agent_id", "attribution", "denial_kind", "denial_category"] as const;
type BlockedRow = Partial<Record<(typeof BLOCKED_FIELDS)[number] | "project_path", string | null>>; // DB rows carry null
type View = {
  sessions: Sess[];
  findings: Finding[];
  stats: (ids: string[]) => { blocked: number; subagent: number };
  blocked: () => BlockedRow[]; // every blocked event; buildReport keeps the kept sessions'
  files: ScanReport["scan"]["files"];
  lines: Lines;
};

type Lines = NonNullable<ScanReport["scan"]["lines"]>;
// No prototype: a line type is transcript text, and `toString` or `__proto__` must count like any other name.
const noLines = (): Lines => ({ malformed: 0, unknown_types: Object.create(null) });
function tally(acc: Lines, stats: ParsedFile["stats"]): void {
  acc.malformed += stats.malformed;
  for (const [type, k] of Object.entries(stats.unknown_types)) acc.unknown_types[type] = (acc.unknown_types[type] ?? 0) + k;
}

/** A transcript of which no line is understood is one that could not be read: a new format must not look like a clean scan.
 * Throws after `tally`, so the report still names the line types. "call-started" is a known type that parsers count as
 * unknown when its call is missing. */
function requireKnown({ events, stats }: ParsedFile): void {
  const unknown = Object.entries(stats.unknown_types).reduce((n, [type, k]) => n + (type === "call-started" ? 0 : k), stats.malformed);
  if (stats.lines && !events.length && unknown >= stats.lines) throw new Error(`none of its lines (${stats.lines}) is in a format this version knows; a newer RetroHound may read it`);
}

function groupPaths(c: Collector, paths: string[]): Map<string, string[]> {
  const groups = new Map<string, string[]>();
  for (const p of paths) groups.set(c.groupKey(p), [...(groups.get(c.groupKey(p)) ?? []), p]);
  return groups;
}

function loadRuleSet(dir: string, extras: string[] = []): { rules: Rule[]; hash: string; rejected: Rejection[] } {
  const sources = ruleSources(dir, extras);
  const hash = createHash("sha256").update(sources.map((s) => `${s.name}\0${s.text}\0`).join("")).digest("hex");
  return { ...requireRules(dir, loadSources(sources)), hash };
}

function toFinding(m: Match<RawEvent>): Finding {
  const events = m.events.map(toStored);
  return {
    id: findingId(m.rule.id, events.map((e) => e.id)),
    rule_id: mask(m.rule.id),
    level: m.rule.level,
    ts: events[0]!.ts,
    session_id: events[0]!.session_id,
    message: mask(m.rule.title.replace(/\s+/g, " ").trim()),
    events,
  };
}

type Sessions = Map<string, Map<string, RawEvent>>;

/** Parses every file of the given groups into sessions, copies deduped by id. */
async function collect(groups: Iterable<string[]>, parse: (p: string) => Promise<RawEvent[] | null>): Promise<Sessions> {
  const bySession: Sessions = new Map();
  for (const paths of groups) {
    for (const path of paths) {
      for (const e of (await parse(path)) ?? []) {
        const events = bySession.get(e.session_id) ?? new Map<string, RawEvent>();
        if (!events.has(e.id)) events.set(e.id, e); // paths sort the original before its copies
        bySession.set(e.session_id, events);
      }
    }
  }
  return bySession;
}

/** Runs `fn` with the first-seen pre-pass in place when a rule reads it (ADR 0016), and clears it after. */
function withFirstSeen<T>(rules: Rule[], prepass: () => FirstSeen, fn: () => T): T {
  const needed = rules.some((r) => r.kind === "detection" && FIRST_SEEN_FIELDS.some((f) => r.fields.includes(f)));
  setFirstSeen(needed ? prepass() : undefined);
  try {
    return fn();
  } finally {
    setFirstSeen();
  }
}

type Files = ScanReport["scan"]["files"];
function fail(files: Files, error: string): void {
  files.failed++;
  files.first_error ??= error.replace(/\s+/g, " ").trim();
}

const safeParse = (c: Collector, cache?: Map<string, RawEvent[]>, lines?: Lines, onError?: (e: unknown, path: string) => void) => async (path: string): Promise<RawEvent[] | null> => {
  try {
    const cached = cache?.get(path);
    if (cached) return cached;
    const parsed = await c.parseFile(path);
    if (lines) tally(lines, parsed.stats);
    requireKnown(parsed);
    return parsed.events;
  } catch (e) {
    onError?.(e, path);
    return null; // the rest of its session still evaluates
  }
};

function summarize(events: RawEvent[]): Sess {
  const first = events.find((e) => e.project_path);
  return {
    id: events[0]!.session_id,
    agent: events[0]!.agent,
    project_path: first?.project_path,
    last_ts: events.reduce((m, e) => (e.ts > m ? e.ts : m), ""),
    events: events.length,
    archived: false,
  };
}

async function scanMemory(jobs: Job[], rules: Rule[], each: Each): Promise<View> {
  const files: Files = { indexed: 0, skipped: 0, gone: 0, failed: 0 };
  const lines = noLines();
  const all = new Map<string, RawEvent[]>();
  for (const { c, paths } of jobs) {
    const parse = safeParse(c, undefined, lines, (e) => {
      if (!isMissing(e)) fail(files, mask(String(e))); // else the agent deleted it just now
    });
    for (const [id, events] of await collect(each(`Reading ${c.agent} sessions`, [...groupPaths(c, paths).values()]), parse)) all.set(id, [...events.values()]);
  }
  // Every agent is parsed before any evaluates: first-seen compares across all of them.
  const findings = withFirstSeen(rules, () => firstSeenOf([...all.values()].flat()), () => {
    const done = Array.from(each("Checking sessions", [...all.values()]), (events) => evaluateSession(rules, events));
    return [...done.flatMap((d) => d.matches), ...evaluateSteps(rules, done.flatMap((d) => d.steps))].map(toFinding);
  });
  const stats = (ids: string[]) => {
    const events = ids.flatMap((id) => all.get(id) ?? []);
    return { blocked: events.filter((e) => e.outcome === "blocked").length, subagent: events.filter((e) => e.agent_id).length };
  };
  files.indexed = jobs.reduce((n, j) => n + j.paths.length, 0) - files.failed;
  const blocked = () => [...all.values()].flat().filter((e) => e.outcome === "blocked");
  return { sessions: [...all.values()].map(summarize), findings, stats, blocked, files, lines };
}

/** Blocked rows from the index. The store has no query for them (it is not ours to change): a read-only handle on the
 * same file, as `query` uses; blocked events are few. */
function indexedBlocked(dbPath?: string): BlockedRow[] {
  const db = openReadOnly(dbPath);
  try {
    return db.prepare(`SELECT ${BLOCKED_FIELDS.join(", ")} FROM events WHERE outcome = 'blocked'`).all() as BlockedRow[];
  } finally {
    db.close();
  }
}

async function scanIndexed(jobs: Job[], store: Store, rules: Rule[], hash: string, each: Each, dbPath?: string): Promise<View> {
  const started = new Date().toISOString();
  const lines = noLines(); // only files the indexer parses this run; re-reads for evaluation are not counted twice
  const files: Files = { indexed: 0, skipped: 0, gone: 0, failed: 0 };
  const dirty: { c: Collector; mark: () => void; sessions: Sessions; unread: string[]; full: boolean }[] = [];
  const marks: string[] = [];
  const runsBefore = new Map(jobs.map((j) => [scopeOf(j), store.ruleRunCount(scopeOf(j))]));
  for (const job of jobs) {
    const scope = scopeOf(job);
    const stopped = store.unchecked(scope); // read before any file is: this full check covers what those scans recorded
    marks.push(...stopped);
    const full = stopped.length > 0 || store.lastRuleRun(scope)?.rule_set_hash !== hash; // the run is recorded at the end
    const mark = () => void marks.push(store.markUnchecked(scope));
    const { index, sessions, unread } = await indexAgent(job.c, store, job.paths, full, lines, mark, each);
    dirty.push({ c: job.c, mark, sessions, unread, full });
    files.indexed += index.indexed;
    files.skipped += index.skipped;
    files.gone += index.gone;
    for (const f of index.failed) fail(files, f.error);
  }
  if (dirty.some((d) => d.full)) store.repairSessions();
  // Every agent is indexed before any evaluates, so the first-seen query sees all of this scan's events (ADR 0016).
  const projects = withFirstSeen(rules, () => store.firstSeen(coldStartCutoff(store.listSessions().map((s) => s.first_ts))), () =>
    dirty.flatMap(({ c, mark, sessions, unread, full }) => evaluateAgent(c, store, rules, sessions, unread, full, mark, each)));
  joinSessions(store, rules, [...new Set(projects)]);
  const events = store.listSessions().reduce((n, s) => n + s.event_count, 0);
  store.recordRuleRun({ rule_set_hash: hash, started_at: started, finished_at: new Date().toISOString(), events, findings: store.listFindings().length,
    scope: jobs.map(scopeOf) });
  // Another scan of a scope finished while this one ran: whichever wrote last may have put older findings over newer ones,
  // so the next scan checks everything. Looked at after recording this run, so of two scans at least one sees the other.
  for (const [scope, n] of runsBefore) if (store.ruleRunCount(scope) !== n + 1) store.markUnchecked(scope);
  if (marks.length) store.clearUnchecked(marks); // only now: a scan stopped earlier leaves its marks for the next one
  snapshotConfig(store); // what the agents' config files set up now, for the footprint's "changed since last scan"
  const agents = new Set(jobs.map((j) => j.c.agent as string)); // one DB holds every agent
  return {
    sessions: store.listSessions().filter((s) => agents.has(s.agent))
      .map((s) => ({ id: s.session_id, agent: s.agent, project_path: s.project_path ?? undefined, last_ts: s.last_ts, events: s.event_count, archived: s.archived })),
    findings: store.listFindings(),
    stats: (ids) => store.eventStats(ids),
    blocked: () => indexedBlocked(dbPath),
    files,
    lines,
  };
}

/** Indexes one agent's files and parses the sessions to re-evaluate: those with a touched file, or all on `full`. */
async function indexAgent(c: Collector, store: Store, paths: string[], full: boolean, lines: Lines, mark: () => void, each: Each) {
  const touched = new Set<string>();
  const cache = new Map<string, RawEvent[]>();
  const parse = async (path: string) => {
    touched.add(path); // before parsing: a file that fails keeps its session dirty until it parses
    const parsed = await c.parseFile(path);
    tally(lines, parsed.stats);
    requireKnown(parsed);
    cache.set(path, parsed.events);
    return parsed;
  };
  // the stored text depends on --mask-entropy, so turning it on or off re-parses every file
  const index = await indexFiles(store, each(`Reading ${c.agent} transcripts`, paths), parse, c.parserVersion + (maskEntropy ? "+entropy" : ""), mark);
  // A touched file dirties every group holding events of its sessions, so a session split over groups is re-read
  // whole: replaceFindings would otherwise swap its findings for those of a partial parse (0008).
  const held = new Set(full || !touched.size ? [] : store.sessionFiles([...touched]));
  const dirty = [...groupPaths(c, paths).values()].filter((g) => full || g.some((p) => touched.has(p) || held.has(mask(p))));
  const unread = new Set<string>();
  const counted = new Set(index.failed.map((f) => f.path));
  const sessions = await collect(each(`Reading ${c.agent} sessions`, dirty), safeParse(c, cache, undefined, (e, path) => {
    store.markUnread(path).forEach((id) => unread.add(id));
    if (counted.has(mask(path)) || isMissing(e)) return; // the indexer counted it, or it was deleted just now
    index.failed.push({ path: mask(path), error: mask(String(e)) });
    index.skipped--; // it was unchanged, or its events would be in the cache
  }));
  cache.clear();
  return { index, sessions, unread: [...unread] };
}

const toHit = (s: Step<RawEvent>): StepHit => ({ rule_id: s.rule.id, at: s.at, events: s.events });

/** The rules that need all sessions of a project, over the step hits of the given ones; unchanged sessions have theirs
 * in the index. */
function joinSessions(store: Store, rules: Rule[], projects: string[]): void {
  const cross = rules.filter(crossSession);
  if (!cross.length || !projects.length) return;
  const byId = new Map(rules.map((r) => [mask(r.id), r]));
  store.joinProjects(cross.map((r) => r.id), projects, (hits) => evaluateSteps(rules, hits.flatMap((h) => {
    const rule = byId.get(h.rule_id);
    return rule ? [{ rule, at: h.at, events: h.events }] : []; // a step of an older rule set, in a scope not scanned since
  })).map((m) => toFinding(m as Match<RawEvent>)));
}

/** Evaluates each session alone and stores the result. Returns the projects whose sessions must be joined again.
 * `unread` are the sessions with a file that could not be read just now. `mark` notes that the scope is not settled, with
 * the findings: another scan may have cleared this one's marks, and newer findings than these may be the ones replaced. */
function evaluateAgent(c: Collector, store: Store, rules: Rule[], sessions: Sessions, unread: string[], full: boolean, mark: () => void, each: Each): string[] {
  for (const id of unread) if (!sessions.has(id)) sessions.set(id, new Map()); // none of its files could be read
  // A file gone, unread or cut shorter leaves a partial view of the session, so add the stored rows the raw parse lacks,
  // or replaceFindings would drop the findings they were the evidence for (0008).
  const rows = new Map([...sessions].map(([id, events]) => [id, store.sessionEvents(id).filter((e) => !events.has(e.id))]));
  const done = Array.from(each(`Checking ${c.agent} sessions`, [...sessions]), ([id, events]) => evaluateSession(rules, [...events.values(), ...(rows.get(id) as RawEvent[])]));
  // Stored rows are masked and may no longer match, so a finding on such an event stays: that was its evidence.
  const old = new Set([...rows.values()].flatMap((es) => es.map((e) => e.id)));
  const kept = !old.size ? [] : [...rows].flatMap(([id, es]) =>
    es.length ? store.listFindings(id).filter((f) => f.events.some((e) => old.has(e.id))) : []);
  const projects = !sessions.size ? [] : store.replaceFindings([...sessions.keys()], [...kept, ...done.flatMap((d) => d.matches.map(toFinding))],
    done.flatMap((d) => d.steps.map(toHit)), [...old], mark);
  if (full) {
    // Sessions whose transcripts are gone can only be re-read from masked rows (0006, 0008): keep their old evidence.
    for (const s of store.listSessions().filter((s) => s.agent === c.agent && s.archived)) {
      const { matches, steps } = evaluateSession(rules, store.sessionEvents(s.session_id) as RawEvent[]);
      projects.push(...store.insertFindings(matches.map(toFinding), steps.map(toHit)));
    }
  }
  return projects;
}

export const reportRule = (r: Rule): ReportRule => ({
  id: r.id, name: r.name, title: r.title, author: r.author, description: r.description, level: r.level, tags: r.tags, lane: r.lane,
  falsepositives: r.falsepositives.length ? r.falsepositives : undefined,
});

export async function runScan(opts: ScanOptions = {}): Promise<ScanReport> {
  const started_at = new Date().toISOString();
  setMaskEntropy(Boolean(opts.maskEntropy));
  const all = opts.agent === "all";
  const one = COLLECTORS[opts.agent ?? "claude_code"];
  if (!all && !one) throw new Error(`unknown agent '${opts.agent}'`);
  if (all && opts.root) throw new Error("--root cannot be used with --agent all: each agent is read from its own default root");
  const collectors = all ? Object.values(COLLECTORS) : [one!];
  const roots = collectors.map((c) => opts.root ?? c.defaultRoot());
  const { rules, hash, rejected } = loadRuleSet(opts.rulesDir ?? DEFAULT_RULES_DIR, opts.extraRules);
  opts.onRejected?.(rejected);
  const ignore = loadIgnore(rules, { file: opts.ignore }); // before any work: a bad file is a usage error
  const unread: string[] = []; // folders: each counts as one transcript that could not be read, however many it holds
  const jobs = collectors.map((c, i) => ({ c, root: roots[i]!, paths: c.discover(roots[i]!, (e) => unread.push(mask(String(e)))) }));
  const report = (view: View, earlier?: ReturnType<Store["lastReport"]>) => {
    for (const e of unread) fail(view.files, e);
    return buildReport(opts, view, rules, root, started_at, ignore, agents, earlier);
  };
  const each: Each = function* (what, items) {
    let n = 0;
    for (const x of items) {
      opts.onProgress?.(what, n++, items.length);
      yield x;
    }
  };
  const root = roots.join(", ");
  const agents = all ? collectors.map((c) => c.agent as string) : undefined;
  if (opts.noIndex) {
    setKeepKey(false);
    try {
      return report(await scanMemory(jobs, rules, each));
    } finally {
      setKeepKey(true);
    }
  }
  const store = openStore(opts.dbPath);
  try {
    const view = await scanIndexed(jobs, store, rules, hash, each, opts.dbPath);
    return report(view, store.lastReport()); // view.stats needs the store open
  } finally {
    store.close(); // Windows keeps the file locked otherwise
  }
}

/** Remembers what `report` showed, so the next scan of this index can tell what is new. runScan does not do this: call it
 * once the report has been written out, or findings nobody saw would count as seen. */
export function markReported(report: ScanReport, dbPath?: string): void {
  const store = openStore(dbPath);
  try {
    store.recordReport(report.scan.finished_at, report.findings);
  } finally {
    store.close();
  }
}

/** Per-agent counts after the filters, so a multi-agent report says where findings came from. A finding that joins sessions of
 * two agents counts for both. */
function perAgent(agents: string[], kept: Sess[], findings: Finding[]): NonNullable<ScanReport["scan"]["agents"]> {
  return Object.fromEntries(agents.map((a) => {
    const mine = kept.filter((s) => s.agent === a);
    const ids = new Set(mine.map((s) => s.id));
    return [a, { sessions: mine.length, events: mine.reduce((n, s) => n + s.events, 0), findings: findings.filter((f) => touches(f, ids)).length }];
  }));
}

const byCount = (a: [string, number], b: [string, number]) => b[1] - a[1] || (a[0] < b[0] ? -1 : a[0] > b[0] ? 1 : 0);

/** Blocked events by the agent's own decision: kind (main vs sub-agent), category, attribution, top projects. */
function blockedBreakdown(rows: BlockedRow[]): BlockedBreakdown | undefined {
  if (!rows.length) return undefined;
  const kind = (r: BlockedRow) => r.denial_kind ?? "unspecified";
  const tally = (key: (r: BlockedRow) => string | null | undefined) => {
    const counts = new Map<string, number>();
    for (const r of rows) {
      const k = key(r);
      if (k) counts.set(k, (counts.get(k) ?? 0) + 1);
    }
    return [...counts].sort(byCount);
  };
  const kinds = tally(kind).map(([k, n]) => {
    const sub = rows.filter((r) => kind(r) === k && r.agent_id).length;
    return [k, { main: n - sub, sub_agent: sub }] as const;
  });
  const categories = tally((r) => r.denial_category);
  const attributions = tally((r) => r.attribution);
  return {
    kinds: Object.fromEntries(kinds),
    ...(categories.length ? { categories: Object.fromEntries(categories) } : {}),
    ...(attributions.length ? { attributions: Object.fromEntries(attributions) } : {}),
    top_projects: tally((r) => r.project_path ?? "-").slice(0, 5).map(([project_path, blocked]) => ({ project_path, blocked })),
  };
}

function buildReport(opts: ScanOptions, view: View, rules: Rule[], root: string, started_at: string, ignore: Ignore, agents?: string[],
  earlier?: ReturnType<Store["lastReport"]>): ScanReport {
  const project = opts.project?.toLowerCase();
  const kept = view.sessions.filter(
    (s) => (!opts.since || s.last_ts >= opts.since) && (!project || (s.project_path ?? "").toLowerCase().includes(project)),
  );
  const ids = new Set(kept.map((s) => s.id));
  const min = opts.level ? LEVELS.indexOf(opts.level) : 0;
  const { kept: all, suppressed } = applyIgnore(view.findings.filter((f) => touches(f, ids) && LEVELS.indexOf(f.level) >= min), ignore);
  // The order store.listFindings gives, so --no-index output matches an indexed scan's.
  all.sort((a, b) => (a.ts < b.ts ? -1 : a.ts > b.ts ? 1 : a.id < b.id ? -1 : a.id > b.id ? 1 : 0));
  const fresh = earlier && all.filter((f) => !earlier.seen.has(reportKey(f)));
  const findings = opts.onlyNew && fresh ? fresh : all;
  const fired = new Set(findings.map((f) => f.rule_id));
  const { blocked, subagent } = view.stats([...ids]);
  const projectOf = new Map(kept.map((s) => [s.id, s.project_path])); // the session's project, not a sub-folder cwd
  const rows = blocked ? view.blocked().filter((r) => ids.has(r.session_id ?? "")) : [];
  const breakdown = blockedBreakdown(rows.map((r) => ({ ...r, project_path: projectOf.get(r.session_id ?? "") })));
  return {
    schema: "retrohound.scan/0.1",
    tool: { name: "retrohound", version: TOOL_VERSION },
    scan: {
      started_at,
      finished_at: new Date().toISOString(),
      sessions: kept.length,
      events: kept.reduce((n, s) => n + s.events, 0),
      blocked,
      ...(breakdown ? { blocked_breakdown: breakdown } : {}), // only when something was blocked: other JSON is unchanged
      subagent_events: subagent,
      files: view.files,
      lines: view.lines,
      archived_sessions: kept.filter((s) => s.archived).map((s) => mask(s.id)),
      ...(earlier && fresh ? { new: { since: earlier.since, finding_ids: fresh.map((f) => f.id) } } : {}),
      root: mask(root),
      ...(suppressed ? { suppressed } : {}),
      ...(agents ? { agents: perAgent(agents, kept, findings) } : {}), // only with --agent all: single-agent JSON is unchanged
    },
    rules: rules.filter((r) => fired.has(mask(r.id))).map(reportRule),
    findings,
  };
}
