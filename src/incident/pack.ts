// The incident pack's data (docs/incident.md): everything the index holds about one or more sessions, as one document.
// Read-only and index-only, so archived sessions work (ADR 0008). Columns are named, never `*`, and every list is
// sorted, so the same index gives the same bytes. Strings are masked again here (0007).
import { createHash } from "node:crypto";
import { readFileSync } from "node:fs";
import { anonymizer, type Anonymizer } from "../cli/wrapped.ts";
import type { Rule } from "../engine/load.ts";
import { fpKinds, mask } from "../normalize/mask.ts";
import { isInside } from "../normalize/paths.ts";
import type { AgentEvent } from "../normalize/types.ts";
import { actionOf, outcomesOf, resultOf, type Result } from "../outputs/group.ts";
import { GENESIS } from "../store/chain.ts";
import type { Db, Row } from "../store/sqlite.ts";
import { TOOL_VERSION } from "../version.ts";
import { chainOf, type Chain } from "./chain.ts";
import { NEXT_TYPES, nextSteps, typeOf } from "./next-steps.ts";

export type Selection = { kind: "session" | "finding"; id: string; sessions: string[] };
export type PackEvent = {
  id: string; session_id: string; ts: string; seq: number; agent_id?: string; parent_tool_use_id?: string;
  category: string; tool_name?: string; command_line?: string; target_path?: string; url?: string; outcome?: string;
  denial_kind?: string; denial_category?: string; attribution?: string; secret_kinds?: string[]; secret_fps?: string[];
  source_file: string;
};
type Session = { session_id: string; agent: string; project_path?: string; first_ts: string; last_ts: string; event_count: number; archived: boolean };
type PackFinding = { id: string; rule_id: string; rule_name?: string; level: string; result: Result; ts: string; session_id: string; message: string; event_ids: string[]; chain?: Chain };
export type Pack = ReturnType<typeof buildPack>;

const IN = "IN (SELECT value FROM json_each(?))";
// what --anonymize rewrites: free text (a tool or MCP server can be named after the project), and fields that are only a path
const FREE = new Set(["command_line", "url", "tool_name", "attribution", "agent_id"]); // Codex names a sub-agent by a path
const PATHS = new Set(["project_path", "target_path", "source_file", "path"]);
const LISTS = new Set(["secret_kinds", "secret_fps"]);
const OUTCOMES = ["success", "error", "blocked", "unknown"] as const;
const sha256 = (b: string | Buffer) => createHash("sha256").update(b).digest("hex");

/** A row as a plain object: nulls dropped, JSON lists parsed, strings masked, path-like fields through `fix`. */
function clean<T>(row: Row, fix: Pick<Anonymizer, "path"> & ((s: string) => string)): T {
  const out: Record<string, unknown> = {};
  for (const [k, v] of Object.entries(row)) {
    if (v === null) continue;
    if (typeof v !== "string") out[k] = Number(v);
    else if (LISTS.has(k)) out[k] = (JSON.parse(v) as string[]).map(mask).sort();
    else out[k] = PATHS.has(k) ? fix.path(mask(v)) : FREE.has(k) ? fix(mask(v)) : mask(v);
  }
  return out as T;
}

const outcomes = (es: PackEvent[]) => Object.fromEntries(OUTCOMES.map((o) => [o, es.filter((e) => e.outcome === o).length])) as Record<(typeof OUTCOMES)[number], number>;
const tally = (es: PackEvent[]) => ({ events: es.length, first_ts: es[0]?.ts, last_ts: es.at(-1)?.ts, outcomes: outcomes(es) });

/** All reads in one snapshot, as verify does: a scan committing mid-build must not give rows from before it and the
 * index_head after it. */
export function buildPack(db: Db, sel: Selection, rules: Rule[], anonymize: boolean) {
  db.exec("BEGIN");
  try {
    return build(db, sel, rules, anonymize);
  } finally {
    db.exec("COMMIT");
  }
}

function build(db: Db, sel: Selection, rules: Rule[], anonymize: boolean) {
  const ids = JSON.stringify(sel.sessions);
  const files = db.prepare(`SELECT path, sha256, first_seen, last_seen, gone_at FROM files_indexed
    WHERE path IN (SELECT source_file FROM events WHERE session_id ${IN}) ORDER BY path`).all(ids);
  // archived: every source file of the session is gone, as the store computes it
  const ARCHIVED = `NOT EXISTS (SELECT 1 FROM events e JOIN files_indexed f ON f.path = e.source_file
    WHERE e.session_id = s.session_id AND f.gone_at IS NULL) AS archived`;
  const sessionRows = db.prepare(`SELECT session_id, agent, project_path, first_ts, last_ts, event_count, ${ARCHIVED}
    FROM sessions s WHERE session_id ${IN} ORDER BY first_ts, session_id`).all(ids);
  const isArchived = db.prepare(`SELECT ${ARCHIVED} FROM sessions s WHERE session_id = ?`); // a chain may leave the pack's sessions
  // a finding can span sessions of one project: also those stored under another session with a step in one of these
  const findingRows = db.prepare(`SELECT id, rule_id, level, ts, session_id, message, events FROM findings WHERE session_id ${IN}
      OR EXISTS (SELECT 1 FROM json_each(findings.events) e WHERE json_extract(e.value, '$.session_id') ${IN})
    ORDER BY ts, id`).all(ids, ids).map((r) => ({ ...r, steps: JSON.parse(String(r.events)) as AgentEvent[] })); // [0] = primary event
  // A chain prints steps of those other sessions too, so their names are hidden like the pack's own.
  const shown = JSON.stringify([...new Set([...sel.sessions, ...findingRows.flatMap((r) => r.steps.map((e) => e.session_id))])]);
  const column = (sql: string) => db.prepare(sql).all(shown).flatMap((r) => (typeof r.v === "string" ? [r.v] : []));
  const names = () => anonymizer(column(`SELECT DISTINCT source_file AS v FROM events WHERE session_id ${IN}`).map((file) => ({ raw_ref: { file, line: 0 } })),
    ["events", "sessions"].flatMap((t) => column(`SELECT DISTINCT project_path AS v FROM ${t} WHERE session_id ${IN}`)));
  const fix = anonymize ? names() : Object.assign((s: string) => s, { path: (s: string) => s });

  const sessions = sessionRows.map((r) => ({ ...clean<Session>(r, fix), archived: Boolean(r.archived) }));
  const timeline = db.prepare(`SELECT id, session_id, ts, seq, agent_id, parent_tool_use_id, category, tool_name, command_line,
      target_path, url, outcome, denial_kind, denial_category, attribution, secret_kinds, secret_fps, source_file
    FROM events WHERE session_id ${IN} ORDER BY ts, seq, id`).all(ids).map((r) => clean<PackEvent>(r, fix));

  const loaded = new Map(rules.map((r) => [r.id, r]));
  const show = (e: AgentEvent) => {
    const c = clean<Partial<PackEvent>>({ tool_name: e.tool_name ?? null, command_line: e.command_line ?? null, url: e.url ?? null, target_path: e.target_path ?? null }, fix);
    return { tool_name: c.tool_name, action: actionOf(c, 200) };
  };
  const findings = findingRows.map(({ steps, ...r }): PackFinding => {
    const f = clean<Omit<PackFinding, "event_ids" | "result">>({ ...r, events: null }, fix);
    const rule = loaded.get(f.rule_id);
    return { ...f, rule_name: rule?.name ?? rule?.title, result: resultOf(outcomesOf(steps)), event_ids: steps.map((e) => mask(e.id)),
      chain: chainOf(steps.map((e) => (e.agent_id ? { ...e, agent_id: fix(mask(e.agent_id)) } : e)), rule, show, (s) => Boolean(isArchived.get(s)?.archived)) };
  });
  const types = NEXT_TYPES.flatMap((type) => {
    const mine = findings.filter((f) => typeOf(f.rule_name ?? f.rule_id) === type);
    return mine.length ? [{ ...nextSteps(`${type}_`), rules: [...new Set(mine.map((f) => f.rule_name ?? f.rule_id))].sort() }] : [];
  });
  const rulesUsed = [...new Set(findings.map((f) => f.rule_id))].sort().map((id) => {
    const r = loaded.get(id);
    return r ? { id, name: r.name, title: r.title, level: r.level, file_sha256: sha256(readFileSync(r.path)) } : { id, loaded: false };
  });

  const secrets = new Map<string, { kinds: Set<string>; sessions: Set<string>; events: string[] }>();
  for (const e of timeline) for (const [fp, kinds] of (e.secret_fps ?? []).map((v) => fpKinds(v, e.secret_kinds))) {
    const s = secrets.get(fp) ?? { kinds: new Set(), sessions: new Set(), events: [] };
    kinds.forEach((k) => s.kinds.add(k));
    s.sessions.add(e.session_id);
    s.events.push(e.id);
    secrets.set(fp, s);
  }

  // The chain head the pack was built at (ADR 0015): `verify --head` later shows the index still holds it. null on an
  // index from before the chain, opened read-only so never upgraded.
  const chained = db.prepare("SELECT 1 FROM sqlite_master WHERE type = 'table' AND name = 'chain'").get();
  // The last run that evaluated every source of these sessions: a run's scope is `agent:root` (scan.ts), so a session
  // file is in it when `agent:file` sits under one. An older run (no scope) never matches, as in Store.lastRuleRun.
  const scoped = db.prepare("SELECT 1 FROM pragma_table_info('rule_runs') WHERE name = 'scope'").get();
  const sources = db.prepare(`SELECT DISTINCT s.agent || ':' || e.source_file AS v FROM events e JOIN sessions s
    ON s.session_id = e.session_id WHERE e.session_id ${IN}`).all(ids).map((r) => String(r.v));
  // On Windows the scope holds the root as C:\x and the event its file as C:/x, so compare them as paths.
  const under = (v: string, scope: string) => {
    const at = scope.indexOf(":") + 1;
    return v.slice(0, at) === scope.slice(0, at) && isInside(v.slice(at), scope.slice(at));
  };
  const run = !scoped || !sources.length ? undefined : db.prepare("SELECT rule_set_hash, scope FROM rule_runs WHERE scope IS NOT NULL ORDER BY id DESC")
    .all().find((r) => sources.every((v) => (JSON.parse(String(r.scope)) as string[]).some((sc) => under(v, sc))));
  const head = chained ? ((db.prepare("SELECT hash FROM chain ORDER BY seq DESC LIMIT 1").get()?.hash as string | undefined) ?? GENESIS) : null;

  return {
    schema: "retrohound.incident/0.1",
    tool: { name: "retrohound", version: TOOL_VERSION },
    selected: { kind: sel.kind, id: sel.id },
    anonymized: anonymize,
    index_head: head,
    rule_set_hash: run ? String(run.rule_set_hash) : null,
    rules: rulesUsed,
    sessions,
    counts: {
      events: timeline.length,
      sub_agent_events: timeline.filter((e) => e.agent_id).length,
      findings: findings.length,
      outcomes: outcomes(timeline),
    },
    rotate: [...secrets].sort(([a], [b]) => (a < b ? -1 : 1)).map(([fingerprint, s]) => ({
      fingerprint, kinds: [...s.kinds].sort(), sessions: s.sessions.size, event_ids: s.events,
    })),
    findings,
    next_steps: types,
    sub_agents: sessions.map((s) => {
      const es = timeline.filter((e) => e.session_id === s.session_id);
      const agents = [...new Set(es.flatMap((e) => (e.agent_id ? [e.agent_id] : [])))].sort();
      return {
        session_id: s.session_id,
        main: tally(es.filter((e) => !e.agent_id)),
        sub_agents: agents.map((agent_id) => {
          const mine = es.filter((e) => e.agent_id === agent_id);
          return { agent_id, parent_tool_use_id: mine.find((e) => e.parent_tool_use_id)?.parent_tool_use_id, ...tally(mine) };
        }),
      };
    }),
    provenance: files.map((r) => {
      const f = clean<{ path: string; sha256: string; first_seen: string; last_seen: string; gone_at?: string }>(r, fix);
      return { path: f.path, sha256: f.sha256, first_seen: f.first_seen, last_seen: f.last_seen, gone_at: f.gone_at ?? null };
    }),
    timeline,
  };
}
