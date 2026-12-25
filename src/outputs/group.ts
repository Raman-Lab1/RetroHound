// Findings grouped by agent action: one command that trips six rules is one entry naming all six. Pure and additive:
// no finding is changed or dropped, and every input id is in exactly one group.
import { compareEvents } from "../engine/correlate.ts";
import type { Row } from "../engine/modifiers.ts";
import { mask } from "../normalize/mask.ts";
import { LEVELS, type AgentEvent, type Finding, type Level, type Outcome } from "../normalize/types.ts";

export type FindingGroup = {
  id: string; // the action's event id; the finding's when it has no events
  level: Level; // highest
  rule_ids: string[]; // distinct, highest level first, then id
  outcomes: Partial<Record<Outcome, number>>; // one per event_ids entry, so the counts add up to its length
  first_ts: string; // the first event's
  last_ts: string; // the action's
  session_id: string; // the action's
  agent_id?: string; // the action's; absent = the main agent
  event_ids: string[]; // distinct, in event order; the last one is the action
  finding_ids: string[]; // by time, then id
};
type Input = Pick<Finding, "id" | "rule_id" | "level" | "ts" | "session_id" | "events">;

const rank = (l: Level) => LEVELS.indexOf(l);
const asc = (a: string, b: string) => (a < b ? -1 : a > b ? 1 : 0);
const time = (ts: string) => {
  const t = Date.parse(ts);
  return Number.isNaN(t) ? -Infinity : t; // unparsable is earliest; two of them differ by NaN, so `||` goes on to the next key
};
/** The engine's order across streams (correlate.ts, rerank): time, then session, agent and seq. */
const byTime = (a: AgentEvent, b: AgentEvent) =>
  time(a.ts) - time(b.ts) || compareEvents(a as Row, b as Row) || asc(a.id, b.id) || asc(a.ts, b.ts);
/** The step that completed the finding. events[] is in (session, agent, seq) order, which is not time order. */
const latest = (es: AgentEvent[]) => es.reduce((a, b) => (byTime(a, b) < 0 ? b : a));
/** A finding's distinct step ids in time order, to number them: `step 2 of 2`. The last one is the action. */
export const stepIds = (es: AgentEvent[]) => [...new Set([...es].sort(byTime).map((e) => e.id))];

// The denials that mean the call never started. Any other kind (interrupted, cancelled, a Codex abort reason) stopped a
// call that may have been running, so it is not "blocked" to a reader. The stored outcome stays as it is.
const NEVER_RAN = new Set(["permission-rule", "automode-blocked", "user-rejected", "declined", "deny"]); // deny: Codex's guardian
type Step = Pick<AgentEvent, "outcome" | "denial_kind">;
const shownOutcome = ({ outcome = "unknown", denial_kind: kind }: Step): Outcome =>
  outcome === "blocked" && kind && !NEVER_RAN.has(kind) ? "unknown" : outcome;

const CERTAINTY: Outcome[] = ["blocked", "unknown", "error", "success"]; // copies disagree: never hide that it went through, or may have

function outcomesById(findings: Input[]): Map<string, Outcome> {
  const out = new Map<string, Outcome>();
  for (const f of findings) for (const e of f.events) {
    const o = shownOutcome(e);
    if (CERTAINTY.indexOf(o) >= CERTAINTY.indexOf(out.get(e.id) ?? "blocked")) out.set(e.id, o);
  }
  return out;
}

/** Every distinct event of the findings in event order, by its latest copy: the action comes last. */
function stepsOf(fs: Input[]): AgentEvent[] {
  const steps = new Map<string, AgentEvent>();
  for (const e of fs.flatMap((f) => f.events).sort(byTime)) {
    steps.delete(e.id); // a later copy moves to the end
    steps.set(e.id, e);
  }
  return [...steps.values()];
}

/** `fs`: the findings of one action, in time order. */
function toGroup(fs: Input[], outcomeOf: Map<string, Outcome>): FindingGroup {
  const levels = new Map<string, Level>(); // rule -> its highest level here
  for (const f of fs) if (rank(f.level) >= rank(levels.get(f.rule_id) ?? f.level)) levels.set(f.rule_id, f.level);
  const rules = [...levels].sort(([a, x], [b, y]) => rank(y) - rank(x) || asc(a, b));
  const steps = stepsOf(fs);
  const outcomes: FindingGroup["outcomes"] = {};
  for (const e of steps) outcomes[outcomeOf.get(e.id)!] = (outcomes[outcomeOf.get(e.id)!] ?? 0) + 1;
  const action = steps.at(-1) ?? fs[0]!;
  const agent = steps.at(-1)?.agent_id;
  return {
    id: action.id, level: rules[0]![1], rule_ids: rules.map(([id]) => id), outcomes, first_ts: (steps[0] ?? action).ts, last_ts: action.ts,
    session_id: action.session_id, ...(agent ? { agent_id: agent } : {}), event_ids: steps.map((e) => e.id), finding_ids: fs.map((f) => f.id),
  };
}

/** One group per action, highest level first, then newest. Input order never matters. */
export function groupFindings(findings: Input[]): FindingGroup[] {
  const buckets = new Map<string, Input[]>();
  for (const f of [...findings].sort((a, b) => time(a.ts) - time(b.ts) || asc(a.id, b.id))) {
    const key = f.events.length ? `event:${latest(f.events).id}` : `finding:${f.id}`;
    buckets.get(key)?.push(f) ?? buckets.set(key, [f]);
  }
  const outcomeOf = outcomesById(findings);
  return [...buckets.values()].map((fs) => toGroup(fs, outcomeOf)).sort((a, b) =>
    rank(b.level) - rank(a.level) || time(b.last_ts) - time(a.last_ts) || asc(a.id, b.id) || asc(a.finding_ids[0]!, b.finding_ids[0]!));
}

/** What a step did, on one line: its command, URL or file, cut at `max` with `...`. Spaces are collapsed before the cut, so
 * padding cannot hide the rest, and it is masked before it, since half a secret no longer looks like one. `clipped`: the
 * caller read only the start of the text. */
export function actionOf(e: { command_line?: string | null; url?: string | null; target_path?: string | null }, max: number, clipped = false): string | undefined {
  const flat = (e.command_line ?? e.url ?? e.target_path ?? "").replace(/\s+/g, " ").trim();
  const s = mask(flat.slice(0, ACTION_READ));
  return clipped || flat.length > ACTION_READ || s.length > max ? `${s.slice(0, max).replace(/[\uD800-\uDBFF]$/, "")}...` : s || undefined; // never half an emoji
}
export const ACTION_READ = 2000; // characters masked, so a huge command costs little

export type Outcomes = FindingGroup["outcomes"];
/** What happened, in plain words. "blocked" only when every step was: one step that got through must never hide. */
export type Result = "ran" | "failed" | "blocked" | "partly blocked" | "partly failed" | "unknown";

/** Pass `denial_kind` too: without it an interrupted step counts as blocked. */
export function outcomesOf(events: Step[]): Outcomes {
  const out: Outcomes = {};
  for (const o of events.map(shownOutcome)) out[o] = (out[o] ?? 0) + 1;
  return out;
}

export function resultOf(o: Outcomes): Result {
  const { success = 0, error = 0, blocked = 0, unknown = 0 } = o;
  if (blocked) return success || error || unknown ? "partly blocked" : "blocked";
  if (unknown || !(success || error)) return "unknown"; // a step without a result: do not claim it ran or failed
  return success && error ? "partly failed" : success ? "ran" : "failed";
}
