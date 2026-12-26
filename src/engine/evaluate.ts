// Runs compiled rules over events. Generic on purpose: ADR 0006 feeds it raw parser events and DB rows alike, so it
// reads fields by name and knows nothing of the store, the collector or masking.
import { compareEvents, occurrence, runCorrelation, type CorrelationRule, type Occurrence } from "./correlate.ts";
import type { DetectionRule, Rule } from "./load.ts";
import { resetFieldCache, type Row } from "./modifiers.ts";
import { PROVENANCE_FIELD, setProvenance } from "./provenance.ts";

/** `events` are in contract order, (session_id, agent_id, seq), without repeats. `events[0]` is the primary event. */
export type Match<E> = { rule: Rule; events: E[] };

/** Every rule the given ones need, references before the rules that use them. */
function executionOrder(rules: Rule[]): Rule[] {
  const seen = new Set<Rule>();
  const visit = (rule: Rule) => {
    if (seen.has(rule)) return;
    if (rule.kind === "correlation") rule.rules.forEach(visit);
    seen.add(rule);
  };
  rules.forEach(visit);
  return [...seen];
}

/** Rules that can fire on a category, in load order, so an event only meets the rules of its own category. */
function bucketByCategory(rules: DetectionRule[]): Map<string, DetectionRule[]> {
  const buckets = new Map<string, DetectionRule[]>();
  for (const rule of rules) {
    if (rule.category && !buckets.has(rule.category)) {
      buckets.set(rule.category, rules.filter((r) => !r.category || r.category === rule.category));
    }
  }
  return buckets;
}

function contractOrder<E extends object>(events: readonly E[]): readonly E[] {
  for (let i = 1; i < events.length; i++) {
    if (compareEvents(events[i - 1] as Row, events[i] as Row) > 0) return [...events].sort((a, b) => compareEvents(a as Row, b as Row));
  }
  return events;
}

/** What every given rule, and every rule they need, fired on. */
function fire(rules: Rule[], events: readonly object[]): Map<Rule, Occurrence[]> {
  const order = executionOrder(rules);
  const detections = order.filter((r) => r.kind === "detection");
  const correlations = order.filter((r): r is CorrelationRule => r.kind === "correlation");
  const buckets = bucketByCategory(detections);
  const uncategorised = detections.filter((r) => !r.category);
  const hits = new Map<Rule, Occurrence[]>(detections.map((r) => [r, []]));

  const ordered = contractOrder(events);
  setProvenance(detections.some((r) => r.fields.includes(PROVENANCE_FIELD)) ? (ordered as readonly Row[]) : undefined); // ADR 0017
  for (const event of ordered) {
    const ev = event as Row;
    let occ: Occurrence | null = null; // shared, so a correlation can tell one event from two
    for (const rule of buckets.get(ev.category as string) ?? uncategorised) {
      if (rule.service !== undefined && ev.agent !== rule.service) continue;
      if (rule.matches(ev)) hits.get(rule)!.push((occ ??= occurrence(ev)));
    }
  }
  resetFieldCache();
  setProvenance();

  for (const rule of correlations) hits.set(rule, runCorrelation(rule, hits));
  return hits;
}

const emit = <E>(rules: Rule[], hits: Map<Rule, Occurrence[]>): Match<E>[] =>
  rules.filter((rule) => !rule.silenced).flatMap((rule) => hits.get(rule)!.map((o) => ({ rule, events: [...o.events] as E[] })));

/** Every rule over `events`, which must hold all sessions a project-scoped correlation is to join. */
export const evaluate = <E extends object>(rules: Rule[], events: readonly E[]): Match<E>[] => emit(rules, fire(rules, events));

/** Grouped by project_path without session_id, or built on such a rule: no single session can decide it (ADR 0004). */
export const crossSession = (rule: Rule): boolean =>
  rule.kind === "correlation" && (!rule.groupBy.includes("session_id") || rule.rules.some(crossSession));

/** One firing, inside one session, of a rule that a cross-session rule joins. `at` is the event it completed on. */
export type Step<E> = { rule: Rule; at: E; events: E[] };

/** One session: the matches of every rule it can decide alone, and the steps `evaluateSteps` joins across sessions. */
export function evaluateSession<E extends object>(rules: Rule[], events: readonly E[]): { matches: Match<E>[]; steps: Step<E>[] } {
  const own = rules.filter((r) => !crossSession(r));
  const joined = new Set(rules.filter(crossSession).flatMap((r) => (r as CorrelationRule).rules).filter((r) => !crossSession(r)));
  const hits = fire(own, events);
  const steps = [...joined].flatMap((rule) =>
    hits.get(rule)!.filter((o) => o.at.project_path).map((o) => ({ rule, at: o.at as E, events: [...o.events] as E[] })));
  return { matches: emit(own, hits), steps };
}

/** The cross-session rules over the steps of many sessions. An event in several steps must be one object. */
export function evaluateSteps<E extends object>(rules: Rule[], steps: Step<E>[]): Match<E>[] {
  const cross = rules.filter(crossSession);
  const hits = new Map<Rule, Occurrence[]>(executionOrder(cross).map((r) => [r, []]));
  const single = new Map<E, Occurrence>(); // shared, as in `fire`: a correlation tells one event from two by it
  for (const { rule, at, events } of steps) {
    const make = () => ({ ...occurrence(at as Row), events: events as Row[] });
    const occ = events.length > 1 ? make() : (single.get(at) ?? single.set(at, make()).get(at)!);
    hits.get(rule)?.push(occ);
  }
  for (const rule of executionOrder(cross)) if (crossSession(rule)) hits.set(rule, runCorrelation(rule as CorrelationRule, hits));
  return emit(cross, hits);
}
