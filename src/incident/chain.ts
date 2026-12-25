// How the steps of one finding connect (docs/incident.md, "Chains"). Everything here is read off the stored events and the
// loaded rule. A link says what two steps have in common, never that one caused the other.
import type { Rule } from "../engine/load.ts";
import { fpKinds } from "../normalize/mask.ts";
import { isAbsoluteAny, pathKey } from "../normalize/paths.ts";
import type { AgentEvent } from "../normalize/types.ts";
import { outcomesOf, resultOf, stepIds, type Result } from "../outputs/group.ts";

export type RuleStep = { name?: string; title: string; number?: number; of?: number };
export type ChainStep = {
  event_id: string; ts: string; session_id: string; agent_id?: string; tool_name?: string; action?: string; result: Result;
  rule_step?: RuleStep; // the part of the rule this event met, where that is certain
  link?: string[]; // what ties it to the step before; absent on the first
};
export type Exposure = { status: "possible exposure" | "confirmed transfer"; because: string };
export type Chain = { steps: ChainStep[]; exposure?: Exposure; gaps: string[] };
type Shown = Pick<ChainStep, "tool_name" | "action">;

const UNITS: [number, string][] = [[86_400_000, "d"], [3_600_000, "h"], [60_000, "min"], [1000, "s"]];
/** `4 min`, `1 h 30 min`: the largest unit that fits and the next one, rounded down. */
function span(ms: number): string {
  const i = UNITS.findIndex(([u]) => ms >= u);
  if (i < 0) return "under 1 s";
  const [[u, name], next] = [UNITS[i]!, UNITS[i + 1]];
  const rest = next ? Math.floor((ms % u) / next[0]) : 0;
  return `${Math.floor(ms / u)} ${name}${rest ? ` ${rest} ${next![1]}` : ""}`;
}

const part = (r: Rule, number?: number, of?: number): RuleStep => ({ name: r.name, title: r.title.replace(/^Helper, /, ""), number, of });
/** Which part of the rule event `i` of `n` met. An ordered rule takes its parts in time order, so the position says it. With
 * fewer events than parts one event met several, and only the two ends are certain. A `temporal` rule takes any order. */
function ruleStep(rule: Rule | undefined, i: number, n: number): RuleStep | undefined {
  if (rule?.kind !== "correlation" || rule.rules.some((r) => r.kind !== "detection")) return undefined;
  const of = rule.rules.length;
  if (rule.type === "event_count") return of === 1 ? part(rule.rules[0]!) : undefined;
  if (rule.type !== "temporal_ordered" || n > of) return undefined;
  const at = i === 0 ? 0 : i === n - 1 ? of - 1 : n === of ? i : -1;
  return at < 0 ? undefined : part(rule.rules[at]!, at + 1, of);
}

const KEYS: Record<string, string> = { tool_name: "tool", command_line: "command", target_path: "file", url: "URL", attribution: "skill, plugin or MCP server" };

function linkOf(prev: AgentEvent, e: AgentEvent, first: AgentEvent, rule: Rule | undefined): string[] {
  const same = prev.session_id === e.session_id;
  const out = [same ? "same session" : prev.project_path && prev.project_path === e.project_path ? "same project, another session" : "another session"];
  if (!same || prev.agent_id !== e.agent_id) {
    out.push(!e.agent_id ? "in the main conversation" : e.parent_tool_use_id ? `in sub-agent ${e.agent_id}, started by tool call ${e.parent_tool_use_id}`
      : `in sub-agent ${e.agent_id}; the record does not say which call started it`);
  } else if (e.agent_id) out.push("same sub-agent");
  const gap = Date.parse(e.ts) - Date.parse(prev.ts);
  out.push(Number.isNaN(gap) ? "time not recorded" : gap === 0 ? "at the same time" : `${span(Math.abs(gap))} later`);
  if (rule?.kind !== "correlation") return out;
  if (Math.abs(Date.parse(e.ts) - Date.parse(first.ts)) <= rule.timespanMs) out.push(`within the rule's ${span(rule.timespanMs)} window`);
  const keys = rule.groupBy.filter((k) => KEYS[k] && e[k as keyof AgentEvent] && e[k as keyof AgentEvent] === prev[k as keyof AgentEvent]);
  if (keys.length) out.push(`same ${keys.map((k) => KEYS[k]).join(", ")}`);
  return out;
}

/** The words of a line that is one plain command: no variable, glob, pipe, redirect, second command or subshell. */
function words(line = ""): string[] | undefined {
  const re = /[ \t]*((?:[\w@%+=:,./~-]|"[^"`$\\\n]*"|'[^'\n]*')+)(?=[ \t]|$)/y;
  const s = line.trim(), out: string[] = [];
  if (/["'=@]~/.test(s)) return undefined; // the shell keeps this `~` as it is, so it names no file under home
  while (re.lastIndex < s.length) {
    const m = re.exec(s);
    if (!m) return undefined;
    out.push(m[1]!.replace(/"([^"]*)"|'([^']*)'/g, "$1$2"));
  }
  return out;
}

const LOCAL = /^(?:localhost|.*\.localhost|127\..*|0\.0\.0\.0|\[?::1\]?)\.?$/i;
/** The one file a plain curl or scp command sends to another host. An option not listed here could change what is sent (or
 * send nothing, as --help does), so it gives no answer. */
export function uploadedFile(line?: string): string | undefined {
  const [tool, ...args] = words(line) ?? [];
  const files: string[] = [], hosts: string[] = [];
  for (let i = 0; i < args.length; i++) {
    const w = args[i]!, v = args[i + 1] ?? "";
    if (tool === "curl") {
      if (/^-[fsSv]+$/.test(w)) continue;
      if (/^(?:-T|--upload-file)$/.test(w)) files.push(args[++i] ?? "");
      else if (/^(?:-d|--data|--data-binary)$/.test(w) && v.startsWith("@")) files.push(args[++i]!.slice(1));
      else if (/^(?:-F|--form)$/.test(w) && /^[\w-]+=@[^;,]+$/.test(v)) files.push(args[++i]!.replace(/^[\w-]+=@/, ""));
      else if (/^https?:/i.test(w) && URL.canParse(w)) hosts.push(new URL(w).hostname);
      else return undefined;
    } else if (tool === "scp") {
      const to = /^(?:[\w.-]+@)?([\w.-]{2,}):/.exec(w)?.[1]; // one letter is a Windows drive
      if (/^-[Cpqrv46]+$/.test(w)) continue;
      if (w === "-P" || w === "-i") i++;
      else if (w.startsWith("-") || (to && i < args.length - 1)) return undefined;
      else (to ? hosts : files).push(to ?? w);
    } else return undefined;
  }
  return files.length === 1 && hosts.length === 1 && files[0] && !LOCAL.test(hosts[0]!) ? files[0] : undefined;
}

/** The one file a step names: its path, or the only argument of a plain command (`cat ~/.aws/credentials`). */
function fileOf(e: AgentEvent): string | undefined {
  const w = words(e.command_line);
  return e.target_path ?? (w?.length === 2 ? w[1] : undefined);
}


/** For a rule about data leaving. "Confirmed" only when the last step is a plain upload of the file an earlier step named, by
 * absolute path, that ended with exit code 0. Relative paths prove nothing: the folder of a command is not recorded. */
function exposureOf(es: AgentEvent[], rule: Rule | undefined, archived: (session: string) => boolean): Exposure | undefined {
  if (rule?.kind !== "correlation" || !rule.tags.includes("attack.exfiltration")) return undefined;
  const ordered = rule.type === "temporal_ordered";
  const last = es.at(-1)!;
  const result = resultOf(outcomesOf(ordered ? [last] : es));
  if (result === "blocked") return undefined;
  const status = "possible exposure";
  const file = ordered ? uploadedFile(last.command_line) : undefined;
  const from = file && isAbsoluteAny(file) ? es.slice(0, -1).findIndex((e) => {
    const f = fileOf(e);
    return f !== undefined && isAbsoluteAny(f) && pathKey(f) === pathKey(file);
  }) : -1;
  if (from < 0) {
    const failed = ordered && result === "failed" ? " The last step ended in an error, so it may have sent nothing." : "";
    return { status, because: `The record shows a request or a send, not what it carried, so it cannot show whether a secret left.${failed}` };
  }
  const names = `Step ${es.length} uploads the file that step ${from + 1} names`;
  if (result !== "ran") return { status, because: `${names}, but it ${result === "failed" ? "ended in an error" : "has no recorded result"}: it may have sent nothing, a part or all of it.` };
  // Up to claude-code/v5 a command only started in the background was a success too, and a transcript that is gone is never read again.
  if (last.agent === "claude_code" && archived(last.session_id)) return { status, because: `${names} and is recorded as a success, but its transcript is gone and an older version may have recorded only that the command started.` };
  return { status: "confirmed transfer", because: `${names}, and it ended with exit code 0. That shows the file was sent, not what the other side did with it.` };
}

/** The steps of a finding in time order, or undefined for a finding of one event. `show` gives a step's tool and command as
 * the pack may print them; `archived` says whether a session's transcript is gone. */
export function chainOf(events: AgentEvent[], rule: Rule | undefined, show: (e: AgentEvent) => Shown, archived: (session: string) => boolean): Chain | undefined {
  const byId = new Map(events.map((e) => [e.id, e]));
  const es = stepIds(events).map((id) => byId.get(id)!);
  // seq is the order inside one stream, where a clock may step back
  if (rule?.kind === "correlation" && rule.groupBy.includes("agent_id")) es.sort((a, b) => a.seq - b.seq);
  if (es.length < 2) return undefined;
  const seen = new Map<string, number>(); // secret fingerprint -> the first step that held it
  const gaps: string[] = [];
  const steps = es.map((e, i): ChainStep => {
    const link = i ? linkOf(es[i - 1]!, e, es[0]!, rule) : undefined;
    for (const fp of new Set((e.secret_fps ?? []).map((v) => fpKinds(v)[0]))) {
      if (seen.has(fp)) link?.push(`same secret fingerprint as step ${seen.get(fp)}: ${fp}`);
      else seen.set(fp, i + 1);
    }
    const result = resultOf(outcomesOf([e]));
    if (result === "unknown") gaps.push(`Step ${i + 1} ${e.denial_kind ? "was interrupted" : "has no recorded result"}, so it may have run in full, in part or not at all.`);
    return { event_id: e.id, ts: e.ts, session_id: e.session_id, agent_id: e.agent_id, ...show(e), result, rule_step: ruleStep(rule, i, es.length), link };
  });
  const sessions = [...new Set(es.map((e) => e.session_id))];
  if (sessions.length > 1) gaps.push("The steps are in different sessions. The index holds no parent session (Claude Code records none), so nothing shows that one session started the other: they may be unrelated.");
  for (const s of sessions.filter(archived)) gaps.push(`The transcript of session ${s} is gone. Its steps come from the index alone.`);
  if (!rule) gaps.push("The rule behind this finding is not loaded, so its window and its parts are not shown.");
  else if (rule.kind === "correlation" && rule.type === "temporal") {
    gaps.push(`The rule takes its parts in any order, and the record does not say which step met which: ${rule.rules.map((r) => part(r).title).join("; ")}.`);
  } else if (rule.kind === "correlation" && rule.type === "temporal_ordered" && es.length < rule.rules.length) {
    gaps.push(`The rule has ${rule.rules.length} parts and this finding ${es.length} steps, so one step met more than one part.`);
  }
  return { steps, exposure: exposureOf(es, rule, archived), gaps };
}
