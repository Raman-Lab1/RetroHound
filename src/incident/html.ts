// index.html of an incident pack: incident.json made readable, offline. No scripts, fonts or images, no links except the fixed project credit, and a CSP
// that forbids loading anything, since the text comes from transcripts an attacker may have shaped. Every cell is
// masked, then escaped (as src/outputs/wrapped.ts does). No whole-page mask pass: run over markup, a secret pattern
// can swallow tags (`token=abc</td></tr>...`), and every value is already masked.
import { mask } from "../normalize/mask.ts";
import { LEVELS, type Level } from "../normalize/types.ts";
import { actionOf, type Result } from "../outputs/group.ts";
import { visible } from "../outputs/table.ts";
import type { Pack } from "./pack.ts";

const ESC: Record<string, string> = { "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" };
export const h = (s: unknown) => visible(mask(String(s ?? ""))).replace(/[&<>"']/g, (c) => ESC[c]!);
export const count = (n: number, one: string) => `${h(n)} ${one}${n === 1 ? "" : "s"}`;
// The only links any report carries. A compile-time constant: nothing from a transcript is ever interpolated into it.
export const CREDIT = '<p><a href="https://github.com/Raman-Lab1/RetroHound" rel="noopener noreferrer">RetroHound</a> by <a href="https://github.com/Raman-kr1" rel="noopener noreferrer">Raman Kumar</a></p>';
export class Html { constructor(readonly s: string) {} } // a table cell already built from h()-escaped parts
// Coloured by what got through, in class names both pages style; the words alone already say it.
const RISK: Record<Result, string> = { ran: "bad", "partly blocked": "warn", "partly failed": "warn", unknown: "warn", failed: "mu", blocked: "ok" };
const whole = (s: string) => new Html(`<span>${h(s)}</span>`); // a short word that a narrow column must not break
export const resultHtml = (r: Result) => `<span class="${RISK[r]}">${h(r)}</span>`;
export const RESULT_NOTE = "<b>Result</b>: <b>ran</b>, every step went through; <b>failed</b>, every step ended in an error; <b>blocked</b>, every step was "
  + "stopped before it ran; <b>partly blocked</b> or <b>partly failed</b>, only some steps were, so others may have gone through; <b>unknown</b>, a step "
  + "was interrupted or has no recorded result, so it may have run.";
/** One cell. A time breaks only before the clock, a long name or path only after `_` or `/`; anything else long, anywhere. */
function cell(v: unknown): string {
  if (v instanceof Html) return `<td>${v.s}</td>`;
  const s = h(v);
  if (/^\d{4}-\d\d-\d\dT[\d:.]+Z$/.test(s)) return `<td><span>${s.slice(0, 11)}</span><wbr><span>${s.slice(11)}</span></td>`;
  return /\S{25}/.test(s) ? `<td class="l">${s.replace(/([_/])(?=\w)/g, "$1<wbr>")}</td>` : `<td>${s}</td>`;
}
export const TABLE_CSS = ".w{overflow-x:auto}th,td{overflow-wrap:break-word}td.l{overflow-wrap:anywhere;min-width:11em}td span{white-space:nowrap}";
export const table = (head: string[], rows: unknown[][], none = "<p>none</p>") => rows.length
  ? `<div class="w"><table><tr>${head.map((c) => `<th>${h(c)}</th>`).join("")}</tr>${rows.map((r) => `<tr>${r.map(cell).join("")}</tr>`).join("")}</table></div>`
  : none;
/** `note`: one line for a first-time reader; our own markup, never a value. */
const section = (title: string, body: string, note = "") => `<h2>${h(title)}</h2>${note && `<p class="mu">${note}</p>`}${body}`;
const list = (tag: "ol" | "ul", items: string[]) => `<${tag}>${items.map((x) => `<li>${h(x)}</li>`).join("")}</${tag}>`;
const agent = (id?: string) => (id ? `sub:${id.slice(0, 8)}` : "main");

const CSS = `body{margin:24px;font:14px/1.4 system-ui,sans-serif;color:#1b1f24;background:#fff}
h2{font-size:15px;margin:22px 0 6px}table{border-collapse:collapse;width:100%}
th,td{border:1px solid #d0d7de;padding:3px 6px;text-align:left;vertical-align:top}th{background:#f6f8fa;white-space:nowrap}
h3{font-size:14px;margin:12px 0 2px}ol,ul{margin:4px 0;padding-left:22px}details{margin:10px 0}summary{font-weight:600;margin-bottom:4px}
.mu{color:#59636e}.bad{color:#cf222e;font-weight:600}.warn{color:#9a6700}.ok{color:#1a7f37}${TABLE_CSS}`;

const CHAIN_ROWS = 20; // a mass delete can have hundreds of steps; incident.json has them all
const OPEN_CHAINS = 5;

function chainHtml(f: Pack["findings"][number], i: number): string {
  const c = f.chain!;
  const cut = c.steps.length - CHAIN_ROWS;
  const rows = c.steps.slice(0, CHAIN_ROWS).map((s, n) => [n + 1, s.ts, new Html(`<span>${h(s.session_id.slice(0, 8))}</span><br>${h(agent(s.agent_id))}`), s.action ?? s.tool_name ?? "-",
    new Html(resultHtml(s.result)), s.rule_step ? `${s.rule_step.number ? `part ${s.rule_step.number} of ${s.rule_step.of}: ` : ""}${s.rule_step.title}` : "not certain", s.link?.join("; ") ?? "first step"]);
  const e = c.exposure;
  return `<details${i < OPEN_CHAINS ? " open" : ""}><summary>${h(f.level)} · ${h(f.rule_name ?? f.rule_id)} · ${count(c.steps.length, "step")} · finding ${h(f.id.slice(0, 8))}</summary>`
    + table(["step", "time", "session, agent", "command, URL or file", "result", "matched part of the rule", "link to the step before"], rows)
    + (cut > 0 ? `<p>${count(cut, "more step")} in incident.json.</p>` : "")
    + (e ? `<p><b class="${e.status === "confirmed transfer" ? "bad" : "warn"}">${h(e.status[0]!.toUpperCase() + e.status.slice(1))}</b>. ${h(e.because)}</p>` : "")
    + (c.gaps.length ? `<p>What the record does not show:</p>${list("ul", c.gaps)}` : "") + "</details>";
}

export function renderIncidentHtml(p: Pack): string {
  const o = p.counts.outcomes;
  const marks = new Map<string, string[]>();
  for (const f of p.findings) for (const id of f.event_ids) marks.set(id, [...new Set([...(marks.get(id) ?? []), `${f.level} ${f.rule_name ?? f.rule_id}`])]);
  const rank = (l: string) => LEVELS.indexOf(l as Level);
  const worstFirst = [...p.findings].sort((a, b) => rank(b.level) - rank(a.level)); // stable: time order within a level
  const mine = (f: Pack["findings"][number]) => Number(f.id === p.selected.id);
  const chains = worstFirst.filter((f) => f.chain).sort((a, b) => mine(b) - mine(a)); // the finding asked for comes first
  const detail = (e: Pack["timeline"][number]) => e.command_line ?? e.url ?? e.target_path;
  const at = new Map(p.timeline.map((e, i) => [e.id, i]));
  const action = (f: Pack["findings"][number]) => actionOf(p.timeline[f.event_ids.reduce((n, id) => Math.max(n, at.get(id) ?? -1), -1)] ?? {}, 200);
  const did = (c: typeof o) => [c.blocked, c.success, c.error, c.unknown];
  const agentRows = p.sub_agents.flatMap((t) => [
    [t.session_id.slice(0, 8), "main", "", t.main.events, ...did(t.main.outcomes), t.main.first_ts, t.main.last_ts],
    ...t.sub_agents.map((a) => ["", `└ ${agent(a.agent_id)}`, a.parent_tool_use_id, a.events, ...did(a.outcomes), a.first_ts, a.last_ts]),
  ]);
  const body = [
    `<h1>RetroHound incident ${h(p.selected.id.slice(0, 8))}</h1>`,
    `<p>${h(p.selected.kind)} ${h(p.selected.id)} · ${h(p.tool.name)} ${h(p.tool.version)}${p.anonymized ? " · anonymized" : ""}</p>`,
    `<p>${count(p.counts.events, "event")} (${h(p.counts.sub_agent_events)} from sub-agents) · ${h(o.blocked)} blocked or interrupted · ${h(o.success)} succeeded · ${h(o.error)} failed · ${h(o.unknown)} without a result · ${count(p.counts.findings, "finding")} · ${count(p.rotate.length, "secret")} to rotate</p>`,
    section("Sessions", table(["session", "agent", "project", "first", "last", "events", "archived"], p.sessions.map((s) =>
      [s.session_id, s.agent, s.project_path, s.first_ts, s.last_ts, s.event_count, s.archived ? "yes: transcript gone, kept by the index" : "no"]))),
    section("Findings", table(["level", "result", "rule", "time", "session", "message", "command, URL or file", "events"], worstFirst.map((f) =>
      [whole(f.level), new Html(resultHtml(f.result)), f.rule_name ?? f.rule_id, f.ts, whole(f.session_id.slice(0, 8)), f.message, action(f) ?? "-", f.event_ids.length])), `What the detection rules flagged, worst first, and what happened to it. The command, URL or file is that of the finding's last step, cut at 200 characters; the timeline has all steps. ${RESULT_NOTE}`),
    section("How the steps connect", chains.map(chainHtml).join("\n") || "<p>none</p>",
      "Each finding with more than one step, in time order. A link says what the record shows two steps have in common. It does not prove that one caused the other: steps close in time can be unrelated. "
      + "<b>Possible exposure</b>: data may have left this computer. <b>Confirmed transfer</b>: the record shows the named file being sent, with exit code 0."),
    section("What to do next", p.next_steps.map((t) => `<h3>${h(t.title)}</h3><p class="mu">${h(t.rules.join(", "))}</p>${list("ol", t.steps)}`).join("") || "<p>none</p>",
      "By type of finding, for the rules named under each title."),
    section("Rotate these secrets (fingerprints, not values)", table(["fingerprint", "kinds", "sessions"], p.rotate.map((r) =>
      [r.fingerprint, r.kinds.join(", ") || "secret", r.sessions])),
      "Secrets seen in these sessions. The same fingerprint means the same secret; the value itself is never shown. "
      + "Only secrets whose text was recorded are listed: a secret file that a finding says was read or sent may hold more."),
    section("Agents", table(["session", "agent", "spawned by tool call", "events", "blocked or interrupted", "succeeded", "failed", "no result", "first", "last"], agentRows),
      "The main conversation, and each sub-agent it started."),
    section("Timeline", table(["time", "agent", "category", "tool", "detail", "outcome", "findings"], p.timeline.map((e) =>
      [e.ts, agent(e.agent_id), e.category, e.tool_name, detail(e),
        [e.outcome, e.denial_kind, e.denial_category].filter(Boolean).join(" "), (marks.get(e.id) ?? []).join("; ")])),
      "Every recorded event of these sessions, oldest first. The last column names the findings an event is part of."),
    section("Evidence provenance", table(["source file", "sha256", "first seen", "last seen", "gone at"], p.provenance.map((f) =>
      [f.path, f.sha256, f.first_seen, f.last_seen, f.gone_at ?? "-"])),
      `Rule set of the scan behind the findings: ${h(p.rule_set_hash ?? "not recorded")}. The transcript files behind this pack. A time under <b>gone at</b> means the file was missing at that scan; its events are kept in the index.`),
    `<footer>${CREDIT}</footer>`,
  ].join("\n");
  const csp = `<meta http-equiv="Content-Security-Policy" content="default-src 'none'; style-src 'unsafe-inline'">`;
  return `<!doctype html><html lang="en"><head><meta charset="utf-8">${csp}<meta name="viewport" content="width=device-width,initial-scale=1"><title>RetroHound incident ${h(p.selected.id.slice(0, 8))}</title><style>${CSS}</style></head><body>\n${body}\n</body></html>\n`;
}
