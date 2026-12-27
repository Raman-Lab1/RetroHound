// `wrapped` card: pure data -> one self-contained HTML string, an SVG image, or plain text. No assets, no scripts, works
// offline. Every string is masked, then escaped. No whole-document mask pass: run over markup, a secret pattern can
// swallow tags, and every value is already masked.
import { CREDIT } from "../incident/html.ts";
import { mask } from "../normalize/mask.ts";
import { plural, term, visible } from "./table.ts";

export type WrappedData = {
  sessions: number;
  first?: string; // days of the first and last event, not the search window
  last?: string;
  high: number; // findings, high and critical
  lower: number; // the other findings
  suppressed: number; // findings the ignore file hides; in no other number here
  top?: { title: string; level: string; count: number };
  finished: number; // commands with a recorded result, failed ones included
  stopped: number; // steps of any kind that were refused, so never ran
  rules?: number; // rules that can report; absent when the last scan used another rule set
  details?: { // --show-details only: these name projects, hosts and commands
    domains: { name: string; count: number }[];
    riskiest?: { session: string; project: string; findings: number; level: string };
    command?: { text: string; rule: string; level: string };
  };
};

const CTA = "Check yours: npx retrohound scan";

/** The words of the card, the same in every format. */
function words(d: WrappedData): { headline: string; dates: string; facts: string[] } {
  const result = d.high ? plural(d.high, "high-risk finding")
    : d.lower ? `nothing high-risk found, ${plural(d.lower, "smaller finding")}` : "no rule matched";
  const hidden = d.suppressed ? `, not counting ${plural(d.suppressed, "finding")} my ignore file hides` : "";
  const activity = [
    ...(d.finished ? [`${plural(d.finished, "command")} finished`] : []),
    ...(d.stopped ? [`${plural(d.stopped, "step")} ${d.stopped === 1 ? "was stopped before it" : "were stopped before they"} ran`] : []),
  ].join(", ");
  const checked = d.rules === undefined ? "" : `${plural(d.rules, "rule")} ${d.rules === 1 ? "was" : "were"} checked`;
  const facts = [
    d.top ? `Top finding: ${d.top.title} (${d.top.level}, ${plural(d.top.count, "time")})` : checked,
    activity,
    !d.top ? "This is not proof that nothing happened"
      : !d.high ? checked : d.lower ? `${plural(d.lower, "more finding")} ${d.lower === 1 ? "is" : "are"} medium or lower` : "",
  ];
  return {
    headline: `I checked ${plural(d.sessions, "AI coding agent session")}: ${result}${hidden}.`,
    dates: !d.first ? "" : d.first === d.last ? d.first : `${d.first} to ${d.last}`,
    facts: facts.filter(Boolean),
  };
}

export function wrappedText(d: WrappedData): string {
  const { headline, dates, facts } = words(d);
  return [headline, ...(dates ? [dates] : []), ...facts.map((f) => `- ${f}`), CTA].map((l) => term(mask(l))).join("\n") + "\n";
}

const ESC: Record<string, string> = { "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" };
const esc = (s: string) => visible(s).replace(/[&<>"']/g, (c) => ESC[c]!);
const h = (s: string | number) => esc(mask(String(s)));
const accent = (d: WrappedData) => (d.high ? "#ff7b72" : d.lower ? "#e3b341" : "#56d364");

/** Lines of at most `max` characters, at most `rows` of them; what does not fit ends in an ellipsis. */
function wrap(s: string, max: number, rows: number): string[] {
  const lines: string[] = [];
  for (const w of s.split(" ")) {
    const last = lines.at(-1);
    if (last !== undefined && `${last} ${w}`.length <= max) lines[lines.length - 1] = `${last} ${w}`;
    else lines.push(w);
  }
  const cut = lines.length > rows ? [...lines.slice(0, rows - 1), lines.slice(rows - 1).join(" ")] : lines;
  return cut.map((l) => (l.length > max ? `${l.slice(0, max - 1)}…` : l));
}

// SVG share card, 1200x630: system fonts only, no scripts/images, no links except the fixed project credit (plain text here, not clickable). Convert to PNG with any tool you like.
export function renderWrappedSvg(d: WrappedData): string {
  const { headline, dates, facts } = words(d);
  const text = (y: number, size: number, fill: string, s: string, more = "") => `<text x="72" y="${y}" font-size="${size}" fill="${fill}"${more}>${esc(s)}</text>`;
  // Characters per line for 1060 px, from a mean width of 0.58 em (bold) and 0.53 em: an SVG has no line breaks of its own.
  const big = wrap(mask(headline), 32, 9);
  const [size, lines] = big.length <= 3 ? [56, big] : [42, wrap(mask(headline), 43, 4)];
  let y = 150;
  const out = [text(76, 24, "#8b93a7", "RetroHound Wrapped")];
  for (const l of lines) out.push(text(y, size, "#e8e8ea", l, ' font-weight="700"')), (y += size * 1.2);
  if (dates) out.push(text(y, 24, "#8b93a7", mask(dates)));
  y += 56;
  for (const f of facts) for (const l of wrap(mask(f), 76, 2)) out.push(text(y, 26, "#e8e8ea", l)), (y += 38);
  return `<?xml version="1.0" encoding="UTF-8"?>\n<svg xmlns="http://www.w3.org/2000/svg" width="1200" height="630" viewBox="0 0 1200 630" role="img" font-family="system-ui, -apple-system, 'Segoe UI', sans-serif">`
    + `<title>${h(headline)}</title><rect width="1200" height="630" fill="#181b22"/><rect width="12" height="630" fill="${accent(d)}"/>${out.join("")}`
    + text(570, 24, accent(d), CTA) + text(602, 16, "#8b93a7", "github.com/Raman-Lab1/RetroHound · github.com/Raman-kr1") + `</svg>\n`;
}

const CSS = `body{margin:0;background:#0f1115;color:#e8e8ea;font:18px/1.5 system-ui,sans-serif;padding:24px}
.card{max-width:760px;margin:auto;background:#181b22;border-left:6px solid;border-radius:14px;padding:28px;overflow-wrap:anywhere}
.card>*{color:#e8e8ea}h1{margin:0 0 8px;line-height:1.2}h2{font-size:15px;margin:22px 0 6px}
.card .mu{color:#8b93a7;margin:0 0 8px}ul,ol{margin:0;padding-left:20px}
code{display:block;background:#0f1115;padding:10px;border-radius:8px}a{color:#8ab4ff}`;

function detailsHtml({ domains, riskiest: r, command: c }: NonNullable<WrappedData["details"]>): string {
  const section = (title: string, body: string) => `<section><h2>${title}</h2>${body}</section>`;
  return [
    ...(domains.length ? [section("Top domains", `<ol>${domains.map((x) => `<li>${h(x.name)} (${h(x.count)})</li>`).join("")}</ol>`)] : []),
    ...(r ? [section("Riskiest session", `<p>${h(r.session)} in ${h(r.project)}: ${h(plural(r.findings, "finding"))}, worst ${h(r.level)}</p>`)] : []),
    ...(c ? [section("Riskiest command", `<code>${h(c.text)}</code><p>${h(c.rule)} (${h(c.level)})</p>`)] : []),
  ].join("");
}

export function renderWrapped(d: WrappedData): string {
  const { headline, dates, facts } = words(d);
  const body = `<p class="mu">RetroHound Wrapped</p><h1>${h(headline)}</h1>${dates ? `<p class="mu">${h(dates)}</p>` : ""}`
    + `<ul>${facts.map((f) => `<li>${h(f)}</li>`).join("")}</ul>${d.details ? detailsHtml(d.details) : ""}<p>${CTA}</p>`;
  return `<!doctype html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><meta http-equiv="Content-Security-Policy" content="default-src 'none'; style-src 'unsafe-inline'; base-uri 'none'; form-action 'none'"><title>RetroHound Wrapped</title><style>${CSS}</style></head><body><div class="card" style="border-color:${accent(d)}">${body}${CREDIT}</div></body></html>\n`;
}
