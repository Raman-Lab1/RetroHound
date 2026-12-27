// The footprint page from hand-built Footprint objects (no index): loads and runs nothing, escapes hostile values
// everywhere, masks secrets, and renders an empty index and a full year of activity.
import { describe, expect, test } from "bun:test";
import { renderFootprint } from "../../src/footprint/html.ts";
import { CREDIT } from "../../src/incident/html.ts";
import type { Footprint, Seen } from "../../src/footprint/types.ts";

const KEY = "AKIA" + "ABCDEFGHIJKLMNOP"; // placeholder in the AWS key shape, split so no file holds it whole
const EVIL = "</details><script>alert(1)</script>";
const QUOTED = `0123abcd" onmouseover="x`; // breaks out of title="..." unless escaped
const T0 = "2026-10-01T09:00:00Z";
const T1 = "2026-11-09T17:00:00Z";
const seen = (name: string, more: Partial<Seen> = {}): Seen =>
  ({ name, events: 10, sessions: 2, blocked: 1, sub_agent: 4, first_ts: T0, last_ts: T1, ...more });
const days = (n: number) => Array.from({ length: n }, (_, i) =>
  ({ day: new Date(Date.UTC(2025, 10, 11) + i * 864e5).toISOString().slice(0, 10), events: 1 + (i % 7) * 3, blocked: i % 5 ? 0 : 1, findings: i % 11 ? 0 : 2 }));

export function sample(): Footprint {
  return {
    generated_at: T1, tool_version: "0.2.0",
    trust: { chain: { entries: 1234, head: "9f2c4e6a8b0d1f3e5a7c9e1b3d5f7a9c" }, files: { indexed: 48, gone: 6 },
      archived_sessions: 3, retention_days: 30, first_ts: T0, last_ts: T1 },
    totals: { agents: 2, projects: 3, sessions: 9, events: 4321, sub_agent_events: 1100, blocked: 17, secrets: 2,
      findings: { informational: 4, low: 3, medium: 2, high: 1, critical: 1 } },
    activity: days(40),
    agents: [{ agent: "claude-code", sessions: 7, events: 4000, projects: [
      { project: `/home/dev/${EVIL}`, sessions: 2, events: 900, blocked: 5, findings: 3, worst: "critical", list: [
        { session_id: QUOTED, first_ts: T0, last_ts: T1, events: 600, blocked: 5, findings: 3, worst: "critical", archived: true,
          sub_agents: [{ agent_id: "a1b2c3d4e5f60718", events: 120, blocked: 2 }] },
        { session_id: "fedcba9876543210", first_ts: T0, last_ts: T1, events: 300, blocked: 0, findings: 0, archived: false, sub_agents: [] }] },
      { project: "-", sessions: 5, events: 3100, blocked: 0, findings: 1, worst: "medium", list: [] }] },
    { agent: "codex", sessions: 2, events: 321, projects: [] }],
    tools: { mcp_servers: [seen("filesystem"), seen("browser", { blocked: 0 })],
      hooks: [seen(`curl example.invalid -H "x-api-key: ${KEY}"`, { detail: "hook:PreToolUse" })], attributions: [seen("skill:review")] },
    domains: [seen("example.invalid", { events: 40 }), seen("192.0.2.10", { events: 5 })],
    secrets: [{ fingerprint: "fp:3a7d19c2", kinds: ["aws_access_key"], sessions: 2, sub_agents: 1, projects: ["/home/dev/app"],
      domains: ["example.invalid"], first_ts: T0, last_ts: T1 }],
    modes: [{ mode: "default", events: 3000, sessions: 8, sub_agent: 900 }, { mode: "bypassPermissions", events: 1200, sessions: 2, sub_agent: 200 },
      { mode: "auto", events: 121, sessions: 1, sub_agent: 0 }],
    blocked: { kinds: [{ name: "user_denied", count: 12 }], categories: [{ name: "process_creation", count: 17 }] },
    findings: [{ level: "critical", rule: "Cloud key in command", ts: T1, session_id: QUOTED, project: "/home/dev/app", agent_id: "a1b2c3d4e5f60718",
      message: `ran: aws configure set aws_access_key_id ${KEY}` }, { level: "low", rule: EVIL, ts: T0, session_id: "fedcba9876543210", project: "-", message: "ok" }],
    finding_groups: [{ level: "critical", rules: ["Cloud key in command", EVIL], findings: 6, first_ts: T0, last_ts: T1, steps: 3, outcomes: { success: 2, blocked: 1 },
      session_id: QUOTED, agent_id: "a1b2c3d4e5f60718", project: "/home/dev/app", message: `ran: aws configure set aws_access_key_id ${KEY}` },
    { level: "low", rules: [EVIL], findings: 1, first_ts: T0, last_ts: T0, steps: 1, outcomes: { unknown: 1 }, session_id: "fedcba9876543210", project: "-", message: "ok" }],
    omitted: { sessions: 0, findings: 9, finding_groups: 4, domains: 0, secrets: 0, tools: 2 },
  };
}

function empty(): Footprint {
  return {
    generated_at: T1, tool_version: "0.2.0", trust: { chain: null, files: { indexed: 0, gone: 0 }, archived_sessions: 0 },
    totals: { agents: 0, projects: 0, sessions: 0, events: 0, sub_agent_events: 0, blocked: 0, secrets: 0,
      findings: { informational: 0, low: 0, medium: 0, high: 0, critical: 0 } },
    activity: [], agents: [], tools: { mcp_servers: [], hooks: [], attributions: [] }, domains: [], secrets: [], modes: [],
    blocked: { kinds: [], categories: [] }, findings: [], finding_groups: [], omitted: { sessions: 0, findings: 0, finding_groups: 0, domains: 0, secrets: 0, tools: 0 },
  };
}

/** The page without the markup that only says where a cell may break. */
const plain = (page: string) => page.replaceAll("<wbr>", "").replace(/<span>([^<]*)<\/span>/g, "$1").replaceAll('<td class="l">', "<td>");
describe("renderFootprint", () => {
  const html = renderFootprint(sample());

  test("loads nothing and runs nothing", () => {
    expect(html).toContain(`<meta http-equiv="Content-Security-Policy" content="default-src 'none'; style-src 'unsafe-inline'; base-uri 'none'; form-action 'none'">`);
    expect(html).toContain(`${CREDIT}</footer>`);
    const rest = html.replace(CREDIT, ""); // the fixed credit is the only link; everything else still has none
    expect(rest).not.toMatch(/<script|<link|<img|<iframe|<object|<embed|\b(?:src|href|action)\s*=|url\(|@import/i);
    expect(rest).not.toMatch(/https?:\/\//i);
    expect(html.replace(CREDIT, "").replace(CREDIT, "")).toBe(rest); // and it appears once
    expect(html).toContain("Nothing on this page was fetched or sent.");
  });

  test("hostile values are escaped in text and attributes", () => {
    expect(html).toContain("&lt;/details&gt;&lt;script&gt;alert(1)&lt;/script&gt;");
    expect(html).toContain(`title="0123abcd&quot; onmouseover=&quot;x"`);
    expect(html).not.toContain(`" onmouseover="`);
    expect(html.match(/<details/g)!.length).toBe(html.match(/<\/details>/g)!.length);
  });

  test("secrets in messages and hook commands are masked", () => {
    expect(html).not.toContain(KEY);
    expect(html).toContain("…[masked]");
  });

  test("the sections an analyst reads", () => {
    expect(html).toContain("hash chain: 1234 entries, head 9f2c4e6a8b0d;");
    expect(html).toContain(`<li class="warn">Claude Code deletes transcripts after 30 days`);
    expect(html).toContain(`<div class="t hot"><b>1</b>critical findings</div>`);
    expect(html).toContain("<code>retrohound show 0123abcd</code>");
    const d = sample();
    d.agents[0]!.projects[0]!.list[0]!.session_id = ";id;#aaaa";
    expect(renderFootprint(d)).toContain("<code>retrohound show &quot;;id;#aaa&quot;</code>");
    expect(html).toContain("domains contacted in the same sessions");
    const at = ["Overview", "Findings", "What must I rotate?", "Can I trust this data?"].map((t) => html.indexOf(`<h2>${t}</h2>`));
    expect(at).toEqual([...at].sort((a, b) => a - b)); // what to act on comes first
    expect(at[0]).toBeGreaterThan(0);
    expect(html).toContain(`<span class="bad">bypassPermissions</span>`);
    expect(html).toContain(`<span class="bad">auto</span>`);
    expect(html).toContain("4 more finding groups not shown; use <code>retrohound query</code>");
    expect(html).not.toContain("9 more findings"); // the flat list's cut is not this table's
    expect(html).not.toContain("more sessions not shown; use"); // footer: omitted.sessions is 0
  });

  test("says that an ignore file does not apply here", () => expect(html).toContain("ignore file leaves out of <code>scan</code> are listed and counted here too"));

  test("the message and the command stand next to the level, so a narrow window shows them", () => {
    expect(html).toContain("<tr><th>level</th><th>message</th><th>command, URL or file</th><th>rules</th>");
    expect(html).toMatch(/<span class="b critical">critical<\/span><\/td><td><div class="m">ran: /);
  });

  test("a short token= value does not swallow the markup after it", () => {
    const d = sample();
    d.finding_groups[0]!.message = "login with token=abc";
    const page = renderFootprint(d);
    expect(page).toContain("token=abc</div></td><td>-</td><td");
    expect(page).toContain(`<span class="b low">low</span>`); // the next row's badge is still markup
  });

  test("one findings row per action, with every rule, the count and all outcomes", () => {
    expect(plain(html)).toContain(`<td>Cloud key in command, ${EVIL.replace(/</g, "&lt;").replace(/>/g, "&gt;")}</td><td>6</td><td>${T0}</td><td>${T1}</td><td><span class="warn">partly blocked</span> (3 steps: 2 success, 1 blocked)</td>`);
    expect(html).toContain(`<td><span class="warn">unknown</span> (1 step: 1 unknown)</td>`);
    expect(html).toMatch(/3 steps: 2 success, 1 blocked\)<\/td><td>.*?<\/td><td>sub-agent .*?a1b2c3d4/);
    expect(html).toMatch(/1 step: 1 unknown\)<\/td><td>.*?<\/td><td>main<\/td>/);
  });

  test("the result is in words, explained, and coloured by what got through", () => {
    const cell = (outcomes: Footprint["finding_groups"][number]["outcomes"], steps = 1) =>
      renderFootprint({ ...sample(), finding_groups: [{ ...sample().finding_groups[0]!, outcomes, steps }] });
    expect(cell({ success: 1 })).toContain(`<span class="bad">ran</span> (1 step: 1 success)`);
    expect(cell({ blocked: 1 })).toContain(`<span class="ok">blocked</span> (1 step: 1 blocked)`);
    expect(cell({ error: 1 })).toContain(`<span class="mu">failed</span> (1 step: 1 error)`);
    expect(cell({}, 0)).toContain(`<span class="warn">unknown</span> (no steps recorded)`);
    expect(html).toContain(`<span class="ok">2 blocked</span>`); // blocked has one colour on the whole page, and it is not red
    expect(html).not.toMatch(/class="bad">[^<]*blocked/);
    expect(html).toContain("svg.a .x{fill:var(--ok)}");
    expect(html).toContain("<b>unknown</b>, a step was interrupted or has no recorded result, so it may have run.");
  });

  test("a finding shows its command, masked and escaped, or a dash", () => {
    const d = sample();
    d.finding_groups[0]!.action = `echo ${KEY} ${EVIL}`;
    const page = plain(renderFootprint(d));
    expect(page).toContain("…[masked] &lt;/details&gt;&lt;script&gt;alert(1)&lt;/script&gt;</td>");
    expect(page).not.toContain(KEY);
    expect(page).toContain("ok</div></td><td>-</td>");
  });

  test("a project whose sessions fell outside the cap says so", () => {
    const d = sample();
    d.agents[0]!.projects[0]!.sessions += 7;
    expect(renderFootprint(d)).toContain("7 more sessions not shown");
  });

  test("configured versus used: never-seen items flagged, unlisted ones listed, hostile names escaped", () => {
    const d = sample();
    d.configured = {
      items: [{ agent: "claude_code", kind: "mcp_server", name: EVIL, scopes: ["local", "project"], files: 3, source: "/home/dev/app/.mcp.json", detail: "stdio",
        events: 0, sessions: 0, observable: true },
      { agent: "codex", kind: "hook", name: "node guard.js", scopes: ["user"], files: 1, source: "/home/dev/.codex/hooks.json", detail: "hook:PreToolUse",
        events: 0, sessions: 0, observable: false }],
      unlisted: [{ agent: "claude_code", kind: "skill", name: "gone-skill", events: 2, sessions: 1, last_ts: T0 }],
      files: 4, skipped: 1,
    };
    const page = renderFootprint(d);
    expect(page).toContain("<h2>Configured versus used</h2>");
    expect(page).toContain("Read now from 4 agent config files, 1 skipped");
    expect(page).toContain(`<span class="warn">never seen used</span>`);
    expect(page).toContain("<b>codex · hook</b> · 1 configured · use not recorded in this agent's transcripts");
    expect(page).toContain(`<span class="mu">not recorded</span>`);
    expect(page).toContain("gone-skill");
    expect(page).toContain("<td>local, project</td>");
    expect(page).toContain("/home/dev/app/.mcp.json and 2 more");
    expect(page).not.toContain(EVIL);
    expect(renderFootprint(sample())).not.toContain("Configured versus used"); // no config read: no section
  });

  test("config changes: nothing to compare until two snapshots, then new, changed and removed, escaped", () => {
    const d = sample();
    d.config_changes = { compared: false, new: [], changed: [], removed: [] };
    expect(renderFootprint(d)).toContain("Nothing to compare yet");
    const row = (name: string) => ({ agent: "claude_code", kind: "mcp_server", name, scope: "user", source: "/home/dev/.claude.json" });
    d.config_changes = { compared: true, new: [row(EVIL)], changed: [row("edited")], removed: [] };
    const page = renderFootprint(d);
    expect(page).toContain("<h3>New since last scan</h3>");
    expect(page).toContain("<h3>Changed since last scan</h3><div class=\"w\"><table><tr><th>agent</th>");
    expect(page).toContain("<td>edited</td>");
    expect(page).not.toContain(EVIL);
    expect(renderFootprint(sample())).not.toContain("What changed in their config?");
  });

  test("an empty index still renders a whole page", () => {
    const e = renderFootprint(empty());
    expect(e).toContain("index predates the hash chain");
    expect(e).not.toContain("<svg");
    expect(e.match(/>none</g)!.length).toBeGreaterThanOrEqual(10);
    expect(e.endsWith("</body></html>\n")).toBe(true);
  });

  test("one bar per day, for 1 day and for 365", () => {
    for (const n of [1, 365]) {
      const page = renderFootprint({ ...sample(), activity: days(n) });
      expect(page.match(/<g><title>/g)!.length).toBe(n);
      expect(page).toContain(`viewBox="0 0 ${Math.max(30, n)} 45"`);
    }
  });
});
