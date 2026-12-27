import { describe, expect, test } from "bun:test";
import { loadRuleDir } from "../../src/cli/rules.ts";
import { DEFAULT_RULES_DIR } from "../../src/version.ts";
import { CREDIT } from "../../src/incident/html.ts";
import { renderWrapped, renderWrappedSvg, type WrappedData } from "../../src/outputs/wrapped.ts";

const base: WrappedData = {
  sessions: 2, first: "2026-10-08", last: "2026-12-01", high: 1, lower: 2, suppressed: 0,
  top: { title: "r", level: "high", count: 1 }, finished: 3, stopped: 2, rules: 92,
};
const withCommand = (text: string, name = "example.invalid"): WrappedData =>
  ({ ...base, details: { domains: [{ name, count: 3 }], command: { text, rule: '"x"', level: "high" } } });
const top = (title: string): WrappedData => ({ ...base, top: { title, level: "high", count: 1 } });
const FAKE = "ghp_" + "a1B2c3D4e5F6g7H8i9J0k1L2m3N4o5P6q7R8";

describe("renderWrapped", () => {
  test("escapes hostile strings", () => {
    const html = renderWrapped(withCommand("<script>alert(1)</script>"));
    expect(html).not.toContain("<script>");
    expect(html).toContain("&lt;script&gt;");
  });
  test("masks a planted secret", () => {
    const html = renderWrapped(withCommand(`curl -H "Authorization: token ${FAKE}"`));
    expect(html).not.toContain(FAKE);
  });
  test("self-contained: no external references", () => {
    const html = renderWrapped(withCommand("ls", `<a href="https://example.invalid/x">x</a>`));
    expect(html).toContain(`${CREDIT}</div>`);
    expect(html.replace(CREDIT, "")).not.toMatch(/(src|href|url\()\s*=?\s*["']?https?:/i);
    expect(html).not.toContain("<script");
    expect(html).not.toContain("<link");
  });
  describe("renderWrappedSvg", () => {
    const hostile = `<&>"' x`;
    const wellFormed = (x: string) => {
      const body = x.replace(/^<\?xml[^>]*\?>\s*/, "");
      const stack: string[] = [];
      for (const m of body.matchAll(/<(\/?)([a-zA-Z][\w:-]*)[^>]*?(\/?)>|<(?!\/?[a-zA-Z])|&(?!(?:amp|lt|gt|quot|#39);)/g)) {
        if (!m[2]) throw new Error(`bare ${m[0]}`);
        if (m[3]) continue;
        if (!m[1]) stack.push(m[2]);
        else if (stack.pop() !== m[2]) throw new Error(`mismatched ${m[2]}`);
      }
      return stack.length === 0;
    };
    const svg = renderWrappedSvg(top(hostile));
    test("is well-formed XML with the card size", () => {
      expect(wellFormed(svg)).toBe(true);
      expect(svg).toContain('width="1200" height="630"');
      expect(() => wellFormed("<svg><g></svg>")).toThrow(); // the checker itself catches breakage
      expect(() => wellFormed("<svg>a & b</svg>")).toThrow();
    });
    test("escapes <&>\"' in values", () => {
      expect(svg).toContain("&lt;&amp;&gt;&quot;&#39; x");
      expect(svg).not.toContain(hostile);
    });
    test("no external references or scripts", () => {
      expect(svg.replace('xmlns="http://www.w3.org/2000/svg"', "")).not.toMatch(/https?:/i);
      expect(svg).toContain(">github.com/Raman-Lab1/RetroHound · github.com/Raman-kr1</text>"); // credit as plain text, no <a>
      expect(svg).not.toMatch(/<a\b|href/i);
      expect(svg).not.toContain("<script");
      expect(svg).not.toMatch(/<(image|link|style|foreignObject)/i);
    });
    test("masks a planted secret", () => {
      expect(renderWrappedSvg(top(`token ${FAKE}`))).not.toContain(FAKE);
    });
    test("large numbers and the longest shipped title stay inside the card", () => {
      const N = 1_234_567;
      const title = loadRuleDir(DEFAULT_RULES_DIR).rules.map((r) => r.title.replace(/\s+/g, " ").trim()).sort((a, b) => b.length - a.length)[0]!;
      for (const high of [0, N]) for (const t of [title, "W".repeat(300)]) {
        const big = renderWrappedSvg({ ...base, sessions: N, high, lower: N, suppressed: N, finished: N, stopped: N, top: { title: t, level: "critical", count: N } });
        const lines = [...big.matchAll(/<text x="72" y="([\d.]+)" font-size="(\d+)"[^>]*>([^<]*)</g)].map((m) => ({ y: Number(m[1]), size: Number(m[2]), text: m[3]! }));
        expect(lines.filter((l) => l.text.length * l.size * 0.53 > 1128)).toEqual([]);
        expect(lines.every((l, i) => i === 0 || l.y - lines[i - 1]!.y >= l.size)).toBe(true); // no line on top of another
        expect(lines.at(-1)!.y).toBeLessThan(630);
        if (t === title) expect(lines.map((l) => l.text).join(" ")).toContain(`${title.replace(/'/g, "&#39;")} (critical, 1,234,567 times)`);
      }
    });
  });
});
