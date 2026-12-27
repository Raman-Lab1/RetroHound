// SIEM, DFIR and packaging integrations (docs/integrations.md): the files parse, Wazuh covers every level, and every
// pinned version matches package.json.
import { describe, expect, test } from "bun:test";
import { readdirSync, readFileSync } from "node:fs";
import { join } from "node:path";
import { parse } from "yaml";
import { LEVELS } from "../src/normalize/types.ts";
import { SEVERITY } from "../src/outputs/sarif.ts";

const root = join(import.meta.dir, "..");
const read = (p: string) => readFileSync(join(root, p), "utf8");
const { version } = JSON.parse(read("package.json")) as { version: string };

/** Tiny well-formedness check: balanced tags, one root element, no `--` inside comments. Throws on the first error. */
function checkXml(src: string): void {
  for (const c of src.matchAll(/<!--([\s\S]*?)-->/g)) if (c[1]!.includes("--")) throw new Error("'--' inside a comment");
  const body = src.replace(/<!--[\s\S]*?-->/g, "");
  if (body.includes("<!--")) throw new Error("unclosed comment");
  const stack: string[] = [];
  let roots = 0;
  for (const m of body.matchAll(/<(\/?)([A-Za-z_][\w.:-]*)((?:\s+[\w.:@-]+\s*=\s*"[^"<]*")*)\s*(\/?)>/g)) {
    const [, close, name, , self] = m;
    if (close) {
      if (stack.pop() !== name) throw new Error(`unexpected </${name}>`);
    } else {
      if (!stack.length) roots++;
      if (!self) stack.push(name!);
    }
  }
  if (stack.length) throw new Error(`unclosed <${stack.at(-1)}>`);
  if (roots !== 1) throw new Error(`${roots} root elements`);
  // a stray `<` or `&` that is not markup or an entity
  const text = body.replace(/<\/?[A-Za-z_][^<>]*>/g, "");
  if (/<|&(?!(?:amp|lt|gt|quot|apos|#\d+);)/.test(text)) throw new Error("stray < or &");
}

describe("xml check", () => {
  test("accepts well-formed and rejects broken documents", () => {
    expect(() => checkXml('<a x="1"><b/><c>t</c></a>')).not.toThrow();
    for (const bad of ["<a><b></a>", "<a></a><b></b>", "<a>", "<!-- x -- y --><a/>", "<a>1 < 2</a>", "<a>&</a>"])
      expect(() => checkXml(bad)).toThrow();
  });
});

describe("wazuh", () => {
  const rules = read("integrations/wazuh/local_rules.xml");
  test("rules and localfile are well-formed", () => {
    checkXml(rules);
    checkXml(read("integrations/wazuh/localfile.xml"));
    expect(read("integrations/wazuh/localfile.xml")).toContain("<log_format>json</log_format>");
  });
  test("every finding level maps to one Wazuh rule in the custom id range", () => {
    const ids = [...rules.matchAll(/<rule id="(\d+)" level="(\d+)"/g)].map((m) => [Number(m[1]), Number(m[2])] as const);
    for (const [id, lvl] of ids) {
      expect(id).toBeGreaterThanOrEqual(100000);
      expect(id).toBeLessThanOrEqual(120000);
      expect(lvl).toBeLessThanOrEqual(16);
    }
    expect(new Set(ids.map(([id]) => id)).size).toBe(ids.length);
    const mapped = [...rules.matchAll(/<field name="event.severity">\^(\d)\$<\/field>/g)].map((m) => Number(m[1]));
    expect(mapped.sort()).toEqual(LEVELS.map((l) => SEVERITY[l].id).sort());
  });
});

describe("splunk", () => {
  test("props.conf names the sourcetype inputs.conf uses", () => {
    expect(read("integrations/splunk/props.conf")).toContain("[retrohound:ecs]");
    expect(read("integrations/splunk/inputs.conf")).toMatch(/^sourcetype = retrohound:ecs$/m);
  });
});

describe("velociraptor", () => {
  const art = parse(read("integrations/velociraptor/Custom.RetroHound.Scan.yaml"));
  test("artifact parses and has the fields Velociraptor needs", () => {
    expect(art.name).toBe("Custom.RetroHound.Scan");
    expect(art.type).toBe("CLIENT");
    expect(art.sources[0].query).toContain('FetchBinary(ToolName="RetroHound"');
    expect(art.sources[0].query).toContain('"--no-index"');
  });
});

describe("github action", () => {
  const action = parse(read("action.yml"));
  test("has the Marketplace metadata and a composite run", () => {
    for (const k of ["name", "description", "branding", "runs"]) expect(action[k]).toBeDefined();
    expect(action.runs.using).toBe("composite");
    expect(Object.keys(action.inputs)).toEqual(["command", "fail-on", "args", "output"]);
  });
  test("pins the package.json version", () => {
    const pins = [...JSON.stringify(action).matchAll(/retrohound@([\w.-]+)/g)].map((m) => m[1]);
    expect(pins.length).toBeGreaterThan(0);
    for (const p of pins) expect(p).toBe(version);
  });
});

describe("homebrew, velociraptor and the Claude Code plugin", () => {
  // All pin the latest *published* tarball: its hash only exists after npm publish, so the release commit keeps the
  // previous pin and the post-publish commit moves them to the new version with its real hash.
  const pin = (text: string) => /retrohound\/-\/retrohound-(\d+\.\d+\.\d+)\.tgz/.exec(text)?.[1];
  const num = (v: string) => v.split(".").reduce((n, p) => n * 1000 + Number(p), 0);
  test("formula and artifact pin the same released version, not newer than package.json", () => {
    const brew = pin(read("integrations/homebrew/retrohound.rb"));
    const velo = pin(read("integrations/velociraptor/Custom.RetroHound.Scan.yaml"));
    expect(brew).toBeDefined();
    expect(velo).toBe(brew);
    expect(num(brew!)).toBeLessThanOrEqual(num(version));
  });
  const json = (p: string) => JSON.parse(read(p));
  test("the plugin's manifest, dependency and lockfile pin that version too, from npm and with a hash", () => {
    const at = "integrations/claude-plugin";
    const released = pin(read("integrations/homebrew/retrohound.rb"))!;
    expect(json(`${at}/.claude-plugin/plugin.json`).version).toBe(released); // installed copies update only when this changes
    expect(json(`${at}/package.json`).dependencies).toEqual({ retrohound: released });
    const { packages } = json(`${at}/package-lock.json`);
    expect(Object.keys(packages)).toEqual(["", "node_modules/retrohound"]);
    expect(packages[""].dependencies).toEqual({ retrohound: released }); // Claude Code skips the install when the two differ
    const locked = packages["node_modules/retrohound"];
    expect([locked.version, locked.resolved]).toEqual([released, `https://registry.npmjs.org/retrohound/-/retrohound-${released}.tgz`]);
    expect(locked.integrity).toMatch(/^sha512-[A-Za-z0-9+/]{86}==$/);
  });
  test("the marketplace lists the plugin; its skills run only when typed, use the pinned copy, and there is no hook or MCP server", () => {
    const [plugin, ...more] = json(".claude-plugin/marketplace.json").plugins;
    expect([plugin.name, plugin.source, more]).toEqual([json("integrations/claude-plugin/.claude-plugin/plugin.json").name, "./integrations/claude-plugin", []]);
    const files = (readdirSync(join(root, plugin.source), { recursive: true, withFileTypes: true })).filter((e) => e.isFile() && !e.parentPath.includes("node_modules")).map((e) => e.name);
    expect(files.sort()).toEqual(["README.md", "SKILL.md", "SKILL.md", "package-lock.json", "package.json", "plugin.json"]);
    for (const s of ["scan", "explain"]) {
      const text = read(`integrations/claude-plugin/skills/${s}/SKILL.md`);
      expect(parse(text.split("---")[1]!)).toMatchObject({ name: s, "disable-model-invocation": true });
      expect(text).toContain('node "${CLAUDE_PLUGIN_ROOT}/node_modules/retrohound/dist/cli.mjs" ');
      expect(text).not.toMatch(/npx|allowed-tools/);
    }
  });
});

describe("tarball sha256", () => {
  // A placeholder (all zeros, one repeated digit, the hash of an empty file) must never ship: brew and Velociraptor
  // would reject the real tarball, or a user would "fix" it by turning the check off.
  const real = (h: unknown) =>
    typeof h === "string" && /^[0-9a-f]{64}$/.test(h) && !/^(.)\1+$/.test(h) &&
    h !== "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855";
  test("rejects placeholders", () => {
    for (const bad of ["0".repeat(64), "f".repeat(64), "abc", "A".repeat(64), "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855", undefined])
      expect(real(bad)).toBe(false);
  });
  test("Homebrew formula and Velociraptor artifact pin the same real hash", () => {
    const brew = /^\s*sha256 "([^"]*)"/m.exec(read("integrations/homebrew/retrohound.rb"))?.[1];
    const velo = parse(read("integrations/velociraptor/Custom.RetroHound.Scan.yaml")).tools[0].expected_hash;
    expect(real(brew)).toBe(true);
    expect(velo).toBe(brew); // both name the same registry tarball
  });
});
