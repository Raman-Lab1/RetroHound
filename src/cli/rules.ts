// `retrohound rules list|show` and the rule-directory loader the CLI shares (ADR 0003). Read-only.
import { createHash } from "node:crypto";
import { readdirSync, readFileSync, statSync } from "node:fs";
import { join } from "node:path";
import { parseAllDocuments } from "yaml";
import { loadRules, type LoadResult, type Rule, type Source } from "../engine/load.ts";
import { nextSteps } from "../incident/next-steps.ts";
import { mask } from "../normalize/mask.ts";
import { UsageError, type IO } from "./io.ts";

const yamlFiles = (dir: string) =>
  (readdirSync(dir, { recursive: true }) as string[]).map((n) => n.replaceAll("\\", "/")).filter((n) => /\.ya?ml$/.test(n)).sort();

/** `name`: relative to `dir` for the main dir (as scan hashes it), the full path for an extra dir. */
export type RuleSource = Source & { name: string; extra: boolean };

/** The rule files of `dir` (none if it does not exist: see requireRules), then of each extra dir, which must exist: the user named it. */
export function ruleSources(dir: string, extras: string[] = []): RuleSource[] {
  let names: string[] = [];
  try {
    names = yamlFiles(dir);
  } catch {
    // no rules directory: an empty rule set, enough for commands that only print rule names
  }
  const out = names.map((n) => ({ path: join(dir, n), name: n, extra: false }));
  for (const d of extras) {
    if (!statSync(d, { throwIfNoEntry: false })?.isDirectory()) throw new UsageError(`--extra-rules: not a directory: ${d}`);
    out.push(...yamlFiles(d).map((n) => ({ path: join(d, n), name: join(d, n), extra: true })));
  }
  return out.map((s) => ({ ...s, text: readFileSync(s.path, "utf8") }));
}

/** loadRules, but an extra rule reusing an id or name already taken (by a shipped rule or another extra) is a usage error, never a shadow. */
export function loadSources(sources: RuleSource[]): LoadResult {
  const res = loadRules(sources);
  const extra = new Set(sources.filter((s) => s.extra).map((s) => s.path));
  const dup = res.rejected.find((x) => x.reason === "duplicate-id" && extra.has(x.path));
  if (dup) throw new UsageError(`${dup.path}: ${dup.message}`);
  return res;
}

/** Which rule set this is, as recorded with each scan. */
export const ruleSetHash = (sources: RuleSource[]) => createHash("sha256").update(sources.map((s) => `${s.name}\0${s.text}\0`).join("")).digest("hex");

export const loadRuleDir = (dir: string, extras: string[] = []): LoadResult => loadSources(ruleSources(dir, extras));

/** For commands whose result means nothing without rules: a missing `dir` or no loaded rule is a usage error, not a clean result. `listsRejected`: the caller prints the rejected rules itself. */
export function requireRules<T extends LoadResult>(dir: string, res: T, listsRejected = false): T {
  if (!statSync(dir, { throwIfNoEntry: false })?.isDirectory()) throw new UsageError(`rules folder: not a directory: ${dir}`);
  if (res.rules.length || (listsRejected && res.rejected.length)) return res;
  const n = res.rejected.length;
  throw new UsageError(`no rules loaded from ${dir}: ${n ? `${n} rejected, see \`retrohound rules list --rules <dir>\`` : "it has no .yml or .yaml rule files"}`);
}

/** commander parser for the repeatable `--extra-rules <dir>`. */
export const repeat = (v: string, prev: string[] = []) => [...prev, v];
export const EXTRA_HELP = "more rules to load on top of --rules (repeatable)";

const category = (r: Rule) => (r.kind === "correlation" ? "correlation" : (r.category ?? "any")) + (r.silenced ? " silenced" : "");

export function listRules(dir: string, io: IO, extras: string[] = []): number {
  const { rules, rejected } = requireRules(dir, loadRuleDir(dir, extras), true);
  const rows = rules.map((r) => `  ${(r.name ?? r.id).padEnd(44)} ${r.level.padEnd(13)} ${r.lane.padEnd(8)} ${category(r)}`);
  const reporting = rules.filter((r) => !r.silenced);
  const about = `  ${reporting.length} rules report findings; ${reporting.filter((r) => r.lane === "enforce").length} of them also run in the live hook (LANE enforce). The other ${rules.length - reporting.length} (marked silenced) are parts of other rules and never report alone.`;
  const header = `  ${"NAME".padEnd(44)} ${"LEVEL".padEnd(13)} ${"LANE".padEnd(8)} CATEGORY`;
  io.out(mask([`  ${rules.length} rules, ${rejected.length} rejected`, about, header, ...rows].join("\n") + "\n"));
  if (rejected.length) {
    io.out(mask(["", "  Rejected:", ...rejected.map((x) => `  ${x.path} #${x.doc} ${x.title ?? ""}: ${x.reason}: ${x.message}`)].join("\n") + "\n"));
  }
  return rules.length ? 0 : 2;
}

export function showRule(dir: string, key: string, io: IO, extras: string[] = []): number {
  const { rules } = loadRuleDir(dir, extras);
  const rule = rules.find((r) => r.name === key || r.id === key);
  if (!rule) {
    const near = rules.flatMap((r) => (key && r.name?.includes(key) ? [r.name] : [])).slice(0, 5);
    throw new UsageError(`no rule named '${key}'. ${near.length ? `Did you mean: ${near.join(", ")}?` : "See all names: retrohound rules list"}`);
  }
  const yaml = parseAllDocuments(readFileSync(rule.path, "utf8"))[rule.doc]?.toString() ?? "";
  const flat = (t: string) => t.replace(/\s+/g, " ").trim();
  const meta = [rule.title, "", ...(rule.description ? [flat(rule.description), ""] : []),
    ...(rule.falsepositives.length ? ["Harmless causes:", ...rule.falsepositives.map((x) => `  - ${flat(x)}`), ""] : []),
    // a silenced rule never reports, so there is nothing to act on
    ...(rule.silenced ? [] : ["What to do next:", ...nextSteps(rule.name ?? rule.id).steps.map((x, i) => `  ${i + 1}. ${x}`), ""]),
    `Level: ${rule.level}. Live hook: ${rule.lane === "enforce" ? "yes, once installed (retrohound hook install)" : "no, scan only"}.`,
    `id: ${rule.id}  lane: ${rule.lane}  category: ${category(rule)}`, `file: ${rule.path}`, "", "The rule itself:", ""].join("\n");
  io.out(mask(`${meta}\n${yaml}`));
  return 0;
}
