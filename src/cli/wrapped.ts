// `retrohound wrapped`: the shareable card, built from the index only (no transcript re-read).
import { createHash, createHmac, randomBytes } from "node:crypto";
import { existsSync, lstatSync, writeFileSync } from "node:fs";
import { basename, dirname, resolve } from "node:path";
import { homedir, userInfo } from "node:os";
import { pathToFileURL } from "node:url";
import type { AgentEvent, Finding, Level } from "../normalize/types.ts";
import { LEVELS } from "../normalize/types.ts";
import { mask } from "../normalize/mask.ts";
import { outcomesOf } from "../outputs/group.ts";
import { renderWrapped, renderWrappedSvg, wrappedText, type WrappedData } from "../outputs/wrapped.ts";
import { DEFAULT_RULES_DIR } from "../scan.ts";
import { defaultDbPath, openStore } from "../store/index.ts";
import { applyIgnore, loadIgnore } from "../suppress.ts";
import { self } from "../version.ts";
import { dbFlag, requireIndex } from "./db.ts";
import { parseSince, UsageError, type IO, type Registrar } from "./io.ts";
import { EXTRA_HELP, loadRuleDir, loadSources, repeat, ruleSources } from "./rules.ts";

type Flags = { since: string; anonymize?: boolean; showDetails?: boolean; out: string; db: string; rules: string; extraRules?: string[]; ignore?: string };

const rank = (l: Level) => LEVELS.indexOf(l);
const top = (m: Map<string, number>, n: number) => [...m].sort((a, b) => b[1] - a[1] || a[0].localeCompare(b[0])).slice(0, n);
const bump = (m: Map<string, number>, k: string) => m.set(k, (m.get(k) ?? 0) + 1);
// Directory names under a home that say nothing about who or which client; every other one is hashed.
const KEEP = new Set(["desktop", "documents", "downloads", "library", "applications", "appdata", "projects", "code", "dev",
  "work", "workspace", "repos", "git", "src", "lib", "test", "tests", "docs", "bin", "dist", "build", "node_modules",
  // credential files with no extension: the reads an investigator most needs to see
  "credentials", "config", "known_hosts", "authorized_keys", "id_rsa", "id_dsa", "id_ecdsa", "id_ed25519"]);
const HOME = String.raw`([\\/](?:Users|home)|(?<![\w~])~|\$\{?HOME\}?|%USERPROFILE%)`;
const UNDER_HOME = new RegExp(HOME + String.raw`([\\/][^\s"'${"`"}<>|;&(),=:]*)`, "gi");
// inside "..." or '...' a path runs to the closing quote, spaces included; unquoted it stops at the first space (a limit)
const QUOTED_HOME = new RegExp(String.raw`(["'])` + HOME + String.raw`([\\/](?:(?!\1)[^\n])*)(?=\1)`, "gi"); // runs to the SAME quote: "Bob's Stuff"
const ANY_HOME = new RegExp(`${QUOTED_HOME.source}|${UNDER_HOME.source}`, "gi");
// a field that is only a path: everything after the home is path, spaces included
const PATH_HOME = new RegExp(HOME + String.raw`([\\/].*)`, "is");
export type Anonymizer = ((s: string) => string) & { host: (h: string) => string; path: (s: string) => string };

const LOCAL = /^(localhost|127\.\d+\.\d+\.\d+|\[?::1\]?|0\.0\.0\.0)$/i;
const FORGE = /(github|gitlab|bitbucket|codeberg|sr\.ht)/i;
const URL_RE = /\b([a-z][a-z0-9+.-]*:\/\/)(?:([^\s/@"'`<>]*)@)?(\[[^\]\s]+\]|[^\s/:?#"'`<>]+)((?::\d+)?)((?:\/[^\s"'`<>;|&()]*)?)/gi;
const SCP_RE = /\b([\w.-]+@)([\w.-]+):(?!\/\/)([^\s"'`<>;|&()]*)/g;
// host:path with no user@, only inside scp/rsync arguments (a bare a:b elsewhere is not a host)
const BARE_RE = /\b(scp|rsync)\b([^;|&\n]*)/g;
const BARE_ARG = /(^|\s)(?![\w]:[\\/])([A-Za-z0-9][\w.-]*):(?!\/\/)(?=[^\s"'`<>;|&()]*)([^\s"'`<>;|&()]*)/g;
const OPT_RE = /(-[lJWo])(\s*)(\S+)/g;
const SSH_RE = /\b(ssh|sftp)((?:\s+-[iplJoFLRDEeBbcmWwOSQ]\s*\S+|\s+-[A-Za-z]+)*)\s+(?:([\w.-]+)@)?([\w.-]+)/g;

/** Project names, the user name, the encoded project dir (ADR 0014) and other dirs under a home replaced by hashes,
 * longest first. Keyed with a random key per call, so ids are stable in one pack or card but cannot be confirmed with
 * a word list or linked across shares. */
export function anonymizer(events: Pick<AgentEvent, "raw_ref">[], projects: string[]): Anonymizer {
  const key = randomBytes(32);
  const hash = (s: string) => `anon-${createHmac("sha256", key).update(s.toLowerCase()).digest("hex").slice(0, 12)}`;
  // a dotfile or a name with an extension (.env, x.ts) is kept: generic, and what an investigator needs
  const part = (c: string) => (c.includes(".") || c.startsWith("anon-") || KEEP.has(c.toLowerCase()) ? c : hash(c));
  const under = (head: string, rest: string) => head + rest.split(/([\\/]+)/).map((c, i) => (i % 2 || !c ? c : part(c))).join("");
  // one pass: a quoted path starts at its quote, so it wins over the unquoted match and its kept parts (`My Docs.txt`) are not
  // re-hashed up to the space by a second pass
  const dirs = (s: string) => s.replace(ANY_HOME, (_m, q: string | undefined, h1: string, r1: string, h2: string, r2: string) =>
    q === undefined ? under(h2, r2) : q + under(h1, r1));
  const tokens = new Set<string>([basename(homedir()), userInfo().username]);
  for (const p of projects) {
    tokens.add(p);
    tokens.add(basename(p.replace(/[\\/]+$/, "").replace(/\\/g, "/")));
    const user = /(?:home|Users)[\\/]+([^\\/]+)/i.exec(p)?.[1];
    if (user) tokens.add(user);
  }
  for (const e of events) {
    const enc = /projects[\\/]+([^\\/]+)/.exec(e.raw_ref.file)?.[1];
    if (enc) tokens.add(enc);
  }
  const list = [...tokens].filter((t) => t.length >= 3).sort((a, b) => b.length - a.length);
  const re = list.length ? new RegExp(list.map((t) => t.replace(/[.*+?^${}()|[\]\\]/g, "\\$&")).join("|"), "gi") : undefined;
  const host = (h: string) => (LOCAL.test(h) || /^anon-\w+\.invalid$/.test(h) ? h : `${hash(h)}.invalid`);
  const repo = (h: string, path: string) => // owner/repo on a git forge says who and what; keep the rest of the path
    FORGE.test(h) ? path.replace(/^(\/?)([^/\s]+)\/([^/\s]+?)(\.git)?(?=$|[/?#])/, (_m, sl, o, r, g) => `${sl}${hash(o)}/${hash(r)}${g ?? ""}`) : path;
  const hostUser = (v: string) => v.replace(/^(?:([^@\s]+)@)?([^@\s:]+)(.*)$/, (_m, u: string | undefined, h: string, r: string) => `${u === undefined ? "" : `${hash(u)}@`}${host(h)}${r}`);
  // -l is a login name, -J/-W name hosts, -o carries User/HostName/ProxyJump; other option values stay as they are
  const optVal = (f: string, v: string) => f === "-l" ? hash(v) : f === "-J" ? v.split(",").map(hostUser).join(",") : f === "-W" ? hostUser(v)
    : f === "-o" ? v.replace(/^(user)=(.+)$/i, (_m, k: string, x: string) => `${k}=${hash(x)}`).replace(/^(hostname|proxyjump)=(.+)$/i, (_m, k: string, x: string) => `${k}=${x.split(",").map(hostUser).join(",")}`) : v;
  const hosts = (s: string) => s
    .replace(URL_RE, (_m, sch: string, user: string | undefined, h: string, port: string, path: string) =>
      `${sch}${user === undefined ? "" : `${hash(user)}@`}${host(h)}${port}${repo(h, path)}`)
    .replace(SCP_RE, (_m, user: string, h: string, path: string) => `${hash(user.slice(0, -1))}@${host(h)}:${repo(h, path)}`)
    .replace(BARE_RE, (_m, cmd: string, args: string) => cmd + args.replace(BARE_ARG, (_a, sp: string, h: string, rest: string) => `${sp}${host(h)}:${repo(h, rest)}`))
    .replace(SSH_RE, (_m, cmd: string, opts: string, user: string | undefined, h: string) =>
      `${cmd}${opts.replace(OPT_RE, (_o, f: string, sp: string, v: string) => `${f}${sp}${optVal(f, v)}`)} ${user === undefined ? "" : `${hash(user)}@`}${host(h)}`);
  const names = (s: string) => (re ? s.replace(re, hash) : s);
  const path = (s: string) => hosts(names(s).replace(PATH_HOME, (_m, head: string, rest: string) => under(head, rest)));
  return Object.assign((s: string) => hosts(dirs(names(s))), { host, path });
}

function riskiest(findings: Finding[]): { session: string; findings: number; level: Level } | undefined {
  const by = new Map<string, Finding[]>();
  for (const f of findings) by.set(f.session_id, [...(by.get(f.session_id) ?? []), f]);
  const score = (fs: Finding[]) => Math.max(...fs.map((f) => rank(f.level))) * 1000 + fs.length;
  const best = [...by].sort((a, b) => score(b[1]) - score(a[1]))[0];
  return best && { session: best[0], findings: best[1].length, level: LEVELS[Math.max(...best[1].map((f) => rank(f.level)))]! };
}

/** Undefined when the window holds no session. `details`: also the parts that name projects, hosts and commands. */
export function collect(f: Pick<Flags, "db" | "rules" | "extraRules" | "ignore">, since: string, details: boolean): WrappedData | undefined {
  const sources = ruleSources(f.rules, f.extraRules);
  const { rules } = loadSources(sources);
  const ignore = loadIgnore(rules, { file: f.ignore });
  const store = openStore(f.db);
  try {
    const sessions = store.listSessions().filter((s) => s.last_ts >= since);
    if (!sessions.length) return undefined;
    const ids = new Set(sessions.map((s) => s.session_id));
    const events = sessions.flatMap((s) => store.sessionEvents(s.session_id));
    const { kept: findings, suppressed } = applyIgnore(store.listFindings().filter((x) => ids.has(x.session_id)), ignore);
    // Only a shipped rule's title may be shown: a custom one, or one left from an earlier scan's rules, can name a company.
    const shipped = new Map(loadRuleDir(DEFAULT_RULES_DIR).rules.map((r) => [mask(r.id), r.title.replace(/\s+/g, " ").trim()]));
    const fired = new Map<string, Finding[]>();
    for (const x of findings) fired.get(x.rule_id)?.push(x) ?? fired.set(x.rule_id, [x]);
    const worst = [...fired].sort(([a, x], [b, y]) => rank(y[0]!.level) - rank(x[0]!.level) || y.length - x.length || a.localeCompare(b))[0];
    const high = findings.filter((x) => rank(x.level) >= rank("high")).length;
    // A hook run is not a command of the agent; a guardian verdict is about a step that can have its own event.
    const ran = outcomesOf(events.filter((e) => e.category === "process_creation" && !e.tool_name?.startsWith("hook:")));
    const times = events.map((e) => Date.parse(e.ts)).filter((t) => !Number.isNaN(t));
    const day = (pick: (a: number, b: number) => number) => (times.length ? new Date(times.reduce((a, b) => pick(a, b))).toISOString().slice(0, 10) : undefined);
    // As scan hashes its rules (scan.ts, loadRuleSet). Another rule set than the last scan's: how many it checked is not known.
    const hash = createHash("sha256").update(sources.map((s) => `${s.name}\0${s.text}\0`).join("")).digest("hex");
    return {
      sessions: sessions.length, first: day(Math.min), last: day(Math.max),
      high, lower: findings.length - high, suppressed,
      top: worst && { title: shipped.get(worst[0]) ?? "a custom rule", level: worst[1][0]!.level, count: worst[1].length },
      finished: (ran.success ?? 0) + (ran.error ?? 0),
      stopped: outcomesOf(events.filter((e) => e.tool_name !== "guardian_review")).blocked ?? 0,
      rules: store.lastRuleRun()?.rule_set_hash === hash ? rules.filter((r) => !r.silenced).length : undefined,
      ...(details ? { details: detailsOf(sessions, events, findings) } : {}),
    };
  } finally {
    store.close();
  }
}

function detailsOf(sessions: { session_id: string; project_path?: string | null }[], events: AgentEvent[], findings: Finding[]): WrappedData["details"] {
  const domains = new Map<string, number>();
  for (const e of events) if (e.domain) bump(domains, e.domain);
  const hot = findings.filter((f) => f.events[0]?.command_line).sort((a, b) => rank(b.level) - rank(a.level))[0];
  const r = riskiest(findings);
  return {
    domains: top(domains, 10).map(([name, count]) => ({ name, count })),
    riskiest: r && { ...r, session: r.session.slice(0, 8), project: sessions.find((s) => s.session_id === r.session)?.project_path ?? "-" },
    command: hot && { text: hot.events[0]!.command_line!, rule: hot.message, level: hot.level },
  };
}

function wrapped(f: Flags, io: IO): number {
  const name = f.out.toLowerCase();
  if (name.endsWith(".png")) {
    io.err("PNG output is not supported (it would need a browser dependency); use --out card.svg and convert it\n");
    return 2;
  }
  requireIndex(f.db); // openStore would create it
  const svg = name.endsWith(".svg");
  const details = Boolean(f.showDetails) && !f.anonymize && !svg; // both given: hiding wins
  const data = collect(f, parseSince(f.since), details);
  if (!data) throw new UsageError(`no sessions in the index for --since ${f.since}, so no card was written. Look further back with --since, or scan first:\n  ${self()} scan${dbFlag(f.db)}`);
  if (!existsSync(dirname(resolve(f.out)))) throw new UsageError(`--out: the folder ${dirname(resolve(f.out))} does not exist. Create it first`);
  // a cloned repo can hold a `wrapped.html` that links to a file of yours; /dev/stdout is a link too, but not one of those
  if (!f.out.startsWith("/dev/") && lstatSync(f.out, { throwIfNoEntry: false })?.isSymbolicLink()) throw new UsageError(`--out: ${f.out} is a link to another file. Remove it or choose another name`);
  writeFileSync(f.out, svg ? renderWrappedSvg(data) : renderWrapped(data));
  const hint = svg ? "The image never holds project names, user names, hosts or commands.\n"
    : "Project names, user names, hosts and commands are left out. To include them: --show-details\n";
  io.out(`${wrappedText(data)}\nwrote ${f.out}\n  Open it in a browser:  ${pathToFileURL(resolve(f.out)).href}\n${details ? "" : hint}`);
  if (data.rules === undefined) io.err("The last scan used other rules than these, so the card does not say how many were checked. Scan again, or pass the same --rules and --extra-rules.\n");
  if (details) io.err("WARNING: --show-details puts a project path, which can hold your user name, host names and a full command on this page. Do not share it before you have read it.\n");
  return 0;
}

export const registerWrapped: Registrar = (program, run, io) => {
  program.command("wrapped").description("Write a summary card you can share, and print it as text; names and commands are left out")
    .option("--since <when>", "window: 30d, 12h or a date", "365d")
    .option("--show-details", "include project paths, user and host names and a full command (read the page before you share it)")
    .option("--anonymize", "hide them; this is the default now, kept so that older commands work")
    .option("--out <file>", "output file (.html, or .svg for a 1200x630 share card)", "wrapped.html")
    .option("--db <path>", "index database", defaultDbPath())
    .option("--rules <dir>", "rules directory, as given to scan", DEFAULT_RULES_DIR)
    .option("--extra-rules <dir>", EXTRA_HELP, repeat)
    .option("--ignore <file>", "ignore file, as given to scan (default ~/.retrohound/ignore.yml)")
    .action((f: Flags) => run(() => wrapped(f, io)));
};
