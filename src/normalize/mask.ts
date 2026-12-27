// Secret masking and detection (ADR 0007). One table drives both, so they cannot drift.
import { createHmac, randomBytes } from "node:crypto";
import { closeSync, constants, existsSync, fchmodSync, fstatSync, linkSync, lstatSync, mkdirSync, openSync, readSync, unlinkSync, writeFileSync } from "node:fs";
import { homedir } from "node:os";
import { dirname, join } from "node:path";

const MARK = "…[masked]";

// Between an option and its value: a space, or the next string of a JSON argument list (`["--token","x"]`).
const GAP = String.raw`(?:\s+|\\?["']\s*,\s*(?=\\?["']))(?:\\?["'])?`;
// How the vendors' tokens start.
const PREFIX = String.raw`AKIA|ASIA|gh[pousr]_|github_pat_|glpat-|xox[abprs]-|[srp]k_(?:live|test)_|sk-|AIza|npm_|hf_|eyJ`;
// The value: to the closing quote if one opened it, else to a space or a `stop`. Not a variable, a placeholder, an option
// or a masked value, also one that still shows what kind it was (`AKIA…[masked]`).
const value = (stop = "") => String.raw`(?![$<{(…"'\x60-]|(?:${PREFIX})…)(?:(?<=["'])(?:[^"'\\\n]|\\(?!["'])){3,200}[^\s"'\\]*|(?:[^\s"'\\${stop}]|\\(?!["'])){3,})`;

// The rest of a command before an option, for a lookbehind: no separator, also not a line break written `\n` in JSON.
const SAME_COMMAND = String.raw`(?:[^\n\\|;&]|\\(?!n)){0,200}`;
// After an opening quote (group 2): all of the value up to the closing one, spaces and the other kind of quote included. Not a
// variable, a placeholder, a masked value or the name of a type.
const QUOTED = String.raw`(?![$<{(…]|(?:string|str|text|password|null|none|true|false)\\?["'])(?:(?!\2)(?:\\.|[^\\\n])){3,300}(?=\2)`;

// Group 1 stays visible, the rest of the match is masked. `strong` = also detected and fingerprinted; the others are
// too noisy to alert on. Transcripts hold attacker-influenced text, so no pattern may go quadratic: the bounds and
// anchors below are what keep them linear (tests/mask.test.ts times each one).
// Use only replace/search/matchAll on these: they ignore or reset lastIndex, RegExp.test on a /g regex does not.
const PATTERNS: { name: string; strong: boolean; re: RegExp }[] = [
  { name: "private_key", strong: true, re: /(-----BEGIN) [A-Z ]*PRIVATE KEY(?: BLOCK)?-----[\s\S]*?(?:-----END [A-Z ]*PRIVATE KEY(?: BLOCK)?-----|$)/g },
  { name: "aws_access_key", strong: true, re: /\b(AKIA|ASIA)[0-9A-Z]{16}\b/g },
  { name: "github_token", strong: true, re: /\b(gh[pousr]_)[A-Za-z0-9]{30,}\b/g },
  { name: "github_pat", strong: true, re: /\b(github_pat_)[A-Za-z0-9_]{20,}/g },
  { name: "gitlab_token", strong: true, re: /\b(glpat-)[A-Za-z0-9_-]{20,}/g },
  { name: "slack_token", strong: true, re: /\b(xox[abprs]-)[A-Za-z0-9-]{10,}/g },
  { name: "slack_webhook", strong: true, re: /(hooks\.slack\.com\/services)\/[A-Za-z0-9/_-]+/g },
  { name: "stripe_key", strong: true, re: /\b((?:sk|rk|pk)_(?:live|test)_)[A-Za-z0-9]{16,}/g },
  { name: "sk_key", strong: true, re: /\b(sk-)(?:ant-|proj-)?[A-Za-z0-9_-]{20,}/g },
  { name: "google_api_key", strong: true, re: /\b(AIza)[0-9A-Za-z_-]{35}(?![\w-])/g },
  { name: "npm_token", strong: true, re: /\b(npm_)[A-Za-z0-9]{36}\b/g },
  { name: "huggingface_token", strong: true, re: /\b(hf_)[A-Za-z0-9]{30,}\b/g },
  { name: "jwt", strong: true, re: /\b(eyJ)[A-Za-z0-9_-]{8,1024}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}/g },
  // HTTP schemes are case-insensitive, so `authorization: bearer x` counts. Other casings need that header: as bare
  // words they are English ("bearer tokenization").
  {
    name: "bearer_token",
    strong: true,
    re: /\b(Bearer\s+|(?:[Aa]uthorization|AUTHORIZATION)(?:\\?["'])?\s*[=:]\s*(?:\\?["'])?(?:bearer|BEARER)\s+)(?!\$)[A-Za-z0-9._~+/=-]{12,}/g,
  },
  // Any other scheme (Basic, token, Digest), also URL-encoded (`Authorization%3A%20Bearer%20...`).
  {
    name: "authorization",
    strong: false,
    re: /((?:[Aa]uthorization|AUTHORIZATION)(?:\\?["'])?(?:\s*[=:]|%3[Aa])(?:\s|%20)*(?:\\?["'])?[A-Za-z]+(?:\s|%20)+)(?![$<{(…])[A-Za-z0-9._~+/=%-]{8,}/g,
  },
  // `curl -u user:pw` and `--user=user:pw` (not `docker -u 1000:1000`), `mysql -p<pw>`, `--password <pw>`. A quoted
  // -u or -p value runs to its closing quote, spaces included.
  { name: "cli_user", strong: false, re: /((?:^|\s)(?:-u|--user)(?:\s+|=)?["']?[^\s:"']+:)(?![$<{(…]|\d+\b)(?:(?<=["'][^\s:"']{1,200}:)[^"'\n]{3,200}|[^\s"']{3,})/g },
  // Right after sshpass: a later `-p` is the port of ssh. The lookbehind comes after the option, so it runs only there. Both
  // before mysql, whose value may run on over an `&` and take the word `sshpass` with it.
  { name: "sshpass_password", strong: false, re: new RegExp(String.raw`(\bsshpass(?:\s+-[vV]){0,2}(?:\s+|\\?["']\s*,\s*\\?["'])-p(?:${GAP}|["']?))${value()}`, "g") },
  { name: "redis_password", strong: false, re: new RegExp(String.raw`([\s"']-a(?<=\bredis-cli\b${SAME_COMMAND})${GAP})${value()}`, "g") },
  // `-p x` and `-px` of a login only: that of `docker run` is a port.
  { name: "docker_password", strong: false, re: new RegExp(String.raw`([\s"']-p(?<=\b(?:docker|podman)[\s"',\\]{1,8}login\b${SAME_COMMAND})(?:=|${GAP}|["']?))${value()}`, "g") },
  { name: "mysql_password", strong: false, re: /(?<=\b(?:mysql|mysqldump|mysqladmin|mariadb)\b[^\n|;&]{0,200})(\s-p["']?)(?![$<{(…"'])(?:(?<=-p["'])[^"'\n]{1,200}|[^\s"']+)/g },
  // `--password x`, `--api-key=x`, `--github-token x`; not `--token-file x`, `--no-password x` or docker's `--secret id=x`.
  {
    name: "password_flag",
    strong: false,
    re: new RegExp(String.raw`(--(?!no-)(?:[a-z0-9]{1,30}[-_]){0,4}(?:pass(?:word|wd|phrase)?|(?:auth|access|api|bearer)?token|(?:client|api|app)?secret|(?:api|access|secret|auth)[-_]?key)(?:=(?:\\?["'])?|${GAP}))(?!(?:id|type)=)${value()}`, "gi"),
  },
  // `"db_password":"two words"`, and `DB_PASSWORD: "two words"` in upper case: before `assignment`, which stops at a space.
  { name: "password_quoted", strong: false, re: new RegExp(String.raw`((?:pass(?:word|wd|phrase)|[_-]pass|[_-]pwd)\\?["']\s{0,8}:\s{0,8}(\\?["']))${QUOTED}`, "gi") },
  { name: "password_quoted", strong: false, re: new RegExp(String.raw`((?:PASSWORD|PASSWD|PASSPHRASE|_PASS|_PWD)\s{0,8}[=:]\s{0,8}(\\?["']))${QUOTED}`, "g") },
  // Masks KEY=<value ≥ 8 chars>, also JSON-escaped (`\"password\":\"x\"`), skipping $VAR, <placeholder>, ${VAR},
  // $(cmd) and an already masked value. PASS covers PASSWORD, PASSWD and DB_PASS; `_PWD` is MYSQL_PWD, not $PWD.
  {
    name: "assignment",
    strong: false,
    re: /((?:KEY|TOKEN|SECRET|PASS|_PWD|CREDENTIALS?|AUTH)[A-Za-z0-9_]{0,64}(?:\\?["'])?\s*[=:]\s*(?:\\?["'])?)(?![$<{(…])[^\s"'&;,)}\\]{8,}/gi,
  },
  // A variable that can only be a password is masked at any length; names in lower case or with spaces are code (`password: str`).
  {
    name: "password_variable",
    strong: false,
    re: new RegExp(String.raw`((?:PASSWORD|PASSWD|PASSPHRASE|_PASS|MYSQL_PWD|REDISCLI_AUTH)=(?:\\?["'])?)(?!(?:true|false|null|none)\b)${value("&;,)}")}`, "g"),
  },
  { name: "url_credential", strong: false, re: /(\b\w+:\/\/[^\s:/@]*:)[^\s@/]{3,}(?=@)/g }, // the user may be empty: `redis://:x@host`
];
const STRONG = PATTERNS.filter((p) => p.strong);
const WEAK = PATTERNS.filter((p) => !p.strong);

// Opt-in (`scan --mask-entropy`, ADR 0007): an unnamed run of 32+ word characters holding upper case, lower case and a
// digit, at 4.5+ bits of Shannon entropy per character. Hex hashes (at most 4 bits) and UUIDs (hex) never qualify.
// ponytail: plain threshold, no context; a long random-looking identifier or a base64 blob is masked too (the FP risk).
const ENTROPY = /(?<![\w-])[\w-]{32,}(?![\w-])/g;
export let maskEntropy = false;
export const setMaskEntropy = (on: boolean) => void (maskEntropy = on);
function highEntropy(t: string): boolean {
  if (!/[a-z]/.test(t) || !/[A-Z]/.test(t) || !/\d/.test(t)) return false;
  const counts = new Map<string, number>();
  for (const c of t) counts.set(c, (counts.get(c) ?? 0) + 1);
  let bits = 0;
  for (const n of counts.values()) bits -= (n / t.length) * Math.log2(n / t.length);
  return bits >= 4.5;
}

// Percent-encoding and JSON escapes hide a secret from the table: in `token%3Dghp_...` and `\nghp_...` a word character comes
// right before the token, and `password%3Dx` has no `=`. So the table also reads the text with those undone, level by level.
// JSON inside JSON doubles the backslashes, so a run of them counts as one (`(?<!\\)` keeps a long run linear).
const ESCAPE = /%([\da-f]{2})|(?<!\\)\\+(?:u([\da-f]{4})|([nrtbf/"]))/gi;
const CONTROL: Record<string, string> = { n: "\n", r: "\r", t: "\t", b: "\b", f: "\f", "/": "/", '"': '"' };
const FORM = /(?:BEGIN|bearer|authorization(?::|%3A))\+/i; // a form writes a space as `+`
// `\n` is in every multi-line tool input, so there only one right before a token is worth another reading. Some JSON writers
// also escape `/`, `=`, `:` or `&`, and JSON inside JSON writes a quote as `\\\"`.
const ENCODED = new RegExp(String.raw`%[\da-f]{2}|\\(?:/|\\"|u00[2-7][\da-f]|(?:u[\da-f]{4}|[nrtbf])(?=${PREFIX}|bearer|authorization))`, "i");
const MAX_LEVELS = 4;

/** One level of `%XX`, `\n` and `\uXXXX` undone, one character for each. */
const undo = (s: string) => s.replace(ESCAPE, (_, byte?: string, unit?: string, control?: string) => {
  if (control) return CONTROL[control.toLowerCase()]!;
  const code = parseInt((byte ?? unit)!, 16);
  return byte && code > 127 ? "\ufffd" : String.fromCharCode(code); // a UTF-8 byte is no letter by itself
});

/** Where each character of `undo(s)` starts in the original; `from` is the same for `s`, absent when it is the original. */
function places(s: string, from?: Uint32Array): Uint32Array {
  const at = new Uint32Array(s.length + 1);
  let i = 0, n = 0;
  const copy = (to: number) => { for (; i < to; i++) at[n++] = from ? from[i]! : i; };
  for (const m of s.matchAll(ESCAPE)) {
    copy(m.index + 1);
    i = m.index + m[0].length;
  }
  copy(s.length);
  at[n] = from ? from[s.length]! : s.length;
  return at;
}

/** `s` with its escapes undone, level by level, and what was undone at each: [text, the text before]. */
function* readings(s: string): Generator<[text: string, before: string]> {
  for (let i = 0; i < MAX_LEVELS && (ENCODED.test(s) || (!i && FORM.test(s))); i++) {
    if (FORM.test(s)) yield [undo(s.replaceAll("+", " ")), s];
    const text = undo(s);
    yield [text, s];
    s = text;
  }
}

/** Masks what only a decoded reading shows, in place: the text around it keeps its encoding. */
function maskEncoded(s: string): string {
  const cuts: [from: number, to: number][] = [];
  let level = "", at: Uint32Array | undefined;
  for (const [text, before] of readings(s)) {
    if (!at || before !== level) at = places((level = before), at); // the reading with a space for `+` has the same places
    for (const { re } of PATTERNS) for (const m of text.matchAll(re)) cuts.push([at[m.index + m[1]!.length]!, at[m.index + m[0].length]!]);
  }
  let out = "", last = 0;
  for (const [from, to] of cuts.sort((a, b) => a[0] - b[0])) {
    if (from > last) out += s.slice(last, from) + MARK;
    last = Math.max(last, to);
  }
  return out + s.slice(last);
}

/** Repeated until nothing changes: `…[masked]` can make a name before it look like one with a longer value (`KEY%3AKEY=x`). */
function named(s: string): string {
  for (let i = 0; i < 4; i++) {
    const was = s;
    s = maskEncoded(s); // first: the table alone would mask `Bearer abc%2Fdef` only up to the `%`
    for (const { re } of PATTERNS) s = s.replace(re, `$1${MARK}`);
    if (s === was) break;
  }
  return s;
}

/** Masks every pattern, keeping a short type prefix, and unnamed high-entropy tokens when opted in. Idempotent. */
export function mask(s: string): string {
  s = named(s);
  return maskEntropy ? s.replace(ENTROPY, (t) => (highEntropy(t) ? MARK : t)) : s;
}

const textsOf = (s: string): string[] => [s, ...Array.from(readings(s), ([text]) => text)];

/** `before`: up to 64 characters of a name right before the match, `API_` for `API_KEY=x` (for an option it is
 * just the word before). `label`: what stays visible, `KEY=`. */
export type WeakMatch = { name: string; before: string; label: string; value: string };

/**
 * Every match of a mask-only pattern in raw `s`, in the readings secretKinds uses; the same match in two readings is one.
 * `value` IS THE SECRET, UNMASKED: decide on it in memory only. Never store, print or log a result, and keep it out of errors.
 */
export function weakMatches(s: string): WeakMatch[] {
  const found = new Map<string, WeakMatch>();
  for (const text of textsOf(s)) for (const { name, re } of WEAK) for (const m of text.matchAll(re)) {
    const label = m[1]!, value = m[0].slice(label.length);
    const before = /[\w-]*$/.exec(text.slice(Math.max(0, m.index - 64), m.index))![0];
    found.set(JSON.stringify([name, before, label, value]), { name, before, label, value });
  }
  return [...found.values()];
}

/** Names of the strong patterns in `s`, in table order, then `high_entropy` when opted in and an unnamed token
 * qualifies. Never values. */
export function secretKinds(s: string): string[] {
  const texts = textsOf(s);
  const kinds = STRONG.filter(({ re }) => texts.some((t) => t.search(re) >= 0)).map(({ name }) => name);
  return maskEntropy && [...named(s).matchAll(ENTROPY)].some(([t]) => highEntropy(t)) ? [...kinds, "high_entropy"] : kinds;
}

const HELD = /%[\da-f]{2}|\\(?:\/|u[\da-f]{4})/i;
const CUT = /^(?:%[\da-f]{2}|\\+(?:\/|u[\da-f]{4}))/i;

// A token is the same secret with or without `Bearer `, and a key block the same in raw or JSON-escaped text.
const tokenOf = (match: string) => match.replace(/^[^\n]*?bearer\s+|\\{1,8}[nr]|\s/gi, "");

// The per-install fingerprint key (ADR 0007): 32 random bytes, made on the first secret seen. Created whole (written to a
// temp file, then hard-linked into place) so a crash or a racing hook never leaves a short key; opened without
// following a symlink and refused unless it is a 32-byte regular file of this user's. A key that cannot be made or read
// (read-only HOME, a symlink) warns once and yields no fingerprints; parsing, masking and detection go on.
let fpKey: Buffer | undefined, tmpKey: Buffer | undefined, keyWarned = false;
let keepKey = true;
/** `scan --no-index` writes nothing: without a key on disk it uses one of its own, and the fingerprints are good for that scan only. */
export const setKeepKey = (on: boolean) => void (keepKey = on);
function key(): Buffer | undefined {
  const path = join(homedir(), ".retrohound", "fp.key");
  if (!keepKey && !fpKey && !existsSync(path)) return (tmpKey ??= randomBytes(32));
  try {
    return (fpKey ??= readKey(path));
  } catch (e) {
    if (!keyWarned) process.stderr.write(`retrohound: no secret fingerprints, the key at ${path} is unusable: ${(e as Error).message}\n`);
    keyWarned = true;
    return undefined;
  }
}
export function readKey(path: string): Buffer {
  if (!lstatSync(path, { throwIfNoEntry: false })) {
    mkdirSync(dirname(path), { recursive: true, mode: 0o700 });
    const tmp = `${path}.${process.pid}.tmp`;
    writeFileSync(tmp, randomBytes(32), { mode: 0o600, flag: "wx" });
    try {
      linkSync(tmp, path);
    } catch (e) {
      if ((e as NodeJS.ErrnoException).code !== "EEXIST") throw e; // another process made it first: use theirs
    } finally {
      unlinkSync(tmp);
    }
  }
  let fd: number;
  try {
    fd = openSync(path, constants.O_RDONLY | (constants.O_NOFOLLOW ?? 0));
  } catch (e) {
    throw new Error(`${path}: cannot open the fingerprint key (a symlink is refused): ${(e as Error).message}`);
  }
  try {
    const st = fstatSync(fd), buf = Buffer.alloc(32);
    if (!st.isFile() || st.size !== 32 || readSync(fd, buf, 0, 32, 0) !== 32) throw new Error(`${path}: not a 32-byte regular file, refusing it`);
    if (process.getuid && st.uid !== process.getuid()) throw new Error(`${path}: owned by another user, refusing it`);
    try {
      if (st.mode & 0o077) fchmodSync(fd, 0o600);
    } catch {
      // not supported on every filesystem
    }
    return buf;
  } finally {
    closeSync(fd);
  }
}

/** One `kind/fp` per distinct strong secret in `s`: fp is the first 16 hex of HMAC-SHA256 under the per-install key,
 * kind the first strong pattern (table order, most specific first) that matched the token. Stable on one machine;
 * not comparable across machines, and a weak value cannot be confirmed by guessing without the key. */
export function secretFingerprints(s: string): string[] {
  const fps = new Map<string, string>();
  const texts = textsOf(s);
  for (const { name, re } of STRONG) for (const [i, text] of texts.entries()) {
    for (const m of text.matchAll(re)) {
      const [match] = m;
      // Still encoded, or cut short at a `%XX`, `\/` or `\u002f`: the next reading has the whole token, and one secret is one fingerprint.
      const end = m.index + match.length;
      if (i < texts.length - 1 && (HELD.test(match) || CUT.test(text.slice(end, end + 16)))) continue;
      const k = key();
      if (!k) return [];
      const fp = createHmac("sha256", k).update(tokenOf(match)).digest("hex").slice(0, 16);
      if (!fps.has(fp)) fps.set(fp, `${name}/${fp}`);
    }
  }
  return [...fps.values()];
}

/** A stored fingerprint as [fp, kinds]. An index from before 0.3.2 holds a bare fp with no kind: the event's `fallback`
 * kinds stand in. The separator is not `:` because the mask reads `aws_access_key:<hex>` as an assignment. */
export function fpKinds(v: string, fallback: string[] = []): [string, string[]] {
  const i = v.indexOf("/");
  return i < 0 ? [v, fallback] : [v.slice(i + 1), [v.slice(0, i)]];
}

const escapeRe = (s: string) => s.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
const SEP = String.raw`[\\/]+`;

/** `home` -> `~`. Windows homes match any slash style (also JSON-escaped), any case, and Git Bash's `/c/Users/x`.
 * Whole path components only: `/Users/x` leaves `/Users/xavier` alone. */
export function scrubHome(s: string, home: string): string {
  const base = home.replace(/[\\/]+$/, "");
  if (!base || /^[A-Za-z]:$/.test(base)) return s; // no home, or a filesystem root
  const windows = /^[A-Za-z]:|^\\\\/.test(home);
  let source = escapeRe(base);
  if (windows) {
    const [head = "", ...tail] = base.split(/[\\/]+/).filter(Boolean);
    const anchor = /^[A-Za-z]:$/.test(head) ? `(?:${head}|/${head[0]})` : SEP + escapeRe(head);
    source = [anchor, ...tail.map(escapeRe)].join(SEP);
  }
  return s.replace(new RegExp(String.raw`(?<![\w.-])${source}(?![\w-])`, windows ? "gi" : "g"), "~");
}
