// Secrets saved in a repo's files, for `preflight`: which kinds a file holds, never a value. A vendor's token is known by its
// format. A plain password is not, so what the mask hides is judged here, by its value and, for a setting, by its name.
import { secretKinds, weakMatches, type WeakMatch } from "../../normalize/mask.ts";
import { parseJsonc } from "./open-commands.ts";

/** The kinds that are no vendor's format, as `preflight` says them. */
export const PLAIN_KINDS: Record<string, string> = {
  authorization: "a login in an Authorization header",
  cli_user: "a password in a curl command",
  sshpass_password: "an SSH password in a command",
  redis_password: "a Redis password in a command",
  mysql_password: "a MySQL password in a command",
  docker_password: "a registry password in a command",
  password_flag: "a password or key in a command option",
  assignment: "a password or key in a setting",
  password_variable: "a password or key in a setting",
  password_quoted: "a password or key in a setting",
  url_credential: "a password in a URL",
};
const SETTING = new Set(["assignment", "password_variable", "password_quoted"]);
// These look back along the command, so they are read in one command at a time, not across the entries of a JSON file.
const COMMAND = new Set(["cli_user", "mysql_password", "redis_password", "docker_password"]);

const PLACEHOLDER = /x{6}|0{6}|your(?:[-_]|api|key|token)|example|placeholder|redacted|(?:change|replace)[-_]?me/i;
const SECRET_NAME = /(?:passw(?:or)?d|passphrase|_pwd|(?:^|[-_])pass|secret|token|api[-_]?key|secret[-_]?access[-_]?key|account[-_]?key)(?:[-_]?\d{1,3}|[-_](?:prod|production|staging|dev|test))?$/i;
const NOT_SECRET_NAME = /public[-_]?key[-_]?token$/i;
/** Well-known local passwords, and words that say there is no password here. Bounded: a repo writes the value. */
const DEFAULT = new RegExp(
  "^(?:my[-_]?)?(?:postgres(?:ql)?|passw(?:or|0r)?d|pass|root|toor|admin|user|test(?:ing)?|dev(?:elopment)?|local(?:host|dev)?|secret|token|mysql|mariadb|mongo(?:db)?|redis|rabbitmq|guest|" +
  "minio|dummy|fake|foo|bar|none|null|undefined|string|prompt|ask|auto|env|inherit|keychain|keyring|required|optional|enabled|disabled|true|false|not|no|ollama|lm|unused|empty|default|changeit)" +
  "(?:[-_]?(?:passw(?:or|0r)?d|pass|key|token|secret|user|admin|root|local|needed|required|studio|set|here)){0,3}[-_]?\\d{0,4}!?$", "i");
/** Where a secret is, not the secret: a path, a URL, `env:NAME`, `prod/db/password`, `%NAME%`, the name of a variable; or a number, or `****`. */
const REFERENCE = [
  /^(?:~|\.{0,2}[\\/]|[A-Za-z]:[\\/]|\w{1,20}:\/\/|(?:env|file|vault|keyring|keychain|cmd|input|secret|arn|op):|[$`<{…]|%\w{1,64}%?$)/i,
  /^[a-z][\w-]*(?:\/[a-z][\w.-]*)+$/, /^[A-Z][A-Z0-9]*(?:_[A-Z0-9]+)+$/, /^[\d._:-]+$/, /^[*.•x]+$/i,
];
const isPlain = (v: string) => v.length < 3 || PLACEHOLDER.test(v) || DEFAULT.test(v) || REFERENCE.some((re) => re.test(v));

/** Whether a mask-only match is a real password or key. It sees the raw value: the answer is all that may leave. */
export function isSavedSecret({ name, before, label, value }: WeakMatch, script = false): boolean {
  if (SETTING.has(name)) {
    const variable = (before + label).replace(/[\s=:"'\\]+$/, "");
    if (script || !SECRET_NAME.test(variable) || NOT_SECRET_NAME.test(variable)) return false; // in a script `token = f(x)` is code
  }
  const v = value.slice(0, 200).replace(/^[\\"']{1,4}/, "").replace(/[\\"')\]},;*]{1,8}$/, "");
  if (isPlain(v)) return false;
  // `user:password`, in a Basic header after undoing its base64
  const [, user, password] = name !== "authorization" ? [, /([^\s:/"'=]{1,64}):$/.exec(label)?.[1], v]
    : (/basic(?:\s|%20)+$/i.test(label) && /^([^:]+):(.+)$/.exec(Buffer.from(v, "base64").toString("latin1"))) || [];
  if (password && (password === user || isPlain(password))) return false;
  return !secretKinds(label + value).length; // a vendor's token has its own kind
}

/** Every string of a parsed JSON file, and each `command` with its `args` as the one command line it is. A list to work off, not
 * recursion: a repo can nest a file deeper than the stack. */
function strings(root: unknown): string[] {
  const out: string[] = [], todo = [root];
  while (todo.length) {
    const v = todo.pop();
    if (typeof v === "string") out.push(v);
    if (!v || typeof v !== "object") continue;
    const { command, args } = v as { command?: unknown; args?: unknown };
    if (typeof command === "string" && Array.isArray(args)) out.push([command, ...args.filter((a) => typeof a === "string")].join(" "));
    for (const child of Object.values(v)) todo.push(child);
  }
  return out;
}

/** Kinds of the secrets saved in a file. `plain`: also passwords and keys of no known format. Documentation-style placeholders
 * (`sk-your-api-key`, AWS's `...EXAMPLE`) fit a vendor's format, so they are blanked first. */
export function savedSecretKinds(rel: string, text: string, plain: boolean): string[] {
  const kinds = secretKinds(text.replace(/[\w-]+/g, (t) => (PLACEHOLDER.test(t) ? "…" : t)));
  if (!plain) return kinds;
  const script = /(?:^|\/)(?:\.claude\/hooks|\.husky)\//.test(rel);
  const parsed = rel.endsWith(".json") ? strings(parseJsonc(text)) : [];
  // `…` between two strings: no pattern takes it for a value, so none runs from one string into the next
  const commands = parsed.length ? parsed.join("\n…\n") : text;
  const curl = (commands.match(/\bcurl\b(?:[^\n|;&]|&(?!&)){0,500}/g) ?? []).join("\n…\n"); // `-u a:b` is a login only here
  const found = [
    ...weakMatches(text).filter((m) => !COMMAND.has(m.name)), // the file as written: `["--token","x"]`, `"password":"x"`, comments
    ...weakMatches(commands).filter((m) => m.name !== "cli_user"), // and as read: a quoted password in a command
    ...weakMatches(curl).filter((m) => m.name === "cli_user"),
  ].filter((m) => isSavedSecret(m, script)).map((m) => (SETTING.has(m.name) ? "assignment" : m.name));
  return [...kinds, ...Object.keys(PLAIN_KINDS).filter((k) => found.includes(k))];
}
