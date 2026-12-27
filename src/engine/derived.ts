// The computed fields over `command_line` (docs/logsource.md, "Derived fields"). A rule reading them runs them on every
// event it sees, the live hook included, so each is one linear pass: no regex that can backtrack over the whole line.
type Row = Record<string, unknown>;

const ESC: Record<string, string> = { n: "\n", t: "\t", r: "\r", a: "\x07", b: "\b", e: "\x1b", E: "\x1b", f: "\f", v: "\v" };

/** The text of one bash ANSI-C `$'…'` string: `\xHH`, `\NNN` octal, `\uHHHH`, `\UHHHHHHHH`, `\n \t \\ \'` decoded. */
function ansiC(body: string): string {
  return body.replace(/\\(?:x([\dA-Fa-f]{1,2})|([0-7]{1,3})|u([\dA-Fa-f]{1,4})|U([\dA-Fa-f]{1,8})|([\s\S]))/g, (m, x, o, u, U, c) => {
    if (c !== undefined) return ESC[c] ?? ("\\'\"?".includes(c) ? c : m);
    const n = x ? parseInt(x, 16) : o ? parseInt(o, 8) & 255 : parseInt(u ?? U, 16);
    return n > 0 && n <= 0x10ffff ? String.fromCodePoint(n) : "";
  });
}

/**
 * `command_line` with shell quoting removed: ANSI-C `$'…'` strings decoded, `$"…"` read as `"…"`, `'` and `"` dropped,
 * `\` dropped before a word character, and runs of spaces and tabs collapsed to one space.
 */
export function unquote(s: string): string {
  let out = "";
  let q = ""; // "" outside quotes, `'` single-quoted, `"` double-quoted
  for (let i = 0; i < s.length; i++) {
    const c = s[i]!;
    if (c === "\\" && q !== "'" && i + 1 < s.length) {
      const n = s[i + 1]!;
      if (/\w/.test(n)) continue; // `\c` reads as `c`
      out += n === '"' || n === "'" ? "\\" : "\\" + n; // an escaped quote neither opens nor closes
      i++;
    } else if (c === "$" && !q && s[i + 1] === "'") {
      let j = i + 2; // ANSI-C string: only starts outside quotes
      while (j < s.length && s[j] !== "'") j += s[j] === "\\" ? 2 : 1;
      out += ansiC(s.slice(i + 2, j)).replace(/['"]|\\(?=\w)/g, ""); // decoded quotes drop like any other
      i = j;
    } else if (c === "$" && !q && s[i + 1] === '"') {
      continue; // `$"…"` reads as `"…"`
    } else if ((c === "'" || c === '"') && (!q || q === c)) {
      q = q ? "" : c;
    } else out += c;
  }
  return out.replace(/[ \t]{2,}/g, " ");
}

const resets: (() => void)[] = [];
/** `f` of an event's command line, computed once per event however many rules read it. */
function perEvent(f: (line: string, ev: Row) => string): (ev: Row) => string | undefined {
  let last: Row | null = null;
  let val: string | undefined;
  resets.push(() => { last = null; val = undefined; });
  return (ev) => {
    if (ev !== last) {
      last = ev;
      val = typeof ev.command_line === "string" ? f(ev.command_line, ev) : undefined;
    }
    return val;
  };
}

/** Whether PowerShell or cmd reads the line: there `\` separates paths and escapes nothing. Antigravity's run_command is
 * PowerShell on Windows (docs/formats/antigravity.md), which its project path gives away. */
const windowsShell = (ev: Row) => ev.tool_name === "PowerShell" || ev.tool_name === "cmd" ||
  (ev.tool_name === "run_command" && /^[A-Za-z]:/.test(String(ev.project_path ?? "")));
// Paths read with `/`, as rules write them, and PowerShell's escape character goes. `\"` stays: it is how a quote reaches a program.
// A backtick at a line end continues the line, and the backslash that ends a quoted path ("C:\x\") is a separator.
const fromWindows = (s: string) => s.replace(/`\r?\n/g, " ").replace(/([:\\/][^\s"'\\/]{0,200})\\(?=["'](?:\s|$|[;|&),]))/g, "$1/")
  .replace(/\\(?!["'])/g, "/").replace(/`(?=\w)/g, "");

/** `command_line_unquoted` of `ev`. */
export const unquotedOf = perEvent((c, ev) => unquote(windowsShell(ev) ? fromWindows(c) : c));

export function resetDerived(): void {
  for (const reset of resets) reset();
}

// Quoted text is one word, separators and all (`git commit -m "a; bash x"`), and the quote characters are dropped. The
// code string of a shell's `-c` or of `eval` is the exception: its quotes vanish without grouping, so
// `bash -c "curl -o x u && bash x"` splits into both commands.
// Backslashes stay, so `.\x.ps1` and `C:\t\x.ps1` survive; `c\url` is still read as curl (see `kind`).
function commands(s: string): string[][] {
  const out: string[][] = [];
  let cmd: string[] = [];
  let word = "";
  let quote = ""; // the quote we are inside
  let code = ""; // the quote around a `-c` code string, read as unquoted
  let shell = false; // the current command has a shell word, so its `-c` takes code
  let comment = false; // an apostrophe in a comment (`# don't`) opens no quote; the words still count, the safe side
  const endWord = () => {
    if (word) {
      cmd.push(word);
      shell ||= kind(word) === "shell" || kind(word) === "pwsh";
    }
    word = "";
  };
  const endCmd = () => {
    endWord();
    if (cmd.length) out.push(cmd);
    cmd = [];
    shell = false;
  };
  for (let i = 0; i < s.length; i++) {
    const c = s[i]!;
    const next = s[i + 1];
    if (c === "\n") comment = false;
    else if (c === "#" && !quote && /^$|(?:^|[^\\])[\s;&|()]$/.test(s.slice(Math.max(0, i - 2), i))) comment = true;
    if (quote) {
      if (c === quote) quote = "";
      else if (quote === '"' && c === "\\" && next === '"') i++;
      else word += c;
    } else if (c === code) [code, comment] = ["", false];
    else if (comment && (c === "'" || c === '"')) continue;
    else if (c === "'" || c === '"') {
      const last = word ? "" : (cmd[cmd.length - 1] ?? "");
      if (!code && (last === "eval" || (shell && /^-[a-z]*c$|^-command$/i.test(last)))) code = c;
      else quote = c;
    } else if (c === "\\" && next === "\n") i++; // line continuation
    else if (c === " " || c === "\t") endWord();
    else if (c === ">" || (c === "&" && next === ">")) {
      endWord();
      cmd.push(">");
      while (s[i + 1] === ">" || s[i + 1] === "&") i++; // >> >& &>
    } else if (c === "<") {
      endWord();
      if (next !== "<" && next !== "(") cmd.push("<");
      else for (endCmd(); s[i + 1] === "<"; ) i++; // `<<EOF`, `<<<`, `<(`: not a file
    } else if (c === "(" && /[\w.]$/.test(word)) word += c; // `open(`, `f()`: a call in an interpreter body, not a subshell
    else if (";|&\n\r()`".includes(c)) endCmd();
    else word += c;
  }
  endCmd();
  return out;
}

const DOWNLOADERS = new Set(["curl", "wget", "iwr", "invoke-webrequest", "irm", "invoke-restmethod", "certutil"]);
// The options that take code instead of a script file, by runner. Case matters: `python -E` and `-R` are not code.
const CODE = new Map<string, RegExp>([
  ["shell", /^-[a-zA-Z]*c/],
  ["python", /^-[a-zA-Z]*[cm]/],
  ["perl", /^-[a-zA-Z]*[eE]/],
  ["ruby", /^-[a-zA-Z]*e/],
  ["node", /^-[a-zA-Z]*[ep]/],
  ["php", /^-[a-zA-Z]*r/],
]);
// Options of a prefix command that take a value; the others take none. `timeout` also takes a duration.
const PREFIX_VALUED = new Map([["timeout", /^-[sk]$/], ["nice", /^-n$/], ["stdbuf", /^-[ioe]$/], ["xargs", /^-[IdnPLsEa]$/]]);
const KINDS = new Map<string, string>([
  ...[...DOWNLOADERS].map((n) => [n, n] as [string, string]),
  ...["sh", "bash", "zsh", "dash", "ksh", "fish"].map((n) => [n, "shell"] as [string, string]),
  ...["perl", "ruby", "node", "php"].map((n) => [n, n] as [string, string]),
  ...["pwsh", "powershell"].map((n) => [n, "pwsh"] as [string, string]),
  ["source", "source"],
  [".", "source"],
  ...["sudo", "doas", "env", "eval", "nohup", "exec", "time", "command", "builtin", "then", "do", "else", "if", "!", "{", ...PREFIX_VALUED.keys()].map((n) => [n, "prefix"] as [string, string]),
]);
const base = (p: string) => p.slice(p.lastIndexOf("/") + 1);

/** What a command word runs, by basename: `/usr/bin/curl`, `C:\x\curl.exe` and `c\url` are all curl. */
function kind(w: string): string {
  const l = w.toLowerCase().replace(/\.exe$/, "");
  for (const n of [base(l.replaceAll("\\", "/")), base(l.replace(/\\(?=\w)/g, ""))]) {
    const k = KINDS.get(n) ?? (/^python[0-9.]*$/.test(n) ? "python" : "");
    if (k) return k;
  }
  return "";
}

/** A path as a comparison key: `\` is `/`, and `./i.sh` is `i.sh`, so a bare basename download matches `./name`. */
function norm(p: string): string {
  let s = p.replaceAll("\\", "/");
  while (s.startsWith("./")) s = s.slice(2);
  return s;
}

/** The last segment of a URL's path, or "" when it has none: what `curl -O` and a bare `wget URL` save as. */
function urlBase(u: string): string {
  const s = u.split(/[?#]/, 1)[0]!;
  const rest = s.includes("://") ? s.slice(s.indexOf("://") + 3) : s;
  return rest.includes("/") ? base(rest) : "";
}

type Opts = { vals: string[]; flag: boolean; pos: string[] };

// Short options in a cluster (`-fsSLo P`, `-qO-`) up to the first that takes a value. `want` is the option whose
// values are collected, `flag` the one only noted. shortcut: long options other than `long` are taken as valueless,
// so a long option's value reads as a URL; that only matters if a file named after it is then run.
function getopt(args: string[], valued: string, want: string, flag: string, long: string, longFlag = ""): Opts {
  const o: Opts = { vals: [], flag: false, pos: [] };
  for (let i = 0; i < args.length; i++) {
    const a = args[i]!;
    if (a.startsWith("--")) {
      const eq = a.indexOf("=");
      const name = eq < 0 ? a : a.slice(0, eq);
      if (name === long) o.vals.push(eq < 0 ? (args[++i] ?? "") : a.slice(eq + 1));
      else if (longFlag && name.startsWith(longFlag)) o.flag = true;
    } else if (a.startsWith("-") && a.length > 1) {
      for (let j = 1; j < a.length; j++) {
        if (a[j] === flag) o.flag = true;
        else if (valued.includes(a[j]!)) {
          const v = j + 1 < a.length ? a.slice(j + 1) : (args[++i] ?? "");
          if (a[j] === want) o.vals.push(v);
          break;
        }
      }
    } else o.pos.push(a);
  }
  return o;
}

/** The local files a download command writes, besides `>` redirects. */
function downloads(k: string, args: string[]): string[] {
  const files: string[] = [];
  const outFile = args.findIndex((a) => /^-outfile(:|$)/i.test(a)); // PowerShell, where curl and wget may alias iwr
  if (outFile >= 0) files.push(args[outFile]!.length > 8 ? args[outFile]!.slice(9) : (args[outFile + 1] ?? ""));
  if (k === "curl") {
    const d = args.findIndex((a) => /^--output-dir(=|$)/.test(a));
    const dir = d < 0 ? "" : args[d]!.length > 12 ? args[d]!.slice(13) : (args.splice(d + 1, 1)[0] ?? "");
    const o = getopt(args, "AbcCdDeEFHKmoPQrTuUwxXyYz", "o", "O", "--output", "--remote-name");
    const inDir = (f: string) => (dir && f && f !== "-" && !f.startsWith("/") ? `${dir.replace(/\/+$/, "")}/${f}` : f);
    files.push(...[...o.vals, ...(o.flag ? o.pos.map(urlBase) : [])].map(inDir));
  } else if (k === "wget") {
    const o = getopt(args, "aABDeiIlOoPQRtTUwX", "O", "", "--output-document");
    files.push(...(o.vals.length ? o.vals : o.pos.map(urlBase)));
  } else if (k === "certutil" && args.some((a) => /^[-/]urlcache$/i.test(a))) {
    const pos = args.filter((a) => !/^[-/]/.test(a));
    if (pos.length >= 2) files.push(pos[pos.length - 1]!);
  }
  return files;
}

const OPTION_NAME = /^[-+][a-zA-Z]*[oO]$/; // `bash -euo pipefail x.sh`: the next word names an option
const PWSH_VALUED = new Set(["-executionpolicy", "-ep", "-ex", "-exec", "-windowstyle", "-w", "-workingdirectory", "-wd"]);

/** The file a runner command executes: the first operand of a shell or interpreter, `pwsh -File P`, `source P`. */
function runs(k: string, args: string[]): string | undefined {
  if (k === "source") return args[0];
  const code = CODE.get(k); // -c CODE, -e CODE, -m MODULE: no script file
  if (code) {
    for (const [i, a] of args.entries()) {
      if (k === "shell" && OPTION_NAME.test(args[i - 1] ?? "")) continue;
      // `-` and a shell's `-s`: the script comes from stdin, so later operands are its arguments
      if (code.test(a) || a === "-" || (k === "shell" && /^-[a-zA-Z]*s/.test(a))) return undefined;
      if (!a.startsWith("-") && !a.startsWith("+")) return a;
    }
  }
  if (k === "pwsh") {
    for (let i = 0; i < args.length; i++) {
      const a = args[i]!.toLowerCase();
      if (a === "-file" || a === "-f") return args[i + 1];
      if (PWSH_VALUED.has(a)) i++;
      else if (!a.startsWith("-")) return args[i];
      else if (/^-(c|command|e|ec|enc|encodedcommand)$/.test(a)) return undefined;
    }
  }
  return undefined;
}

/** Where the command proper starts: past `X=1`, `sudo -u root`, `env`, and into the code of `bash -c CODE`. */
function start(words: string[]): number {
  let i = 0;
  while (i < words.length) {
    const w = words[i]!;
    const k = kind(w);
    if (/^\w+=/.test(w)) i++;
    else if (k === "prefix") {
      const name = base(w.toLowerCase());
      const valued = PREFIX_VALUED.get(name) ?? /^-[ugCD]$/;
      for (i++; words[i]?.startsWith("-"); ) i += valued.test(words[i]!) ? 2 : 1;
      if (name === "timeout") i++; // the duration
    } else if (k === "shell") {
      const code = CODE.get("shell")!;
      let j = i + 1;
      while ((words[j]?.startsWith("-") && !code.test(words[j]!)) || OPTION_NAME.test(words[j - 1]!)) j++;
      if (!code.test(words[j] ?? "")) return i;
      i = j + 1;
    } else return i;
  }
  return i;
}

/** A simple command from its words: where its name is, its operands and options, and its redirects. */
function split(words: string[]): { name: string; args: string[]; into: string[]; from?: string } | undefined {
  const i = start(words);
  if (i >= words.length) return undefined;
  const args: string[] = [];
  const into: string[] = [];
  let from: string | undefined;
  for (let j = i + 1; j < words.length; j++) {
    const w = words[j]!;
    if (w === ">" || w === "<") {
      const target = words[++j];
      if (w === ">" && target) into.push(target);
      else from = target;
    } else args.push(w);
  }
  return { name: words[i]!, args, into, from };
}

/**
 * `download_executed`: the command line downloads to a local file and a later command in it runs that same file.
 * Linear in the line: one lexing pass, then a constant amount of work per word.
 */
export function downloadExecuted(line: string): boolean {
  const fetched = new Set<string>();
  for (const words of commands(line)) {
    const cmd = split(words);
    if (!cmd) continue;
    const { name, args, into, from } = cmd;
    const k = kind(name);
    const ran = runs(k, args) ?? (CODE.has(k) ? from : undefined); // `sh < i.sh`
    if (fetched.has(norm(name)) || (ran !== undefined && fetched.has(norm(ran)))) return true;
    if (DOWNLOADERS.has(k)) {
      for (const f of [...downloads(k, args), ...into]) if (norm(f) && f !== "-") fetched.add(norm(f)); // `-o -`: stdout
    }
  }
  return false;
}

/** The files `line` writes with `>` or `tee`. */
export const filesWritten = (line: string): string[] => commands(line).flatMap((words) => {
  const cmd = split(words);
  return cmd ? [...cmd.into, ...(base(cmd.name) === "tee" ? cmd.args.filter((a) => !a.startsWith("-")) : [])] : [];
});

/**
 * Whether `line` runs a file as a shell script: `bash f`, `sh < f`, `source f` or `./f` (python and the like are not
 * shells). A bare name on either side matches any folder: `cat > /tmp/x.sh`, then `cd /tmp && ./x.sh`. Linear, as above.
 */
export function scriptsRun(line: string): (file: string) => boolean {
  const run = new Set<string>();
  for (const words of commands(line)) {
    const cmd = split(words);
    if (!cmd) continue;
    const k = kind(cmd.name);
    const file = k === "" ? (/[\\/]/.test(cmd.name) ? cmd.name : undefined) // a bare name is looked up in PATH
      : /^(?:shell|pwsh|source)$/.test(k) ? (runs(k, cmd.args) ?? cmd.from) : undefined;
    if (file) run.add(norm(file));
  }
  const names = new Set([...run].map(base));
  return (file) => {
    const f = norm(file);
    return run.has(f) || run.has(base(f)) || (!f.includes("/") && names.has(f));
  };
}

// A quoted heredoc to Python with nothing before it but `cd`, whose lines are blank, comments, `x = literal` or `print` of
// literals and names: it prints text and runs nothing. No `coding:` comment, which can turn a comment into code.
const PY_HEREDOC = /^(?:cd [\w./~-]+[ \t]*(?:&&|;|\n)[ \t]*)?python[\d.]{0,5}[ \t]+(?:-[ \t]+)?<<[ \t]*(['"])(\w+)\1[ \t]*\r?\n/;
const PY_LITERAL = (() => {
  const text = `'[^'\\\\\\r\\n]*'|"[^"\\\\\\r\\n]*"`;
  const arg = `(?:${text}|\\w+)`;
  return new RegExp(`^(?:[ \\t]*#(?!.*coding).*|[A-Za-z_]\\w* = (?:${text}|\\d+)|print\\((?:${arg}(?:, ?${arg})*)?\\))?\\r?$`);
})();

// Text that is only stored (a git or gh message), printed (`echo`, a heredoc to `cat`) or searched for (`rg`, `grep`) runs
// only if another command of the line runs it. So every command must be one of these: any other could be an alias or
// function, or run the output or the file that git keeps a message in.
const PLAIN = new Set(["cd", "tail", "head", "echo", "cat"]);
// Built-in verbs, which no git or gh alias can replace. `git -c alias.x=!sh x`, `git config` and `git rebase --exec` are not here.
const VERBS = new Map([
  ["git", new Set("add branch checkout cherry-pick commit describe diff fetch log ls-files merge mv pull push remote reset restore rev-parse revert rm show stash status switch tag worktree".split(" "))],
  ["gh", new Set(["issue", "label", "pr", "release", "run"])],
]);
// Hands text to an editor (`-e`, `--edit`), another program (`--exec`, `--receive-pack`, `--upload-pack`) or a file (`--output`);
// git takes any unique start of a long option.
const HANDS_ON = /^(?:-[a-zA-Z]*e|--(?:e|rec|upl|ou))/;
// Options after which the first operand is still the pattern. Not `-e`, `-f`, `--files` (it is a file then) or `--pre` (it runs).
const SEARCH_FLAG = /^-(?:[nrRiIlLcwovFPhHsS]+|-(?:hidden|line-number|ignore-case|fixed-strings|no-heading|include=.*))$/;

function plain(cmd: string[]): boolean {
  const name = cmd[0]!;
  if (cmd.some((w) => w.includes("$") && w.includes("-"))) return false; // `--r$unset"eceive-pack"`: an option in disguise
  if (name === "rg" || name === "grep") return cmd.every((w) => !w.startsWith("-") || SEARCH_FLAG.test(w));
  return PLAIN.has(name) || (!!VERBS.get(name)?.has(cmd[1] ?? "") && !cmd.some((w) => HANDS_ON.test(w)));
}

const MESSAGE = [
  { cmd: /^git (?:commit|tag)(?: |$)/, opt: /^(?:-[a-zA-Z]*m|--message=?)$/ },
  { cmd: /^gh (?:pr|issue|release) (?:create|edit|merge|comment|close|review)(?: |$)/, opt: /^(?:-[bnt]|--(?:body|title|subject|notes)=?)$/ },
];

/** Whether a quoted word after `cmd` (and right after `word`) is a message, `echo` text or a search pattern. */
function isText(cmd: string[], word: string, inWord: boolean): boolean {
  const name = cmd[0];
  if (name === "echo") return true;
  if (name === "rg" || name === "grep") return !inWord && cmd.length < 9 && cmd.every((w, i) => !i || SEARCH_FLAG.test(w));
  const opt = inWord ? (word.endsWith("=") ? word : "") : (cmd[cmd.length - 1] ?? "");
  const head = cmd.slice(0, 3).join(" ");
  return opt.startsWith("-") && MESSAGE.some((m) => m.opt.test(opt) && m.cmd.test(head));
}

const CAT_ARG = /"\$\(cat[ \t]+<<[ \t]*(['"])(\w+)\1(?=\n)/y; // `--body "$(cat <<'EOF'`
const CAT_ARG_END = /[ \t\n]*\)"/y;
// Only to a prose file: a script or a dotfile may run later.
const CAT_TEE = /<<[ \t]*(['"])(\w+)\1[ \t]*(?:\|[ \t]*tee[ \t]+(?:-a[ \t]+)?[\w./-]*\w\.(?:md|txt|rst)[ \t]*)?(?=\n)/y;

/** The body of a quoted heredoc whose header `re` matches at `i`: `to` is the newline before the tag line, `end` is after the tag. */
function heredoc(re: RegExp, line: string, i: number): { from: number; to: number; end: number } | undefined {
  re.lastIndex = i;
  const m = re.exec(line);
  if (!m) return undefined;
  const from = re.lastIndex;
  const to = line.indexOf(`\n${m[2]}`, from);
  const end = to + 1 + m[2]!.length;
  return to >= 0 && /^\n?$/.test(line[end] ?? "") ? { from, to, end } : undefined; // `EOF)` ends it in some shells: not followed
}

/** Whether bash 3.2 (macOS), which counts the parentheses of a heredoc inside `$(…)`, could end the substitution in `body`. */
const closesEarly = (body: string) => body.replace(/(^|[^\\])\([^()'"`\\\n]*\)/g, "$1").includes(")");

const TO_NULL = /^>{1,2}[ \t]*(?:\/dev\/null|&\d)(?=[\s;&|]|$)/;

/**
 * A POSIX shell line without the text no shell runs: comments, the literal message of `git commit -m` or `gh pr create
 * --body` (also as `"$(cat <<'EOF' … EOF)"`), text for `echo`, an `rg` or `grep` pattern, a quoted heredoc that `cat` prints
 * or pipes to `tee` into a prose file, and a Python heredoc that only prints literals. Other substitutions and heredocs,
 * subshells, functions, `{`, `[[` and `$'…'` are not followed: a line with one is returned whole, so nothing that may run is
 * hidden. One linear pass.
 */
export function runnable(line: string): string {
  if (/\r(?!\n)/.test(line)) return line; // a comment goes on after a bare \r, so what follows is not what it looks like
  const py = PY_HEREDOC.exec(line);
  if (py) {
    const body = line.slice(py[0].length).trimEnd().split("\n");
    return body.pop() === py[2] && body.every((l) => PY_LITERAL.test(l)) ? py[0] : line;
  }
  const cuts: { from: number; to: number; text: boolean }[] = [];
  let cmd: string[] = [];
  let word = "";
  let inWord = false; // apart from `word`: `''` is an empty word, and a `#` after it is no comment
  let inert = true; // nothing in the line can run its text
  const endWord = () => {
    if (inWord) cmd.push(word);
    word = "";
    inWord = false;
  };
  const endCmd = () => {
    endWord();
    if (cmd.length && !plain(cmd)) inert = false;
    cmd = [];
  };
  for (let i = 0; i < line.length; i++) {
    const c = line[i]!;
    const next = line[i + 1];
    if (c === '"' && next === "$" && line[i + 2] === "(") {
      const doc = heredoc(CAT_ARG, line, i);
      if (!doc || !isText(cmd, word, inWord) || closesEarly(line.slice(doc.from, doc.to))) return line;
      CAT_ARG_END.lastIndex = doc.end;
      if (!CAT_ARG_END.test(line) || !/^[\s;&|]?$/.test(line[CAT_ARG_END.lastIndex] ?? "")) return line;
      cuts.push({ from: doc.from, to: doc.to, text: true });
      inWord = true;
      i = CAT_ARG_END.lastIndex - 1;
    } else if (c === "'" || c === '"') {
      let end = i + 1;
      let literal = true;
      for (; end < line.length && line[end] !== c; end++) {
        if (c === "'") continue;
        if (line[end] === "`" || (line[end] === "$" && /[({[]/.test(line[end + 1] ?? ""))) return line;
        if (line[end] === "$" || line[end] === "\\") literal = false;
        if (line[end] === "\\") end++;
      }
      if (end >= line.length) return line;
      if (literal && /^[\s;&|]?$/.test(line[end + 1] ?? "") && isText(cmd, word, inWord)) cuts.push({ from: i + 1, to: end, text: true });
      else word += c === "'" ? line.slice(i + 1, end) : line.slice(i + 1, end).replaceAll("\\\n", "");
      inWord = true;
      i = end;
    } else if (c === "\\") {
      if (next !== "\n") word += next ?? ""; // a line continuation, also in the middle of a word
      inWord = true;
      i++;
    } else if (c === " " || c === "\t") endWord();
    else if (c === "#" && !inWord) {
      const len = line.slice(i).search(/[\r\n]/); // bash ends a comment at \n only; the text after a \r stays visible
      const to = len < 0 ? line.length : i + len;
      cuts.push({ from: i, to, text: false });
      i = to - 1;
    } else if (c === "<" && next === "<" && !inWord && cmd.length === 1 && cmd[0] === "cat") {
      const doc = heredoc(CAT_TEE, line, i);
      if (!doc) return line;
      cuts.push({ from: doc.from, to: doc.to, text: true });
      i = doc.end - 1;
    } else if ("`(){}".includes(c) || (c === "$" && (next === "'" || next === '"')) || (c === "<" && next === "<")) return line;
    else if (c === "[" && next === "[" && !inWord) return line;
    else if (c === ">") {
      endWord();
      const ok = TO_NULL.exec(line.slice(i, i + 40));
      if (ok) i += ok[0].length - 1;
      else inert = false; // the output, with the text in it, may land in a file that runs
    } else if (";&|\n".includes(c)) endCmd();
    else {
      word += c;
      inWord = true;
    }
  }
  endCmd();
  let out = "";
  let last = 0;
  for (const cut of cuts) {
    if (cut.text && !inert) continue;
    out += line.slice(last, cut.from);
    last = cut.to;
  }
  return out + line.slice(last);
}

// The line hands quoted text to a shell: `sh -c '…'`, `eval '…'`, `… | sh`, `sh <<< '…'`, `cmd /c "…"`.
const RUNS_TEXT = /\b(?:(?:ba|z|da|k|a|fi)?sh|su|pwsh|powershell)(?:\.exe)?\s[^\n;&|]{0,200}?(?:-\w{0,8}c(?:ommand)?(?!\w)|<<<)|\bcmd(?:\.exe)?\s{1,5}\/[ck]\b|\beval\s|\|\s{0,5}(?:(?:\/[\w/.-]{1,60}\/)?(?:sudo|env|command|exec|nohup|time|xargs)\s{1,5}(?:-\S{1,40}\s{1,5}){0,4}){0,3}(?:\/[\w/.-]{1,60}\/)?(?:ba|z|da|k|a|fi)?sh\b/i;
const AGAIN = " ;\n"; // between a line and its second reading, so no pattern joins the end of one to the start of the other

/** `command_line_code` of `ev`. PowerShell and cmd lines stay whole: cmd has no `#` comments. */
export const codeOf = perEvent((c, ev) => {
  const code = windowsShell(ev) ? c : runnable(c);
  return RUNS_TEXT.test(code) ? code + AGAIN + code.replace(/['"]/g, " ") : code;
});

/** `command_line_code_unquoted` of `ev`. Text handed to a shell loses its own quotes too. */
export const codeUnquotedOf = perEvent((c, ev) => {
  const code = windowsShell(ev) ? fromWindows(c) : runnable(c);
  const once = unquote(code);
  return RUNS_TEXT.test(code) ? once + AGAIN + unquote(once) : once;
});

const LOCAL = /^(?:https?:\/\/)?(?:localhost|127\.0\.0\.1|\[::1\])(?::\d{1,5})?(?:\/[\w./?=&%+,-]*)?$/;
const ROUTE_VAR = /proxy|^(?:path|home|curl_home|ifs|ld_\w*|dyld_\w*)$/i; // changes what runs or where it connects
const CURL = { flag: /^-[sSfgIkLv]+$/, valued: /^-[sSfgIkLv]*[XmwoHd]$/ }; // none of these names another host, proxy or config
const WGET = { flag: /^-q$/, valued: /^-q?O$/ };

/** `word` with each `$name` replaced by its values, one string per combination; [""] when a name is unknown. */
function expand(word: string, vars: Map<string, string[]>): string[] {
  let out = [word];
  for (const [ref, a, b] of word.matchAll(/\$(?:(\w+)|\{(\w+)\})/g)) {
    const values = vars.get(a ?? b ?? "") ?? [];
    if (!values.length || out.length * values.length > 256) return [""];
    out = out.flatMap((o) => values.map((v) => o.replace(ref, () => v)));
  }
  return out;
}

/**
 * `local_variable_request`: every command of the line is `cd`, a plain assignment, a `for` over plain words, or a curl
 * or wget whose URLs are all loopback once those variables are filled in. An unknown option, word or command is false.
 */
export function localVariableRequest(line: string): boolean {
  if (line.length > 4096 || /[`<>()#]|\\(?!n)|\$(?!\w|\{\w+\})/.test(line)) return false;
  const vars = new Map<string, string[]>();
  let requests = 0;
  for (const all of commands(line)) {
    const words = all[0] === "do" ? all.slice(1) : all;
    const [name = "", ...args] = words;
    if (!words.length || (name === "done" && !args.length) || (name === "cd" && args.length === 1)) continue;
    const loop = name === "for" && args[1] === "in";
    const variable = loop ? args[0]! : args.length ? undefined : /^(\w+)=/.exec(name)?.[1];
    if (variable) {
      const values = loop ? args.slice(2) : [name.slice(variable.length + 1)];
      if (vars.has(variable) || ROUTE_VAR.test(variable) || !values.every((v) => LOCAL.test(v) || /^[\w/-]*$/.test(v))) return false;
      vars.set(variable, values);
      continue;
    }
    if (name !== "curl" && name !== "wget") return false;
    const { flag, valued } = name === "curl" ? CURL : WGET;
    for (let i = 0; i < args.length; i++) {
      if (valued.test(args[i]!)) i++;
      else if (!flag.test(args[i]!)) {
        if (!expand(args[i]!, vars).every((u) => LOCAL.test(u))) return false;
        requests++;
      }
    }
  }
  return requests > 0;
}
