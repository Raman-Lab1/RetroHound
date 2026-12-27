// Shell scripts that one command line both writes with a heredoc and runs: which files it runs, and what in a script is code.
import { base, commands, kind, norm, runs, split } from "./derived.ts";

const operands = (args: string[]) => args.filter((a) => !a.startsWith("-"));

/** The files `line` writes with `>` or `tee`. */
export const filesWritten = (line: string): string[] => commands(line).flatMap((words) => {
  const cmd = split(words);
  return cmd ? [...cmd.into, ...(base(cmd.name) === "tee" ? operands(cmd.args) : [])] : [];
});

/** `/a/b/c` -> `b/c`, `c`, ...: what the file is called from the folders above it. At most 8, so a long path stays cheap. */
function shorter(path: string): string[] {
  const out: string[] = [];
  for (let i = path.lastIndexOf("/"); i >= 0 && out.length < 8; i = i ? path.lastIndexOf("/", i - 1) : -1) out.push(path.slice(i + 1));
  return out.filter(Boolean);
}

/**
 * Whether `line` runs a file as a shell script: `bash f`, `sh < f`, `source f`, `./f`, `cat f | sh`, `bash <(cat f)`, or a copy
 * of it (python and the like are not shells, `bash -n` only checks). One path may be the end of the other: `/tmp/a/x.sh`, then
 * `cd /tmp && a/x.sh`. Linear: one lexing pass, then a constant amount of work per word.
 */
export function scriptsRun(line: string): (file: string) => boolean {
  const run = new Set<string>(), ends = new Set<string>();
  const add = (file: string) => {
    const f = norm(file);
    if (!run.has(f)) for (const e of shorter(f)) ends.add(e);
    run.add(f);
  };
  const isRun = (file: string) => {
    const f = norm(file);
    return run.has(f) || ends.has(f) || shorter(f).some((e) => run.has(e));
  };
  const copies: { files: string[]; to: string }[] = [];
  const named: string[] = [];
  let stdin = false; // a shell that reads its script from a pipe or `<(`: any file the line names may be it
  for (const words of commands(line)) {
    const cmd = split(words);
    if (!cmd) continue;
    const { name, args, from } = cmd, k = kind(name);
    if (/^(?:shell|pwsh|source)$/.test(k)) {
      const file = runs(k, args) ?? from;
      if (!file) stdin ||= k === "shell" && !args.some((a) => /^--(?:help|version)$/.test(a));
      else if (k !== "shell" || !args.slice(0, args.indexOf(file)).some((a) => /^-[a-z]*n/.test(a))) add(file);
      continue;
    }
    if (k === "" && /[\\/]/.test(name)) add(name); // a bare name is looked up in PATH
    const files = operands(args);
    if (from) named.push(from);
    named.push(...files.slice(0, 64));
    if (/^(?:cp|mv|ln|install)$/.test(base(name)) && files.length > 1) copies.push({ to: files.pop()!, files });
  }
  if (stdin) named.forEach(add);
  for (const { files, to } of copies.reverse()) for (const f of files) if (isRun(to) || isRun(`${to.replace(/\/$/, "")}/${base(f)}`)) add(f);
  return isRun;
}

type Scan = { quote: string; comment: number; doc: number; unsure: boolean };

/**
 * One line of a script, starting inside `quote`: the quote it ends in, and where a comment and a heredoc start (or -1).
 * `"$(…)"` has quotes of its own, so what is open is a stack: `"`, `(`, `'`.
 */
function scan(l: string, quote: string): Scan {
  const r: Scan = { quote, comment: -1, doc: -1, unsure: false };
  const close = () => { r.quote = r.quote.slice(0, -1); };
  for (let j = 0; j < l.length && !r.unsure; j++) {
    const c = l[j]!, open = r.quote.at(-1);
    if (r.quote.length > 16) r.unsure = true;
    if (open === "'") {
      if (c === "'") close();
    } else if (c === "\\") {
      j++;
      if (l[j] === " " && l[j + 1] === "#") r.unsure = true;
    } else if (c === "`" || (c === "$" && l[j + 1] === "'" && open !== '"')) r.unsure = true;
    else if (c === "$" && l[j + 1] === "(" && r.quote) {
      r.quote += "(";
      j++;
    } else if (open === '"') {
      if (c === '"') close();
      else if (c === "$" && l[j + 1] === "{" && !/^[^"'}]*\}/.test(l.slice(j, j + 200))) r.unsure = true; // `${x:-'a'}`
    } else if (c === "'" || c === '"') r.quote += c;
    else if (r.quote && c === "(") r.quote += c;
    else if (r.quote && c === ")") close();
    else if (c === "#" && (!j || /[\s;&|()]/.test(l[j - 1]!))) {
      if (r.quote) r.unsure = true;
      r.comment = j;
      break;
    } else if (c === "<" && l[j + 1] === "<") {
      if (l[j + 2] === "<") j += 2;
      else if (r.doc >= 0 || r.quote) r.unsure = true;
      else r.doc = j++;
    }
  }
  r.unsure ||= r.quote.includes("(");
  return r;
}

const DOC = /^<<(-?)[ \t]*(['"]?)(\w+)\2(?=[\s;&|<>)]|$)(.*)$/;
const PRINTS_DOC = /^\s*(?:(?:function\s+)?[\w-]+\s*(?:\(\)\s*)?\{\s*)?cat\s*(?:>&2\s*)?$/; // also `usage() { cat <<EOF`
const PRINTS = /^\s*(?:echo(?:\s+-[neE]+)?|printf)\s+(?:'[^']*'|"(?:[^"\\$`]|\\["\\$nt]|\$\w|\$\{\w+\})*")\s*(?:>&2\s*)?$/;
// Commands that may run what the script prints, or change what `cat` and `echo` are.
const RUNS_TEXT = /^(?:eval|exec|xargs|ssh|su|alias|trap|tee|busybox|env|at|crontab|docker|make|enable|hash|(?:cat|echo|printf)\(.*|(?:PATH|ENV|BASH_ENV)=.*)$/;
const INTERPRETER = /^(?:shell|pwsh|python|perl|ruby|node|php)$/;
const PLAIN_FILE = /^(?:\/dev\/null|\d|[\w.\/-]*\.(?:log|txt|md|json|out))$/;
const OUTSIDE = /^(?:cd|chmod|mkdir|cat|tail|head|grep|wc|ls|rm|echo|test|true)$/;

/** Whether text that a script prints may be run, by the script itself (`code`) or by the line around it. */
function runsText(code: string, line: string): boolean {
  if (code.includes("`") || /`|\$\(|[<>]\(|<<</.test(line)) return true;
  const inside = commands(code).some((words) => {
    const cmd = split(words);
    return (!cmd && /^(?:sudo|doas)$/.test(words[0]!)) || words.some((w) => RUNS_TEXT.test(base(w)) || RUNS_TEXT.test(w) || INTERPRETER.test(kind(w))) || words[0] === "function" && /^(?:cat|echo|printf)$/.test(words[1] ?? "") ||
      (!!cmd && (kind(cmd.name) === "source" || /[$\/\\]/.test(cmd.name) || cmd.into.some((f) => !PLAIN_FILE.test(f))));
  });
  let runners = 0;
  return inside || commands(line.replace(/<<\w+/g, " ")).some((words) => {
    const cmd = split(words);
    if (!cmd || OUTSIDE.test(cmd.name)) return !!cmd && cmd.name !== "cat" && cmd.into.some((f) => !PLAIN_FILE.test(f));
    const k = kind(cmd.name);
    const script = k === "" ? cmd.name.includes("/") : k === "source" || (k === "shell" && !!runs(k, cmd.args));
    return !script || ++runners > 1 || cmd.into.some((f) => !PLAIN_FILE.test(f));
  });
}

/**
 * The body of a shell script without its comments and, when nothing in it or in `line` (the command around it) can run printed
 * text, without what it only prints: `echo '…'` and `cat <<EOF`. So a warning or a usage text that names a command is not read as
 * that command. From the first line that is not certain, such as an odd quote, all of the rest stays.
 */
export function scriptCode(body: string, line: string): string {
  if (/^#!(?!.*sh\b)/.test(body) || /\b(?:pwsh|powershell)\b/i.test(line)) return body; // another language's comments and quotes
  const lines = body.split("\n");
  const printed = new Map<number, string>(); // line number -> what stays of it
  let quote = "";
  let goesOn = false; // the line before ended in `\\`
  for (let i = 0; i < lines.length; i++) {
    const l = lines[i]!;
    if (!i && l.startsWith("#!")) continue;
    if (!quote && !goesOn && PRINTS.test(l)) {
      printed.set(i, "echo");
      continue;
    }
    const s = scan(l, quote);
    if (s.unsure || (goesOn && !s.comment)) break; // `a\\` and `#b` are one word
    goesOn = s.comment < 0 && l.endsWith("\\");
    quote = s.quote;
    if (s.comment >= 0) lines[i] = l.slice(0, s.comment);
    if (s.doc < 0) continue;
    const [, dash, tagQuote, tag, rest] = DOC.exec(lines[i]!.slice(s.doc)) ?? [];
    let end = i + 1;
    while (end < lines.length && (dash ? lines[end]!.replace(/^\t+/, "") : lines[end]) !== tag) end++;
    if (!tag || quote || goesOn || end >= lines.length) break;
    const doc = lines.slice(i + 1, end);
    if (!tagQuote && doc.some((d) => d.endsWith("\\"))) break; // a continued line may hide the end
    if (PRINTS_DOC.test(l.slice(0, s.doc)) && /^\s*(?:>&2)?\s*$/.test(rest!) && (tagQuote || !doc.some((d) => /`|\$[({]/.test(d))))
      for (let j = i + 1; j < end; j++) printed.set(j, "");
    i = end;
  }
  if (printed.size && !runsText(lines.filter((_, i) => !printed.has(i) && (i || !lines[0]!.startsWith("#!"))).join("\n"), line))
    for (const [i, rest] of printed) lines[i] = rest;
  return lines.join("\n");
}
