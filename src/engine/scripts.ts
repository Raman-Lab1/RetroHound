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
 * Whether `line` runs a file as a shell script: `bash f`, `sh < f`, `source f`, `./f`, `cat f | sh`, `bash <(cat f)`,
 * `bash -c "$(cat f)"`, or a copy of it (python and the like are not shells, `bash -n` only checks). One path may be the end of
 * the other: `/tmp/a/x.sh`, then `cd /tmp && a/x.sh`. Linear: one lexing pass, then a constant amount of work per word.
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
  // A shell that reads its script from a pipe or `<(`, or `eval "$(cat f)"`: any file the line names may be it.
  let stdin = /(?:\beval|\s-\w{0,8}c)[ \t]{1,8}["']?(?:\$\(|`)/.test(line);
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

const PARAMETER = /^\$\{(?![ \t|])[^"'{}\\$`]*\}/;

/**
 * One line of a script, starting inside `quote`: the line without its comment, and the quote it ends in. `"$(…)"` has quotes of
 * its own, so what is open is a stack: `"`, `(`, `'`. Undefined when it is not certain that a `#`, here or on a later line,
 * starts a comment: a heredoc, a word that goes on over the line end, brackets that stay open, and the like.
 */
function scan(l: string, quote: string): [code: string, quote: string] | undefined {
  if (l.includes("$(") && /\bcase\b/.test(l)) return; // shells disagree on the `)` of a pattern
  let square = 0, round = 0; // still open: `a[1 #2]`, `((1 #2))`, `[[ a =~ (b #c) ]]` and zsh's `ls (a #b)` hold no comment
  for (let j = 0; j < l.length; j++) {
    const c = l[j]!, next = l[j + 1], open = quote.at(-1);
    if (quote.length > 16) return;
    if (open === "'") {
      if (c === "'") quote = quote.slice(0, -1);
    } else if (c === "\\") {
      if (l[++j + 1] === "#") return; // `\ #` is a word
    } else if (c === "`" || (c === "$" && (next === "[" || (next === "'" && !open)))) return;
    else if (c === "$" && next === "{") {
      const all = PARAMETER.exec(l.slice(j, j + 200));
      if (!all) return;
      j += all[0].length - 1;
    } else if (c === "$" && next === "(" && open) {
      quote += "(";
      j++;
    } else if (c === '"') quote = open === '"' ? quote.slice(0, -1) : quote + c;
    else if (open === '"') continue;
    else if (c === "'" || (open && c === "(")) quote += c;
    else if (open && c === ")") quote = quote.slice(0, -1);
    else if (c === "#" && (!j || /[ \t;&|()]/.test(l[j - 1]!)))
      return open || square || round || l[j - 1] === ")" ? undefined : [l.slice(0, j), quote]; // `$(x)#y` is a word
    else if (c === "<" && next === "<") {
      if (l[j + 2] !== "<") return;
      j += 2;
    } else if (c === "[") square++;
    else if (c === "]" && square) square--;
    else if (c === "(") round++;
    else if (c === ")" && round) round--;
  }
  return square || round || quote.includes("(") || (l.endsWith("\\") && !/[ \t]/.test(l.at(-2) ?? "")) ? undefined : [l, quote];
}

const HARMLESS = /^(?:cd|chmod|mkdir|ls|rm|cp|mv|ln|install|echo|test|true|cat|git)$/;

/**
 * Whether something may cut the `#` off and run the rest: `sed 's/# //' x.sh | sh`, or the script reading itself. So every command
 * of `line` must be known, nothing that prints a file may meet a `tail`, and the script may not name itself (a glob is not seen).
 */
function uncomments(body: string, line: string): boolean {
  const names = filesWritten(line).map(base).filter((n) => /\D/.test(n)); // not the 1 of `2>&1`
  if (/`|\$\(|<\(/.test(line) || names.some((n) => body.includes(n))) return true;
  if (/\$(?:0|\{0)|BASH_SOURCE/.test(body.replace(/\b(?:dirname|basename)[ \t]+(?:--[ \t]+)?"?\$(?:0\b|\{(?:0|BASH_SOURCE(?:\[0\])?)\}|BASH_SOURCE\b)/g, ""))) return true;
  let prints = false, cuts = false;
  return commands(line.replace(/<<-?\w+/g, " ")).some((words) => {
    const cmd = split(words);
    if (!cmd) return true;
    const { name, args, from } = cmd, k = kind(name);
    if (/^(?:tail|head|wc)$/.test(name)) {
      if (from || args.some((a) => !/^(?:-|\d+$)/.test(a))) return true;
      cuts = true;
    } else if (k === "shell" || k === "source") return !runs(k, args) && args.some((a) => /^-\w*c/.test(a));
    else if (!HARMLESS.test(name)) return !name.includes("/") || !names.includes(base(name));
    else prints ||= name === "git" || (name === "cat" && (!!from || operands(args).length > 0));
    return prints && cuts;
  });
}

/**
 * The body of a shell script without its comments, so a warning in one that names a command is not read as that command. From the
 * first line that is not certain all of the rest stays: a comment too many is seen and easy to change, a hidden command is not.
 */
export function scriptCode(body: string, line: string): string {
  // Another language, or a zsh where `#` starts no comment (`-i`) or another sign does (`histchars`).
  if (/^#!(?![ \t]*(?:\/\S*)?\/(?:env[ \t]+)?(?:ba|z|da|k)?sh(?:[ \t]+-[a-hj-z]+)*[ \t]*(?:\n|$))/.test(body) || /\s-[a-z]*i/.test(line) || /histchars/i.test(body + line) || uncomments(body, line)) return body;
  const lines = body.split("\n");
  let quote = "";
  for (let i = body.startsWith("#!") ? 1 : 0; i < lines.length; i++) {
    const s = scan(lines[i]!, quote);
    if (!s) break;
    [lines[i], quote] = s;
  }
  return lines.join("\n");
}
