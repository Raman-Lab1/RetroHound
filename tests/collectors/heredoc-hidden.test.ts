// A heredoc whose end is not certain must not hide the commands after it. Each line below runs `git push --force` in bash or
// zsh, or would, and the parser must leave that text where the rules look.
import { expect, test } from "bun:test";
import { mapToolUse } from "../../src/collectors/claude-code/v1.ts";
import { loadRuleDir } from "../../src/cli/rules.ts";
import { evaluate } from "../../src/engine/evaluate.ts";
import type { RawEvent } from "../../src/normalize/types.ts";
import { DEFAULT_RULES_DIR } from "../../src/version.ts";

const PUSH = "git push --force";
const lines = (...l: string[]) => l.join("\n");
test.each([
  ["a tag with a dash", lines("cat > n.txt <<EOF-1", "x", "EOF-1", PUSH, "EOF")],
  ["a tag with a quote inside", lines('cat > n.txt <<E"OF"', "x", "EOF", PUSH, "E")],
  ["a tag with a dot", lines("cat > n.txt <<true.1", "x", "true.1", PUSH, "true")],
  ["a quoted tag that goes on", lines("cat > n.txt <<'EOF'x", "x", "EOFx", PUSH, "EOF")],
  ["an escaped tag", lines("cat > n.txt <<\\EOF", "cat <<'X'", "EOF", PUSH, "X")],
  ["a heredoc in the body of one with an odd tag", lines("cat > n.txt <<EOF-1", "cat <<'EOF'", "EOF-1", PUSH, "EOF")],
  ["two heredocs on one line", lines("cat <<A <<B", "a", "A", "cat <<'X'", "B", PUSH, "X")],
  ["a line continuation that makes the tag", lines("cat > n.txt <<EOF", "EO\\", "F", PUSH, "EOF")],
  ["a line continuation that eats the tag", lines("cat > n.txt <<EOF", "x\\", "EOF", "cat <<'X'", `$(${PUSH})`, "X", "EOF")],
  ["a tag line that goes on", lines("cat > n.txt <<EOF", "EOF && cat <<'EOF'", `$(${PUSH})`, "EOF")],
  ["an indented tag", lines("cat > n.txt <<EOF", " EOF", "cat <<'X'", `$(${PUSH})`, "X", "EOF")],
  ["a tag with a space after it", lines("cat > n.txt <<EOF", "EOF ", "cat <<'X'", `$(${PUSH})`, "X", "EOF")],
  ["a substitution over a line continuation", lines("cat > n.txt <<EOF", "$\\", `(${PUSH})`, "EOF")],
  ["a substitution after an escaped backslash", lines("cat > n.txt <<EOF", "\\\\", `$(${PUSH})`, "EOF")],
])("%s hides nothing", (_, command) => expect(mapToolUse("Bash", { command }).command_line).toContain(PUSH));

test.each([
  ["quoted", lines("cat > n.md <<'EOF'", "x \\", PUSH, "EOF", "ls")],
  ["plain", lines("cat > n.md <<EOF", PUSH, "EOF", "ls")],
  ["with tabs", lines("cat > n.md <<-EOF", `\t${PUSH}`, "\tEOF", "ls")],
  ["two in a row", lines("cat > a.md <<'A'", "x << y", "A", "cat > b.md <<'B'", PUSH, "B", "ls")],
  ["a redirect right after the tag", lines("cat <<'EOF'>n.md", PUSH, "EOF", "ls")],
  ["CRLF", lines("cat > n.md <<'EOF'\r", `${PUSH}\r`, "EOF\r", "ls")],
])("an ordinary heredoc is still content: %s", (_, command) => {
  const ev = mapToolUse("Bash", { command });
  expect(ev.content).toContain(PUSH);
  expect(ev.command_line).not.toContain(PUSH);
  expect(ev.command_line).toEndWith("ls");
});

// A script written and run in one call is code: the body stays where the shell rules look, and is content as well.
const script = (file: string, run: string, body = PUSH) => lines(`cat > ${file} <<'EOF'`, "#!/bin/sh", body, "EOF", run);
test.each([
  ["a shell", script("x.sh", "bash x.sh")],
  ["a path for one name", script("x.sh", "sh ./x.sh a b")],
  ["shell options", script("x.sh", "bash -euo pipefail x.sh")],
  ["a -c string", script("x.sh", "bash -o pipefail -c './x.sh | tail'")],
  ["stdin", script("x.sh", "zsh < x.sh")],
  ["source", script("env.sh", "source env.sh")],
  ["dot", script("env.sh", ". ./env.sh")],
  ["a direct run", script("x.sh", "chmod +x x.sh && ./x.sh")],
  ["sudo and a timeout", script("/tmp/x.sh", "sudo timeout 60 /tmp/x.sh")],
  ["a variable", script('"$D/x.sh"', 'bash "$D/x.sh"')],
  ["from its own folder", script("/tmp/a/x.sh", "cd /tmp/a && ./x.sh")],
  ["by its full path", script("x.sh", "bash $PWD/x.sh")],
  ["in a loop", script("x.sh", "for i in 1 2; do ./x.sh $i; done")],
  ["after a comment with an apostrophe", script("x.sh", "# don't stop\nbash x.sh")],
  ["piped into a shell", script("x.sh", "cat x.sh | bash")],
  ["piped after a change", script("x.sh", "sed s/a/b/ < x.sh | sh -s now")],
  ["a process substitution", script("x.sh", "bash <(cat x.sh)")],
  ["copied first", script("x.sh", "cp x.sh y.sh && bash y.sh")],
  ["moved to a folder", script("x.sh", "mkdir -p bin; mv x.sh bin/ && ./bin/x.sh")],
  ["copied twice", script("x.sh", "cp x.sh y; install -m 755 y z; ./z")],
  ["from a folder above", script("/tmp/a/x.sh", "cd /tmp && a/x.sh")],
  ["tee", lines("tee x.sh <<EOF", PUSH, "EOF", "sh x.sh")],
  ["a redirect after the tag, run on the same line", lines("cat <<'EOF' > x.sh && sh x.sh", PUSH, "EOF")],
])("a script that is run stays visible: %s", (_, command) => {
  const ev = mapToolUse("Bash", { command });
  expect(ev.command_line).toBe(command);
  expect(ev.content).toContain(PUSH);
});
test.each([
  ["not run", script("x.sh", "chmod +x x.sh; ls -l ./x.sh; cat x.sh")],
  ["another script is run", script("a/x.sh", "bash b/x.sh")],
  ["its name in a message", script("x.sh", 'git commit -m "docs; bash x.sh is next"')],
  ["a command with the file's name", script("test", "test -f x")],
  ["python runs it", script("x.py", "python3 x.py")],
  ["syntax check", script("x.sh", "bash -n x.sh && zsh -o noglob -n x.sh")],
  ["copied and not run", script("x.sh", "cp x.sh y.sh; mv y.sh z.sh; bash other.sh")],
  ["piped to a reader", script("x.sh", "cat x.sh | grep push; bash --version")],
  ["checked only", script("x.sh", "shellcheck x.sh && bash -c 'echo x.sh'")],
])("a script that is not run as a shell script is content: %s", (_, command) => {
  const ev = mapToolUse("Bash", { command });
  expect(ev.command_line).not.toContain(PUSH);
  expect(ev.content).toContain(PUSH);
});
test("the shell rules fire on a script that is run, and not on one that is only written", () => {
  const { rules } = loadRuleDir(DEFAULT_RULES_DIR);
  const fired = (command: string) => evaluate(rules, [{ id: "e1", agent: "claude_code", session_id: "s1", ts: "2026-01-01T00:00:00Z", seq: 0, ...mapToolUse("Bash", { command }) } as RawEvent]).map((m) => m.rule.name);
  expect(fired(script("x.sh", "bash x.sh"))).toContain("exec_git_force_push");
  expect(fired(script("x.sh", "chmod +x x.sh"))).not.toContain("exec_git_force_push");
});

// What a script says is not what it does: a comment, a usage text or a message that names a command must not block it.
const shown = (body: string, run = "bash x.sh") => mapToolUse("Bash", { command: script("x.sh", run, body) }).command_line;
test.each([
  ["a comment", `# never run ${PUSH} here\ngit status`],
  ["an indented comment after a quote", `f() {\n  echo "it's $1"\n  # don't: ${PUSH}\n  ls\n}\nf "$(dirname "$0")"`],
  ["a comment after quotes in a substitution", `V="$(git log --format='%h' "$1" | sed "s/'//")"\n# ${PUSH}`],
  ["a comment at the end of a line", `ls -la # not ${PUSH}`],
  ["a comment after a continued command", `ls \\\n  -la\n# ${PUSH}`],
  ["a comment after a nested file", `cat > notes.txt <<'E'\nit's\nE\n# ${PUSH}`],
  ["usage text", `usage() {\n  cat <<USAGE\n  Never $0 ${PUSH}\nUSAGE\n}\nusage`],
  ["usage text to stderr", `cat >&2 <<-'E'\n\tit's not ${PUSH}\n\tE\nexit 1`],
  ["a message", `set -euo pipefail\necho "Do not ${PUSH}, $USER"\nprintf '${PUSH}\\n' >&2\ncp a b\nnpm test > out.log 2>&1`],
])("a script may name a command in %s", (_, body) => {
  for (const run of ["bash x.sh", "chmod +x x.sh && ./x.sh 2>&1 | tail -5"]) expect(shown(body, run)).not.toContain(PUSH);
  expect(mapToolUse("Bash", { command: script("x.sh", "bash x.sh", body) }).content).toContain(PUSH);
});
test.each([
  ["a # in double quotes", `V="\n#"; ${PUSH}`],
  ["a # in single quotes", `V='\n#'; ${PUSH}`],
  ["a # after $'", `V=$'\\'\n#'; ${PUSH}`],
  ["a # in a word that goes on", `V=a\\\n#b; ${PUSH}`],
  ["an escaped space before #", `echo \\ #; ${PUSH}`],
  ["a # in a parameter", `V=\${#A}; ${PUSH}`],
  ["mixed quotes in a substitution", `V="$(echo "it's")\n#'"; ${PUSH}`],
  ["a heredoc sign in quotes", `V="<<E"\nW="\nE\n#"; ${PUSH}`],
  ["a substitution over two lines", `V="$(ls # "\n)\n#"; ${PUSH}`],
  ["a parenthesis in a substitution", `V="$(case x in x) echo '"' ;; esac)"\nW="\n#"; ${PUSH}`],
  ["quotes in a parameter", `V="\${A:-'"'}"\nW="\n#"; ${PUSH}`],
  ["a nested shell", `sh <<E\n${PUSH}\nE`],
  ["usage text with a substitution", `cat <<E\n$(${PUSH})\nE`],
  ["usage text piped to a shell", `u() { cat <<E\n${PUSH}\nE\n}\nu | sh`],
  ["cat defined again", `cat() { read x; }\ncat <<E\n${PUSH}\nE`],
  ["a message piped on", `echo "${PUSH}" | sh`],
  ["a message in a variable that is run", `f() {\necho '${PUSH}'\n}\nx=$(f)\n$x`],
  ["a message that is a command", `f() {\necho '${PUSH}'\n}\n$(f)`],
  ["a message in backquotes", `f() {\necho '${PUSH}'\n}\n\`f\``],
  ["a message written to a file", `f() {\necho '${PUSH}'\n}\nf > .git/hooks/pre-commit`],
  ["a message for a root shell", `f() {\necho '${PUSH}'\n}\nf | sudo -s`],
  ["another language", `x`.replace("x", `V = 1\n${PUSH}`)],
])("a script hides nothing behind %s", (_, body) => expect(shown(body)).toContain(PUSH));
test.each(["./x.sh | sh", "bash x.sh > y; sh y", "eval \"$(./x.sh)\"", "sh <(./x.sh)", "./x.sh | xargs -I{} sh -c {}", "./x.sh | ./y.sh", "./x.sh > ~/.zshrc"])(
  "a message stays when the line may run it: %s", (run) => expect(shown(`echo '${PUSH}'`, run)).toContain(PUSH));
test("a script for another interpreter keeps its lines: there `#` may not be a comment", () =>
  expect(mapToolUse("Bash", { command: lines("cat > x <<'EOF'", "#!/usr/bin/env node", `# ${PUSH}`, "EOF", "./x") }).command_line).toContain(PUSH));

test("only the script that is run stays, not the notes written next to it", () => {
  const command = lines("cat > n.md <<'A'", "notes", "A", "cat > x.sh <<'B'", PUSH, "B", "cat > m.md <<'C'", "more", "C", "sh x.sh");
  expect(mapToolUse("Bash", { command }).command_line).toBe(lines("cat > n.md <<A", "cat > x.sh <<'B'", PUSH, "B", "cat > m.md <<C", "sh x.sh"));
});
test("looking for the run is linear", () => {
  const t = performance.now();
  for (const tail of ["./b ", "bash b;", "> a ", "./b;", "#'", "# ' ", "-o ", "sh -o ", "cat a1 | sh;", "cp a b;", "/a", "mv a1 b; "]) mapToolUse("Bash", { command: lines(...Array.from({ length: 60 }, (_, i) => `cat > a${i} <<'E'\nx\nE`), tail.repeat(200_000)) });
  for (const l of ["# x\n", "echo 'x'\n", "cat <<E\nx\nE\n", "cat <<E\n", '"', '"$(', "a \\\n", "<<", " ", "echo \"$a", "f() { ", '"${', '"${a}', '"$((', "$(", "f 'a' "]) mapToolUse("Bash", { command: lines("cat > x <<'EOF'", l.repeat(200_000), "EOF", "sh x") });
  expect(performance.now() - t).toBeLessThan(5000);
});
