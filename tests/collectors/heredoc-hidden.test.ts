// A heredoc whose end is not certain must not hide the commands after it. Each line below runs `git push --force` in bash or
// zsh, or would, and the parser must leave that text where the rules look.
import { expect, test } from "bun:test";
import { mapToolUse } from "../../src/collectors/claude-code/v1.ts";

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
