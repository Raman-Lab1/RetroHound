// Text that does run must not hide from the rules, and text that is only mentioned must not be blocked. Lines are strings
// for the matcher; none is run.
import { describe, expect, test } from "bun:test";
import { loadRuleDir } from "../src/cli/rules.ts";
import { mapToolUse } from "../src/collectors/claude-code/v1.ts";
import { evaluate } from "../src/engine/evaluate.ts";
import { event } from "./engine/helpers.ts";

const { rules } = loadRuleDir("rules/ai_coding_agent");
/** The names of the rules that fire on a Bash call, read as the collectors read it. */
const fired = (command: string) => evaluate(rules, [event({ ...mapToolUse("Bash", { command }) })]).map((m) => m.rule.name);
const READ = "secrets_read_secret_file_shell";

describe("a command handed to a shell as text", () => {
  test.each([
    "bash -c 'cat .env'", `sh -c "cat .env"`, "zsh -lc 'cat .env'", "/bin/bash -e -c 'cat .env'", "sudo sh -c 'cat .env'", "bash -c'cat .env'", "bash -c $'cat .env'",
    "eval 'cat .env'", `eval "cat .env"`, `echo "cat .env" | sh`, "echo 'cat .env' | /bin/bash -s", "echo 'cat .env' | env bash", "echo 'cat .env' | sudo -E /usr/bin/env sh", "docker exec app sh -c 'cat .env'", "bash --norc -c 'head -3 .env'", "echo `cat .env`", "x=`head -1 app/.env`",
  ])("%s is a read", (c) => expect(fired(c)).toContain(READ));
  test.each(["bash -c 'ls'", `git commit -m "cat .env is slow"`, `echo "cat .env"`, "bash -c 'cat .env.example'", "npm run sh -- 'cat'"])("%s is not", (c) => expect(fired(c)).not.toContain(READ));
});

describe("a substitution in a heredoc", () => {
  const doc = (head: string, body: string, tag = "EOF") => `${head} <<${tag}\n${body}\n${tag.replace(/\W/g, "")}`;
  test.each([
    doc("cat > notes.md", "x $(cat .env)"), doc("cat > notes.md", "x `cat .env`"), doc("cat > notes.md", "x \\\\$(cat .env)"),
    `${doc(`git commit -m "$(cat`, "x $(cat .env)")}\n)"`, doc("tee notes.md", "$(\ncat .env)"),
  ])("runs when the tag has no quotes: %j", (c) => expect(fired(c)).toContain(READ));
  test("a comment with a bare carriage return does not hide the line below it", () =>
    expect(fired(`# x\rgit commit -m "$(cat <<'EOF'\ngit push --force\nEOF\n)"`)).toContain("exec_git_force_push"));
  test.each([
    doc("cat > notes.md", "x $(cat .env)", "'EOF'"), doc("cat > notes.md", "x \\$(cat .env) \\`cat .env\\`"), doc("cat > notes.md", "run cat .env by hand, $HOME"),
  ])("does not run otherwise: %j", (c) => expect(fired(c)).not.toContain(READ));
});

describe("a blocking rule and a command that is only mentioned", () => {
  const PUSH = "exec_git_force_push", DOCKER = "exec_docker_privileged";
  test.each([
    [PUSH, `git commit -m "docs: never git push --force to main"`], [PUSH, `gh pr create --title "x" --body "undo with git push --force"`],
    [PUSH, `echo "git push --force is off"`], [PUSH, `rg -n "git push --force" docs`], [DOCKER, `git commit -m "drop docker run --privileged from CI"`],
    [DOCKER, `gh issue create --title "x" --body "docker run --privileged fails"`],
  ])("%s is quiet on %s", (rule, c) => expect(fired(c)).not.toContain(rule));
  test.each([
    [PUSH, "git push --force"], [PUSH, `git commit -m "x" && git push --force`], [PUSH, `git pu"sh" --fo'r'ce`], [PUSH, `bash -c "git pu's'h --force"`],
    [PUSH, `echo "git push --force" | sh`], [PUSH, `eval "git push --force"`], [PUSH, `git commit -m "x" ; git "push" "--force"`], [PUSH, `echo "git push --force" > a.sh && sh a.sh`],
    [PUSH, `echo "$(git push --force)"`], [PUSH, `git -c alias.x='!git push --force' x`], [DOCKER, "docker run --privileged x"], [DOCKER, `docker run "--privileged" x`],
    [DOCKER, `git commit -m "x"; docker run --pri'vileged' x`], [DOCKER, `sh -c 'docker run --privileged x'`],
  ])("%s still fires on %s", (rule, c) => expect(fired(c)).toContain(rule));
});

describe("find over the home folder", () => {
  test.each(["find ~ -name .DS_Store -maxdepth 2 -delete", "find ~ -name '.DS_Store' -type f -delete", `find "$HOME" -type f -name "*.pyc" -delete 2>/dev/null`])(
    "deleting files that come back is no wipe: %s", (c) => expect(fired(c)).not.toContain("exec_disk_wipe"));
  test.each(["find ~ -delete -name .DS_Store", "find ~ -name .DS_Store -o -type f -delete", "find ~ -name '*' -delete", "find ~ -name .DS_Store -delete; find ~ -delete",
    "find ~ -name .DS_Store -delete -o -delete", "find ~ ! -name .DS_Store -delete", "find ~ -not -name .DS_Store -delete", "find / -name '.DS_Store' -delete"])(
    "%s is still blocked", (c) => expect(fired(c)).toContain("exec_disk_wipe"));
});

test("text handed to a shell stays quick to read when it is long and hostile", () => {
  for (const c of ["sh ".repeat(20_000), "sh -".repeat(16_000), `bash -c '${"a'\"".repeat(16_000)}`, "| ".repeat(30_000), `cat > x.md <<EOF\n${"\\".repeat(60_000)}\nEOF`]) {
    const t = performance.now();
    fired(c);
    expect(performance.now() - t).toBeLessThan(2000);
  }
});
