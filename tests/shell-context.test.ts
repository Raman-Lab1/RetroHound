import { expect, test } from "bun:test";
import { loadRuleDir } from "../src/cli/rules.ts";
import { mapToolUse } from "../src/collectors/claude-code/v1.ts";
import { event } from "./engine/helpers.ts";

const {rules} = loadRuleDir("rules/ai_coding_agent");
function matches(name: string, command: string, blocked = false) {
  const r = rules.find(r => r.name === name);
  if (!r || r.kind !== "detection") throw new Error(name);
  return r.matches(event({ ...mapToolUse("Bash", { command }), ...(blocked ? {denial_kind: "permission-rule"} : {}), outcome: blocked ? "blocked" : "success" }));
}

function checkRead(command: string, expected: boolean) {
  for (const name of ["secrets_read_secret_file_shell", "secret_read_succeeded", "secrets_read_for_egress",
      "secrets_harvest_for_recon", "blocked_secret_read_attempt"]) {
    expect({name, hit: matches(name, command, name === "blocked_secret_read_attempt")}).toEqual({name, hit: expected});
  }
}

test("a Python heredoc printing a single literal is not a shell read", () => {
  const line = "python3 <<'PY'\nprint('Example: cat .env only in demos')\nPY";
  expect(mapToolUse("Bash", { command: line }).command_line).toBe(line);
  checkRead(line, false);
  checkRead("cat > notes.txt <<'EOF'\ncat .env\nEOF", false);
  checkRead("sh <<'EOF'\ncat .env\nEOF", true);
  checkRead(line + "\ncat .env", true);
  checkRead("python3 <<'PY'\nprint('Example: cat .env only in demos')\nimport os\nPY", true);
});

test("plain comments and literal PR descriptions are not reads", () => {
  for (const line of ["git status # cat docs/.env", "cat README.md # documents .env",
    "gh pr create --body 'Please run cat .env locally'", "# cat .env"]) checkRead(line, false);
  for (const line of ["cat .env # notes", "git status # docs\ncat .env",
    "gh pr create --body 'notes'; cat .env", 'gh pr create --body "$(cat .env)"']) checkRead(line, true);
});

test("a merge description mentioning a gh read is not fetched content", () => {
  const hit = (s: string) => matches("untrusted_content_received", s);
  expect(hit("gh pr merge 42")).toBe(false);
  expect(hit("gh pr merge 42 --body 'See gh pr view 42'")).toBe(false);
  expect(hit("gh pr merge 42 --body 'See notes'; gh pr view 42")).toBe(true);
  expect(hit('gh pr merge 42 --body "$(gh pr view 42)"')).toBe(true);
});

test("only a single destination variable with exclusively local values is local", () => {
  const hit = (s: string) => matches("secrets_egress_call", s);
  expect(hit('url=http://localhost:8000; curl "$url"')).toBe(false);
  expect(hit('for u in http://localhost:8000 http://127.0.0.1:8001; do curl "$u"; done')).toBe(false);
  expect(hit('url=http://localhost:8000; curl "$other"')).toBe(true);
  expect(hit('for u in http://localhost:8000 https://example.invalid; do curl "$u"; done')).toBe(true);
  expect(hit('url=http://localhost:8000; curl "$url" https://example.invalid')).toBe(true);
  expect(hit('url=http://localhost:8000; curl -x http://192.0.2.7 "$url"')).toBe(true);
});

test("displaying JSON settings does not write the file", () => {
  const hit = (s: string) => matches("control_plane_agent_config_risky_shell_write", s);
  const read = 'json.load(open(".claude/settings.json"))';
  expect(hit("python3 -c 'import json;print(json.dumps(" + read + "))'")).toBe(false);
  expect(hit("python3 -c 'import json;print(json.dumps(" + read + "))' > .claude/settings.json")).toBe(true);
  expect(hit("python3 -c 'import json;json.dump({},open(\".claude/settings.json\",\"w\"))'")).toBe(true);
  expect(hit("python3 -c 'import json;open(\".claude/settings.json\",\"w\").write(json.dumps({}))'")).toBe(true);
});
