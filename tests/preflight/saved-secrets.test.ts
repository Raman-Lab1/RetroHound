// The filter for plain passwords in agent and editor config files. Every value is made up; no test name or message shows one.
import { describe, expect, test } from "bun:test";
import { savedSecretKinds } from "../../src/collectors/repo/saved-secrets.ts";

const PW = "Tr0ub4" + "dor9x", KEY = "k7Qm2vR9" + "tL4wZ8";
const GH = ["gh", "p_", "A1b2C3d4E5".repeat(4).slice(0, 36)].join("");
const basic = (login: string) => `Authorization: Basic ${btoa(login)}`;
const L = ".claude/settings.local.json", M = ".mcp.json", C = ".codex/config.toml", V = ".vscode/settings.json", E = ".envrc", H = ".claude/hooks/x.py";
const bash = (...cmds: string[]) => JSON.stringify({ permissions: { allow: cmds.map((c) => `Bash(${c})`) } });
const env = (e: Record<string, unknown>) => JSON.stringify({ mcpServers: { x: { command: "node", env: e } } });
const args = (command: string, ...a: string[]) => JSON.stringify({ mcpServers: { x: { command, args: a } } });
const kinds = (rel: string, text: string) => savedSecretKinds(rel, text, true);
const table = (rows: [what: string, rel: string, text: string, ...want: string[]][]) => {
  for (const [what, rel, text, ...want] of rows) test(`${what} -> ${want.join(", ") || "nothing"}`, () => expect(kinds(rel, text)).toEqual(want));
};

describe("a saved password or key is found", () => table([
  ["a variable before a command", L, bash(`PGPASSWORD=${PW} psql -h db.corp.invalid *`), "assignment"],
  ["a short one", L, bash("PGPASSWORD=s3cr7t psql *"), "assignment"],
  ["at localhost too: the value counts, not the host", L, bash(`PGPASSWORD=${PW} psql -h localhost *`), "assignment"],
  ["mysql -p", L, bash(`mysql -uapp -p${PW} shop *`), "mysql_password"],
  ["mysql -p, quoted", L, bash(`mysql -u root -p"${PW} x" shop`), "mysql_password"],
  ["mysql -p in an argument list", M, args("mysql", "-u", "root", `-p${PW}`), "mysql_password"],
  ["curl -u", L, bash(`curl -s -u deploy:${PW} https://ci.corp.invalid/*`), "cli_user"],
  ["curl -u, quoted", L, bash(`curl -u "deploy:${PW}" https://ci.corp.invalid`), "cli_user"],
  ["a password option, quoted", L, bash(`tool login --password "${PW}"`), "password_flag"],
  ["an option and its value in a list", M, args("npx", "-y", "server", "--api-key", KEY), "password_flag"],
  ["sshpass", ".vscode/tasks.json", `{"tasks":[{"command":"sshpass -p ${PW} ssh deploy@host.invalid"}]}`, "sshpass_password"],
  ["redis-cli -a", L, bash(`redis-cli -h cache.corp.invalid -a ${PW} ping`), "redis_password"],
  ["a URL", M, args("npx", `postgresql://app:${PW}@db.corp.invalid/x`), "url_credential"],
  ["a URL in a hook script", H, `DB = "postgres://app:${PW}@db.corp.invalid/x"`, "url_credential"],
  ["a Basic login", L, bash(`curl -H "${basic(`deploy:${PW}`)}" https://ci.corp.invalid`), "authorization"],
  ["env API_KEY", M, env({ API_KEY: KEY }), "assignment"],
  ["env AWS_SECRET_ACCESS_KEY", M, env({ AWS_SECRET_ACCESS_KEY: KEY.repeat(2) }), "assignment"],
  ["env PASSWORD_PROD", M, env({ PASSWORD_PROD: PW }), "assignment"],
  ["a storage account key", M, env({ STORAGE: `AccountName=a;AccountKey=${KEY}==` }), "assignment"],
  ["a header", M, `{"headers":{"X-Api-Key":"${KEY}"}}`, "assignment"],
  ["TOML", C, `[mcp_servers.x]\nbearer_token = "${KEY}"\n`, "assignment"],
  ["an editor setting, with comments", V, `{ // mine\n "myext.apiKey": "${KEY}", }`, "assignment"],
  [".envrc", E, `export DB_PASSWORD=${PW}\n`, "assignment"],
  ["JSON that does not parse", M, `{"env":{"DB_PASSWORD":"${PW}"`, "assignment"],
  ["several kinds", L, bash(`PGPASSWORD=${PW} psql`, `mysql -p${PW}`, `x postgres://a:${PW}@h.invalid`), "mysql_password", "assignment", "url_credential"],
  ["a vendor token behind a weak name is only its own kind", M, env({ API_TOKEN: GH }), "github_token"],
]));

describe("what is no secret is not reported", () => table([
  ["a local default", M, env({ DATABASE_URL: "postgresql://postgres:postgres@localhost:5432/app", POSTGRES_PASSWORD: "password123", MYSQL_ROOT_PASSWORD: "development" })],
  ["the user name again", L, bash("curl -u jenkins:jenkins http://localhost:8080/*", `curl -H "${basic("jenkins:jenkins")}" http://localhost:8080`)],
  ["no key needed", M, env({ OPENAI_API_KEY: "not-needed", ANTHROPIC_AUTH_TOKEN: "ollama-local", LM_API_KEY: "lm-studio" })],
  ["references", M, env({ API_KEY: "${API_KEY}", A_TOKEN: "$A_TOKEN", B_TOKEN: "env:B_TOKEN_NAME", C_TOKEN: "op://dev/api/credential", D_TOKEN: "%D_TOKEN_CI%", E_TOKEN: "{{E_TOKEN_VALUE}}", F_TOKEN: "GITHUB_TOKEN_NAME", G_SECRET: "prod/db/password" })],
  ["placeholders", M, env({ A_API_KEY: "your-api-key", B_API_KEY: "<your-api-key>", C_TOKEN: "xxxxxxxxxxxx", D_PASSWORD: "changeme", E_PASSWORD: "********", F_PASSWORD: "example-password" })],
  ["paths, URLs, booleans and numbers", M, env({ A_TOKEN: "/run/secrets/token", B_SECRET: "~/.config/x/secret", C_TOKEN: "https://auth.corp.invalid/oauth", D_PASSWORD: true, E_TOKEN: "1234567890", F_SECRET: "C:\\keys\\a.pem" })],
  ["names that only sound like it", M, env({ TOKEN_URL: "auth.corp.invalid", SECRET_NAME: "db-credentials", API_KEY_HEADER: "X-Custom-Header", MCP_TOKENIZER: "cl100k_base", MAX_OUTPUT_TOKENS: "sixty-four-thousand", AUTH_METHOD: "oidc-browser" })],
  ["agent settings", L, '{"apiKeyHelper":"get-key-from-vault.sh","selectedAuthType":"oauth-personal","inputs":[{"id":"api-key","password":true}]}'],
  ["editor settings", V, '{"csharp.publicKeyToken":"b77a5c561934e089","editor.tokenColorCustomizations":"Default Dark","workbench.settings.keybindings":"sublime-text"}'],
  ["TOML names", C, 'bearer_token_env_var = "GITHUB_TOKEN_NAME"\nenv_key = "OPENAI_API_KEY"\ncli_auth_credentials_store = "keyring-only"\n'],
  ["commands that read it", E, "export A_TOKEN=$(op read op://dev/api/token)\nexport B_API_KEY=`security find-generic-password -w`\nexport PASSWORD_STORE_DIR=~/.password-store\n"],
  ["options that look like a login", L, bash("date -u +%Y-%m-%dT%H:%M:%SZ", "docker run -u node:staff img *", "sort -u:*", "mysql -p:*", "docker login --password-stdin *", "python -u main:application")],
  ["an option of another command", L, bash("curl x && docker run -u node:staff img", "mysql --version", "tar -pextract", "redis-cli ping", "git commit -a message")],
  ["code in a hook script", H, "token = os.environ.get('API_TOKEN')\napi_key = settings.api_key_value\npassword=get_password_from_keychain()\n"],
]));

test("prose and package.json are read for vendor tokens only", () => {
  expect(savedSecretKinds("CLAUDE.md", `DB_PASSWORD=${PW} ${GH}`, false)).toEqual(["github_token"]);
});

test("a full-size hostile file takes linear time and a deep one does not overflow the stack", () => {
  const t = performance.now();
  const units = ["curl ", "curl -u a:bcd ", "PASSWORD=abcdefgh1 ", "test1111", "TOKEN=" + ")".repeat(400) + "x ", '"a",', "TOKEN=" + "A_".repeat(200) + "- "];
  for (const u of units) for (const [rel, s] of [[E, u.repeat(1_000_000 / u.length)], [M, JSON.stringify([u.repeat(400_000 / u.length)])]] as const) kinds(rel, s);
  kinds(M, "[".repeat(400_000) + "]".repeat(400_000));
  expect(performance.now() - t).toBeLessThan(15_000);
});
