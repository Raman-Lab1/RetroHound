import { describe, expect, test } from "bun:test";
import { createHmac } from "node:crypto";
import { mkdtempSync, readdirSync, readFileSync, statSync, symlinkSync, writeFileSync } from "node:fs";
import { homedir, tmpdir } from "node:os";
import { join } from "node:path";
import { fpKinds, mask, readKey, scrubHome, secretFingerprints, secretKinds, setMaskEntropy, weakMatches } from "../src/normalize/mask.ts";

// Defanged placeholders, built by concatenation so no secret-shaped literal lands in the repo.
const BODY = "A1b2C3d4E5".repeat(4);
const UP = "EXAMPLE0".repeat(2);
const PEM = (label: string) => "-----BEGIN " + label + " KEY-----";
const PEM_END = (label: string) => "-----END " + label + " KEY-----";
const JWT = "eyJ" + BODY + "." + BODY + "." + BODY;

const STRONG: [kind: string, token: string, masked: string][] = [
  ["private_key", PEM("RSA PRIVATE") + "\n" + BODY + "\n" + PEM_END("RSA PRIVATE"), "-----BEGIN…[masked]"],
  ["private_key", PEM("OPENSSH PRIVATE") + "\\n" + BODY + "\\n" + PEM_END("OPENSSH PRIVATE"), "-----BEGIN…[masked]"],
  ["private_key", PEM("PRIVATE") + "\n" + BODY, "-----BEGIN…[masked]"], // truncated block
  ["aws_access_key", "AK" + "IA" + UP, "AKIA…[masked]"],
  ["aws_access_key", "AS" + "IA" + UP, "ASIA…[masked]"],
  ["github_token", "gh" + "p_" + BODY, "ghp_…[masked]"],
  ["github_token", "gh" + "s_" + BODY, "ghs_…[masked]"],
  ["github_pat", "github" + "_pat_" + BODY, "github_pat_…[masked]"],
  ["gitlab_token", "gl" + "pat-" + BODY, "glpat-…[masked]"],
  ["slack_token", "xo" + "xb-" + BODY, "xoxb-…[masked]"],
  ["slack_webhook", "hooks.slack" + ".com/services/T000/B000/" + BODY, "hooks.slack.com/services…[masked]"],
  ["stripe_key", "sk" + "_live_" + BODY, "sk_live_…[masked]"],
  ["stripe_key", "rk" + "_test_" + BODY, "rk_test_…[masked]"],
  ["sk_key", "sk" + "-" + BODY, "sk-…[masked]"],
  ["sk_key", "sk" + "-ant-" + BODY, "sk-…[masked]"],
  ["sk_key", "sk" + "-proj-" + BODY, "sk-…[masked]"],
  ["private_key", "-----BEGIN PGP PRIVATE " + "KEY BLOCK-----\n" + BODY + "\n-----END PGP PRIVATE KEY BLOCK-----", "-----BEGIN…[masked]"],
  ["google_api_key", "AI" + "za" + BODY.slice(0, 35), "AIza…[masked]"],
  ["npm_token", "np" + "m_" + BODY.slice(0, 36), "npm_…[masked]"],
  ["huggingface_token", "h" + "f_" + BODY, "hf_…[masked]"],
  ["jwt", JWT, "eyJ…[masked]"],
  ["bearer_token", "Bearer " + BODY, "Bearer …[masked]"],
  ["bearer_token", "Authorization: bearer " + BODY, "Authorization: bearer …[masked]"],
  ["bearer_token", "authorization: BEARER " + BODY, "authorization: BEARER …[masked]"],
  ["bearer_token", '"AUTHORIZATION": "bearer ' + BODY, '"AUTHORIZATION": "bearer …[masked]'],
  ["bearer_token", "Authorization%3A%20Bearer%20" + BODY, "Authorization%3A%20Bearer%20…[masked]"],
];

const MASK_ONLY: [plain: string, masked: string][] = [
  ["API_KEY=" + BODY, "API_KEY=…[masked]"],
  ["export MY_SECRET_VALUE=" + BODY, "export MY_SECRET_VALUE=…[masked]"],
  ['"password": "' + BODY + '"', '"password": "…[masked]"'],
  ["DB_PASSWD: '" + BODY + "'", "DB_PASSWD: '…[masked]'"],
  ["https://user:hunter2@example.invalid/x", "https://user:…[masked]@example.invalid/x"],
  ["curl -u admin:PLACEHOLDERpw https://api.example.invalid", "curl -u admin:…[masked] https://api.example.invalid"],
  ["curl --user=admin:PLACEHOLDERpw x", "curl --user=admin:…[masked] x"],
  ['curl -u "admin:PLACEHOLDERpass123" https://api.example.invalid', 'curl -u "admin:…[masked]" https://api.example.invalid'],
  ["curl -u 'admin:PLACEHOLDER pass' x", "curl -u 'admin:…[masked]' x"],
  ['mysql -p"PLACEHOLDERpass123" db', 'mysql -p"…[masked]" db'],
  ["mysql -p'PLACEHOLDER pass' db", "mysql -p'…[masked]' db"],
  ["mysql -uroot -pPLACEHOLDERpw db", "mysql -uroot -p…[masked] db"],
  ["psql --password PLACEHOLDERpw", "psql --password …[masked]"],
  ["Authorization: Basic YWRtaW46UExBQ0VIT0xERVI=", "Authorization: Basic …[masked]"],
  ["authorization: token " + BODY, "authorization: token …[masked]"],
  ["export DB_PASS=PLACEHOLDERpw", "export DB_PASS=…[masked]"],
  ["MYSQL_PWD=PLACEHOLDERpw mysql", "MYSQL_PWD=…[masked] mysql"],
  ["x --api-key PLACEHOLDERpw y", "x --api-key …[masked] y"],
  ["x --token=PLACEHOLDERpw", "x --token=…[masked]"],
  ['x --secret "PLACEHOLDER pass" y', 'x --secret "…[masked]" y'],
  ["x --github-token pw1 --authToken pw2 --client_secret pw3", "x --github-token …[masked] --authToken …[masked] --client_secret …[masked]"],
  ['["--api-key", "PLACEHOLDERpw", "-v"]', '["--api-key", "…[masked]", "-v"]'],
  ['"[\\"--token\\",\\"PLACEHOLDERpw\\"]"', '"[\\"--token\\",\\"…[masked]\\"]"'],
  ["sshpass -p PLACEHOLDERpw ssh -p 2222 host", "sshpass -p …[masked] ssh -p 2222 host"],
  ["sshpass -v -p'PLACEHOLDER pass' ssh host", "sshpass -v -p'…[masked]' ssh host"],
  ['["sshpass","-p","PLACEHOLDERpw","ssh","-p","2222"]', '["sshpass","-p","…[masked]","ssh","-p","2222"]'],
  ["redis-cli -h host -p 6379 -a PLACEHOLDERpw ping", "redis-cli -h host -p 6379 -a …[masked] ping"],
  ["docker login -p PLACEHOLDERpw host && docker run -p 8080:80 img", "docker login -p …[masked] host && docker run -p 8080:80 img"],
  ["podman login --username u -p 'PLACEHOLDER pass' host", "podman login --username u -p '…[masked]' host"],
  ["docker login -u u -pPLACEHOLDERpw", "docker login -u u -p…[masked]"],
  ['["docker","login","-u","u","-p","PLACEHOLDERpw"]', '["docker","login","-u","u","-p","…[masked]"]'],
  ['{"DB_PASSWORD":"my old dog","x":"y"}', '{"DB_PASSWORD":"…[masked]","x":"y"}'],
  ['{"password": "it\'s PLACEHOLDER \\"x\\" y", "a": 1}', '{"password": "…[masked]", "a": 1}'],
  ['"{\\"userPassword\\":\\"my old dog\\",\\"x\\":1}"', '"{\\"userPassword\\":\\"…[masked]\\",\\"x\\":1}"'],
  ["DB_PASSWORD='PLACEHOLDER old dog' run", "DB_PASSWORD='…[masked]' run"],
  ['DB_PASSWORD: "it\'s an old dog"', 'DB_PASSWORD: "…[masked]"'],
  ["redis://:PLACEHOLDERpw@cache.example.invalid:6379/0", "redis://:…[masked]@cache.example.invalid:6379/0"],
  ["PGPASSWORD=pw1 psql", "PGPASSWORD=…[masked] psql"],
  ["MYSQL_PWD='p w' mysql", "MYSQL_PWD='…[masked]' mysql"],
  ["docker run -e DB_PASS=pw1 img", "docker run -e DB_PASS=…[masked] img"],
  ['curl -d "{\\"password\\":\\"PLACEHOLDERpw\\"}"', 'curl -d "{\\"password\\":\\"…[masked]\\"}"'],
];

const NEGATIVE = [
  "550e8400-e29b-41d4-a716-446655440000", // UUID
  "7e16a73d5f8cee3a1b2c3d4e5f60718293a4b5c6", // git SHA
  "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855", // sha256 of nothing
  "$TOKEN",
  "<your-key>",
  "API_KEY=$TOKEN",
  "API_KEY=${API_KEY}",
  "API_KEY=<your-key>",
  "TOKEN=$(gh auth token)",
  "Bearer $TOKEN",
  "Bearer ${TOKEN}",
  "Bearer <your-key>",
  "Authorization: Bearer",
  "authorization: bearer $TOKEN",
  "authorization: bearer ${TOKEN}",
  "authorization: bearer <your-key>",
  "the bearer tokenization scheme", // lowercase prose is not a header
  "task-1794033019734-yc9awe",
  "risk-assessment-framework-for-agents",
  "gh" + "p_short",
  "AK" + "IA" + "short",
  "git@example.invalid:org/repo.git",
  "user@example.invalid",
  "http://localhost:8080/path@tag",
  "https://example.invalid/a:b@c",
  "192.0.2.10",
  "docker run -u 1000:1000 img",
  "git push -u origin main",
  "curl -u $USER:$PASS https://example.invalid",
  'curl -u "$USER:$PASS" https://example.invalid',
  'docker run -u "1000:1000" img',
  'mysql -p"$PW" db',
  "mkdir -p /tmp/x && ssh -p 22 host",
  "mysql -uroot -p db",
  "docker login --password-stdin",
  "psql --password $PGPASSWORD",
  "x --token --verbose",
  "x --token $TOKEN",
  'x --api-key "${API_KEY}"',
  "x --secret <your-secret>",
  "x --token-file /run/token.txt --max-tokens 4096",
  '["--token","--verbose"]',
  '["--token","$TOKEN"]',
  "psql --no-password mydb",
  "docker build --secret id=npm,src=.npmrc .",
  "sshpass -p $PW ssh -p 2222 host",
  "sshpass -f pw.txt ssh -p 2222 host",
  'redis-cli -a "$PW" ping',
  "grep -a word f; redis-cli ping",
  "docker run -p 8080:80 img", "docker login host; docker run -p 8080:80 img",
  "docker login host\\ndocker run -p 8080:80 img", // a line break in JSON text
  "docker login -u u -p $PW host", "docker login --password-stdin host", "podman compose -p project up",
  '{"password":"string"}', '{"password":"${DB_PASSWORD}","password_hint":"my old dog"}', 'label(password: "my old dog")', "http://host:8080/a@b",
  "PGPASSWORD=$PW psql",
  "PGPASSWORD= psql",
  "SKIP_PASSWORD=true PASS=12",
  "function login(password: str, pass = 3)",
  "Authorization: Basic $CREDS",
  "export PWD=/home/dev/project",
  "AI" + "zashort",
  "h" + "f_short",
];

describe("mask", () => {
  test.each(STRONG)("%s: %#", (kind, token, want) => {
    expect(mask(`before ${token} after`)).not.toContain(token);
    expect(mask(token)).toBe(want);
  });
  test.each(MASK_ONLY)("mask-only %s", (plain, want) => expect(mask(plain)).toBe(want));
  test.each(NEGATIVE)("leaves %s", (s) => expect(mask(s)).toBe(s));
  test("a known token after an option still shows its kind", () =>
    expect(mask("aws s3 ls --access-key " + "AK" + "IA" + UP + " x")).toBe("aws s3 ls --access-key AKIA…[masked] x"));
  test("masks several secrets in one string", () => {
    const aws = "AK" + "IA" + UP;
    expect(mask(`a ${aws} b ${aws} c`)).toBe("a AKIA…[masked] b AKIA…[masked] c");
  });
});

describe("mask(mask(x)) === mask(x)", () => {
  const fragments = [
    ...STRONG.map(([, token]) => token),
    ...MASK_ONLY.map(([plain]) => plain),
    ...NEGATIVE,
    "https://api_key:abc@h", // assignment value starts as the url_credential mask
    "key=" + "https://u:abc@h",
    "TOKEN=ab/" + "sk" + "-" + BODY,
    "PASSWORD=" + "AK" + "IA" + UP,
    "Bearer " + "AK" + "IA" + UP,
    "Authorization: Bearer " + JWT,
    "mysql -p$PW -pPLACEHOLDERpw -pPLACEHOLDER2",
    "KEY\\u003dKEY=%20x", // the masked value makes the first name's value long enough
    "token%3AKEY://%20%25'",
    'mysql "password":"-pPLACEHOLDERpw it\'s"',
    "postgres:\\/\\/app:PLACEHOLDERpw@db.example.invalid",
  ];
  test.each(fragments)("%s", (x) => expect(mask(mask(x))).toBe(mask(x)));
  test("every pair of fragments, with each joiner", () => {
    for (const a of fragments) {
      for (const b of fragments) {
        for (const join of ["", " ", "=", ":", "/", "&", '"', "\n"]) {
          const x = a + join + b;
          expect(mask(mask(x))).toBe(mask(x));
        }
      }
    }
  });
});

describe("encoded secrets", () => {
  const PW = "PLACEHOLDERpw";
  const enc = encodeURIComponent;
  const ENCODINGS: [name: string, encode: (s: string) => string][] = [
    ["percent", enc],
    ["percent, lower-case hex", (s) => enc(s).replace(/%../g, (x) => x.toLowerCase())],
    ["percent twice", (s) => enc(enc(s))],
    ["percent four times", (s) => enc(enc(enc(enc(s))))],
    ["form, + for a space", (s) => enc(s).replaceAll("%20", "+")],
    ["JSON string", (s) => JSON.stringify(s).slice(1, -1)],
    ["JSON with / escaped", (s) => JSON.stringify(s).slice(1, -1).replaceAll("/", "\\/")],
    ["JSON with /, =, : and & as \\u", (s) => JSON.stringify(s).slice(1, -1).replace(/[/=:&]/g, (c) => `\\u00${c.charCodeAt(0).toString(16)}`)],
    ["JSON in JSON with / escaped", (s) => JSON.stringify(JSON.stringify(s).slice(1, -1).replaceAll("/", "\\/")).slice(1, -1).replaceAll("/", "\\/")],
    ["JSON string in a URL", (s) => enc(JSON.stringify(s))],
  ];
  // Each token behind `=`, a line break and a letter outside ASCII: encoded, all three end in a word character.
  // Not the block without an end, which runs to the end of the text, nor the tokens that are encoded already.
  const strong = STRONG.filter(([kind, token]) => !token.includes("\\n") && !token.includes("%") && (kind !== "private_key" || token.includes("END")));
  const cases = ENCODINGS.flatMap(([name, encode]) => strong.flatMap(([kind, token]) =>
    ["https://example.invalid/?next=", "a\n", "é"].map((before) => [name, kind, encode(before + token), token] as const)));
  test.each(cases)("%s: %s is masked, detected and one fingerprint: %#", (_name, kind, text, token) => {
    const masked = mask(text);
    expect(masked).not.toContain(BODY.slice(0, 20));
    expect(masked).not.toContain(UP);
    expect(mask(masked)).toBe(masked);
    expect(secretKinds(text)).toContain(kind);
    expect(secretKinds(masked)).toEqual([]);
    expect(secretFingerprints(text)).toEqual(secretFingerprints(token));
  });
  test.each(ENCODINGS)("%s: a value known only by its name or place is masked, and is no kind", (_name, encode) => {
    for (const plain of [`?password=${PW}&x=1`, `{"password":"${PW}"}`, `https://user:${PW}@example.invalid/x`, `Authorization: Basic ${PW}`]) {
      const text = encode(plain), masked = mask(text);
      expect(masked).not.toContain(PW);
      expect(mask(masked)).toBe(masked);
      expect(secretKinds(text)).toEqual([]);
    }
  });
  test("only the value goes: the text around it stays as it was written", () => {
    expect(mask(`https%3A%2F%2Fexample.invalid%2F%3Ftoken%3D${PW}%26page%3D2 100%`)).toBe("https%3A%2F%2Fexample.invalid%2F%3Ftoken%3D…[masked]%26page%3D2 100%");
    expect(mask(`next=%253Ftoken%253D${"gh" + "p_" + BODY}%2526b`)).toBe("next=%253Ftoken%253D…[masked]%2526b");
  });
  test.each(["%2F", "\\/", "\\u002f", "\\\\\\/"])("a bearer token with a / written %s is masked to its end, and is one fingerprint", (slash) => {
    expect(mask(`Bearer ${BODY}${slash}${BODY}`)).toBe("Bearer …[masked]");
    expect(secretFingerprints(`Bearer ${BODY}${slash}${BODY}`)).toEqual(secretFingerprints(`Bearer ${BODY}/${BODY}`));
  });
  test("a key block with / escaped is one fingerprint", () => {
    const block = PEM("RSA PRIVATE") + "\nab/" + BODY + "\n" + PEM_END("RSA PRIVATE");
    expect(secretFingerprints(JSON.stringify(block).replaceAll("/", "\\/"))).toEqual(secretFingerprints(block));
  });
  test.each(["https%3A%2F%2Fexample.invalid%2Fa%3Ab%40c", "printf '%20s' x", "100%", "%zz", "%", "a%3Db%26c", "token%3D%24TOKEN", "API_KEY%3D%3Cyour-key%3E", "C:\\temp\\new", "risk%3Dtask-1794033019734-yc9awe"])(
    "leaves %s", (s) => expect(mask(s)).toBe(s));
});

describe("secretKinds", () => {
  test("names every strong pattern, in table order, once", () => {
    const names = [...new Set(STRONG.map(([kind]) => kind))];
    expect(names).toHaveLength(14);
    expect(secretKinds(STRONG.map(([, token]) => token).join("\n=\n"))).toEqual(names);
  });
  test.each(STRONG)("%s: %#", (kind, token) => expect(secretKinds(token)).toContain(kind));
  test.each(MASK_ONLY)("mask-only %s is not a kind", (plain) => expect(secretKinds(plain)).toEqual([]));
  test.each(NEGATIVE)("not %s", (s) => expect(secretKinds(s)).toEqual([]));
  test("a masked secret is no longer detected", () => {
    for (const [, token] of STRONG) expect(secretKinds(mask(token))).toEqual([]);
  });
  test("a bearer JWT is both kinds", () => expect(secretKinds("Bearer " + JWT)).toEqual(["jwt", "bearer_token"]));
});

describe("weakMatches", () => {
  const PW = "PLACEHOLDERpw";
  test.each(MASK_ONLY)("finds what masks %s", (plain) => expect(weakMatches(plain)).not.toEqual([]));
  test.each(NEGATIVE)("none for %s", (s) => expect(weakMatches(s)).toEqual([]));
  test("the whole name is `before` and `label`; an encoded copy is read too, and a strong pattern is not listed", () => {
    expect(weakMatches(`x; API_KEY="${PW}"`)).toEqual([{ name: "assignment", before: "API_", label: 'KEY="', value: PW }]);
    expect(weakMatches(`a%3D1%26my-api_key%3D${PW}`)).toEqual([{ name: "assignment", before: "my-api_", label: "key=", value: PW }]);
    expect(weakMatches(`${"A".repeat(100)}_KEY=${PW}`)[0]!.before).toHaveLength(64);
    expect(weakMatches("gh" + "p_" + BODY)).toEqual([]);
  });
  test("the same match in two readings is one", () => expect(weakMatches(`x --token ${PW} %20`)).toHaveLength(1));
  // As a JSON parser hands them over: real line breaks and quotes.
  test.each([
    [`deploy --api-key ${PW} -v`, "password_flag", "", "--api-key "],
    [`deploy --token="${PW}"`, "password_flag", "", '--token="'],
    [`cd x\nsshpass -p '${PW}' ssh -p 22 host`, "sshpass_password", "", "sshpass -p '"],
    [`redis-cli -h host -a ${PW}`, "redis_password", "host", " -a "],
  ])("decoded string: %s", (s, name, before, label) => expect(weakMatches(s)).toContainEqual({ name, before, label, value: PW }));
  test("decoded string: a short password in a variable", () =>
    expect(weakMatches("cd x\nPGPASSWORD=pw1 psql")).toEqual([{ name: "password_variable", before: "PG", label: "PASSWORD=", value: "pw1" }]));
  test("an argument list is found in its JSON text only: parsed, the option and its value are two strings", () => {
    const argv = ["--api-key", PW];
    expect(weakMatches(JSON.stringify(argv)).map((m) => m.value)).toEqual([PW]);
    expect(argv.flatMap(weakMatches)).toEqual([]);
  });
});

describe("secretFingerprints", () => {
  const key = "sk" + "-ant-" + BODY;
  const keyFile = join(homedir(), ".retrohound", "fp.key"); // HOME is a temp dir (tests/preload.ts)
  const fp = (s: string) => createHmac("sha256", readFileSync(keyFile)).update(s).digest("hex").slice(0, 16);

  test("is kind/first 16 hex of the HMAC-SHA256 of the token under the per-install key", () => {
    expect(secretFingerprints(key)).toEqual([`sk_key/${fp(key)}`]);
    if (process.platform !== "win32") {
      expect(statSync(keyFile).mode & 0o777).toBe(0o600);
      expect(statSync(join(homedir(), ".retrohound")).mode & 0o777).toBe(0o700);
    }
    expect(fpKinds(secretFingerprints(key)[0]!, ["jwt"])).toEqual([fp(key), ["sk_key"]]);
    expect(fpKinds("0123456789abcdef", ["jwt"])).toEqual(["0123456789abcdef", ["jwt"]]); // an index from before 0.3.2
    expect(fpKinds("0123456789abcdef")).toEqual(["0123456789abcdef", []]);
  });
  test("the mask leaves every kind/fp pair alone", () => {
    for (const [kind, token] of STRONG) expect(mask(`${kind}/${fp(token)}`)).toBe(`${kind}/${fp(token)}`);
  });
  test("a token also matched by bearer_token keeps its specific kind", () => {
    expect(secretFingerprints("Bearer " + key)).toEqual([`sk_key/${fp(key)}`]);
  });
  test("the key is made once, 32 bytes, and a symlink or a short file is refused", () => {
    const d = mkdtempSync(join(tmpdir(), "rh-key-"));
    const k = readKey(join(d, "k"));
    expect(k).toHaveLength(32);
    expect(readKey(join(d, "k"))).toEqual(k);
    if (process.platform !== "win32") { // a file symlink needs a privilege there
      symlinkSync(join(d, "k"), join(d, "link"));
      expect(() => readKey(join(d, "link"))).toThrow("symlink");
    }
    writeFileSync(join(d, "short"), "x");
    expect(() => readKey(join(d, "short"))).toThrow("32-byte");
  });
  test("one secret typed many times is one fingerprint", () => {
    expect(secretFingerprints(`${key} x ${key} y ${key}`)).toHaveLength(1);
  });
  test("different secrets differ", () => expect(secretFingerprints(`${key} ${key}2`)).toHaveLength(2));
  test("a token has one fingerprint with or without Bearer", () => {
    expect(secretFingerprints("Bearer " + JWT)).toEqual(secretFingerprints(JWT));
    expect(secretFingerprints("Bearer " + key)).toEqual(secretFingerprints(key));
    expect(secretFingerprints("Authorization: bearer " + key)).toEqual(secretFingerprints(key));
  });
  test("a key block has one fingerprint raw and JSON-escaped", () => {
    const block = PEM("RSA PRIVATE") + "\n" + BODY + "\r\n" + PEM_END("RSA PRIVATE");
    expect(secretFingerprints(JSON.stringify({ content: block }))).toEqual(secretFingerprints(block));
  });
  test.each(MASK_ONLY)("never for mask-only %s", (plain) => expect(secretFingerprints(plain)).toEqual([]));
  test.each(NEGATIVE)("none for %s", (s) => expect(secretFingerprints(s)).toEqual([]));
});

describe("--mask-entropy (opt-in)", () => {
  const PLACEHOLDER = "aB3dE5gH7jK9mN1p" + "Q2rS4tU6vW8xY0zC"; // 32 distinct characters, defanged
  const BENIGN = [
    ...NEGATIVE,
    "550e8400e29b41d4a716446655440000550e8400", // hex, no case mix
    "-Users-ramank029-Desktop-RetroHound-worktrees", // a Claude project dir name
    "getUserAccountSettingsForWorkspaceV2Handler", // a long identifier
    "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA1a", // base64 padding run
  ];
  const on = <T>(f: () => T): T => {
    setMaskEntropy(true);
    try {
      return f();
    } finally {
      setMaskEntropy(false);
    }
  };

  test("off by default: an unnamed placeholder key is left alone", () => {
    expect(mask(`token ${PLACEHOLDER}`)).toBe(`token ${PLACEHOLDER}`);
    expect(secretKinds(PLACEHOLDER)).toEqual([]);
  });
  test("on: an unnamed placeholder key is masked and flagged high_entropy, idempotently", () => on(() => {
    expect(mask(`token ${PLACEHOLDER} done`)).toBe("token …[masked] done");
    expect(mask(mask(PLACEHOLDER))).toBe("…[masked]");
    expect(secretKinds(`x=${PLACEHOLDER}`)).toEqual(["high_entropy"]);
  }));
  test("on: a named secret keeps its own kind, not high_entropy too", () => on(() => {
    expect(secretKinds("gh" + "p_" + PLACEHOLDER)).toEqual(["github_token"]);
  }));
  test.each(BENIGN)("on: hashes, UUIDs and identifiers stay: %s", (s) => on(() => {
    expect(secretKinds(s)).not.toContain("high_entropy");
    expect(mask(s)).not.toContain("…[masked]");
  }));
  test("on: linear on a long run", () => on(() => {
    const t = performance.now();
    mask("a".repeat(200_000) + " " + "aB3-".repeat(50_000));
    expect(performance.now() - t).toBeLessThan(1000);
  }));
});

describe("global regex state", () => {
  test("repeated and interleaved calls agree", () => {
    const s = STRONG.map(([, token]) => token).join(" ");
    const first = [mask(s), secretKinds(s), secretFingerprints(s)];
    for (let i = 0; i < 5; i++) {
      expect(secretKinds(s)).toEqual(first[1] as string[]);
      expect(secretFingerprints(s)).toEqual(first[2] as string[]);
      expect(mask(s)).toBe(first[0] as string);
      expect(secretKinds("nothing here")).toEqual([]);
    }
  });
});

describe("hostile input stays fast", () => {
  const big = 1_000_000;
  test.each([
    ["long word", "a".repeat(big)],
    ["keyword run", "key".repeat(big / 3)],
    ["auth run with spaces", "auth ".repeat(big / 5)],
    ["jwt starts", "eyJ-".repeat(big / 4)],
    ["url starts", "a://".repeat(big / 4)],
    ["key block starts", "-----BEGIN ".repeat(big / 11)],
    ["bearer run", "Bearer ".repeat(big / 7)],
    ["authorization run", "authorization: ".repeat(big / 15)],
    ["authorization spaces", "authorization" + " ".repeat(big)],
    ["whitespace after keyword", "key" + " ".repeat(big)],
    ["mysql run", "mysql ".repeat(big / 6)],
    ["-u run", " -u a".repeat(big / 5)],
    ["--password spaces", "--password" + " ".repeat(big)],
    ["url-encoded authorization run", "Authorization%3A%20".repeat(big / 19)],
    ["authorization colon spaces", "authorization:" + " ".repeat(big) + "x"],
    ["--token run", "--token ".repeat(big / 8)],
    ["--token open quotes", '--token "'.repeat(big / 9)],
    ["--token spaces", "--token" + " ".repeat(big)],
    ["dashes", "-".repeat(big)],
    ["long option names", "--a-a-a-a-token ".repeat(big / 16)],
    ["sshpass run", "sshpass -v ".repeat(big / 11)],
    ["-a run", " -a ".repeat(big / 4)],
    ["docker login run", "docker login -p ".repeat(big / 16)], ["-p after docker login", "docker login " + " -p".repeat(big / 3)],
    ["open quoted passwords", '"password":"'.repeat(big / 12)], ["open quoted variables", 'PASSWORD="a '.repeat(big / 12)],
    ["redis-cli run", "redis-cli -a ".repeat(big / 13)],
    ["password variable run", "PASSWORD=".repeat(big / 9)],
    ["escaped slashes", "\\/".repeat(big / 2)],
    ["backslashes", "\\".repeat(big)],
    ["percent run", "%25".repeat(big / 3)],
    ["encoded assignments", "key%253D".repeat(big / 8)],
    ["encoded url starts", "a%3A%2F%2F".repeat(big / 10)],
    ["encoded key block starts", "-----BEGIN%20".repeat(big / 13)],
    ["form key block starts", "-----BEGIN+%20".repeat(big / 14)],
    ["encoded -u run", "%20-u%20a".repeat(big / 9)],
    ["escaped token starts", "\\nsk-".repeat(big / 5)],
    ["encoded spaces after a keyword", "authorization%3A" + "%20".repeat(big / 3)],
  ])("%s", (_name, s) => {
    const start = performance.now();
    mask(s);
    secretKinds(s);
    secretFingerprints(s);
    weakMatches(s);
    expect(performance.now() - start).toBeLessThan(3000);
  });
});

test("fixtures/redacted holds no strong secret and mask is stable on every line (0007)", () => {
  const paths = (readdirSync("fixtures/redacted", { recursive: true }) as string[]).filter((f) => f.endsWith(".jsonl"));
  const bad: string[] = []; // location and pattern name only, never the text
  let lines = 0;
  for (const path of paths) {
    readFileSync(join("fixtures/redacted", path), "utf8").split("\n").forEach((line, i) => {
      lines++;
      const kinds = secretKinds(line);
      if (kinds.length) bad.push(`${path}:${i + 1}: ${kinds.join(",")}`);
      const once = mask(line);
      if (mask(once) !== once) bad.push(`${path}:${i + 1}: not idempotent`);
    });
  }
  expect(lines).toBeGreaterThan(13_000);
  expect(bad).toEqual([]);
}, 60_000);

describe("scrubHome", () => {
  test.each([
    ["/Users/x/a.ts", "/Users/x", "~/a.ts"],
    ["/Users/x", "/Users/x", "~"],
    ["/Users/x/", "/Users/x/", "~/"],
    ["cd /Users/x && ls /Users/x/a", "/Users/x", "cd ~ && ls ~/a"],
    ["file:///Users/x/a", "/Users/x", "file://~/a"],
    ["see /Users/x.", "/Users/x", "see ~."],
    ["C:\\Users\\x\\a.ts", "C:\\Users\\x", "~\\a.ts"],
    ["C:/Users/x/a.ts", "C:\\Users\\x", "~/a.ts"],
    ["C:\\Users\\x\\a.ts", "C:/Users/x", "~\\a.ts"],
    ["c:\\users\\X\\a.ts", "C:\\Users\\x", "~\\a.ts"], // Windows is case-insensitive
    ["C:\\\\Users\\\\x\\\\a.ts", "C:\\Users\\x", "~\\\\a.ts"], // JSON-escaped
    ["/c/Users/x/a.ts", "C:\\Users\\x", "~/a.ts"], // Git Bash
    ["\\\\srv\\home\\x\\a", "\\\\srv\\home\\x", "~\\a"],
  ])("%s with home %s -> %s", (s, home, want) => expect(scrubHome(s, home)).toBe(want));

  test.each([
    ["/Users/xavier/a", "/Users/x"],
    ["/Users/x-old/a", "/Users/x"],
    ["/Users/X/a", "/Users/x"], // POSIX is case-sensitive
    ["/mnt/Users/x/a", "/Users/x"],
    ["C:\\Users\\xavier\\a", "C:\\Users\\x"],
    ["D:\\Users\\x\\a", "C:\\Users\\x"],
    ["/Users/x/a", ""],
    ["/Users/x/a", "/"],
    ["C:\\a", "C:\\"],
    ["/Users/x/a", "C:\\Users\\x"],
  ])("%s stays with home %s", (s, home) => expect(scrubHome(s, home)).toBe(s));

  test("metacharacters in a home are literal", () => {
    expect(scrubHome("/home/a.b/x", "/home/a.b")).toBe("~/x");
    expect(scrubHome("/home/aXb/x", "/home/a.b")).toBe("/home/aXb/x");
    expect(scrubHome("C:\\Users\\a(b)\\x", "C:\\Users\\a(b)")).toBe("~\\x");
  });
  test("is idempotent", () => {
    const once = scrubHome("/Users/x/a", "/Users/x");
    expect(scrubHome(once, "/Users/x")).toBe(once);
  });
});
