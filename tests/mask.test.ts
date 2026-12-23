import { describe, expect, test } from "bun:test";
import { createHmac } from "node:crypto";
import { mkdtempSync, readdirSync, readFileSync, statSync, symlinkSync, writeFileSync } from "node:fs";
import { homedir, tmpdir } from "node:os";
import { join } from "node:path";
import { fpKinds, mask, readKey, scrubHome, secretFingerprints, secretKinds, setMaskEntropy } from "../src/normalize/mask.ts";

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
  ["Authorization%3A%20Bearer%20" + BODY, "Authorization%3A%20Bearer%20…[masked]"],
  ["export DB_PASS=PLACEHOLDERpw", "export DB_PASS=…[masked]"],
  ["MYSQL_PWD=PLACEHOLDERpw mysql", "MYSQL_PWD=…[masked] mysql"],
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
  ])("%s", (_name, s) => {
    const start = performance.now();
    mask(s);
    secretKinds(s);
    secretFingerprints(s);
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
