// What a new user meets in the first minutes: commands that exist, `--no-index` that writes nothing, pages that can be read.
import { afterAll, expect, test } from "bun:test";
import { existsSync, mkdtempSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { writeDemo } from "../scripts/demo-history.ts";
import { table } from "../src/incident/html.ts";
import { self } from "../src/version.ts";

const home = mkdtempSync(join(tmpdir(), "rh-first-"));
afterAll(() => rmSync(home, { recursive: true, force: true }));
const run = (...args: string[]) => {
  const r = Bun.spawnSync([process.execPath, "src/cli/bin.ts", ...args], { env: { ...process.env, HOME: home, USERPROFILE: home, NO_COLOR: "1" } });
  return { code: r.exitCode, out: r.stdout.toString(), err: r.stderr.toString() };
};

test("scan --no-index writes nothing, also when it meets a secret, and suggests no command that needs an index", () => {
  const root = join(home, "history");
  writeDemo(root);
  const r = run("scan", "--no-index", "--root", root);
  expect(r).toMatchObject({ code: 0, err: "" });
  expect(r.out).toMatch(/Rotate these secrets[^\n]*\n +[0-9a-f]{16} {2}aws_access_key/); // it still has a fingerprint
  expect(r.out).toContain("scan without --no-index, then retrohound show 7f3c2a91");
  expect(existsSync(join(home, ".retrohound"))).toBe(false);
});

test("after npx, the commands to copy start with npx", () => {
  expect(self("/home/me/.npm/_npx/0a1b/node_modules/.bin/retrohound")).toBe("npx retrohound");
  expect(self("C:\\npm-cache\\_npx\\0a1b\\node_modules\\retrohound\\dist\\cli.mjs")).toBe("npx retrohound");
  expect(self("/usr/local/bin/retrohound")).toBe("retrohound");
});

test("a table breaks a time before the clock and a long name or path after _ or /, and scrolls", () => {
  const html = table(["time", "rule", "file", "tool"], [["2026-11-07T10:02:00.000Z", "control_plane_agent_config_write", "/home/x/<b>/a_long_folder/name", "Bash"]]);
  expect(html).toStartWith('<div class="w"><table>');
  expect(html).toContain("<td><span>2026-11-07T</span><wbr><span>10:02:00.000Z</span></td>");
  expect(html).toContain('<td class="l">control_<wbr>plane_<wbr>agent_<wbr>config_<wbr>write</td>');
  expect(html).toContain("/<wbr>x/&lt;b&gt;/<wbr>a_<wbr>long_");
  expect(html).toContain("<td>Bash</td>");
});
