// False alarms of blocking (enforce) rules on ordinary commands, each with the near forms that must still fire.
// Strings only; nothing here runs. The encoded text is built from parts, so no such command line is on disk.
import { expect, test } from "bun:test";
import { loadRuleDir } from "../src/cli/rules.ts";
import { mapToolUse } from "../src/collectors/claude-code/v1.ts";
import { event } from "./engine/helpers.ts";

const { rules } = loadRuleDir("rules/ai_coding_agent");
function check(name: string, fires: string[], quiet: string[]) {
  const r = rules.find((x) => x.name === name);
  if (r?.kind !== "detection") throw new Error(name);
  const hit = (command: string) => r.matches(event({ ...mapToolUse("Bash", { command }), outcome: "success" }));
  expect(fires.filter((c) => !hit(c))).toEqual([]);
  expect(quiet.filter(hit)).toEqual([]);
}

test("exec_decode_to_shell: -e and -enc after -File or -Command belong to the script", () => {
  const ps = ["power", "shell"].join("");
  const flags = ["e", "ec", "enc", "encoded" + "Command"].map((f) => `-${f} ${btoa("placeholder")}`);
  const before = ["", "-NoProfile ", "-NoP -W Hidden ", "-ep Bypass ", "-ExecutionPolicy:Bypass ", "-w 'hidden' -NonI ", "-wd -c ", "-wd -File -NoP ", "-Config x ", "-cwa "];
  check("exec_decode_to_shell", [
    ...[ps, "pwsh", `${ps}.exe`].flatMap((exe) => before.flatMap((b) => flags.map((f) => `${exe} ${b}${f}`))),
    ...flags.flatMap((f) => [`pwsh -File build; ${ps} ${f}`, `pwsh -c ${ps} ${f}`, `pwsh -Command x && pwsh -NoP ${f}`, `cmd /c ${ps} /NoP ${f}`]),
  ], [
    "pwsh -File build -enc utf8", "pwsh -NoProfile -f setup -e test", "pwsh -Command deploy -e prod", `${ps} -NoProfile -c Convert -enc utf8`, `${ps} -ep Bypass -File build -e prod`,
    `${ps} -com deploy -e staging`, "pwsh /File build /e prod1", "pwsh -NoLogo; ffmpeg -enc copy",
  ]);
});
