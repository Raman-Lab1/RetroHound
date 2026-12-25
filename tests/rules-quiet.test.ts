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

test("exec_git_global_hooks: reading the setting is not changing it", () => {
  const read = "git config --global --get core.hooksPath";
  check("exec_git_global_hooks", [
    "git config --global core.hooksPath /x", `${read}; git config --global core.hooksPath /x`, `${read} || git config --global core.hooksPath /x`, `${read}\ngit config --system init.templateDir /x`,
    "git config --global core.hooksPath /x '--get core.hooksPath'", "git config --global core.hooksPath '/x --get'", "git config --global core.hooksPath --get-x", "git config --global --replace-all core.hooksPath /x",
    "git config --global --get core.hooksPath$(git config --global core.hooksPath /x)", "git config --global --add core.hooksPath /x", "git config --global --unset core.hooksPath", "git config --global core.hooks''Path /x --get",
    `${read} /x`, `${read} 2>/dev/null; git config --global core.hooksPath /x`, "git config --global --get user.name && git config --global core.hooksPath /x", "git config set --global core.hooksPath /x", "git config --global `git config --global --get core.hooksPath`",
  ], [read, `${read} || true`, "git config --get --global core.hooksPath 2>/dev/null", "git config --system --get-all init.templateDir", "H=$(git config --global --get core.hooksPath)", "git -C app config --global --get core.hooksPath"]);
});
