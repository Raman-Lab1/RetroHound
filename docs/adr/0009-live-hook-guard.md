# 0009. Live guard: a PreToolUse hook with a JSON decision, failing open

- Status: Accepted, amended 2026-11-07 (Codex CLI and Antigravity CLI targets), 2026-11-13 (what `--fail-closed` covers), 2026-12-23 (paths with spaces on Windows)
- Date: 2026-11-07
- Related: 0001, 0005 (shared tool-call mapping), 0008

## Context
Reading history after the fact cannot stop anything. Claude Code's `PreToolUse` hook sees `tool_name`, `tool_input`
and `tool_use_id` before a tool runs. Exit 0 with `hookSpecificOutput.permissionDecision: deny|ask` blocks the call or
forces a prompt; exit 2 blocks but cannot ask; exit 1 does not block. Hooks fail open unless `onFailure: "block"` is
set, and `timeout` is in seconds. Writing an agent's settings file is code execution, so the installer itself must be
careful: attackers abuse exactly this file.

## Options considered
- Exit code 2. No `ask`, so no confirm mode. Rejected.
- `permissionDecision: allow` or `updatedInput`. Would weaken permissions or rewrite what the agent meant. Never.
- A `ConfigChange` veto only. Guards settings, not tool calls. Not the mechanism.
- **`PreToolUse`, matcher `"*"`, exit 0 with a JSON decision.** Chosen.

## Decision
- `retrohound hook install` adds one handler: `PreToolUse`, matcher `"*"` (MCP tools included), exec form (absolute
  runtime path as `command`, `[entry, "hook", "run", "--mode", <mode>]` as `args`), `timeout: 5`.
- Modes: `log` records what it would do and prints nothing; `confirm` returns `ask`; `block` returns `deny` with
  `permissionDecisionReason: "RetroHound: <rule> (<ATT&CK id>)"`. Never `allow`, never `updatedInput`.
- Only `lane: enforce` single-event rules decide; hunt-lane rules and correlations never block. Hook-run events
  themselves only report, since there is no tool call to deny.
- Fail open by default, including on any internal error. `--fail-closed` sets `onFailure: "block"`, with a warning.
  *Amended 2026-11-13:* `hook run` catches every error itself and exits 0 with no decision, so `onFailure: "block"`
  only takes effect when the hook cannot run: the runtime or entry file is missing, it crashes before `hookRun`
  starts, or it times out. An internal error (bad payload, rules that do not load) still fails open.
- Scope: user settings by default; `--scope project|local` only when asked.
- **Installer:** strict JSON parse or abort; find its own entry by marker and update it; no-op if unchanged; a
  timestamped backup with the file's mode (0600 for a new file); re-check the file before writing; write a temp file,
  fsync, rename; verify that nothing outside its own entry changed, else restore. `uninstall` removes only its entry.
- **Install path safety:** the hook runs on every tool call, so its runtime and entry file must not be writable by
  others (`docs/integrations.md`, "Live hook"). `hook status` re-checks the installed paths every time.
- The hook maps its payload with the same tool-call function as the collector (0005), and keeps a parsed-rule cache
  next to its log so a call does not re-parse YAML.

## Codex CLI and Antigravity CLI
Both read Claude-style `PreToolUse` hooks from JSON files, so `hook install --agent codex|antigravity` uses the same
installer and path checks. Set up from the vendors' documentation, tested on temporary files, not yet in live sessions:
- **Codex:** `~/.codex/hooks.json` (or `<repo>/.codex/hooks.json`). `deny` uses the same JSON shape. `ask` is parsed
  but not supported and makes the hook fail while the tool still runs, so `--mode confirm` is refused. A new or
  changed hook runs only after the user trusts it in `/hooks`. `command` is one string run by the user's shell, so
  install refuses paths with spaces (except on Windows, below) or shell metacharacters.
- **Antigravity CLI:** `~/.gemini/config/hooks.json` (or `<repo>/.agents/hooks.json`), as a named group
  `retrohound`, output `{decision: deny|ask, reason}`. The documentation calls `decision` required; RetroHound
  prints nothing when it has no decision rather than printing `allow`, so this needs a live check before anyone relies
  on it (README).
- Amendment 2026-12-23, Windows paths with spaces (`C:\Program Files\nodejs\node.exe`). Codex runs the command in the
  user's default shell, PowerShell (openai/codex `core/src/session/mod.rs`, `shell-command/src/shell_detect.rs`), so
  install writes `& '<path>' ...`; where Codex falls back to `cmd.exe` (no PowerShell or no shell known) that form fails and the
  hook does not run. Antigravity uses `cmd.exe` ([hooks](https://antigravity.google/docs/hooks)), but reports from
  users show double quotes reaching the program as literal characters, so install writes the 8.3 short path
  (`C:\PROGRA~1\...`) after checking it is the same file, and refuses if the volume has no short names. Shell
  metacharacters are refused as before, and so are spaces on macOS and Linux.
- Amendment 2026-12-23, command length. An agent drops a hook that passes its 5 s timeout and runs the call, so padding a
  command until the rules were too slow got it past the guard. A `command_line` over 64 KB is now a hit of a built-in rule,
  `retrohound_hook_oversize`: denied, asked about or logged by mode, and not silenced by an ignore entry. File bodies
  (Write, a heredoc into a file that the same command does not run) are not counted; 1 MB of them is checked in about 0.2 s.
  `tests/hooks/slow-commands.test.ts` times the shipped rules on padded commands just under the limit (about 1 s at worst).
- Amendment 2026-12-02: the user sees every hit. The reason reads `RetroHound warning: <title>. Rule <name> (<ATT&CK
  id>), level <level>. Explain: retrohound rules show <name>`. For Claude Code the same text is also sent as
  `systemMessage`, because a `deny` reason is shown to the model only. A fourth mode, `warn`, logs the hit and prints
  only `systemMessage`: no decision, so the call runs and permissions behave as without the hook. `warn` is refused for
  Codex and Antigravity, whose hook formats have no user message field. Still never `allow`, never `updatedInput`.

## Consequences
- The installed entry path becomes a target, because it runs on every tool call; hence the path checks.
- Under a managed `allowManagedHooksOnly` policy the hook does not run.
- Correlation rules need session state and are not evaluated in the hook.
