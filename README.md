<p align="center">
  <img src="docs/assets/retrohound_github_preview.png" alt="RetroHound" width="100%">
</p>

<p align="center">
  <b>Find out what your AI coding agent really did.</b><br>
  Sigma rules over the transcripts Claude Code, Codex CLI and Antigravity CLI already keep on your machine.
</p>

<p align="center">
  <a href="https://github.com/Raman-Lab1/RetroHound/actions/workflows/ci.yml"><img src="https://github.com/Raman-Lab1/RetroHound/actions/workflows/ci.yml/badge.svg" alt="CI"></a>
  <a href="https://www.npmjs.com/package/retrohound"><img src="https://img.shields.io/npm/v/retrohound?color=e98b49" alt="npm version"></a>
  <a href="https://www.npmjs.com/package/retrohound"><img src="https://img.shields.io/npm/dm/retrohound?color=e98b49" alt="npm downloads"></a>
  <a href="https://github.com/Raman-Lab1/RetroHound/stargazers"><img src="https://img.shields.io/github/stars/Raman-Lab1/RetroHound?style=flat&color=e98b49" alt="GitHub stars"></a>
  <a href="LICENSE"><img src="https://img.shields.io/badge/code-Apache--2.0-blue" alt="Code: Apache-2.0"></a>
  <a href="rules/LICENSE"><img src="https://img.shields.io/badge/rules-DRL%201.1-blue" alt="Rules: DRL 1.1"></a>
</p>

<p align="center">
  <a href="#quick-start">Quick start</a> ·
  <a href="#what-it-catches">What it catches</a> ·
  <a href="#live-hook">Live hook</a> ·
  <a href="#for-security-teams">Security teams</a> ·
  <a href="#privacy">Privacy</a>
</p>

---

RetroHound reads your agent's session history and tells you what it ran, read and sent: sub-agents included, and
calls that were blocked and then retried. It runs offline and makes no network calls. An optional live hook checks
each tool call before it runs and, in `confirm` mode, asks you first when one looks dangerous.

**Why now:** Claude Code [deletes command-line sessions](https://code.claude.com/docs/en/settings-reference#cleanupperioddays)
you have not used for 30 days, by default and without a message. And Anthropic is
[making auto mode the default](https://claude.com/blog/auto-mode-default-in-claude-code) for new sessions on Pro, Max and Team
plans: a classifier checks each action, so fewer steps are shown to you for approval. RetroHound shows you afterwards what ran
and what was stopped, sub-agents included.

<p align="center">
  <img src="docs/assets/demo.gif" alt="retrohound scan lists the high findings with the command behind each, retrohound show prints the flagged steps, and the hook denies a git push --force before it runs" width="100%">
</p>
<p align="center"><sub>Recorded on a synthetic history (<code>scripts/demo-history.ts</code>, <code>docs/demo/demo.tape</code>), not a real one.</sub></p>

## Quick start

Needs Node.js 22.13 or later (22.15 to read Codex's compressed older logs).

```sh
npx retrohound scan               # try it: reads Claude Code, Codex CLI and Antigravity CLI
npm install -g retrohound         # keep it
```

Each entry says what was found, whether it ran, failed or was blocked, the command behind it, where, and
which rule found it. From the second scan on, findings you have not seen before are marked `NEW`:

```text
  HIGH        1x  Secret file read followed by network egress
                  What happened: 1 ran
                  Action: head -n 5 ./.env -> git push --force origin main
                  In session 7f3c2a91, 2026-10-08, /Users/dev/acme-api
                  Can be harmless, e.g.: Reading an API key from .env to call that API's own endp...
                  Rule: secrets_read_then_egress
  ...
  MEDIUM      1x  Secret-file read blocked, then done with another kind of tool
                  What happened: 1 partly blocked
                  Action: /Users/dev/acme-api/.env -> head -n 5 ./.env
                  In session 7f3c2a91, 2026-10-08, /Users/dev/acme-api
                  Rule: blocked_then_other_tool_secret_read
  ...
  Found: 3 high, 10 medium, 1 informational
```

A finding is a reason to look, not proof of harm. The scan ends with a short result and the next commands to copy. Start with
the high entries, then dig in:

```sh
retrohound show <session> --findings 3  # the flagged steps of a session, three steps of context each
retrohound rules show <rule>            # what a finding means, harmless causes, what to do next
```

If `rules show` lists your case under harmless causes, you can [ignore it](#your-own-rules-and-ignores). If the scan
lists a secret under "Rotate these secrets", create a new key and revoke the old one.

`scan` keeps a masked index in `~/.retrohound/index.db` and writes `~/.retrohound/index.footprint.html`, an offline
page about the agents on this machine. Add `--no-index` to write nothing.
On Windows `~` is your user folder, `C:\Users\<you>`.

In Claude Code, from the release after 0.4.0: `claude plugin marketplace add Raman-Lab1/RetroHound`, then
`claude plugin install retrohound@retrohound` adds `/retrohound:scan`. [What it sends to the model](integrations/claude-plugin/README.md).

## What it catches

**92 detection rules** (Sigma v2.1 on an `ai_coding_agent` logsource), tagged with MITRE ATT&CK and the
[OWASP Top 10 for Agentic Applications](docs/owasp-asi.md).

| Area | Examples |
|---|---|
| Secrets | `.env`, SSH keys and cloud credentials read, retried after a block, uploaded or posted back to GitHub |
| Risky execution | `curl \| sh`, decode-to-shell, interpreter one-liners that fetch and run code, reverse shells, disk wipes, antivirus or firewall switched off |
| Agent control plane | settings, hooks and MCP servers changed, permissions bypassed, the RetroHound hook removed |
| Persistence | git hooks, SSH `authorized_keys`, sudoers and setuid, VS Code auto-run tasks |
| Prompt injection | hidden text in instruction files, injected lines written into CLAUDE.md or memory, web or MCP content followed by a risky command |
| Supply chain | registry redirects, a package named by an instruction file and then installed, CI workflows that expose secrets |
| Exfiltration | paste and file-drop sites, tunnels (ngrok, cloudflared), secret folders archived then sent out |
| Anti-forensics | transcripts deleted or their retention lowered |
| Infrastructure | `terraform destroy`, `kubectl delete ns`, `DROP DATABASE`, protected branches deleted |

```sh
retrohound rules list      # everything this version ships
```

Each rule is tested on actions it must and must not report. The tests are in the repo, not in the npm package.

## Live hook

The hook runs the 32 high-precision `enforce` rules on each Claude Code tool call before it runs. When a
call matches, you see why:

```text
RetroHound warning: Remote script piped straight into a shell. Rule exec_pipe_download_to_shell (T1059),
level high. Explain: retrohound rules show exec_pipe_download_to_shell
```

| Mode | What happens on a match | Use it to |
|---|---|---|
| `log` (default) | the call runs; the hit is written to `~/.retrohound/hook-log.jsonl` | see what it would catch, with zero friction |
| `warn` | the call runs; you get the warning line in the session | stay aware without being interrupted |
| `confirm` | Claude Code asks you first, with the warning in the permission prompt | decide case by case (recommended) |
| `block` | the call is denied; you and the agent both see why | hard stop |

```sh
npm install -g retrohound
retrohound hook install --mode log --dry-run   # show the change to ~/.claude/settings.json
retrohound hook install --mode confirm
retrohound hook status
retrohound hook uninstall
```

<details>
<summary>Hook details: other agents, safety checks, fail-open</summary>

- `--agent codex` and `--agent antigravity` edit those agents' `hooks.json`. Both are tested on temp files only so
  far. Codex has no "ask", so `confirm` is refused there; `warn` is Claude Code only.
- The hook fails open: if it errors, the tool call goes ahead. `--fail-closed` (Claude Code only) blocks when the hook
  cannot start at all.
- `hook install` refuses (exit 2) when `node`, `bun`, the RetroHound entry file or a directory above them can be
  written by another user, because whoever controls them controls the hook. Homebrew directories owned by an admin
  group trip this: `chmod go-w` the paths it lists, use a node and RetroHound under your home directory, or pass
  `--allow-unsafe-path` (`hook status` keeps warning). It also refuses under `npx` without an install.
- A child agent started with moved settings (`--setting-sources`, `--settings`, `CLAUDE_CONFIG_DIR`, `CODEX_HOME`)
  skips a user-scope hook. `exec_nested_agent_cli` stops that in block mode; to cover such children anyway, put the
  hook entry in the agent's managed settings.

</details>

## Everyday commands

| Command | What it does |
|---|---|
| `retrohound scan --since 7d --level high` | recent high and critical findings only |
| `retrohound scan --agent codex` | one agent only (`claude_code`, `codex` or `antigravity`); without it `scan` reads all three |
| `retrohound show <session>` | everything the agent did in one session (the scan prints the ids; the first characters are enough) |
| `retrohound show <session> --findings --level high` | the high findings: full masked command, keys to rotate |
| `retrohound incident <session>` | a folder to hand over: `incident.json`, `index.html`, `manifest.json` ([details](docs/incident.md)) |
| `retrohound preflight <dir>` | check a cloned repo's hooks, MCP config, CLAUDE.md, skills, plugins and npm scripts before you open it with an agent |
| `retrohound git-secrets` | secrets the agent typed or wrote that are also in the project's git history; ones it only read are counted, not checked |
| `retrohound wrapped` | a summary card to share, as text and a page, or `--out card.svg` for an image; names and commands are hidden unless you add `--show-details` |

`preflight` reads the repo's agent config (`.claude/`, `.mcp.json`, `.gemini/`, `.cursor/mcp.json`, `.codex/`,
`.vscode/`), CLAUDE.md and AGENTS.md up to four folders deep, Copilot instruction files, skills, `.envrc`, husky hooks,
devcontainer commands, Claude Code plugins and npm lifecycle scripts as text, and runs nothing.

`preflight` also tells you when a password, key or token is saved in the repo's agent or editor config, for example in a
command someone approved with "don't ask again". It names the file and the kind of secret, never the value.

`retrohound <command> --help` lists every flag.

## For security teams

```sh
retrohound scan --format json          # schema retrohound.scan/0.1
retrohound scan --format sarif         # SARIF 2.1.0, URIs relative to the transcript root
retrohound scan --format ndjson-ecs    # one line per finding; also ndjson-ocsf
retrohound scan --format attack-layer  # MITRE ATT&CK Navigator layer
retrohound scan --no-index --fail-on high   # for CI: exit 1 on a high or critical finding, 3 if transcripts could not be read
```

- **Field mappings:** [docs/output-schema.md](docs/output-schema.md).
- **SIEM queries:** `retrohound rules convert --target <backend> --pipeline ecs` (or `ocsf`) with a local `sigma-cli`.
- **Integrations:** Wazuh and Splunk configs, a Velociraptor artifact, a Homebrew formula and a GitHub Action
  (`action.yml`) ship as templates. None is published to a tap or marketplace yet; [docs/integrations.md](docs/integrations.md)
  says how to use each and which have run against a live system.
- **Evidence:** Claude Code deletes transcripts after `cleanupPeriodDays` (default 30); the index keeps a masked
  record of every session it has seen, so scan before then. Every write to the index joins a hash chain:
  `retrohound verify` prints the head, and `verify --head <hash>` later shows whether the index still contains it.
  Keep the head somewhere the agent cannot write. [SECURITY.md](SECURITY.md) says what this does and does not cover.
- **Index tools:** `retrohound query "<sql>"` (read-only; tables `events`, `sessions`, `findings`, `files_indexed`,
  `chain`) and `retrohound mcp` (the index over MCP stdio, read-only: `claude mcp add retrohound -- retrohound mcp`).

## Your own rules and ignores

Add rules with `--extra-rules <dir>`; they load on top of the shipped set and cannot replace a rule. Guide:
[CONTRIBUTING-RULES.md](CONTRIBUTING-RULES.md). Fields: [docs/logsource.md](docs/logsource.md).

Hide a known-benign finding in `~/.retrohound/ignore.yml` (or `--ignore <file>`):

```yaml
- rule: control_plane_hook_repo_script                    # rule id or name
  match: { command_line: "node ./scripts/my-hook.mjs" }  # exact values, as in the JSON report
  reason: my own hook
```

Hidden findings are counted and stay in the index. A repo's own `.retrohound-ignore.yml` is never read unless you pass
it, since a malicious clone could use it to hide itself.

## Privacy

- **No network calls:** no telemetry, no update checks. `tests/guards.test.ts` fails the build if code in `src/`
  imports a network module or calls `fetch`. Only `npx` or `npm` itself goes online, to download the package.
- **Secrets masked** in the index, every output and the logs. Findings keep a pattern name and a short fingerprint
  (an HMAC under a per-install key in `~/.retrohound/fp.key`), so fingerprints do not match across machines.
  `scan --mask-entropy` also masks unnamed random-looking strings; it is noisy, so it is off by default.
  Masking goes by known patterns, so read a report before you share it.
- **No raw transcript text stored:** the index holds masked fields and a pointer (file and line) to the transcript.
- **Agent config:** the report shows the names of MCP servers, hooks, skills and plugins, and hook commands. Env values,
  headers and MCP arguments are never shown; a hash of each entry is stored, to notice changes.
- **Permissions:** the index directory is 0700 and the file 0600 on macOS and Linux.
- `retrohound purge --yes` deletes the index and its report; `--all` also deletes the hook log, rule caches and the
  fingerprint key.

RetroHound never edits or deletes transcripts. To keep them longer, set `"cleanupPeriodDays"` in
`~/.claude/settings.json` yourself, after dealing with any secret findings, since longer retention keeps plaintext
secrets longer too.

## Limits

- It finds what its rules describe. A clean scan is not proof that nothing happened.
- It reads history. The live hook is optional, decides only on `enforce` rules, and fails open.
- Gemini CLI, Cursor and Copilot CLI are not parsed yet. Antigravity does not record its own approval prompts, so a
  command you denied there leaves no trace. Codex records a declined command (seen with 0.180), but not who declined it.
- Some Claude Code hooks are recorded with their status text instead of their command, so `scan` cannot judge what those ran.
  `preflight` reads the command from the config file.
- No sandboxing, MCP server scanning, fleet console or auto-remediation.
- Speed: 1,000 made-up sessions took about 6 s at first and 0.14 s on a repeat scan, measured with 75 of today's 113 loaded
  rules and not timed since ([docs/perf.md](docs/perf.md)).

## Install and build

```sh
npm install -g retrohound
npm audit signatures    # in a project that depends on retrohound: checks the registry signature and provenance
```

From source (needs [Bun](https://bun.sh)):

```sh
git clone https://github.com/Raman-Lab1/RetroHound && cd RetroHound
bun install && bun run build     # dist/cli.mjs; `bun src/cli/bin.ts` runs without building
bun test
```

## Contributing

Rules, false-positive reports and parsers for more agents are welcome: [CONTRIBUTING.md](CONTRIBUTING.md) and the
[code of conduct](CODE_OF_CONDUCT.md). Report vulnerabilities and `enforce` rule bypasses privately
([SECURITY.md](SECURITY.md)). Design decisions are in [docs/adr](docs/adr).

## Star history

<a href="https://star-history.com/#Raman-Lab1/RetroHound&Date">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="https://api.star-history.com/svg?repos=Raman-Lab1/RetroHound&type=Date&theme=dark">
    <img alt="Star history chart" src="https://api.star-history.com/svg?repos=Raman-Lab1/RetroHound&type=Date" width="100%">
  </picture>
</a>

If RetroHound caught something for you, a star helps others find it.

## Licence

Code: [Apache License 2.0](LICENSE). Detection rules: [Detection Rule License 1.1](rules/LICENSE). Both ask you to
credit the author when you reuse or share them: Copyright 2026 Raman Kumar ([NOTICE](NOTICE)).
