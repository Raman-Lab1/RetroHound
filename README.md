# RetroHound

[![CI](https://github.com/Raman-Lab1/RetroHound/actions/workflows/ci.yml/badge.svg)](https://github.com/Raman-Lab1/RetroHound/actions/workflows/ci.yml)
[![npm version](https://img.shields.io/npm/v/retrohound?color=e98b49)](https://www.npmjs.com/package/retrohound)
[![Code: Apache-2.0](https://img.shields.io/badge/code-Apache--2.0-blue)](LICENSE)

**What did your AI coding agent do while you were not watching?**

RetroHound reads the session history that Claude Code, Codex CLI and Antigravity CLI keep on your computer, and lists
the actions worth a second look. Nothing to set up, no account, and your history stays on your machine.

```sh
npx retrohound scan
```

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

**Why now:** Claude Code [deletes command-line sessions](https://code.claude.com/docs/en/settings-reference#cleanupperioddays)
you have not used for 30 days, by default and without a message. And Anthropic is
[making auto mode the default](https://claude.com/blog/auto-mode-default-in-claude-code) for new sessions on Pro, Max and Team
plans: a classifier checks each action, so fewer steps are shown to you for approval. RetroHound shows you afterwards what ran
and what was stopped, sub-agents included.

![A scan lists the high findings with the command behind each, show prints the flagged steps of the session, and the live hook denies a forced git push](docs/assets/demo.gif)

<sub>The sample and the recording use a made-up history (`scripts/demo-history.ts`).</sub>

## After the first scan

A finding is a reason to look, not proof of harm. The scan ends with the next commands to copy:

| Command | What it does |
|---|---|
| `retrohound show <session> --findings 3` | the flagged steps of a session, with three steps around each |
| `retrohound rules show <rule>` | what a finding means, harmless causes, what to do next |
| `retrohound scan --since 7d --level high` | recent high and critical findings only |
| `retrohound wrapped` | a summary card to share, as text and a page (`--out card.svg` for an image), without names or commands |
| `retrohound incident <session>` | a folder with the full masked record, to hand to a security team ([details](docs/incident.md)) |
| `retrohound git-secrets` | secrets the agent typed or wrote that are also in the project's git history |
| `retrohound preflight <dir>` | checks a cloned repo's hooks, MCP config, instruction files, skills, plugins and npm scripts before you open it with an agent; it runs nothing |

`preflight` also tells you when a password, key or token is saved in the repo's agent or editor config, for example in a
command someone approved with "don't ask again". It names the file and the kind of secret, never the value.

If the scan lists a secret under "Rotate these secrets", create a new one and revoke the old one. From the second scan
on, findings you have not seen are marked `NEW`. `retrohound <command> --help` lists every flag.

To keep it, run `npm install -g retrohound`. You need Node.js 22.13 or later (22.15 for Codex's compressed older logs).

In Claude Code, from the release after 0.4.0: `claude plugin marketplace add Raman-Lab1/RetroHound`, then
`claude plugin install retrohound@retrohound` adds `/retrohound:scan`. [What it sends to the model](integrations/claude-plugin/README.md).

## Next step: check actions before they run

The optional live hook runs 32 of the rules on each Claude Code tool call before it starts:

```sh
npm install -g retrohound
retrohound hook install --mode confirm --dry-run   # shows the change to ~/.claude/settings.json, writes nothing
retrohound hook install --mode confirm             # undo with: retrohound hook uninstall
```

| Mode | On a match |
|---|---|
| `log` (default) | the call runs; the match is written to `~/.retrohound/hook-log.jsonl` |
| `warn` | the call runs and you see a warning |
| `confirm` | Claude Code asks you first |
| `block` | the call is denied, and you and the agent see why |

If the hook itself fails, the call goes ahead. If install refuses because of folder permissions, which is common with a
Homebrew Node, or you use Codex or Antigravity, read [the hook details](docs/integrations.md#live-hook).

## What it looks for

92 rules, each tested on actions it must and must not report. `retrohound rules list` prints them all.

- **Secrets:** `.env`, SSH keys and cloud credentials read, retried after a block, uploaded or posted
- **Risky commands:** a download run by a shell, disk wipes, forced pushes, `terraform destroy`, antivirus switched off
- **The agent's own setup:** settings, hooks and MCP servers changed, permission checks bypassed, transcripts deleted
- **Prompt injection:** hidden text in instruction files, web or MCP content followed by a risky command
- **Persistence and supply chain:** git hooks, SSH `authorized_keys`, package registry redirects, risky CI workflows

To hide a finding you know is fine, add it to `~/.retrohound/ignore.yml`:

```yaml
- rule: control_plane_hook_repo_script                    # rule id or name
  match: { command_line: "node ./scripts/my-hook.mjs" }  # exact values, as in the JSON report
  reason: my own hook
```

A repo's own ignore file is read only if you pass it with `--ignore`, so a cloned repo cannot hide itself.

## Privacy

- **No network calls**, telemetry or update checks. `tests/guards.test.ts` fails if product code imports a network module.
  Only `npx` or `npm` itself goes online, to download the package.
- **Secrets are masked** in the index and in every output. A finding keeps the kind of secret and a keyed fingerprint.
  Masking goes by known patterns, so read a report before you share it.
- **What it writes:** a masked index and an offline report page in `~/.retrohound`, readable only by you on macOS and
  Linux. The index outlives the sessions Claude Code deletes. `scan --no-index` writes nothing; `purge --yes` deletes both.
- **Agent config:** the report shows the names of MCP servers, hooks, skills and plugins, and hook commands. Env values,
  headers and MCP arguments are never shown; a hash of each entry is stored, to notice changes.
- It never edits or deletes your sessions.

## Limits

- It finds what its rules describe. A clean scan is not proof that nothing happened.
- It cannot stop anything by itself: only the live hook can, for its 32 rules.
- Cursor, Gemini CLI and Copilot CLI history is not read yet. A command you declined leaves no trace in Antigravity, and
  Codex does not record who declined one.
- Some Claude Code hooks are recorded without their command, so `scan` cannot judge those. `preflight` reads it from the config.
- Speed: 1,000 made-up sessions took about 6 s at first and 0.14 s on a repeat scan, measured with 75 of today's 113 loaded
  rules and not timed since ([docs/perf.md](docs/perf.md)).

## For security teams

The rules are [Sigma](https://sigmahq.io) v2.1 on an `ai_coding_agent` logsource, tagged with MITRE ATT&CK and the
[OWASP Top 10 for Agentic Applications](docs/owasp-asi.md). `--extra-rules <dir>` adds your own ([guide](CONTRIBUTING-RULES.md)).

```sh
retrohound scan --format ndjson-ecs         # for a SIEM; also ndjson-ocsf, json, sarif and attack-layer
retrohound scan --no-index --fail-on high   # for CI: exit 1 on a high finding, 3 if transcripts could not be read
retrohound verify                           # check the index's hash chain and print its head
```

[Output fields](docs/output-schema.md) · [Wazuh, Splunk, Velociraptor, Homebrew, GitHub Action](docs/integrations.md)
(templates; the page says which are tested) · [what the hash chain proves](SECURITY.md) · [event fields](docs/logsource.md) ·
`retrohound rules convert`, `query` and `mcp` ([index tools](docs/integrations.md#index-tools))

## Contributing

False-positive reports, rules and parsers for more agents are welcome: [CONTRIBUTING.md](CONTRIBUTING.md). Report
vulnerabilities and ways around the hook privately ([SECURITY.md](SECURITY.md)). To build from source you need
[Bun](https://bun.sh): `bun install && bun run build && bun test`.

Code: [Apache-2.0](LICENSE). Rules: [Detection Rule License 1.1](rules/LICENSE). Copyright 2026 Raman Kumar ([NOTICE](NOTICE)).
