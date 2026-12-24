# Synthetic collector evaluations

Run `bun run evals` from the repository root for JSON by agent, lane and rule. `bun test tests/evals.test.ts`
also checks the cases. The harness writes defanged JSONL to a new temporary directory, calls each collector's
discovery and parser, and removes the directory in a `finally` block. It never runs transcript commands or requests
URLs. Missing sessions, malformed records and incorrect event types or outcomes fail the run.

Each case has a unique session within its collector. Rules run separately for each session. A positive must match
every rule named in its label, including the correlation when present. A false alarm is a match on a control.
An extra match on a positive goes in `extraHits`. Lane counts deduplicate sessions within each lane. Rule counts
deduplicate repeated matches of the same rule in a session. The detail lists use `case/lane/rule`. Look up the rule
name in `bun run rule-map` for its source, fixtures and OWASP ASI tags. Telemetry counts sessions carrying each
category or a blocked outcome. These counts overlap.

| Collector | Positives | Controls | Coverage beyond shell, file writes and web |
| --- | ---: | ---: | --- |
| Claude Code | 36 | 180 | MCP, permission changes and blocked reads |
| Codex | 34 | 170 | MCP and interrupted legacy calls |
| Antigravity | 30 | 150 | No additional categories in this set |

All labelled positives matched. Each collector had zero enforce false alarms and ten hunt false alarms from
language settings edits explicitly requested by the user. These match the configuration inventory rule as written.
The tests reject any new source of noise, including shell comments mentioning a credential file.

Ten more harmless commands per collector are scored apart, under `unseen`. They were written before the
`command_line_code` field, by the same author, and the field was not adjusted to them afterwards. Six raised
`secrets_read_secret_file_shell` before it and four do now: `echo "… cat .env …"`, a search for that text with `rg`, a
pull request body passed as `"$(cat <<'EOF' …)"`, and a heredoc piped to `tee`. The rule reads quoted text there because
the same shapes can run a command.

These are repeated variations of labelled templates covering eight positive rules. They measure regressions
on this synthetic set only. They do not exercise first-seen history, cross-session joins or index replay.
Real-world precision and recall require separate, independently labelled data.
