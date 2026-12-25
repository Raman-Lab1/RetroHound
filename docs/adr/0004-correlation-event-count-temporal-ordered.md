# 0004. Correlation: `event_count`, `temporal_ordered` and `temporal`, scoped to a session

- Status: Accepted, amended 2026-11-07
- Date: 2026-11-07
- Related: 0003, 0005 (stream identity), 0006 (evaluation per session)

## Context
Some behaviour only shows as a sequence: a secret read followed by egress, a blocked read retried until it succeeds,
many deletions in a row. Sigma v2.1 defines correlation rules but leaves the window model open, so a cap on the number
of events between steps is a legitimate vendor extension. In real transcripts a sub-agent's file is its own ordered
stream, and the same event can satisfy two steps (`cat .env; curl ...` in one command).

## Options considered
- A custom correlation DSL or SQL windows. Rejected: not Sigma.
- All seven v2.1 correlation types. Rejected for now: no rule needs `value_*`; such rules are rejected by name (0003).
- **`event_count`, `temporal_ordered` and `temporal`.** Chosen; `temporal` costs a few lines once ordering exists.

## Decision
- `group-by` must contain `session_id`. With `agent_id` as well, each transcript stream (the main conversation or one
  sub-agent) is its own group, ordered by `seq`. Without `agent_id`, a group spans the main and sub-agent streams,
  ordered by `ts`, then `(agent_id, seq)` on a tie, so "the main agent reads a secret, a sub-agent sends it out" is
  visible. `aliases` are not supported.
- Windows slide. `timespan` bounds a window in time; the optional `x-retrohound.max_events_between: N` bounds the
  `seq` distance and needs `agent_id` in `group-by` (it is meaningless across streams and is rejected otherwise). If
  both are set, both must hold.
- `temporal_ordered` follows the order of `rules:`. Ordering is non-strict, so one event can satisfy consecutive
  steps. One finding per first-step event, pointing at every contributing event.
- `event_count` gives at most one finding per session per rule: the first window that meets its condition.
- `generate` follows Sigma (default `false`, which silences referenced rules). A rule that also alerts on its own sets
  `generate: true`. `rules list` marks rules that are silent because only a non-generating correlation uses them.
- References resolve by `name` or `id` across the loaded set; an unresolved reference or a cycle is a load error.

- Amendment 2026-11-09: `x-retrohound.differ_by: [fields]` on `temporal_ordered` makes every later step's event differ
  from the first step's in those fields. Sigma cannot say "another tool than the blocked one", and two rules per tool
  pair would repeat the secret-path patterns. Group-by on stored fields other than the ids joins identical calls
  (`blocked_then_subagent_same_call` groups by tool, command line, path and URL).

Examples in `rules/ai_coding_agent/correlation/`: `secrets_read_then_egress` (read, then a category-less egress base
rule), `blocked_retry_secret_read` (a second blocked attempt), `blocked_then_other_tool_secret_read` (a blocked read
followed by a successful one through another kind of tool) and `exec_mass_delete`.
- Amendment 2026-12-02: `x-retrohound.per_last_step: true` on `temporal_ordered` reports one finding per last-step
  event, keeping the latest first step that reaches it. On real history the `injection_untrusted_then_*` rules gave one
  finding per preceding tool result (88 findings for 22 risky commands), because their first step is any web, search or
  MCP result. The default stays one finding per first-step event.

## Consequences
- "A key sent to its own API" is a normal pattern that Sigma cannot tell from exfiltration, because it would need the
  secret's name compared with the destination host. `secrets_read_then_egress` therefore stays `level: high` in the
  hunt lane and documents this false-positive class.
- `seq` counts every event in a stream, messages included, so event-gap limits are tuned on fixtures, not guessed.
- A missing or malformed `ts` sorts first and never fits a time window, so clock skew between streams can hide a
  cross-stream match.

- Amendment: project-scoped correlations. `group-by` may use `project_path` instead of `session_id` (one of the two is
  required). A nested agent CLI (`claude -p`, `codex exec`) gets its own `session_id`, so a read in the child and
  egress in the parent never joined. Such a group spans sessions: it is ordered by `ts` like a session-scope group,
  must not use `agent_id` (so `max_events_between` is rejected too), and its `timespan` is capped at 1h so a group
  cannot grow over all history. Events with no `project_path` are skipped, since a null key would join unrelated
  sessions. `differ_by: [session_id]` limits a rule to cross-session pairs and so avoids repeating the session-scoped
  rule's hits. The only such rule is `secrets_read_then_egress_project` (low, hunt lane): joining by directory also
  matches two unrelated agents in one checkout.

- Amendment 2026-12-24: `scan` evaluates each session alone, so a project-scoped rule never fired there. Each session's
  evaluation now also stores where it fired a rule that a project-scoped one joins (`step_hits`, with raw text still at
  hand), and the scan joins those hits for every project with a changed session, across agents. An unchanged session is
  not read again, and the result does not depend on which session changed. The project-scoped rules run only there, so
  no pair is reported twice. `--no-index` joins the sessions of that run. The finding is kept under the session whose id
  sorts first. The rule went from medium to low, since two sessions open on one project set it off in normal work.

- Amendment 2026-11-13: silencing is per file. A non-generating correlation silences a referenced rule only when both
  sit in the same file; a generating one anywhere lifts it. A rule pack loaded with `--extra-rules` can add a
  correlation over shipped rules but cannot mute them. `rules list` and `rules show` print `silenced` after the
  category. `generate` is also accepted at the top level of the document; the value inside `correlation:` wins.
