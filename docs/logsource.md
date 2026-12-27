# Logsource: `ai_coding_agent`

```yaml
logsource:
  product: ai_coding_agent
  category: process_creation   # optional, see below
  service: claude_code         # optional; claude_code | codex | antigravity | gemini_cli | cursor (matches AgentEvent.agent)
```

Proposed name, not yet accepted by SigmaHQ (ADR 0003). Events come from `claude_code`, `codex` and `antigravity`. An unknown product,
category or service rejects the rule at load, with the reason (`retrohound rules list`).

One event has exactly one category. A rule with no `category` runs on every event: it is the slowest kind, so give
rules a category where you can (see CONTRIBUTING-RULES.md).

## Categories

Source of truth: `CATEGORIES` in `src/normalize/types.ts`; the mapping is in `src/collectors/claude-code/v1.ts`.

| category | Produced by (Claude Code) |
|---|---|
| `process_creation` | Shell tools (Bash, PowerShell, Monitor with a command). Hook runs from `hook_*` attachments, with `tool_name: hook:<Event>`. A URL in the command also fills `url` and `domain`. |
| `file_access` | `Read`; an `@`-mentioned file attachment (`tool_name: @file`). |
| `file_event` | Write, Edit, MultiEdit, NotebookEdit. Includes writes to config files. |
| `web_request` | `WebFetch`; an MCP call whose input carries a URL (browser MCP servers nest it in `actions[].input.url`). |
| `mcp` | An MCP call with no URL. `mcp_server` and `mcp_tool` are set. |
| `instruction_load` | Instruction files Claude Code loaded (CLAUDE.md and similar, the `instructions` attachment). |
| `config_change` | Config-state lines Claude Code writes, today `permission-mode`. |
| `tool_call` | Any other tool (Agent, Skill, Grep, Glob, ToolSearch, ...). The generic fallback. |
| `user_prompt` | A typed or SDK prompt. Not tool results, not harness-queued commands. |
| `assistant_message` | Assistant text. |

## Fields

### Stored fields (`AgentEvent`)

Visible to rules at scan time and when re-evaluated from the index. Every string is masked (ADR 0007). List fields are
absent, not `[]`, when empty, so `|exists` is true only when something was found.

| field | meaning |
|---|---|
| `id`, `schema_version`, `raw_ref` | Identity and a pointer (file, line) to the transcript. Raw text is not stored. |
| `agent`, `agent_version` | `claude_code`, `codex` or `antigravity`; the agent's version where its log has one (Codex `cli_version`; Antigravity none). |
| `session_id` | Session id. Sub-agent events carry their parent's session id. |
| `parent_session_id` | Unset for Claude Code. |
| `agent_id` | Set on sub-agent events, absent on the main conversation. |
| `parent_tool_use_id` | The parent's Agent tool call that spawned the sub-agent. |
| `project_path` | The folder the session started in, forward slashes. It does not change when the agent changes directory. |
| `ts`, `seq` | ISO-8601 time; line order within one transcript file. `seq` is numeric (`gt`, `gte`, `lt`, `lte`). |
| `category` | See above. |
| `tool_name` | `Bash`, `Edit`, `WebFetch`, `mcp__x__y`, `hook:<Event>`, ... |
| `command_line` | Shell command. A POSIX heredoc body moves to `content` only when `cat`/`tee`, `git commit\|tag` or `gh pr\|issue\|release` stores it and nothing pipes it on, and not when the shell first runs a `$(…)` or backtick in it (a tag without quotes); a body any other command may execute (shells, interpreters, ssh, sudo, scripts) stays. The body of a script that the same call runs (with a shell, `source`, directly, through a pipe or `<(`, or after `cp`/`mv`) is in both fields; `command_line` leaves out its comments, and text it only prints when nothing can run that text. Here-strings (`<<<`) and PowerShell here-strings stay. |
| `target_path` | File path, absolute when resolvable, `.`/`..` resolved lexically, forward slashes. Shell events have none. |
| `url`, `domain` | Request URL and its host. A shell command gets one: the first non-loopback URL with a scheme, else the first scheme-less host operand of `curl`, `wget`, `http`, `nc`, `scp`, `rsync` or `ssh` (the `url` then reads `tcp://host`). Known limit: a command with several hosts reports one, so a known domain listed first can hide a later new one. |
| `mcp_server`, `mcp_tool` | MCP call parts. |
| `outcome` | `success`, `error`, `blocked`, `unknown` (no result in the file, or a Claude Code command that went on in the background). `blocked` includes user-rejected and interrupted. |
| `denial_kind` | `automode-blocked`, `permission-rule` (Claude Code blocked it), `user-rejected`, `interrupted`, `declined` (Codex: an approval was refused, by the user or a reviewer). |
| `denial_category` | Claude Code's classifier category, when it gave one (for example `credential_materialization`). |
| `permission_mode`, `prompt_source`, `entrypoint` | Carried-forward mode; `typed`/`sdk`/`system`; `cli`/`claude-desktop`. |
| `attribution` | `skill:<x>`, `mcp:<server>` or `plugin:<x>`. |
| `secret_kinds` | Names of secret patterns found in tool input or content (`high_entropy` with `scan --mask-entropy`). Never values. |
| `result_secret_kinds` | Same, in the tool output. |
| `secret_fps` | `kind/fp` per strong secret: fp is the first 16 hex of a per-install HMAC-SHA256 (ADR 0007), to group "rotate these". |
| `text_excerpt` | Masked, at most 500 chars. |

### Match-only fields (ADR 0006)

`content`, `tool_input`, `tool_response`, `text`. Raw text, in memory only. They never reach the index or any output.

| field | holds |
|---|---|
| `content` | Write/Edit body, stored heredoc body, instruction / `@`-file / Skill text, hook stdout. In the live hook only, an Edit/MultiEdit of an agent settings file whose `old_string` lies in a hook section of the current file gets the token `x-retrohound-in-hooks-block` appended. |
| `tool_input` | `JSON.stringify` of the raw tool input, all tools including MCP. |
| `tool_response` | The paired tool result text, attached to the tool call event. |
| `text` | Full prompt or assistant text. |

When rules can see them: only while a transcript is parsed (a first scan, or a changed file or rule set). Re-evaluation
from the index, and sessions whose transcript Claude Code deleted, see masked stored fields only, so a rule that needs
a match-only field cannot run there. Avoid `tool_response` and `tool_input` without a category or path filter: they are
large and slow.

### Aliases

Read-only, for Sigma habits. They resolve to the canonical name at load.

| alias | field |
|---|---|
| `CommandLine` | `command_line` |
| `TargetFilename` | `target_path` |
| `CurrentDirectory` | `project_path` |

Any other unknown field name is a load error, not a silent non-match.

### Derived fields

Computed by the engine, never stored. All but the two `first_seen_*` fields come from the event's own stored fields, so
they work the same for `scan`, DB rows and the live hook. None can be a correlation `group-by` key.

`target_outside_project` (boolean, `true`/`false` only, no modifiers): true when `target_path` and `project_path`
are both set and the target is provably not under the project root (`/proj-evil` is outside `/proj`). Shell events have
no `target_path`, so it is false for them.

`command_line_code` (string, every modifier `command_line` takes): `command_line` without text no shell runs:

- `#` comments, and the body of a quoted Python heredoc that only assigns or prints literals;
- the quoted message of `git commit|tag -m` and of `gh pr|issue|release` `--body`, `--title`, `--subject` or `--notes`, also
  written as `"$(cat <<'EOF' … EOF)"` with a quoted tag. A body with an unmatched `)` stays: bash 3.2 ends the
  substitution there;
- quoted text after `echo`, and the quoted pattern of `rg` or `grep` when only plain flags such as `-rn` come before it;
- the body of `cat <<'EOF'`, alone or piped to `tee` into a `.md`, `.txt` or `.rst` file.

When in doubt nothing is removed: the whole line stays for PowerShell and cmd, and when it has another substitution or
heredoc, a subshell, function, `{`, `[[` or `$'…'`. Messages, printed text and patterns also stay when the line redirects to
a file, or has any command besides `cd`, `echo`, `cat`, `head`, `tail`, `rg` and `grep` with plain flags, and the everyday
built-in verbs of `git` and `gh` (not `git -c`, `git config`, `git rebase` or an alias, and no option that starts an editor or
another program, such as `-e` or `--receive-pack`).

When the line hands quoted text to a shell (`sh -c '…'`, `eval '…'`, `… | sh`, `sh <<< '…'`, `cmd /c "…"`), the line follows a
second time, after ` ;` and a newline, with each quote read as a space, so `bash -c 'cat .env'` also reads as `cat .env`.

`command_line_code_unquoted` (string, every modifier `command_line` takes): `command_line_code` with quoting removed as in
`command_line_unquoted`. For rules about a command that people also write about: `git push --force` in a commit message is
not there, `bash -c "git pu's'h --force"` is.

`local_variable_request` (boolean, `true`/`false` only, no modifiers): true when a line only sets plain variables, loops over
plain words, and calls curl or wget on URLs that are all loopback once the variables are filled in. An option outside a
short list (a proxy, a config file, `--url`), an unknown variable or any other command makes it false.

`command_line_unquoted` (string, every modifier `command_line` takes): `command_line` with shell quoting removed: `'`
and `"` dropped, and a backslash before a word character dropped. `c"u"rl`, `'cu'rl` and `c\url` all read `curl`.
Bash ANSI-C strings are decoded (`$'\x63url'`, `$'\143url'`, `$'curl'` read `curl`; `\xHH`, octal, `\uHHHH`,
`\UHHHHHHHH`, `\n \t \\ \'`), `$"…"` reads as `"…"`, and runs of spaces and tabs collapse to one space.
Separators inside quotes are kept (`bash -c "curl … | sh"` runs the quoted text). Absent when `command_line` is.
When PowerShell or cmd reads the line (tool_name `PowerShell` or `cmd`, or Antigravity's `run_command` in a project on a
Windows drive), a backslash is a path separator, not an escape: it reads `/` (`$HOME\.ssh\id_rsa` reads
`$HOME/.ssh/id_rsa`), except before a quote, and PowerShell's escape character (a backtick before a word character) is
dropped; a backtick at a line end joins the lines. In a Bash line Windows paths lose their backslashes (`C:\Users` reads `C:Users`), as they do in Bash.

`download_executed` (boolean, `true`/`false` only, no modifiers): true when one `command_line` downloads to a local
file and a later command in the same line runs that same file. False without `command_line`. The line is split into
commands at `;` `|` `&` `&&` `||` newlines `(` `)` and backticks outside quotes (a `(` right after a word, as in
`open(`, is a call in an interpreter body, not a subshell) (`git commit -m "a; bash x"` is one
command); quote characters are dropped from words, so `"$P"` quoting does not hide it. The quoted code of a shell's
`-c` or of `eval` is split as if unquoted, so a `bash -c "…"` wrapper does not hide it either.

- Downloads: `curl -o P`, `-oP`, a cluster ending in `o` (`-fsSLo P`), `--output P`/`--output=P`; `curl -O URL`,
  `--remote-name` (the file is the URL path's last segment), both under `--output-dir D` when given; `wget -O P`/`-OP`/`-qO P`, `--output-document(=| )P`;
  `wget URL` without `-O` (last segment); `iwr`/`Invoke-WebRequest`/`irm` (and `curl`/`wget` as PowerShell aliases)
  `-OutFile P`; `certutil -urlcache -f URL P`; and a downloader's `> P` redirect. `-o -` / `-O -` (stdout) is not a file.
- Runs, after the download: `[sudo|doas|env|nohup|exec|eval|timeout [DURATION]|nice|stdbuf|xargs … [flags]] [X=1] [/path/](sh|bash|zsh|dash|ksh|fish)
  [-flags] P`, `sh < P`, `source P`, `. P`, `python[0-9.]*|perl|ruby|node|php [-flags] P` (first operand only; a code flag, case-sensitive, means no file:
  python `-c`/`-m`, perl `-e`/`-E`, ruby `-e`, node `-e`/`-p`, php `-r`),
  `pwsh|powershell [-ep X] [-File] P`, `& P`, and P run directly as a command (`./i.sh`, `/tmp/i.sh`, after
  `chmod +x`).
- Paths compare after removing quotes and a leading `./` (or `.\`), with `\` read as `/`: a bare basename download
  (`curl -O`, `wget URL`) matches `./name` and `name`.
- Known gaps: variables are compared as text, never expanded (`f=/tmp/i.sh; curl -o $f …; bash /tmp/i.sh` is
  missed; `curl -o $f …; bash $f` matches); `cd` is
  not tracked (`curl -o /tmp/i.sh …; cd /tmp; ./i.sh`); `wget -P DIR`, `tee P`, abbreviated PowerShell parameters
  (`-OutF`), `Start-Process`/`cmd /c`/`start`, and paths with spaces; case is not folded on Windows paths; a bare
  name run (`a.exe`) counts, as on Windows, so `wget …/jq && jq` would too. Long options other than `--output`,
  `--output-document` and `--remote-name` are read as taking no value.

`first_seen_project`, `first_seen_global` (booleans, `true`/`false` only, no modifiers; ADR 0016): true when the event
is the earliest `(ts, id)` event carrying a value of one of these kinds, among every event the scan sees (the whole
index, or the in-memory events with `--no-index`), across sessions and agents:

| kind | value |
|---|---|
| domain | `domain`, case-folded |
| MCP server | `mcp_server` |
| hook command | `command_line`, when `tool_name` starts with `hook:` |
| skill or plugin | `attribution`, when it starts with `skill:` or `plugin:` (not `mcp:`) |

`first_seen_project` keys on `(project_path, kind, value)` (no `project_path` is one project of its own),
`first_seen_global` on `(kind, value)`. An event carrying several kinds is true when it is first for any of them, so
filter on the kind too (`category: web_request` or `domain|exists: true` for domains). Use the global scope for hooks
and MCP servers, and the project scope for domains.

- Cold start: the first 14 days from the earliest `ts` are the baseline; an event in them is never first-seen.
- A rule that reads either must declare `x-retrohound: { requires: [first_seen] }` (`first-seen-not-required`
  otherwise) and must be lane `hunt` (`first-seen-enforce`): the live hook has no index. `rules test` runs the
  pre-pass over each test file, so a positive file must span 14 days (an old baseline line with its own `ts`).
- Findings are as of the scan that evaluated the session: an older transcript found later does not change an untouched
  session's findings until the rule set changes. Indexed values are masked, in-memory ones are not.

`instruction_named_package` (boolean, `true`/`false` only, no modifiers; ADR 0017): true on an event whose
`command_line` installs a package that an instruction text loaded earlier in the same session names. Instruction text
is the `content` of an `instruction_load` event, a `Skill` call or an `@file` read. A package is named by an install
command in that text (`npm|pnpm|yarn|bun|pip|uv|cargo|go|gem`, as in `exec_package_install_new`) or by a backticked
name followed by `package`, `library`, `module` or `dependency`; names compare lower-cased without version pins or
extras. The pre-pass runs inside `evaluate`, per call, only when a loaded rule reads the field. A rule that reads it
must declare `x-retrohound: { requires: [instruction_provenance] }` (`provenance-not-required` otherwise) and be lane
`hunt` (`provenance-enforce`). `content` exists only while a transcript is parsed, so the field is false on index
re-evaluation and in the live hook. Because `rules test` evaluates a detection's positive lines one by one, ship such a
rule as a correlation over a silenced helper, so the test file holds the instruction line and the install line.

## Correlation

Supported types: `event_count`, `temporal_ordered`, `temporal` (ADR 0004). `generate` defaults to false: a rule
referenced by a non-generating correlation in its own file, and by no generating one, emits nothing alone (`rules list`
marks it silenced). A correlation in another file (an `--extra-rules` pack) never silences it. `generate` may sit inside
the `correlation:` block (Sigma) or at the top level of the document; the block wins when both are set.

- `group-by` must contain `session_id` or `project_path`. `agent_id` is optional with `session_id` (ADR 0004
  amendments).
  - `[session_id]`: one group across the main conversation and all sub-agents, ordered by `ts`, then `(agent_id, seq)`
    on a tie. Use it when a main-agent read and a sub-agent send should join.
  - `[session_id, agent_id]`: one group per transcript stream, in `seq` order.
  - `[project_path]` (no `session_id`): one group across every session in that directory, so a nested `claude -p` or
    `codex exec` joins its parent, once both agents are in the index or in one `--agent all` scan. Ordered by `ts`; `agent_id` is rejected (`unsupported-group-by`), `timespan` is at
    most `1h` (`project-group-timespan`), and events with no `project_path` are skipped.
- `x-retrohound.max_events_between: N` (seq distance) needs `agent_id` in `group-by`; otherwise the rule is rejected
  (`max-events-needs-agent-id`). `timespan` works either way. With both set, both must hold.
- `x-retrohound.differ_by: [field, ...]` (`temporal_ordered` only, stored fields): each later step's event must differ
  from the first step's in every listed field (null and missing are one value), so "blocked, then done with another
  kind of tool" is `differ_by: [category]`. A Sigma backend without it matches the same tool too.
- `x-retrohound.per_last_step: true` (`temporal_ordered` only): one finding per last-step event instead of per
  first-step event. Of the first-step events that reach the same last step, the latest is kept. Use it when the first
  step is common and the last step is the action to report (the `injection_untrusted_then_*` rules: many tool results,
  one risky command). A Sigma backend without it reports once per first-step event.
- `x-retrohound.requires: [first_seen]` belongs on the detection rules a correlation references, not on the
  correlation (`bad-x-retrohound` there). It is the only known value; anything else rejects the rule.
- `event_count`: at most one finding per session per rule. `temporal_ordered`: order of `rules:`, non-strict, so one
  event can satisfy consecutive steps; one finding per first-step event.
- `event_count` uses suffix windows for every condition (`eventCount` in `src/engine/correlate.ts`).
  The group's matches are taken in order; each one anchors a window that runs forward to the last match still within
  `timespan` (and `max_events_between`) of it. The first window, in anchor order, whose size meets the condition fires.
  The last match always anchors a window of size 1, and when all k matches fall in one `timespan` the windows hold
  k, k-1, ... 1. So with at least one match, `lt: N` (N > 1), `lte: N` (N >= 1) and `neq: N` (N != 1) always fire, and
  `eq: N` fires whenever N is at most the largest window, not only when the group holds exactly N. A group with no
  matches has no window and never fires, so "fewer than N" can never mean "none". Write "many" rules with `gt`/`gte`.
- A missing or bad `ts` sorts first and never fits a window, so clock skew between streams can hide a match.
- `aliases` and the `value_*` types are rejected.

## Matching rules

Map = AND, list = OR. A plain value matches the whole field, case-insensitive, with `*` and `?` globs. Modifiers:
`contains`, `startswith`, `endswith`, `all`, `re`, `cased`, `exists`, `gt`/`gte`/`lt`/`lte`, `fieldref`, `windash` (a
`-` or `/` that starts a flag, such as `-enc` or `/c`, also matches the other one, an en dash, an em dash or a
horizontal bar; not with `re`). Anything else, keyword lists, `timeframe` and `|` aggregation reject the rule.

`re` limits:

- Flags are `|re|i`, `|re|m`, `|re|s`. Case-sensitive and unanchored by default. No lookarounds, backreferences, POSIX
  classes, or `\u{...}`.
- **Windows:** a bounded pattern (no `*`, `+` or `{n,}`) tests the whole field. An unbounded one tests overlapping 8 KiB
  windows (4 KiB step) over the first 256 KiB of the field, plus its last 8 KiB: a match longer than 4 KiB, or one in
  the middle of a field over 256 KiB, can be missed, and `^`, `$` or `\b` can match at a window edge. Write
  `\s{1,9}` for `\s+` to cover any length.
- **Nested quantifiers** such as `(a+)+` or `(a|b?){1,9}` are rejected at load (`regex-nested-quantifier`): they
  backtrack exponentially.
- **One-`.*` guard:** `retrohound rules test` fails a rule whose `re` pattern has more than one unescaped `.*` or
  `.+`, because `.*a.*b` is cubic in V8 (about 1 s per KiB). Use bounded classes such as `[^;&|]{0,200}`.

## Agents other than Claude Code

The same fields and categories are filled from each agent's own log (`docs/formats/codex.md`,
`docs/formats/antigravity.md`). What differs for rule authors:

| | Codex CLI | Antigravity CLI |
|---|---|---|
| `tool_name` | `Bash`, `PowerShell` or `cmd` (by the shell that ran), `WebFetch`, `WebSearch`, `Agent`, `guardian_review`, `mcp__<server>__<tool>`, `apply_patch` | its own names: `run_command`, `read_file`, `write_file`, `edit_file`, `search_web`, `invoke_subagent`, `ask_question` |
| `process_creation` | every shell command, `command_line` = the script passed to the shell | `run_command` |
| `file_access` / `file_event` | `apply_patch` → `file_event`, one per changed file (`content` = the file for an add, the added lines for an update); reads are shell commands only, so for `file_access` only the shell branches of file rules fire | `read_file` → `file_access`; `write_file`, `edit_file` → `file_event` |
| `outcome: blocked` | a declined approval (`denial_kind: declined`), an interrupted call, or an auto-review (guardian) verdict other than `allow` | never (the CLI's approvals are not logged) |
| sub-agents | `agent_id` = the agent path, `session_id` = the root thread | `agent_id` = the child conversation, `session_id` = the root conversation |

Rules keyed on Claude-only shapes do not fire on these agents: hook events (`tool_name: hook:*`), `Skill`,
`instruction_load`, `config_change` / `permission_mode`, and on Antigravity the `mcp` category (Codex MCP calls are
`mcp` events with `mcp_server` and `mcp_tool`, as for Claude Code). Filter a rule to one agent with
`logsource.service`.

