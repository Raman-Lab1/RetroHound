# RetroHound for Claude Code

Two commands inside Claude Code. Neither runs unless you type it.

| Command | What it does |
|---|---|
| `/retrohound:scan [options]` | scans past agent sessions on this machine and summarizes the findings (default `--since 7d --level high`) |
| `/retrohound:explain <rule or session id>` | explains one rule, or the findings of one scanned session |

## Install

```sh
claude plugin marketplace add Raman-Lab1/RetroHound
claude plugin install retrohound@retrohound
```

You need Node 22.13 or later and npm on your PATH. Claude Code installs the one dependency, the `retrohound` npm package,
at the version and hash in `package-lock.json`, without running install scripts. If a command says `cli.mjs` is missing,
that step failed: `claude plugin list` shows why. Uninstall the plugin and install it again once npm works.

## What leaves your machine

- The RetroHound CLI makes no network calls. It reads the transcripts and keeps its index in `~/.retrohound`.
- **The scan output enters the model's context.** Rule names, session ids, project paths and masked commands go to the
  model provider that Claude Code uses, like everything else in the conversation. Secrets are masked first, but masking
  cannot know every format. If that is not acceptable, run `retrohound scan` in a terminal instead.
- Installing the plugin downloads it from GitHub and the package from npm.

The plugin has no hook and no MCP server, and it asks for no tool permissions in advance: Claude Code asks you before the
command runs, unless your own settings allow it.

`retrohound` 0.4.0 still contains the rules' test data, sample commands that an antivirus may flag. Later versions leave
it out.
