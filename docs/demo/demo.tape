# README demo. Render from the repo root: `vhs docs/demo/demo.tape` (needs vhs, bun, node).
# Runs on a synthetic history (scripts/demo-history.ts) under a temp HOME, so it never reads your ~/.claude or writes
# your ~/.retrohound.
Output docs/assets/demo.gif

Set Shell "bash"
Set FontSize 16
Set Width 1600
Set Height 820
Set Padding 24
Set Theme "Catppuccin Mocha"
Set WindowBar Colorful
Set TypingSpeed 40ms

Env BASH_SILENCE_DEPRECATION_WARNING "1"
Require bun
Require node

Hide
Type `export REPO=$PWD RH=$(mktemp -d /tmp/retrohound-demo.XXXXXX) && bun scripts/build.mjs >/dev/null && bun scripts/demo-history.ts $RH/.claude >/dev/null`
Enter
Type `echo '{"tool_name":"Bash","tool_input":{"command":"git push --force origin main"}}' > $RH/force-push.json`
Enter
Type `export HOME=$RH && cd $RH && alias retrohound="node $REPO/dist/cli.mjs" && PS1='\[\e[1;35m\]~/acme-api \[\e[1;36m\]❯\[\e[0m\] ' && clear`
Enter
Sleep 4s
Show

Sleep 500ms
Type "# What did my coding agent do last month?"
Sleep 600ms
Enter
Type "retrohound scan --level high"
Sleep 400ms
Enter
Sleep 6s

Type "clear"
Enter
Type "retrohound show 7f3c2a91 --findings --level high"
Sleep 400ms
Enter
Sleep 7s

Type "clear"
Enter
Type "# Optional live guard: block it before it runs"
Sleep 600ms
Enter
Type "retrohound hook run --mode block < force-push.json | python3 -m json.tool"
Sleep 400ms
Enter
Sleep 4s
