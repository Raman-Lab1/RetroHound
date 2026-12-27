# README demo. Render from the repo root: `vhs docs/demo/demo.tape` (needs vhs, bun, node).
# Runs on a synthetic history (scripts/demo-history.ts) under a temp HOME, so it never reads your ~/.claude or writes
# your ~/.retrohound. GitHub shows it about 830 px wide: check that the text is readable at that size. `head` leaves out the
# suggested commands at the end of the scan; a pipe also turns the colours off.
Output docs/assets/demo.gif

Set Shell "bash"
Set FontSize 16
Set LineHeight 1.0
Set Width 1100
Set Height 700
Set Padding 14
Set Framerate 15
Set Theme "Catppuccin Mocha"
Set TypingSpeed 25ms

Env BASH_SILENCE_DEPRECATION_WARNING "1"
Require bun
Require node

Hide
Type `export REPO=$PWD RH=$(mktemp -d "${TMPDIR:-/tmp}/rh.XXXX") && bun scripts/build.mjs >/dev/null && bun scripts/demo-history.ts $RH/.claude >/dev/null`
Enter
Type `echo '{"tool_name":"Bash","tool_input":{"command":"git push --force origin main"}}' > $RH/force-push.json`
Enter
Type `export HOME=$RH && cd $RH && alias retrohound="node $REPO/dist/cli.mjs" && PS1='\[\e[1;36m\]❯\[\e[0m\] ' && clear`
Enter
Sleep 4s
# The first frame is the finished scan: some viewers never play the rest.
Type "retrohound scan --level high | head -32"
Enter
Sleep 2s
Show
Sleep 8s

Hide
Type "clear"
Enter
Show
Type "retrohound show 7f3c2a91 --findings --level high"
Sleep 300ms
Enter
Sleep 5500ms

Hide
Type "clear"
Enter
Show
Type "# The live hook in block mode, given the same forced push:"
Enter
Type "retrohound hook run --mode block < force-push.json | python3 -m json.tool"
Sleep 300ms
Enter
Sleep 4s
