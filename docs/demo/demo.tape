# Recorded by vhs inside the throwaway container that docs/demo/record.sh builds; it runs setup.sh first.
# Regenerate docs/demo.gif and docs/tui.png from the repository root with: sh docs/demo/record.sh
Output ../demo.gif

Set Shell bash
Set FontSize 14
Set Width 1000
Set Height 620
Set Padding 14
Set Theme "Catppuccin Mocha"
Set TypingSpeed 55ms
Set Framerate 12
Set LoopOffset 0

Hide
Type "export TERM=xterm-256color COLORTERM=truecolor PS1='server$ '" Enter
Type "sh setup.sh && echo re''ady" Enter
Wait+Screen@90s /ready/
Type "ip netns exec cli env HOME=/tmp/me XDG_CONFIG_HOME=/tmp/me/.config PS1='client$ ' bash --norc" Enter
Sleep 1s
Type "clear" Enter
Sleep 500ms
Show

Sleep 800ms
Type "nc -vz -w 3 server 22"
Sleep 400ms
Enter
Wait+Screen@10s /timed out/
Sleep 1500ms
Type "kapan knock server"
Sleep 400ms
Enter
Wait+Screen@10s /is open on/
Sleep 1200ms
Type "nc -vz -w 3 server 22"
Sleep 400ms
Enter
Wait+Screen@10s /succeeded/
Sleep 1800ms

Hide
Type "exit" Enter
Type "clear; (visitors >/dev/null 2>&1 &)" Enter
Sleep 300ms
Show
Type "kapan tui"
Sleep 400ms
Enter
Sleep 5500ms
Screenshot ../tui.png
Sleep 3s
Type "q"
Sleep 1s
