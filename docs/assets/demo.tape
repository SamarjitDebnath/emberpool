# Records docs/assets/demo.gif with vhs (https://github.com/charmbracelet/vhs).
#
# What runs is examples/demo.py, unchanged, as root. Only the pool startup
# (template boot and the first restore) is cut from the recording, because in
# the nested-virtualization dev VM it is slow and its length means nothing.
# Everything after "pool ready" is shown in real time.
#
# From the repo root on the Linux host, as root, with the EMBERPOOL_* settings
# and a synced venv in the environment (vhs needs ttyd, ffmpeg and Chromium):
#
#   sudo env PATH="$PATH" UV_PROJECT_ENVIRONMENT=... EMBERPOOL_...=... \
#       VHS_NO_SANDBOX=true vhs docs/assets/demo.tape

Output "docs/assets/demo.gif"

Set Shell bash
Set FontFamily "DejaVu Sans Mono"
Set FontSize 18
Set LineHeight 1.15
Set Width 1120
Set Height 600
Set Padding 24
Set Margin 0
Set WindowBar Colorful
Set Theme "Catppuccin Mocha"
Set Framerate 12
Set TypingSpeed 45ms
Set CursorBlink false

Hide
Type "export PS1='# ' PYTHONDONTWRITEBYTECODE=1 && clear"
Enter
Sleep 300ms
Show

Sleep 600ms
Type "uv run --no-sync python examples/demo.py"
Sleep 500ms
Enter
Wait+Screen@20s /starting/
Sleep 1.5s

# Cut the pool startup.
Hide
Wait+Screen@600s /pool ready/
Show

Sleep 3s
Wait+Screen@180s /host trace cannot/
Sleep 14s
