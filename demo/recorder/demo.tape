# The terminal demo: one real scan of nginx-lab, recorded as it runs. Nothing is simulated or edited.
# Played by VHS in the recorder container (demo/scripts/record.sh), once the NVD cache is warm.
Output demo.gif
# The text of each screen, for the checks only.
Output demo.txt

Set Shell bash
Set FontFamily "JetBrains Mono"
Set FontSize 20
Set Columns 122
# The whole recording must fit on one screen: the checks read the version on the last one.
Set Rows 53
Set Padding 16
Set Framerate 10
Set PlaybackSpeed 1.0
Set TypingSpeed 35ms
Set CursorBlink false
Set Theme "Catppuccin Mocha"

Sleep 500ms
Type "patchwork --version"
Enter
Wait+Line@20s /^>\s*$/
Sleep 500ms

Type "patchwork scan http://127.0.0.1:8082 --i-am-authorized --allow-private \"
Enter
Type "  --mode active-safe --check-cve --format html --format markdown --format json --output report"
Sleep 500ms
Enter
Wait+Line@90s /^>\s*$/
Sleep 6s
Screenshot demo.png
Sleep 500ms

# Off camera: the exit code of the scan, for the checks.
Hide
Type "echo $? > exit-code"
Enter
Sleep 1s
