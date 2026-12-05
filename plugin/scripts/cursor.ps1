echo `# <#` >/dev/null
# Grok Build desktop runs a hook command in PowerShell on Windows and in sh elsewhere, the same
# command: `. "<plugin>/scripts/cursor.ps1"`. sh reads this part and leaves at `exec`;
# PowerShell takes it for a comment and reads the part below.
r="${CLAUDE_PLUGIN_ROOT:-${CURSOR_PLUGIN_ROOT:-.}}"
case "$(uname -s)-$(uname -m)" in
  Darwin-arm64) b=macos-arm64 ;;
  Darwin-*) b=macos-x64 ;;
  Linux-aarch64|Linux-arm64) b=linux-arm64 ;;
  *) b=linux-x64 ;;
esac
[ -x "$r/dist/$b/bdxguard" ] || chmod +x "$r/dist/$b/bdxguard" 2>/dev/null
exec "$r/dist/$b/bdxguard" cursor-hook
#> | Out-Null
# The hook input arrives as $input. UTF-8 without a BOM on its way on, so a path in another
# script stays as it is.
$OutputEncoding = [System.Text.UTF8Encoding]::new($false)
$input | & "$PSScriptRoot\..\dist\windows-x64\bdxguard.exe" cursor-hook
exit $LASTEXITCODE
