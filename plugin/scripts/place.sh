#!/bin/sh
# SessionStart: put this machine's guard build at
# ${CLAUDE_PLUGIN_DATA}/current/bdxguard.exe, the one path the PreToolUse hook
# runs on every OS (Unix ignores the extension). Until it is there, the hook
# fails to start and onFailure "block" stops the Bash call.
#
# hooks.json runs this and place.ps1 from one shell-form command, which Claude
# Code hands to sh (macOS, Linux), Git Bash (Windows) or PowerShell (Windows
# without Git Bash). sh and Git Bash run its first line, which picks this
# script or place.ps1 by `uname`, runs it, and then execs the build it put in
# place with `definitions` (the hook's input goes to that, not to this script;
# a hook line of its own for `definitions` would run before the build is there
# in the first session after an install, and Claude Code shows that as a failed
# hook). PowerShell reads that line as `echo #` plus a block comment
# (`<# … #>`) and runs the last line: place.ps1, then the same.
# Two exec-form commands (`sh`, `powershell.exe`) would each be looked up on
# PATH, and the one missing on this OS would put "SessionStart:startup hook
# error" at the top of every session.
set -eu
case "$(uname -s)" in
  Darwin) os=macos ;;
  Linux) os=linux ;;
  *) exit 0 ;;  # Windows, including Git Bash: place.ps1 does it
esac
case "$(uname -m)" in
  arm64|aarch64) arch=arm64 ;;
  x86_64|amd64) arch=x64 ;;
  *) echo "boxdawn guard: no build for $(uname -m)" >&2; exit 1 ;;
esac
src="$CLAUDE_PLUGIN_ROOT/dist/$os-$arch"
dst="$CLAUDE_PLUGIN_DATA/current"
[ -d "$src" ] || { echo "boxdawn guard: no build for $os-$arch" >&2; exit 1; }
# A session opened before an update runs this script again from the older
# plugin folder. It must not put its older build over a newer one, so a build
# in place with a strictly newer VERSION is left alone.
ver_gt() {  # $1 is strictly newer than $2, both N.N.N
  case "$1$2" in *[!0-9.]*) return 1 ;; esac
  old_ifs=$IFS; IFS=.; set -- $1 $2; IFS=$old_ifs
  [ $# -eq 6 ] || return 1
  [ "$1" -gt "$4" ] || { [ "$1" -eq "$4" ] && { [ "$2" -gt "$5" ] || { [ "$2" -eq "$5" ] && [ "$3" -gt "$6" ]; }; }; }
}
keep=0
if [ -f "$src/VERSION" ] && [ -f "$dst/VERSION" ] && [ -x "$dst/bdxguard.exe" ] \
    && ver_gt "$(cat "$dst/VERSION")" "$(cat "$src/VERSION")"; then
  keep=1
fi
if [ "$keep" -eq 0 ] && ! { [ -f "$dst/BUILD_ID" ] && cmp -s "$src/BUILD_ID" "$dst/BUILD_ID"; }; then
  mkdir -p "$CLAUDE_PLUGIN_DATA"
  tmp="$CLAUDE_PLUGIN_DATA/current.tmp.$$"
  rm -rf "$tmp"
  cp -R "$src" "$tmp"
  mv "$tmp/bdxguard" "$tmp/bdxguard.exe"
  chmod +x "$tmp/bdxguard.exe"
  rm -rf "$dst.old"
  if [ -d "$dst" ]; then mv "$dst" "$dst.old"; fi
  mv "$tmp" "$dst"
  rm -rf "$dst.old"
fi
# With an API key in the plugin's settings, fetch the signed rules in the
# background (the session does not wait). Without one this does nothing and
# opens no connection.
# With `undo` on (unless turned off), the first snapshot of the project, also in
# the background. Copilot (`place.sh copilot`) and Factory Droid (`place.sh droid`)
# have no plugin settings: there undo is off while the data folder holds
# `undo-off` (copilot_hook.UNDO_OFF).
undo_on=1
if [ "${1:-}" = copilot ] || [ "${1:-}" = droid ]; then
  if [ -e "$CLAUDE_PLUGIN_DATA/undo-off" ]; then undo_on=0; fi
else
  case "${CLAUDE_PLUGIN_OPTION_UNDO:-}" in [Ff][Aa][Ll][Ss][Ee]|0|[Nn][Oo]) undo_on=0 ;; esac
fi
if [ "$undo_on" -eq 1 ] && [ -n "${CLAUDE_PROJECT_DIR:-}" ]; then
  nohup "$dst/bdxguard.exe" undo-start "$CLAUDE_PROJECT_DIR" </dev/null >/dev/null 2>&1 &
fi
# Copies of projects not used for 30 days go, with undo on or off.
if [ -d "$CLAUDE_PLUGIN_DATA/undo" ]; then
  nohup "$dst/bdxguard.exe" undo-clean </dev/null >/dev/null 2>&1 &
fi
if [ -n "${CLAUDE_PLUGIN_OPTION_API_KEY:-}" ]; then
  nohup "$dst/bdxguard.exe" fetch-rules </dev/null >/dev/null 2>&1 &
fi
