#!/bin/sh
# OpenAI Codex runs a plugin's hook in the session's shell (Codex 0.174.0,
# `core/src/session/mod.rs` build_hooks_config). On macOS and Linux this runs the build for
# the machine; on Windows, where that shell is PowerShell, `commandWindows` calls
# dist/windows-x64/bdxguard.exe with `&`. Any failure here stops the command: the hook has
# `onFailure: "block"`. The session start and prompt hooks and the call record (after a call,
# in the background) name their own part of the program; anything else is the command hook.
r=$(cd "$(dirname "$0")/.." && pwd) || exit 1
case "$(uname -s)-$(uname -m)" in
  Darwin-arm64) b=macos-arm64 ;;
  Darwin-*) b=macos-x64 ;;
  Linux-aarch64|Linux-arm64) b=linux-arm64 ;;
  *) b=linux-x64 ;;
esac
[ -x "$r/dist/$b/bdxguard" ] || chmod +x "$r/dist/$b/bdxguard" 2>/dev/null
case "$1" in
  codex-start|codex-prompt|codex-record) s=$1 ;;
  *) s=codex-hook ;;
esac
exec "$r/dist/$b/bdxguard" "$s"
