#!/bin/sh
# OpenAI Codex runs a plugin's hook with `$SHELL -lc` on macOS and Linux (Codex 0.174.0,
# `hooks/src/engine/command_runner.rs`). This runs the build for the machine; Windows calls
# dist/windows-x64/bdxguard.exe directly (`commandWindows`). Any failure here stops the
# command: the hook has `onFailure: "block"`.
r=$(cd "$(dirname "$0")/.." && pwd) || exit 1
case "$(uname -s)-$(uname -m)" in
  Darwin-arm64) b=macos-arm64 ;;
  Darwin-*) b=macos-x64 ;;
  Linux-aarch64|Linux-arm64) b=linux-arm64 ;;
  *) b=linux-x64 ;;
esac
[ -x "$r/dist/$b/bdxguard" ] || chmod +x "$r/dist/$b/bdxguard" 2>/dev/null
exec "$r/dist/$b/bdxguard" codex-hook
