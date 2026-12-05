"""Grok Build desktop (formerly Cursor) hooks around `command_hook.decide`.

The desktop app loads the plugins installed for Claude Code, and reads a plugin's
`.cursor-plugin/plugin.json` before its `.claude-plugin/plugin.json` (Cursor 3.28.7,
read in its code). So it runs `hooks/cursor-hooks.json`, which calls this, while
Claude Code goes on with `hooks/hooks.json`.

As measured on Cursor 3.28.7: `cwd` arrives empty, so the project comes from
`CURSOR_PROJECT_DIR` or `workspace_roots`. Left to `command_hook.decide` an empty
`cwd` falls back to this process's folder, which is the plugin's.

`beforeShellExecution` takes allow, deny or ask (a prompt). Nothing says which shell
will run the command: on Windows it is judged under both sets of rules. One deny is
a deny. An ask needs both: one set alone asks about most commands written for the
other. `beforeReadFile` takes only allow or deny, so an ask there is a deny.

A `failClosed` hook that prints nothing stops the command, so every other case
answers allow. Nothing in the app lists or puts back snapshots, nor shows the
judgment record, so neither is kept here (as for Copilot).
"""
from __future__ import annotations

import json
import os
import re
import sys

_SHELLS = ("PowerShell", "Bash") if os.name == "nt" else ("Bash",)
_RANK = {"deny": 2, "ask": 1}


def _answer(permission: str, reason: str | None = None) -> dict:
    out = {"permission": permission}
    if reason:
        out.update(user_message=reason, agent_message=reason)
    return out


def _project(payload: dict) -> str | None:
    roots = payload.get("workspace_roots") or [None]
    root = payload.get("cwd") or os.environ.get("CURSOR_PROJECT_DIR") or roots[0]
    return re.sub(r"^/(?=[a-zA-Z]:)", "", root) if isinstance(root, str) and root else None


def _verdict(out: dict | None) -> tuple[str | None, str | None]:
    said = (out or {}).get("hookSpecificOutput", {})
    return said.get("permissionDecision"), said.get("permissionDecisionReason")


def decide(payload: dict) -> dict:
    event = payload.get("hook_event_name")
    if event not in ("beforeShellExecution", "beforeReadFile"):
        return _answer("allow")
    project = _project(payload)
    if not project:
        return _answer("deny", "Boxdawn guard: Grok Build did not say which project this is; refusing")
    os.environ["CLAUDE_PLUGIN_OPTION_UNDO"] = "false"
    os.environ["CLAUDE_PLUGIN_OPTION_JUDGMENT_LOG"] = "false"
    # Here, not at the top: `main` has to answer for a failure to load the rules code.
    from boxdawn_guard import command_hook
    if event == "beforeReadFile":
        path = payload.get("file_path")
        if not isinstance(path, str) or not path.strip():
            return _answer("allow")
        decision, reason = _verdict(command_hook.decide(
            {"tool_name": "Read", "tool_input": {"file_path": path}, "cwd": project}))
        return _answer("deny", reason) if decision in _RANK else _answer("allow")
    command = payload.get("command")
    if not isinstance(command, str):
        return _answer("deny", "Boxdawn guard: Grok Build sent no command to judge; refusing")
    verdicts = [_verdict(command_hook.decide(
        {"tool_name": shell, "tool_input": {"command": command}, "cwd": project})) for shell in _SHELLS]
    for decision, reason in verdicts:
        if decision == "deny":
            return _answer("deny", reason)
    if all(decision == "ask" for decision, _ in verdicts):
        return _answer("ask", verdicts[0][1])
    return _answer("allow")


def main() -> int:
    payload = None
    try:
        # Bytes: see `command_hook.main`. `-sig`: a PowerShell that pipes the input on may put a BOM first.
        stdin = sys.stdin
        raw = stdin.buffer.read().decode("utf-8-sig") if hasattr(stdin, "buffer") else stdin.read()
        payload = json.loads(raw or "{}")
        out = decide(payload)
    except Exception as exc:  # noqa: BLE001 - a broken guard must not wave a command through
        reading = isinstance(payload, dict) and payload.get("hook_event_name") == "beforeReadFile"
        # A read goes on, as with Claude Code's Read: a guard that cannot judge must not stop every file.
        out = _answer("allow") if reading else _answer("deny", f"Boxdawn guard: failed ({type(exc).__name__}); refusing")
    sys.stdout.write(json.dumps(out))
    sys.stdout.flush()
    return 0
