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
a deny. An ask counts when both ask, when it is about a secret file, when the PowerShell
rules ask about a line they read whole, or when the Bash rules do for more than
PowerShell's syntax (`codex_hook.counted_asks`): PowerShell runs it unless the terminal was changed, and the
Bash rules read `.\\.env` as harmless (reviews of 12-06). One set alone not reading the
other shell's syntax asks about most lines, and does not count.
`beforeReadFile` takes only allow or deny, so an ask there is a deny.

A `failClosed` hook that prints nothing stops the command, so every other case
answers allow. Nothing in the app lists or puts back snapshots, nor shows the
judgment record, so neither is kept here (as for Copilot).
"""
from __future__ import annotations

import json
import os
import re
import sys

from boxdawn_guard import hook_time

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
    from boxdawn_guard.codex_hook import counted_asks
    from boxdawn_guard.command_guard import wider_last

    def judge(shell: str) -> tuple[str, dict, frozenset]:
        out = command_hook.decide({"tool_name": shell, "tool_input": {"command": command}, "cwd": project})
        return shell, (out or {}).get("hookSpecificOutput", {}), command_hook.last_rules()

    by_shell = wider_last(lambda: [judge(shell) for shell in _SHELLS])
    for _, said, _ in by_shell:
        if said.get("permissionDecision") == "deny":
            return _answer("deny", said.get("permissionDecisionReason"))
    asks = counted_asks(by_shell)
    if asks:
        return _answer("ask", asks[0][2].get("permissionDecisionReason"))
    return _answer("allow")


def _late(payload) -> dict:
    """Not done in time (`hook_time.Answer`): a read goes on, as when the guard fails; a command is asked about."""
    if isinstance(payload, dict) and payload.get("hook_event_name") == "beforeReadFile":
        return _answer("allow")
    if isinstance(payload, dict) and payload.get("hook_event_name") == "beforeShellExecution":
        return _answer("ask", "Boxdawn guard: this line takes too long to read")
    return _answer("deny", "Boxdawn guard: the check took too long; refusing")


def main() -> int:
    payload = None
    answer = hook_time.Answer(lambda: _late(payload))
    try:
        # Bytes: see `command_hook.main`. `-sig`: a PowerShell that pipes the input on may put a BOM first.
        stdin = sys.stdin
        raw = stdin.buffer.read().decode("utf-8-sig") if hasattr(stdin, "buffer") else stdin.read()
        payload = json.loads(raw or "{}")
        if isinstance(payload, dict) and payload.get("hook_event_name") == "beforeReadFile":
            answer.stop()  # as for Claude Code's file tools (`command_hook.main`): the host's own limit
        out = decide(payload)
    except Exception as exc:  # noqa: BLE001 - a broken guard must not wave a command through
        reading = isinstance(payload, dict) and payload.get("hook_event_name") == "beforeReadFile"
        # A read goes on, as with Claude Code's Read: a guard that cannot judge must not stop every file.
        out = _answer("allow") if reading else _answer("deny", f"Boxdawn guard: failed ({type(exc).__name__}); refusing")
    answer.say(out)
    return 0
