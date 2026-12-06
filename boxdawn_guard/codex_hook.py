"""OpenAI Codex CLI `PreToolUse` hook around `command_hook.decide`.

Codex reads a plugin's `.codex-plugin/plugin.json` before its `.claude-plugin/plugin.json`
(Codex 0.174.0, `core-plugins/src/manifest.rs`), so it runs `hooks/codex-hooks.json`, which
calls this, while Claude Code goes on with `hooks/hooks.json`.

As read in Codex 0.174.0 and measured with it on Windows: its shell tool arrives as `Bash`
with the command as the model wrote it in `tool_input.command`, also on Windows, where it runs
in PowerShell. So on Windows the command is judged under both sets of rules: one deny is a
deny, an ask needs both (one set alone asks about most commands written for the other).

Codex does not take an ask: it marks the hook as failed and runs the command, or, with the
hook's `onFailure: "block"`, refuses it without the guard's reason. So no ask is printed.
With nobody there to approve (`permission_mode` `bypassPermissions`, Codex's approval policy
`never`) the ask is a deny, as in Claude Code. With someone there it is no decision, and
Codex's own sandbox and approvals apply, but for a secret file read or sent: that is a deny,
as in Grok Build desktop, where a file read cannot ask either. What a command shows the model
cannot be taken back.

Codex runs the hook itself in the session's shell (PowerShell on Windows), hence the `&` in
`commandWindows`.

Only the shell tool is judged. Nothing in Codex lists or puts back snapshots, nor shows the
judgment record, so neither is kept here (as for Copilot and Grok Build desktop).
"""
from __future__ import annotations

import json
import os
import sys

_SHELLS = ("PowerShell", "Bash") if os.name == "nt" else ("Bash",)
# Asks that are a deny here even with someone there: a secret file's contents read or sent.
_SECRET_RULES = frozenset({"secret.read", "secret.send"})


def _deny(reason: str) -> dict:
    return {"hookSpecificOutput": {"hookEventName": "PreToolUse", "permissionDecision": "deny",
                                   "permissionDecisionReason": reason}}


def _verdict(out: dict | None) -> tuple[str | None, str | None]:
    said = (out or {}).get("hookSpecificOutput", {})
    return said.get("permissionDecision"), said.get("permissionDecisionReason")


def decide(payload: dict) -> dict | None:
    event = payload.get("hook_event_name")
    if event is None:
        # Only `PreToolUse` calls this, and Codex always names the event: this input was not read whole.
        return _deny("Boxdawn guard: Codex sent an input the guard cannot read; refusing")
    if event != "PreToolUse" or payload.get("tool_name") != "Bash":
        return None
    tool_input = payload.get("tool_input")
    command = tool_input.get("command") if isinstance(tool_input, dict) else None
    if not isinstance(command, str):
        return _deny("Boxdawn guard: Codex sent no command to judge; refusing")
    cwd = payload.get("cwd")
    if not isinstance(cwd, str) or not cwd.strip():
        return _deny("Boxdawn guard: Codex did not say which folder the command runs in; refusing")
    os.environ["CLAUDE_PLUGIN_OPTION_UNDO"] = "false"
    os.environ["CLAUDE_PLUGIN_OPTION_JUDGMENT_LOG"] = "false"
    # Here, not at the top: `main` has to answer for a failure to load the rules code.
    from boxdawn_guard import command_hook

    def judge(shell: str, mode) -> tuple[str | None, str | None]:
        return _verdict(command_hook.decide(
            {"tool_name": shell, "tool_input": {"command": command}, "cwd": cwd, "permission_mode": mode}))

    verdicts = []
    for shell in _SHELLS:
        decision, reason = judge(shell, "default")
        verdicts.append((decision, reason, command_hook.last_rules()))
    for decision, reason, _ in verdicts:
        if decision == "deny":
            return _deny(reason)
    if not all(decision == "ask" for decision, _, _ in verdicts):
        return None
    for _, reason, rules in verdicts:
        if rules & _SECRET_RULES:
            return _deny(reason)
    # The rules ask. Judged again in the session's own mode, an ask with nobody to approve is a deny.
    decision, reason = judge(_SHELLS[0], payload.get("permission_mode"))
    return _deny(reason) if decision == "deny" else None


def main() -> int:
    try:
        # Bytes: see `command_hook.main`. `-sig`: a shell that pipes the input on may put a BOM first.
        stdin = sys.stdin
        raw = stdin.buffer.read().decode("utf-8-sig") if hasattr(stdin, "buffer") else stdin.read()
        payload = json.loads(raw or "{}")
        out = decide(payload) if isinstance(payload, dict) else _deny(
            "Boxdawn guard: Codex sent an input the guard cannot read; refusing")
    except Exception as exc:  # noqa: BLE001 - a broken guard must not wave a command through
        out = _deny(f"Boxdawn guard: failed ({type(exc).__name__}); refusing")
    if out:
        sys.stdout.write(json.dumps(out))
        sys.stdout.flush()
    return 0
