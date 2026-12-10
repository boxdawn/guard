"""Antigravity CLI (`agy`) `PreToolUse` hook around `command_hook.decide`.

Antigravity loads a plugin by its `.antigravity-plugin/plugin.json` before anything else, and
then its hooks only from `hooks.json` at the plugin root (agy 1.5.25, `agy plugin validate`).
So it runs the root `hooks.json`, which calls this, while Claude Code goes on with
`hooks/hooks.json`. Without that manifest, `agy plugin install` and `agy plugin import claude`
convert the Claude Code plugin, whose hooks name `${CLAUDE_PLUGIN_DATA}`: agy leaves it empty,
the guard is not found and agy runs the command (measured 12-07). So `hooks/hooks.json` also
calls this for `run_command`, `run_workflow` and `edit_file`, names Claude Code has no tool by;
not for `read_file` or `write_file`, which Grok Build's terminal has too.

As measured with agy 1.5.25 on Linux and Windows, against a stand-in model:
- The input names the tool in `toolCall.name` with its arguments in `toolCall.args`, and the
  agent's working folder in `cwd`. `run_command` gives the line in `CommandLine`; it runs in
  Windows PowerShell on Windows and in sh elsewhere. On Windows the line is judged under both
  sets of rules, as for Grok Build desktop (`cursor_hook`): one deny is a deny, and an ask
  counts as `codex_hook.counted_asks` says, or when PowerShell's reader did not read the line. `read_file`, `write_file` and `edit_file` name
  their file in `Path`. `run_workflow` runs Python (`Script`, or a file at `ScriptPath`; each one
  given is judged) in agy's own interpreter, which reaches files and programs without a shell:
  it is judged as the same Python given to `python3 -c` would be.
- The answer is `{"decision": ..., "reason": ...}` and nothing else: a key agy does not know
  makes the whole answer unreadable, and then agy runs the command (so no rewritten input, and
  a `grep` that reads secret files goes on as written, as in Grok Build desktop). No answer
  leaves it to agy's own permissions.
- `ask` gives way to an allow rule the person set, `force_ask` does not: an ask is `force_ask`.
  Both are passed over, and the command runs, when nothing asks: `--dangerously-skip-permissions`,
  or `toolPermission` `always-proceed` in the settings. There an ask is a deny, as in Claude Code
  with nobody to approve. Nothing in the input says which it is, so the command lines of the
  processes above this one and agy's settings file are read (`_nobody_asks`).
- A hook that fails, times out or prints what agy cannot read lets the command run, and no
  setting changes that (`failClosed` and the like were tried): the launchers in `scripts/`
  print a deny when this program does not answer.

Nothing in agy lists or puts back snapshots, nor shows the judgment record, so neither is kept
here (as for Copilot, Codex and Grok Build desktop).
"""
from __future__ import annotations

import json
import os
import shlex
import sys

from boxdawn_guard import ancestors, hook_time

_SHELLS = ("PowerShell", "Bash") if os.name == "nt" else ("Bash",)
_FILE_TOOLS = {"read_file": "Read", "write_file": "Write", "edit_file": "Edit"}
# The settings under which agy runs a command without asking. `proceed-in-sandbox` asks only
# for a command that leaves the sandbox: one inside it would pass the guard's ask over too.
_NO_ASKING = frozenset({"always-proceed", "proceed-in-sandbox"})
_SKIP_FLAG = "dangerously-skip-permissions"
_AGY = frozenset({"agy", "agy.exe"})
# Claude Code's mode in which nobody approves anything (`unattended_modes` of the rules).
_UNATTENDED = "bypassPermissions"
# PowerShell's rules ask with these when its reader did not read the line (it did not start, or
# the line is too deep). agy runs the line in PowerShell, so that ask stands even where
# `counted_asks` leaves it out for a line that may be another shell's.
_READER_FAILED = frozenset({"guard.crashed", "parse.too_deep"})


def _answer(decision: str, reason: str | None) -> dict:
    return {"decision": decision, "reason": reason or "Boxdawn guard"}


def _deny(reason: str | None) -> dict:
    return _answer("deny", reason)


def _said(out: dict | None) -> dict:
    return (out or {}).get("hookSpecificOutput", {})


# --- who is there to approve ------------------------------------------------------------------

def _flags(argv: list[str]) -> tuple[bool, list[str]]:
    """Whether a command line skips permissions, and the `--settings` values on it (Go flags:
    `-x` or `--x`, `--x=v` or `--x v`). The skip flag counts wherever it stands: which words
    agy takes as another flag's value is not followed here, and a word read wrongly then asks
    nobody, the safe side."""
    skip, settings = False, []
    for i, word in enumerate(argv[1:], 1):
        if not word.startswith("-"):
            continue
        name, eq, value = word.lstrip("-").partition("=")
        if name == _SKIP_FLAG and (not eq or value.lower() not in ("false", "0", "f")):
            skip = True
        elif name == "settings":
            if eq:
                settings.append(value)
            elif i + 1 < len(argv):
                settings.append(argv[i + 1])
    return skip, settings


def _tool_permission(text: str, cwd: str | None) -> str | None:
    """`toolPermission` from a `--settings` value: JSON as given, or the file it names."""
    text = text.strip()
    if not text.startswith("{"):
        path = os.path.join(cwd, text) if cwd and not os.path.isabs(text) else text
        with open(path, encoding="utf-8-sig") as f:
            text = f.read()
    value = json.loads(text).get("toolPermission")
    return value if isinstance(value, str) else None


def _settings_file() -> str:
    return os.path.join(os.path.expanduser("~"), ".gemini", "antigravity-cli", "settings.json")


def _agy_command_line() -> list[str] | None:
    """The command line of the nearest agy above this process (Claude Code takes flags of the same
    names, so only agy's own count)."""
    for argv in ancestors.command_lines():
        if argv and os.path.basename(argv[0].replace("\\", "/")).lower() in _AGY:
            return argv
    return None


def _nobody_asks(cwd: str | None) -> bool:
    """agy runs this tool call without asking anyone: started with `--dangerously-skip-permissions`,
    or with a `toolPermission` that asks nothing, given on its command line or kept in its settings.
    When agy is not found among the processes above this one, which is then unknown: True."""
    try:
        with open(_settings_file(), encoding="utf-8-sig") as f:
            if json.load(f).get("toolPermission") in _NO_ASKING:
                return True
    except FileNotFoundError:
        pass
    except Exception:  # noqa: BLE001 - a settings file agy may read differently: the safe side
        return True
    argv = _agy_command_line()
    if argv is None:
        return True
    skip, settings = _flags(argv)
    if skip:
        return True
    for text in settings:
        try:
            if _tool_permission(text, cwd) in _NO_ASKING:
                return True
        except Exception:  # noqa: BLE001 - settings this cannot read may ask nothing
            return True
    return False


# --- the decision -----------------------------------------------------------------------------

def _asked(said: dict, judge_unattended, cwd: str) -> dict:
    """An ask: put to the person, or with nobody there a deny. That one is judged again in
    Claude Code's mode for nobody being there, so the reason says so in the person's language."""
    if not _nobody_asks(cwd):
        return _answer("force_ask", said.get("permissionDecisionReason"))
    again = judge_unattended() if judge_unattended else {}
    if again.get("permissionDecision") == "deny":
        return _deny(again.get("permissionDecisionReason"))
    return _deny((said.get("permissionDecisionReason") or "Boxdawn guard") + "; nobody is present to approve it")


def _workflow_scripts(args: dict, where: str) -> list[str] | None:
    """The Python a `run_workflow` call may run: its `Script` and the file at its `ScriptPath`,
    each one given (agy takes one; which, when both are, was not measured). A relative path is
    taken from the workflow's folder. None when a file named cannot be read."""
    scripts = []
    if isinstance(args.get("Script"), str) and args["Script"].strip():
        scripts.append(args["Script"])
    path = args.get("ScriptPath")
    if isinstance(path, str) and path.strip():
        try:
            with open(os.path.join(where, os.path.expanduser(path)), encoding="utf-8-sig") as f:
                scripts.append(f.read())
        except (OSError, UnicodeDecodeError):
            return None
    return scripts


def decide(payload: dict) -> dict | None:
    if payload.get("hookEventName") != "PreToolUse":
        return None
    call = payload.get("toolCall")
    if not isinstance(call, dict) or not isinstance(call.get("name"), str):
        return _deny("Boxdawn guard: Antigravity sent no tool call to judge; refusing")
    name, args = call["name"], call.get("args")
    if name not in ("run_command", "run_workflow") and name not in _FILE_TOOLS:
        return None
    if not isinstance(args, dict):
        return _deny("Boxdawn guard: Antigravity sent no arguments to judge; refusing")
    roots = payload.get("workspacePaths") or [None]
    cwd = payload.get("cwd") or roots[0]
    if not isinstance(cwd, str) or not cwd.strip():
        return _deny("Boxdawn guard: Antigravity did not say which folder this runs in; refusing")
    os.environ["CLAUDE_PLUGIN_OPTION_UNDO"] = "false"
    os.environ["CLAUDE_PLUGIN_OPTION_JUDGMENT_LOG"] = "false"
    # Here, not at the top: `main` has to answer for a failure to load the rules code.
    from boxdawn_guard import command_hook

    def judge(tool: str, tool_input: dict, mode: str = "default") -> dict:
        return _said(command_hook.decide({"tool_name": tool, "tool_input": tool_input, "cwd": cwd,
                                          "permission_mode": mode}))

    if name in _FILE_TOOLS:
        path = args.get("Path")
        if not isinstance(path, str) or not path.strip():
            return None  # agy refuses a call without one itself
        tool, tool_input = _FILE_TOOLS[name], {"file_path": path}
        said = judge(tool, tool_input)
        if said.get("permissionDecision") == "deny":
            return _deny(said.get("permissionDecisionReason"))
        if said.get("permissionDecision") == "ask":
            return _asked(said, lambda: judge(tool, tool_input, _UNATTENDED), cwd)
        return None
    if name == "run_workflow":
        # Python, run by agy's own interpreter: judged as `python3 -c` with that script would be.
        where = args.get("Cwd") if isinstance(args.get("Cwd"), str) and args["Cwd"].strip() else cwd
        scripts = _workflow_scripts(args, where)
        if scripts is None:
            return _asked({"permissionDecisionReason": "Boxdawn guard: the workflow script "
                           f"`{args.get('ScriptPath')}` cannot be read"}, None, cwd)
        if not scripts:
            return _asked({"permissionDecisionReason": "Boxdawn guard: Antigravity sent no workflow "
                           "script to judge"}, None, cwd)

        def judge_script(script: str, mode: str = "default") -> dict:
            return _said(command_hook.decide({"tool_name": "Bash", "tool_input": {
                "command": "python3 -c " + shlex.quote(script)}, "cwd": where, "permission_mode": mode}))

        said_all = [(script, judge_script(script)) for script in scripts]
        for _, said in said_all:
            if said.get("permissionDecision") == "deny":
                return _deny(said.get("permissionDecisionReason"))
        for script, said in said_all:
            if said.get("permissionDecision") == "ask":
                return _asked(said, lambda: judge_script(script, _UNATTENDED), cwd)
        return None
    command = args.get("CommandLine")
    if not isinstance(command, str):
        return _deny("Boxdawn guard: Antigravity sent no command to judge; refusing")
    from boxdawn_guard.codex_hook import counted_asks
    by_shell = []
    for shell in _SHELLS:
        said = judge(shell, {"command": command})
        if said.get("permissionDecision") == "deny":
            return _deny(said.get("permissionDecisionReason"))
        by_shell.append((shell, said, command_hook.last_rules()))
    asks = counted_asks(by_shell) or [(command, shell, said, rules) for shell, said, rules in by_shell
                                      if shell == "PowerShell" and said.get("permissionDecision") == "ask"
                                      and rules & _READER_FAILED]
    if asks:
        _, shell, said, _ = asks[0]
        return _asked(said, lambda: judge(shell, {"command": command}, _UNATTENDED), cwd)
    return None


def main() -> int:
    # Not done in time (`hook_time.Answer`): a deny, as for a guard that fails. Who is there to
    # approve an ask is found among the processes above this one (`_nobody_asks`): too slow to wait on.
    answer = hook_time.Answer(lambda: _deny("Boxdawn guard: the check took too long; refusing"))
    try:
        # Bytes: see `command_hook.main`. `-sig`: a shell that pipes the input on may put a BOM first.
        stdin = sys.stdin
        raw = stdin.buffer.read().decode("utf-8-sig") if hasattr(stdin, "buffer") else stdin.read()
        payload = json.loads(raw or "{}")
        out = decide(payload) if isinstance(payload, dict) else _deny(
            "Boxdawn guard: Antigravity sent an input the guard cannot read; refusing")
    except Exception as exc:  # noqa: BLE001 - a broken guard must not wave a command through
        out = _deny(f"Boxdawn guard: failed ({type(exc).__name__}); refusing")
    answer.say(out or None)
    return 0
