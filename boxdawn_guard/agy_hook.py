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
  print a deny when this program does not answer. So does an answer of `{}`: no decision is
  nothing printed (measured with 1.6.0, 12-18: after `{}` the command did not run).

Undo (as for Codex): on unless the data folder holds `copilot_hook.UNDO_OFF`. agy keeps a folder
for each plugin, `~/.gemini/antigravity-cli/plugin_data/<plugin>`, through an update and an
uninstall, but hands it only to the plugin's MCP servers, not to its hooks (1.6.0): this names it
(`data_dir`). After the decision, a snapshot before a shell command not refused, in the time left
(`copilot_hook.snapshot_in_time`). `start_main` is the `SessionStart` hook (the first snapshot and
the clean-up, in the background). `prompt_main` is the `PreInvocation` hook: when the person's
prompt is `/boxdawn-guard:undo` (with `off` or `on`), before the turn's first model call, it shows
the list and the restore line to the person and ends the turn, so the model is not called at all
(an `errorMessage` step: on the screen with a warning sign, on stderr with exit code 3 in `-p`).
agy hands that hook the person's text as typed, with or without a skill of that name, and a
subagent's empty (1.6.0, 12-18). The restore line, a line that runs the prompt hook, and a line
with the undo command's words and `off` (a session the agent starts would take them as the
person's), as usually written, in a shell line or a `run_workflow` script, are refused in every
mode (`_persons_own`). The person types the restore line after `!` in agy's screen, which runs it
with no hook, in cmd on Windows (`_restore_lines`; 12-18), or in a terminal (`undo._cli` finds the
data folder). A change to the data folder by a shell line or a file tool that names the path, or a
file or folder made there, is refused in every mode (`_HELD_RULES`); reading it is left alone. Not
refused here: a write by a script's own code (Python's `open`, node's `fs`), which the rules count
as a write nowhere, and a path the guard cannot read. Nothing in agy shows the judgment record, so
none is kept.
"""
from __future__ import annotations

import json
import os
import re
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
# An ask about this guard's data folder (`settings_paths.changes_guard_data`) is a deny in every mode: with
# someone there agy would run it at a yes, and the snapshots go off.
_HELD_RULES = frozenset({"agy.settings"})
# The undo command as the person types it: the plugin's name and the skill's (agy calls a plugin's skill
# `/<plugin>:<skill>`), with the person's words.
_UNDO = "/boxdawn-guard:undo"
_UNDO_PROMPT = re.compile(r"/boxdawn-guard:undo(?:\s+(.*))?", re.S | re.I)
_RESTORE_BY_HAND = "only the person does that: type the line yourself after `!` in Antigravity CLI, or in a terminal"
_SWITCH_WORDS = (f"{_UNDO} off", f"{_UNDO} on")
# The line after the restore line in the note the person sees.
_HOW = ("To put one back, type the restore line with its number yourself: after `!` in Antigravity CLI's screen, "
        "or in a terminal (`agy -p` has no `!`). The agent is refused it.")
_HOW_NT = ("To put one back, type the restore line with its number yourself: after `!` in Antigravity CLI's screen, "
           "which runs it in cmd, or in a cmd window (`agy -p` has no `!`). The agent is refused it.")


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


def data_dir() -> str:
    """The folder agy keeps for this plugin (see the top); `undo._cli` finds it here too."""
    return os.path.join(os.path.expanduser("~"), ".gemini", "antigravity-cli", "plugin_data", "boxdawn-guard")


def _as_guard() -> str:
    """The guard's settings for agy, which has no plugin settings: undo as the data folder says, no
    snapshot in place of an ask (agy asks itself), no judgment record (nothing shows it)."""
    from boxdawn_guard.copilot_hook import undo_on
    data = data_dir()
    os.environ["CLAUDE_PLUGIN_DATA"] = data
    os.environ["BDX_GUARD_HOST"] = "agy"  # its data folder is held (`settings_paths.data_host`)
    os.environ["CLAUDE_PLUGIN_OPTION_UNDO"] = "true" if undo_on(data) else "false"
    os.environ["CLAUDE_PLUGIN_OPTION_UNDO_INSTEAD_OF_GIT_ASKS"] = "false"
    os.environ["CLAUDE_PLUGIN_OPTION_JUDGMENT_LOG"] = "false"
    return data


def _program() -> str:
    """This program, which the restore line runs: the plugin's `dist/<build>/bdxguard` (from source,
    Python). agy replaces the plugin's folder on an update: the note is made anew each time."""
    return os.path.abspath(sys.executable)


def _restore_lines(project: str, windows: bool = os.name == "nt") -> list[str]:
    """The restore line in the note, and how to type it. On Windows agy's `!` runs the line in cmd, where the
    PowerShell line fails ("& was unexpected at this time"), and cmd's `/c` drops the first and last quote of a
    line that starts with one: so `call` first, which ran after `!` and at a cmd prompt (1.6.0, 12-18). Then
    the line for PowerShell."""
    from boxdawn_guard.copilot_hook import _quoted, _restore_head
    program = _program()
    shells = f"{_restore_head('', program)}<n> {_quoted(project)}"  # PowerShell's on Windows, else sh's
    if not windows:
        return [f"Restore line: {shells}", _HOW]
    return [f'Restore line: call "{program}" undo restore <n> "{project}"', _HOW_NT, f"In PowerShell: {shells}"]


def _persons_own(text: str) -> dict | None:
    """The restore line, and a line that turns snapshots off or runs the prompt hook: the person's alone,
    refused in every mode (with someone there agy runs what the guard asks about at a yes)."""
    from boxdawn_guard import command_hook, copilot_hook
    from boxdawn_guard.codex_hook import _RESTORE
    if command_hook._UNDO_RESTORE.search(text):
        return _deny("Boxdawn guard: " + command_hook._said([_RESTORE, _RESTORE_BY_HAND], ()))
    if copilot_hook.OWN_SWITCH.search(text):
        return _deny("Boxdawn guard: " + command_hook._said(
            [copilot_hook.SWITCH.format(*_SWITCH_WORDS), copilot_hook.SWITCH_BY_HAND.format(*_SWITCH_WORDS)], ()))
    return None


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


_MCP_CALL = "call_mcp_tool"
_MCP_RESOURCES = ("list_resources", "read_resource")   # of the server named in `ServerName` (agy 1.6.0)


def _rules_for_server_tool(name: str, args, payload: dict) -> dict | None:
    """The person's and the org's rule files (`tool_policy`) for a call to a connected server's tool, when
    agy sends one here: this plugin's own hook line names no such tool, so only a line the person or the
    org added does. `call_mcp_tool` names the server and the tool in its arguments, which the model
    writes: names that are not there meet the strongest thing a file says, and a rule is met whatever
    their case (agy passes the tool's name on to the server as it is written). Reading or listing a
    server's resources names the server the same way and meets the rules for the server as a whole. A
    tool agy names `mcp_<server>_<tool>` (a server loaded at once; not seen in 1.6.0) is every server and
    tool the name may be cut into. No rule file: nothing, and no judging code is loaded. What the writer
    of a rule put in its note is not passed on: agy has one text, and the model reads it."""
    from boxdawn_guard import policy_hook
    from boxdawn_guard.tool_policy import mcp_cuts
    written = name == _MCP_CALL or name in _MCP_RESOURCES   # the names are arguments, which the model writes
    if written:
        server = args.get("ServerName") if isinstance(args, dict) else None
        # a server's resources: the rules for the server as a whole and the known servers, no tool's rule
        tool = args.get("ToolName") if name == _MCP_CALL and isinstance(args, dict) else None
        named = isinstance(server, str) and server.strip() and (
            name in _MCP_RESOURCES or isinstance(tool, str) and tool.strip())
        names = [(server, tool)] if named else None
    else:
        names = mcp_cuts(name)

    def judged(unattended: bool):
        return policy_hook.answer_mcp(names, unattended=unattended, fold=written, given=written)

    # `force_ask` is put to the person for these calls as for a command (agy 1.6.0), and is run unasked
    # only where `_nobody_asks` says so: there the rule that asks refuses.
    said = judged(False)
    if said is not None and said[0] == "ask":
        roots = payload.get("workspacePaths") or [None]
        cwd = payload.get("cwd") or roots[0]
        if not _nobody_asks(cwd if isinstance(cwd, str) else None):
            return _answer("force_ask", said[1])
        said = judged(True)
    return None if said is None else _deny(said[1])


def decide(payload: dict) -> dict | None:
    if payload.get("hookEventName") != "PreToolUse":
        return None
    call = payload.get("toolCall")
    if not isinstance(call, dict) or not isinstance(call.get("name"), str):
        return _deny("Boxdawn guard: Antigravity sent no tool call to judge; refusing")
    name, args = call["name"], call.get("args")
    if name == _MCP_CALL or name in _MCP_RESOURCES or name.startswith("mcp_"):
        return _rules_for_server_tool(name, args, payload)
    if name not in ("run_command", "run_workflow") and name not in _FILE_TOOLS:
        return None
    if not isinstance(args, dict):
        return _deny("Boxdawn guard: Antigravity sent no arguments to judge; refusing")
    roots = payload.get("workspacePaths") or [None]
    cwd = payload.get("cwd") or roots[0]
    if not isinstance(cwd, str) or not cwd.strip():
        return _deny("Boxdawn guard: Antigravity did not say which folder this runs in; refusing")
    _as_guard()
    # Here, not at the top: `main` has to answer for a failure to load the rules code.
    from boxdawn_guard import command_hook
    from boxdawn_guard.command_guard import wider_last

    def judge(tool: str, tool_input: dict, mode: str = "default") -> dict:
        return _said(command_hook.decide({"tool_name": tool, "tool_input": tool_input, "cwd": cwd,
                                          "permission_mode": mode}))

    if name in _FILE_TOOLS:
        path = args.get("Path")
        if not isinstance(path, str) or not path.strip():
            return None  # agy refuses a call without one itself
        tool, tool_input = _FILE_TOOLS[name], {"file_path": path}
        said = judge(tool, tool_input)
        if said.get("permissionDecision") == "deny" or \
                said.get("permissionDecision") == "ask" and command_hook.last_rules() & _HELD_RULES:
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

        said_all = wider_last(lambda: [(script, judge_script(script), command_hook.last_rules())
                                       for script in scripts])
        for _, said, rules in said_all:
            if said.get("permissionDecision") == "deny" or \
                    said.get("permissionDecision") == "ask" and rules & _HELD_RULES:
                return _deny(said.get("permissionDecisionReason"))
        for script in scripts:  # a script that starts the restore line or `agy -p` with the switch words
            held = _persons_own(script)
            if held:
                return held
        for script, said, _ in said_all:
            if said.get("permissionDecision") == "ask":
                return _asked(said, lambda: judge_script(script, _UNATTENDED), cwd)
        return None
    command = args.get("CommandLine")
    if not isinstance(command, str):
        return _deny("Boxdawn guard: Antigravity sent no command to judge; refusing")
    from boxdawn_guard.codex_hook import counted_asks

    def read() -> list:
        by_shell = []
        for shell in _SHELLS:
            by_shell.append((shell, judge(shell, {"command": command}), command_hook.last_rules()))
            if by_shell[-1][1].get("permissionDecision") == "deny":
                break
        return by_shell

    by_shell = wider_last(read)
    if by_shell[-1][1].get("permissionDecision") == "deny":
        return _deny(by_shell[-1][1].get("permissionDecisionReason"))
    held = _persons_own(command)
    if held:
        return held
    asks = counted_asks(by_shell) or [(command, shell, said, rules) for shell, said, rules in by_shell
                                      if shell == "PowerShell" and said.get("permissionDecision") == "ask"
                                      and rules & _READER_FAILED]
    for _, _, said, rules in asks:
        if rules & _HELD_RULES:
            return _deny(said.get("permissionDecisionReason"))
    if asks:
        _, shell, said, _ = asks[0]
        return _asked(said, lambda: judge(shell, {"command": command}, _UNATTENDED), cwd)
    return None


# --- undo -------------------------------------------------------------------------------------

def _snapshot(payload: dict, out: dict | None, room: float) -> None:
    """Undo on: a snapshot before a shell command not refused, in the `room` seconds left
    (`copilot_hook.snapshot_in_time`), as for a PowerShell call on Windows, where agy runs it there."""
    if (out or {}).get("decision") == "deny" or payload.get("hookEventName") != "PreToolUse":
        return
    call = payload.get("toolCall")
    args = call.get("args") if isinstance(call, dict) and call.get("name") == "run_command" else None
    command = args.get("CommandLine") if isinstance(args, dict) else None
    if not isinstance(command, str):
        return
    roots = payload.get("workspacePaths") or [None]
    from boxdawn_guard.copilot_hook import snapshot_in_time
    snapshot_in_time({"tool_name": "PowerShell" if os.name == "nt" else "Bash", "tool_input": {"command": command},
                      "cwd": payload.get("cwd") or roots[0], "session_id": payload.get("conversationId")},
                     None, room)


def _read() -> object:
    # Bytes: see `command_hook.main`. `-sig`: a shell that pipes the input on may put a BOM first.
    stdin = sys.stdin
    raw = stdin.buffer.read().decode("utf-8-sig") if hasattr(stdin, "buffer") else stdin.read()
    return json.loads(raw or "{}")


def start_main() -> int:
    """The `SessionStart` hook: with undo on, the project's first snapshot; with snapshots kept, the
    clean-up of projects not used for a while. Both in the background (`gemini_hook.start_main`): agy
    waits for this process, not for them. A subagent's session (its conversation not the root one) adds
    nothing. Prints nothing."""
    try:
        payload = _read()
        if not isinstance(payload, dict):
            return 0
        root = payload.get("rootConversationId")
        if root is not None and root != payload.get("conversationId"):
            return 0
        roots = payload.get("workspacePaths") or [None]
        cwd = payload.get("cwd") or roots[0]
        data = _as_guard()
        from boxdawn_guard import undo
        from boxdawn_guard.copilot_hook import undo_on
        if isinstance(cwd, str) and cwd.strip() and undo_on(data):
            undo.in_background("undo-start", undo.project_of({"cwd": cwd}))
        if os.path.isdir(os.path.join(data, "undo")):
            undo.in_background("undo-clean")
    except Exception:  # noqa: BLE001 - a session must open whatever happens here
        pass
    return 0


def prompt_answer(payload: dict) -> dict | None:
    """The `PreInvocation` answer for the person's `/boxdawn-guard:undo`: the note, shown to the person, and
    the turn ended before the model is called. None for anything else: another prompt, a later model call
    of the turn (agy hands every one the same prompt), or a subagent's (the model's words). Every model
    call comes here: any other ends at the first look, with no file read."""
    if payload.get("hookEventName") != "PreInvocation":
        return None
    number = payload.get("invocationNum")
    if type(number) is not int or number != 0:
        return None
    root = payload.get("rootConversationId")
    if root is not None and root != payload.get("conversationId"):
        return None
    text = payload.get("lastUserInput")
    if not isinstance(text, str) or text.lstrip()[:len(_UNDO)].lower() != _UNDO:
        return None
    asked = _UNDO_PROMPT.fullmatch(text.strip())
    if asked is None:
        return None  # `/boxdawn-guard:undone`
    roots = payload.get("workspacePaths") or [None]
    _as_guard()
    from boxdawn_guard.copilot_hook import _undo_note
    note = _undo_note({"cwd": payload.get("cwd") or roots[0]}, (asked.group(1) or "").strip().lower(),
                      "Antigravity CLI", _UNDO, head="Boxdawn guard undo:", restore=_restore_lines)
    return {"injectSteps": [{"errorMessage": {"userMessage": note}}], "terminationBehavior": "terminate"}


def prompt_main() -> int:
    """The `PreInvocation` hook: prints nothing for any model call but the one `prompt_answer` answers."""
    try:
        payload = _read()
        out = prompt_answer(payload) if isinstance(payload, dict) else None
    except Exception:  # noqa: BLE001 - a call that cannot be read is not the person's undo
        out = None
    if out:
        sys.stdout.write(json.dumps(out))
    return 0


def main(deadline: float | None = None) -> int:
    """`deadline`: seconds from the hook's start (`hook_time.Answer`; its own by default). The decision
    once made: past the deadline, during the snapshot, that one is given, not a deny."""
    # Not done in time (`hook_time.Answer`): a deny, as for a guard that fails. Who is there to
    # approve an ask is found among the processes above this one (`_nobody_asks`): too slow to wait on.
    answer = hook_time.Answer(lambda: _deny("Boxdawn guard: the check took too long; refusing"), deadline)
    payload = None
    try:
        payload = _read()
        out = decide(payload) if isinstance(payload, dict) else _deny(
            "Boxdawn guard: Antigravity sent an input the guard cannot read; refusing")
    except Exception as exc:  # noqa: BLE001 - a broken guard must not wave a command through
        out = _deny(f"Boxdawn guard: failed ({type(exc).__name__}); refusing")
        payload = None
    answer.decided(out or None)
    if isinstance(payload, dict):
        try:
            _snapshot(payload, out, answer.left())
        except Exception:  # noqa: BLE001 - a snapshot that fails must not stop or change a command
            pass
    answer.say(out or None)
    return 0
