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
answers allow. Nothing in the app shows the judgment record, so none is kept here.

Undo (as for Gemini CLI): on unless the data folder (`data_dir`) holds `copilot_hook.UNDO_OFF`.
The app gives a plugin's hook no data folder, so the snapshots are in `.cursor/boxdawn-guard`
in the home folder. A snapshot is taken after the decision, before a shell command not denied,
in the time left (`copilot_hook.snapshot_in_time`), and only of the folder the app names the
same way everywhere it names one (`_named_project`): `CLAUDE_PROJECT_DIR` and
`CURSOR_PROJECT_DIR`, which the app sets for a hook, and the first of `workspace_roots`
(measured the same on Cursor 3.28.7; a value handed down from whatever started the app would
differ, and then no snapshot is taken). `sessionStart` (a new conversation) takes the first
snapshot in the background and tells the agent the line that prints the list (`undo_main`,
`cursor-undo`): a skill's text cannot name the plugin's folder. The restore line the agent
sends is asked about (`command_hook`).
"""
from __future__ import annotations

import json
import os
import re
import sys
import time
import urllib.parse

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


# In the app's `.cursor` folder: the guard's snapshots and the file that turns them off.
_DATA = "boxdawn-guard"
_MANY_NAMES = "Grok Build named more than one project folder"


def data_dir() -> str:
    """The guard's folder for Grok Build desktop: not the plugin's, which an update replaces whole."""
    return os.path.join(os.path.expanduser("~"), ".cursor", _DATA)


def _as_guard() -> str:
    """The guard's settings for Grok Build desktop, as Claude Code hands its plugin's: the data folder, returned.
    Each is set every time, over whatever the app was started with (a Claude Code session's, say). Before the
    judging, as for Gemini CLI: the folder is held by what the judging reads here (`settings_paths.data_host`)."""
    from boxdawn_guard.copilot_hook import undo_on
    data = data_dir()
    os.environ["CLAUDE_PLUGIN_DATA"] = data
    os.environ["CLAUDE_PLUGIN_OPTION_UNDO"] = "true" if undo_on(data) else "false"
    os.environ["CLAUDE_PLUGIN_OPTION_UNDO_INSTEAD_OF_GIT_ASKS"] = "false"  # no snapshot stands in for an ask here
    os.environ["CLAUDE_PLUGIN_OPTION_JUDGMENT_LOG"] = "false"
    os.environ["BDX_GUARD_HOST"] = "cursor"  # its data folder is held (`settings_paths.data_host`)
    return data


# An ask about this guard's data folder is a deny: the app's card does not show why (measured 12-25), and at
# a yes the snapshots go off.
_HELD_RULES = frozenset({"cursor.settings"})
# `cursor-undo off` and `on`, as usually written (not a wall): the person's alone, as in every other host.
_SWITCH = re.compile(r"(?i)cursor-undo[\"']?[\s,]+[\"']?(?:off|on)(?![\w.\\/-])")  # not a folder named `on-site`
_SWITCH_WORDS = ("cursor-undo off", "cursor-undo on")
# `cursor-undo restore <n>`, the line the note gives: asked about, as `undo restore` is in every other host.
_RESTORE = re.compile(r"(?i)cursor-undo[\"']?[\s,]+[\"']?restore\b")  # `,`: a list of words handed to a starter


def _same(path: str) -> str:
    return os.path.normcase(os.path.realpath(path))


def _named_project(payload: dict) -> str | None:
    """The folder snapshots are taken of: the one the app names, when every name it gives is the same folder
    (links followed, as `undo.Store` reads a project). The app's own names are `CURSOR_PROJECT_DIR` and the
    first of `workspace_roots`; `CLAUDE_PROJECT_DIR`, which a Claude Code session above the app sets too, counts
    only next to one of them. A root may come as a path or with a path's characters written `%20` (not
    measured for a folder with a space in its name): either reading may be the one that agrees."""
    roots = payload.get("workspace_roots") or []
    root = roots[0] if roots and isinstance(roots[0], str) and roots[0].strip() else None
    cursor = os.environ.get("CURSOR_PROJECT_DIR", "").strip() or None
    claude = os.environ.get("CLAUDE_PROJECT_DIR", "").strip() or None
    if root is None and cursor is None:
        return None
    env = [n for n in (cursor, claude) if n]
    if len({_same(n) for n in env}) > 1:
        return None
    if root is None:
        return cursor
    readings = [re.sub(r"^/(?=[a-zA-Z]:)", "", r) for r in dict.fromkeys((root, urllib.parse.unquote(root)))]
    if env:
        return env[0] if any(_same(r) == _same(env[0]) for r in readings) else None
    return next((r for r in readings if os.path.isdir(r)), None)


def _program() -> str:
    """This program, which the list and restore lines run: the plugin's `dist/<build>/bdxguard` (from source, Python)."""
    return os.path.abspath(sys.executable)


def _list_line(project: str | None = None) -> str:
    """The line that prints the note (`undo_main`), with the project when it is known: the agent's shell may
    be in a folder of it, which is another project to `undo.Store`."""
    from boxdawn_guard.copilot_hook import _quoted
    return f"{'& ' if os.name == 'nt' else ''}{_quoted(_program())} cursor-undo" + (
        f" {_quoted(project)}" if project else "")


# The app does not hand the agent what `sessionStart` answers (measured on Cursor 3.28.7, 12-25, next to another
# plugin's hooks there), so the skill's text gives a line of its own: it runs the program named in a file in
# the data folder (`data_dir`). A skill's text cannot name the plugin's folder, and a script there would not run
# under PowerShell's default policy. Letter for letter only; anything more is judged as any other line.
PROGRAM_FILE = "program.txt"
FIXED_LINES = (f'& (Get-Content -Encoding UTF8 "$HOME\\.cursor\\{_DATA}\\{PROGRAM_FILE}") cursor-undo',
               f'"$(cat "$HOME/.cursor/{_DATA}/{PROGRAM_FILE}")" cursor-undo')


_went_on = False  # this call's line was the fixed one and was let on (`decide`): no snapshot for it


def _is_fixed(command: str) -> bool:
    """Spaces, tabs and line ends around it only: `str.strip` alone takes characters a shell does not."""
    return command.strip(" \t\r\n") in FIXED_LINES


def _write_program() -> bool:
    """This program's path into `PROGRAM_FILE`. Written at `sessionStart` and again each time the fixed line
    comes, just before it runs: the app's own file tools pass no hook, so the agent may have changed it.
    Put in place whole (`os.replace`): never through a link to another file, never half written."""
    path = os.path.join(data_dir(), PROGRAM_FILE)
    new = f"{path}.{os.getpid()}.new"
    try:
        os.makedirs(data_dir(), exist_ok=True)
        with open(new, "x", encoding="utf-8", newline="\n") as f:
            f.write(_program() + "\n")
        os.replace(new, path)
    except OSError:
        try:
            os.unlink(new)
        except OSError:
            pass
        return False
    return True


def _snapshot(payload: dict, out: dict, room: float) -> None:
    """Undo on: a snapshot before a shell command not denied, in the `room` seconds left."""
    command = payload.get("command")
    if payload.get("hook_event_name") != "beforeShellExecution" or not isinstance(command, str) \
            or out.get("permission") == "deny":
        return
    data = _as_guard()
    from boxdawn_guard import undo
    from boxdawn_guard.copilot_hook import snapshot_in_time
    if not undo.enabled():
        return
    project = _named_project(payload)
    if project is None:
        if _project(payload):
            store = undo.Store(os.path.realpath(_project(payload)), data)  # the key the list reads
            store.record_by = time.monotonic() + max(0.0, room - 1)
            store.note_once(f"no snapshots: {_MANY_NAMES}",
                            {"before": command[:200], "session": payload.get("conversation_id")})
        return
    from boxdawn_guard.copilot_hook import RESTORE_END, _quoted
    if _went_on or command.strip() == _list_line(project) or re.fullmatch(
            re.escape(_list_line()) + r" restore p?[0-9]+ " + re.escape(_quoted(project)) + RESTORE_END, command.strip()):
        return  # this hook's own lines, letter for letter but for the names after `--`: the list changes nothing, going back takes its own
    os.environ["CLAUDE_PROJECT_DIR"] = project  # `undo.project_of` reads it first
    said ={"permissionDecision": "ask"} if out.get("permission") == "ask" else None
    snapshot_in_time({"tool_name": "PowerShell" if os.name == "nt" else "Bash", "tool_input": {"command": command},
                      "cwd": project, "session_id": payload.get("conversation_id")}, said, room)


def _start(payload: dict) -> dict:
    """`sessionStart`: with undo on, the project's first snapshot, and the clean-up, both in the background
    (as Claude Code's session start); the agent is told where the list is."""
    data = _as_guard()
    from boxdawn_guard import undo
    from boxdawn_guard.copilot_hook import undo_on
    project = _named_project(payload)
    _write_program()
    if os.path.isdir(os.path.join(data, "undo")):
        undo.in_background("undo-clean")
    if not undo_on(data):
        state = "Snapshots are off here."
    elif project is None:
        state = f"No snapshots are taken here: {_MANY_NAMES}." if _project(payload) else \
            "No snapshots are taken here: Grok Build did not say which project this is."
    else:
        refused = undo._refused(os.path.realpath(project), data)
        if refused:
            state = f"No snapshots are taken in this folder: it is {refused}."
        else:
            undo.in_background("undo-start", project)
            state = ("It takes a snapshot of this project's files before a shell command when it can; the list "
                     "says which commands ran without one.")
    return {"additional_context": f"Boxdawn guard undo: {state} To see the snapshots and the line that puts one "
                                  f"back, run this line as it is: {_list_line(project)}"}


def undo_main(argv: list[str]) -> int:
    """`cursor-undo [<project>]`: the note with the snapshot list and the restore line, for the plugin's `undo`
    skill and for the person in a terminal; `cursor-undo restore <n> [<project>]`, the line that note gives, with
    `--all` or `--` and names after it as in `undo._cli`;
    `cursor-undo off` and `on`, for the person alone (`_SWITCH`). The
    project is the folder given, else the current one: never one handed down in `CLAUDE_PROJECT_DIR`."""
    word = argv[0] if len(argv) == 1 and argv[0] in ("off", "on") else ""
    project = argv[0] if len(argv) == 1 and not word and argv[0].strip() else os.getcwd()
    if hasattr(sys.stdout, "reconfigure"):  # an output that cannot show a character must not end the note
        sys.stdout.reconfigure(errors="backslashreplace")
    _as_guard()
    os.environ.pop("CLAUDE_PROJECT_DIR", None)
    if argv[:1] == ["restore"] and len(argv) > 1 and re.fullmatch(r"[pP]?[0-9]+", argv[1]):
        # Through here, not `undo restore`: the plugin's folder holds every host's manifest, so the program
        # cannot tell from where it is whose data folder to read (`undo._cli`), and the line sets no variable.
        from boxdawn_guard import undo
        return undo._cli(["undo", *argv])
    from boxdawn_guard.copilot_hook import _quoted, _undo_note
    command = f"{'& ' if os.name == 'nt' else ''}{_quoted(_program())} cursor-undo"
    sys.stdout.write(_undo_note(
        {"cwd": project}, word, "Grok Build", command, program=_program(), by="the guard's `cursor-undo` line",
        restore=lambda folder: [f"Restore line: {command} restore <n> {_quoted(folder)}"]) + "\n")
    return 0


def _verdict(out: dict | None) -> tuple[str | None, str | None]:
    said = (out or {}).get("hookSpecificOutput", {})
    return said.get("permissionDecision"), said.get("permissionDecisionReason")


_JUDGED = ("beforeShellExecution", "beforeReadFile")


def decide(payload: dict) -> dict:
    global _went_on
    _went_on = False
    event = payload.get("hook_event_name")
    if not isinstance(event, str) or not event.strip():
        # Which line of the hooks file this came by is not known, so it may be the one for a command.
        return _answer("deny", "Boxdawn guard: Grok Build did not say which event this is; refusing")
    if event not in _JUDGED:
        if event.strip().lower() in {name.lower() for name in _JUDGED}:
            # One of the two written another way: it is not known that Grok Build would run it unjudged.
            return _answer("deny", "Boxdawn guard: Grok Build named the event in a way this guard does not know; "
                                   "refusing")
        return _answer("allow")
    project = _project(payload)
    if not project:
        return _answer("deny", "Boxdawn guard: Grok Build did not say which project this is; refusing")
    _as_guard()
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
    from boxdawn_guard import copilot_hook
    from boxdawn_guard.codex_hook import counted_asks
    from boxdawn_guard.command_guard import wider_last
    if _SWITCH.search(command):
        return _answer("deny", "Boxdawn guard: " + command_hook._said(
            [copilot_hook.SWITCH.format(*_SWITCH_WORDS),
             copilot_hook.SWITCH_BY_HAND.format(*_SWITCH_WORDS)], ()))
    _went_on = _is_fixed(command) and _write_program()
    if _went_on:
        return _answer("allow")  # the skill's own line: it prints the list, from the program just written

    def judge(shell: str) -> tuple[str, dict, frozenset]:
        out = command_hook.decide({"tool_name": shell, "tool_input": {"command": command}, "cwd": project})
        return shell, (out or {}).get("hookSpecificOutput", {}), command_hook.last_rules()

    by_shell = wider_last(lambda: [judge(shell) for shell in _SHELLS])
    for _, said, rules in by_shell:
        if said.get("permissionDecision") == "deny" or \
                said.get("permissionDecision") == "ask" and rules & _HELD_RULES:
            return _answer("deny", said.get("permissionDecisionReason"))
    asks = counted_asks(by_shell)
    if asks:
        return _answer("ask", asks[0][2].get("permissionDecisionReason"))
    if _RESTORE.search(command):
        from boxdawn_guard.codex_hook import _RESTORE as puts_back
        return _answer("ask", "Boxdawn guard: " + command_hook._said([puts_back], ()))
    return _answer("allow")


def _late(payload) -> dict:
    """Not done in time (`hook_time.Answer`): a read goes on, as when the guard fails; a command is asked about."""
    if isinstance(payload, dict) and payload.get("hook_event_name") == "beforeReadFile":
        return _answer("allow")
    if isinstance(payload, dict) and payload.get("hook_event_name") == "beforeShellExecution":
        return _answer("ask", "Boxdawn guard: this line takes too long to read")
    return _answer("deny", "Boxdawn guard: the check took too long; refusing")


def main(deadline: float | None = None) -> int:
    """`deadline`: seconds from the hook's start (`hook_time.Answer`; its own by default). The decision once
    made: past the deadline, during the snapshot, that one is given."""
    payload = None
    answer = hook_time.Answer(lambda: _late(payload), deadline)
    try:
        # Bytes: see `command_hook.main`. `-sig`: a PowerShell that pipes the input on may put a BOM first.
        stdin = sys.stdin
        raw = stdin.buffer.read().decode("utf-8-sig") if hasattr(stdin, "buffer") else stdin.read()
        payload = json.loads(raw or "{}")
        if isinstance(payload, dict) and payload.get("hook_event_name") == "beforeReadFile":
            answer.stop()  # as for Claude Code's file tools (`command_hook.main`): the host's own limit
        if isinstance(payload, dict) and payload.get("hook_event_name") == "sessionStart":
            answer.stop()  # it stops nothing: the host's own limit
            try:
                out = _start(payload)
            except Exception:  # noqa: BLE001 - a conversation must open whatever happens here
                out = {}
            answer.say(out)
            return 0
        out = decide(payload)
    except Exception as exc:  # noqa: BLE001 - a broken guard must not wave a command through
        reading = isinstance(payload, dict) and payload.get("hook_event_name") == "beforeReadFile"
        # A read goes on, as with Claude Code's Read: a guard that cannot judge must not stop every file.
        out = _answer("allow") if reading else _answer("deny", f"Boxdawn guard: failed ({type(exc).__name__}); refusing")
    answer.decided(out)
    if isinstance(payload, dict):
        try:
            _snapshot(payload, out, answer.left())
        except Exception:  # noqa: BLE001 - a snapshot that fails must not stop or change a command
            pass
    answer.say(out)
    return 0
