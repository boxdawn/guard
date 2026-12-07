"""GitHub Copilot CLI `preToolUse` hook around `command_hook.decide`.

Register it under the name `preToolUse`, not `PreToolUse`: with the Claude
spelling Copilot calls a PowerShell command `Bash`, and the Bash rules let
`Remove-Item` through. Prints `permissionDecision` for a deny or an ask, or
nothing. Copilot calls this for every tool, so the rest get no decision.

Copilot lets a call through when a hook times out or prints something it cannot
read, and has no setting for it. So this answers deny itself before its own
limit: keep DEADLINE_SECONDS well under `timeoutSec`. A guard that never gets
as far as `main` is not covered.

Undo: on unless the data folder holds `UNDO_OFF` (Copilot plugins have no
settings). After the decision, a snapshot as in Claude Code; a deadline that
comes during the snapshot gives the decision already made, not a deny.
`prompt_main` is the `userPromptSubmitted` hook: a skill's text in SKILL.md is
not filled in (`${CLAUDE_PLUGIN_DATA}` stays as written, 1.0.121), so when the
person runs the undo skill it hands the model the list, the program and the
restore line, and turns undo off or on when asked to.
"""
from __future__ import annotations

import contextlib
import io
import json
import os
import re
import sys
import threading
import time

DEADLINE_SECONDS = 10
# A snapshot gets `undo.HOOK_BUDGET` and its rows `undo.LOG_WAIT`; past them it stops a git and
# starts the rest in the background. This much more time must be left too, or it is not started.
_SNAPSHOT_MARGIN = 2.0
UNDO_OFF = "undo-off"  # in the plugin's data folder: no snapshots in Copilot
# The first line of plugin-copilot/skills/undo/SKILL.md and the line after it, as Copilot hands
# them to the prompt hook with the person's words in place of $ARGUMENTS.
SKILL_MARK = "[boxdawn-guard undo skill]"
_ASKED = re.compile(r"^The person asked for: \[(.*)\][ \t\r]*$", re.M)
_LIST_CHARS = 15000  # the newest rows, when the list is longer

_SHELLS = {"powershell": "PowerShell", "bash": "Bash"}
# These type into a shell already running. A command can arrive in pieces over
# several calls, so what one call carries says nothing: a person looks at each.
_SHELL_INPUT = ("write_powershell", "write_bash")


def _answer(decision: str, reason: str) -> dict:
    return {"permissionDecision": decision, "permissionDecisionReason": "Boxdawn guard: " + reason}


def undo_on(data_dir: str | None) -> bool:
    return bool(data_dir) and not os.path.exists(os.path.join(data_dir, UNDO_OFF))


def _as_claude(payload: dict) -> dict | None:
    """The shell call as Claude Code's hook gets it, or None for any other tool."""
    tool = payload.get("toolName")
    if tool not in _SHELLS:
        return None
    args = payload.get("toolArgs")
    if isinstance(args, str):
        args = json.loads(args)
    return {"tool_name": _SHELLS[tool], "tool_input": args, "cwd": payload.get("cwd"),
            "session_id": payload.get("sessionId")}


def decide(payload: dict) -> dict | None:
    tool = payload.get("toolName")
    if tool in _SHELL_INPUT:
        return _answer("ask", f"`{tool}` types into a running shell, which the guard cannot judge")
    claude = _as_claude(payload)
    if claude is None:
        return None
    os.environ["CLAUDE_PLUGIN_OPTION_UNDO"] = "true" if undo_on(os.environ.get("CLAUDE_PLUGIN_DATA")) else "false"
    # Copilot has no setting to turn it on, so no snapshot stands in for an ask here.
    os.environ["CLAUDE_PLUGIN_OPTION_UNDO_INSTEAD_OF_GIT_ASKS"] = "false"
    # No way to see the judgment record or turn it off, so none is kept.
    os.environ["CLAUDE_PLUGIN_OPTION_JUDGMENT_LOG"] = "false"
    # Here, not at the top: the deadline in `main` has to cover loading the rules code.
    from boxdawn_guard import command_hook
    out = command_hook.decide(claude)
    verdict = out["hookSpecificOutput"] if out else {}
    if "permissionDecision" not in verdict:
        return None
    return {k: verdict[k] for k in ("permissionDecision", "permissionDecisionReason")}


def _snapshot(payload: dict, out: dict | None, room: float) -> None:
    """Undo on: a snapshot before a shell command that was not denied (`command_hook._snapshot_before`,
    which checks `undo` as `decide` set it and never raises). `room`: the seconds left before the
    deadline. Too few, and the record says the command went on without one."""
    claude = _as_claude(payload)
    if claude is None:
        return
    command = (claude.get("tool_input") or {}).get("command")
    data_dir = os.environ.get("CLAUDE_PLUGIN_DATA")
    if isinstance(command, str) and data_dir and _restore_line_pattern(data_dir).fullmatch(command):
        return  # the note's own restore line: the restore takes its own snapshot first
    from boxdawn_guard import command_hook, undo
    if room >= undo.HOOK_BUDGET + undo.LOG_WAIT + _SNAPSHOT_MARGIN:
        command_hook._snapshot_before(claude, {"hookSpecificOutput": out} if out else None)
        return
    project = undo.project_of(claude)
    if room < 1 or not (undo.enabled() and data_dir and project) or (out or {}).get("permissionDecision") == "deny":
        return
    store = undo.Store(project, data_dir)
    store.record_by = time.monotonic() + room - 1  # the row too must be in before the deadline
    store.note({"unprotected": "the guard's check left no time for a snapshot",
                "before": command[:200] if isinstance(command, str) else "", "session": claude.get("session_id")})


def main(deadline: float = DEADLINE_SECONDS) -> int:
    said = threading.Lock()  # never released: the first answer is the only one
    decided: list = []  # the decision once made: the deadline then gives it, not a deny

    def say(out: dict | None) -> bool:
        if not said.acquire(blocking=False):
            return False
        if out is not None:
            sys.stdout.write(json.dumps(out))
            sys.stdout.flush()
        return True

    def too_late() -> None:
        if say(decided[0] if decided else _answer("deny", "the check took too long; refusing")):
            os._exit(0)

    started = time.monotonic()
    timer = threading.Timer(deadline, too_late)
    timer.daemon = True
    timer.start()
    payload = None
    try:
        # Bytes: see `command_hook.main`.
        stdin = sys.stdin
        raw = stdin.buffer.read().decode("utf-8") if hasattr(stdin, "buffer") else stdin.read()
        payload = json.loads(raw or "{}")
        out = decide(payload)
    except Exception as exc:  # noqa: BLE001 - a broken guard must not wave a call through
        out = _answer("deny", f"failed ({type(exc).__name__}); refusing")
        payload = None
    decided.append(out)
    if payload is not None:
        try:
            _snapshot(payload, out, deadline - (time.monotonic() - started))
        except Exception:  # noqa: BLE001 - a snapshot that fails must not stop or change a command
            pass
    timer.cancel()
    say(out)
    return 0


# PowerShell reads the curly single quotes as `'` too: one ends the word, two in a row are one.
_PS_QUOTES = "'‘’‚‛"
# A word as `_quoted` writes it.
_QUOTED_WORD = (rf"'(?:[^{_PS_QUOTES}\r\n]|[{_PS_QUOTES}]{{2}})*'" if os.name == "nt" else
                r"'[^'\r\n]*'(?:\\''[^'\r\n]*')*")


def _quoted(path: str) -> str:
    """In single quotes, inside which neither PowerShell nor a POSIX shell expands anything."""
    if os.name == "nt":
        return "'" + "".join(c * 2 if c in _PS_QUOTES else c for c in path) + "'"
    return "'" + path.replace("'", "'\\''") + "'"


def _restore_head(data_dir: str) -> str:
    program = os.path.join(data_dir, "current", "bdxguard.exe")
    return f"{'& ' if os.name == 'nt' else ''}{_quoted(program)} undo restore "


def _restore_line_pattern(data_dir: str) -> re.Pattern:
    """The restore line the note gives, with a number and a project in place."""
    return re.compile(rf"[ \t]*{re.escape(_restore_head(data_dir))}[0-9]+ {_QUOTED_WORD}[ \t]*")


def _listed(project: str) -> str:
    """`undo list` for the project, as the person would see it, the newest rows if it is long."""
    from boxdawn_guard import undo
    out = io.StringIO()
    with contextlib.redirect_stdout(out), contextlib.redirect_stderr(out):
        undo._cli(["undo", "list", project])
    text = out.getvalue().strip("\r\n").rstrip()  # the rows' own indent stays: the numbers line up
    text = text.replace(" Give the folder Claude Code was started in.", "")  # the project is given here
    if len(text) > _LIST_CHARS:
        text = "(older rows left out)\n" + text[-_LIST_CHARS:].split("\n", 1)[-1]
    return text


def prompt_context(payload: dict) -> str | None:
    """What the model gets when the person ran the undo skill; None for any other prompt."""
    prompt = payload.get("prompt")
    if not isinstance(prompt, str) or SKILL_MARK not in prompt:
        return None
    head = "Boxdawn guard undo (put here by the guard's prompt hook, not typed by the person):"
    try:
        data_dir = os.environ.get("CLAUDE_PLUGIN_DATA")
        if not data_dir:
            return f"{head}\nThe guard's data folder is not known here: no list and no restore line."
        asked = _ASKED.search(prompt)
        word = asked.group(1).strip().lower() if asked else ""
        off = os.path.join(data_dir, UNDO_OFF)
        if word == "off":
            os.makedirs(data_dir, exist_ok=True)
            with open(off, "w", encoding="utf-8") as f:
                f.write("Snapshots in GitHub Copilot CLI turned off with /boxdawn-guard:undo off.\n"
                        "Run /boxdawn-guard:undo on, or delete this file, to turn them back on.\n")
            return (f"{head}\nSnapshots are now off: no snapshot is taken before the next commands. The ones "
                    "taken so far stay and can still be put back. /boxdawn-guard:undo on turns them back on.")
        if word == "on":
            if os.path.exists(off):
                os.remove(off)
            return f"{head}\nSnapshots are now on: one is taken before each shell command from the next one."
        from boxdawn_guard import undo
        project = undo.project_of({"cwd": payload.get("cwd")})
        if not project:
            return f"{head}\nThe project folder is not known here: no list and no restore line."
        refused = undo._refused(project, data_dir)
        return "\n".join([
            head,
            f"Snapshots: {'on' if undo_on(data_dir) else 'off (/boxdawn-guard:undo on turns them back on)'}"
            + (f", but none are taken in this folder: it is {refused}" if refused else "")
            + (". The person's words were not `off` or `on`, so snapshots were not turned off or on: only "
               "`/boxdawn-guard:undo off` and `/boxdawn-guard:undo on` do that" if word else ""),
            f"Project folder: {project}",
            f"Restore line: {_restore_head(data_dir)}<n> {_quoted(project)}",
            "Snapshot list (`undo list`):",
            _listed(project),
        ])
    except Exception as exc:  # noqa: BLE001 - say so; the prompt goes on either way
        return f"{head}\nThe guard could not get the list ready ({type(exc).__name__}: {str(exc)[:200]})."


def prompt_main() -> int:
    """The `userPromptSubmitted` hook: prints nothing for any prompt but the undo skill's."""
    try:
        stdin = sys.stdin
        raw = stdin.buffer.read().decode("utf-8-sig") if hasattr(stdin, "buffer") else stdin.read()
        context = prompt_context(json.loads(raw or "{}"))
    except Exception:  # noqa: BLE001 - a prompt that cannot be read is not the skill's
        context = None
    if context:
        sys.stdout.write(json.dumps({"additionalContext": context}))
    return 0
