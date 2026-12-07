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

DEADLINE_SECONDS = 10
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


def _snapshot(payload: dict, out: dict | None) -> None:
    """Undo on: a snapshot before a shell command that was not denied (`command_hook._snapshot_before`,
    which checks `undo` as `decide` set it and never raises)."""
    claude = _as_claude(payload)
    if claude is None:
        return
    from boxdawn_guard import command_hook
    command_hook._snapshot_before(claude, {"hookSpecificOutput": out} if out else None)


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
            _snapshot(payload, out)
        except Exception:  # noqa: BLE001 - a snapshot that fails must not stop or change a command
            pass
    timer.cancel()
    say(out)
    return 0


def _quoted(path: str) -> str:
    """In single quotes, inside which neither PowerShell nor a POSIX shell expands anything."""
    if os.name == "nt":
        return "'" + path.replace("'", "''") + "'"
    return "'" + path.replace("'", "'\\''") + "'"


def _listed(project: str) -> str:
    """`undo list` for the project, as the person would see it, the newest rows if it is long."""
    from boxdawn_guard import undo
    out = io.StringIO()
    with contextlib.redirect_stdout(out), contextlib.redirect_stderr(out):
        undo._cli(["undo", "list", project])
    text = out.getvalue().strip("\r\n").rstrip()  # the rows' own indent stays: the numbers line up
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
        program = os.path.join(data_dir, "current", "bdxguard.exe")
        restore = f"{'& ' if os.name == 'nt' else ''}{_quoted(program)} undo restore <n> {_quoted(project)}"
        return "\n".join([
            head,
            f"Snapshots: {'on' if undo_on(data_dir) else 'off (/boxdawn-guard:undo on turns them back on)'}",
            f"Project folder: {project}",
            f"Restore line: {restore}",
            "Snapshot list (`undo list`):",
            _listed(project),
        ])
    except Exception as exc:  # noqa: BLE001 - say so; the prompt goes on either way
        return f"{head}\nThe guard could not get the list ready ({type(exc).__name__}: {str(exc)[:200]})."


def prompt_main() -> int:
    """The `userPromptSubmitted` hook: prints nothing for any prompt but the undo skill's."""
    try:
        stdin = sys.stdin
        raw = stdin.buffer.read().decode("utf-8") if hasattr(stdin, "buffer") else stdin.read()
        context = prompt_context(json.loads(raw or "{}"))
    except Exception:  # noqa: BLE001 - a prompt that cannot be read is not the skill's
        context = None
    if context:
        sys.stdout.write(json.dumps({"additionalContext": context}))
    return 0
