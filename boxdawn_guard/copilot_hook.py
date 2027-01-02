"""GitHub Copilot CLI `preToolUse` hook around `command_hook.decide`.

Register it under the name `preToolUse`, not `PreToolUse`: with the Claude
spelling Copilot calls a PowerShell command `Bash`, and the Bash rules let
`Remove-Item` through. Prints `permissionDecision` for a deny or an ask, or
nothing. Copilot calls this for every tool, so the rest get no decision.

Copilot lets a call through when a hook times out or prints something it cannot
read, and has no setting for it. So this answers deny itself before its own
limit (`hook_time.Answer`): keep its time well under `timeoutSec`. A guard that
never gets as far as `main` is not covered.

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
import shlex
import sys
import time
from collections.abc import Callable

from boxdawn_guard import hook_time

# A snapshot gets `undo.HOOK_BUDGET` and its rows `undo.LOG_WAIT`; past them it stops a git and
# starts the rest in the background. This much more time must be left too, or it is not started.
_SNAPSHOT_MARGIN = 2.0
UNDO_OFF = "undo-off"  # in the plugin's data folder: no snapshots in Copilot
# The first line of plugin-copilot/skills/undo/SKILL.md and the line after it, as Copilot hands
# them to the prompt hook with the person's words in place of $ARGUMENTS.
SKILL_MARK = "[boxdawn-guard undo skill]"
_ASKED = re.compile(r"^The person asked for: \[(.*)\][ \t\r]*$", re.M)
_LIST_CHARS = 15000  # the newest rows, when the list is longer
_DROID_UNDO = re.compile(r"/undo(?:\s+(.*))?", re.S)  # Factory Droid's command, with the person's words

_SHELLS = {"powershell": "PowerShell", "bash": "Bash"}
# These type into a shell already running. A command can arrive in pieces over
# several calls, so what one call carries says nothing: a person looks at each.
_SHELL_INPUT = ("write_powershell", "write_bash")
# Copilot's own file tools (1.0.121): the file a `create`, `edit` or `str_replace_editor` call names, and those
# in the headers of an `apply_patch` (its text, or `input` or `patch` holding it). Judged in this guard's data
# folder (`settings_paths.changes_guard_data`) and in Copilot CLI's settings and plugin files
# (`settings_paths.changes_copilot_off`, and the Claude Code settings files it reads, `writes_guard_off`), and
# where Claude Code's `Write` is asked about a file that runs later or another agent's (`_file_tool`); the files
# an `apply_patch` deletes are judged as the shell's `rm` of them too (`deleted`). Anywhere else no decision.
_FILE_TOOLS = ("create", "edit", "str_replace_editor", "apply_patch")
# The guard's prompt hooks run by hand: given a prompt that says `off`, they make the file that turns
# snapshots off (`_undo_note`), which only the person's undo command should; the line of Gemini CLI's
# `/undo:off` and `/undo:on` (`gemini_hook.undo_main`); and the undo skill's words with `off`, which a session
# the agent starts (`agy -p`, `codex exec`, `copilot -p`) hands its own prompt hook as the person's: where a
# prompt ends (a quote, a bracket, a separator, the line's end), not in prose ("undo off by default"). Not `on`,
# which turns them back on, and which prose has ("undo on Windows"). One pattern for every host that has the
# file. As usually written: not a wall.
OWN_SWITCH = re.compile(r"(?im)(?<![\w.-])(?:copilot|droid|codex|agy)-prompt(?![\w.-])"
                        r"|(?:gemini|opencode)-undo[\"']?\s+[\"']?(?:off|on)\b"
                        r"|boxdawn-guard:undo[\"']?\s+[\"']?off(?=[^\S\r\n]*(?:[\"'`)\]\\;&|\r]|$))")
SWITCH = "this turns the guard's snapshots off or on, which only the person's `{}` and `{}` do"
SWITCH_BY_HAND = "type `{}` or `{}` yourself if you mean it"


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
    os.environ["BDX_GUARD_HOST"] = "copilot"  # its data folder is held (`settings_paths.data_host`)
    if tool in _FILE_TOOLS:
        return _file_tool(tool, payload)
    claude = _as_claude(payload)
    if claude is None:
        return None
    command = (claude.get("tool_input") or {}).get("command")
    if isinstance(command, str) and OWN_SWITCH.search(command):
        from boxdawn_guard.command_hook import _said
        words = ("/boxdawn-guard:undo off", "/boxdawn-guard:undo on")
        return _answer("deny", _said([SWITCH.format(*words), SWITCH_BY_HAND.format(*words)], ()))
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


def deleted(paths: list[str], cwd: str, named: str, *, asks: bool) -> tuple[dict, frozenset]:
    """The files a patch deletes, judged as a shell's `rm <file>` of them, and the rules met (`opencode_hook`
    too). `named`: the tool, in the reason. Not `asks` (nothing to ask with): as `rm -f`, which is refused where
    `rm` is asked about. A file it moves away is not one of them."""
    os.environ["CLAUDE_PLUGIN_OPTION_JUDGMENT_LOG"] = "false"
    from boxdawn_guard import command_hook
    # A patch names each file as it is: a pattern's letters stand in as a plain one (`command_hook._patch_verdict`).
    line = f"rm {'' if asks else '-f '}-- " + " ".join(shlex.quote(re.sub(r"[*?\[]", "_", p)) for p in paths)
    out = command_hook.decide({"tool_name": "Bash", "tool_input": {"command": line}, "cwd": cwd,
                               "permission_mode": "default"})
    said = dict((out or {}).get("hookSpecificOutput", {}))
    if said.get("permissionDecision") not in ("ask", "deny"):
        return {}, frozenset()
    reason = re.sub(r"`rm`(?=[ :])", lambda _: f"`{named}`", said.get("permissionDecisionReason") or "Boxdawn guard")
    return {"permissionDecision": said["permissionDecision"], "permissionDecisionReason": reason}, \
        command_hook.last_rules()


def _file_tool(tool: str, payload: dict) -> dict | None:
    """A Copilot file tool (`_FILE_TOOLS`) that changes this guard's data folder, a settings or plugin file
    that can turn it off, a file that runs by itself later (`settings_paths.writes_runs_later`) or one another
    agent or an editor runs commands from (`writes_for_another`) asks; a file an `apply_patch` deletes is judged
    as the shell's `rm` of it; any other call gets no decision."""
    from boxdawn_guard.command_hook import _PATCH_HEAD, _patch_files, _said
    from boxdawn_guard.settings_paths import (changes_copilot_off, changes_guard_data, writes_for_another,
                                              writes_guard_off, writes_runs_later)
    args = payload.get("toolArgs")
    if isinstance(args, str):
        try:
            args = json.loads(args)
        except ValueError:
            pass  # an `apply_patch` may hand its text as it is
    gone = []
    if tool == "apply_patch":
        text = args if isinstance(args, str) else next(
            (args[k] for k in ("input", "patch") if isinstance(args, dict) and isinstance(args.get(k), str)), None)
        files = _patch_files({"input": text})
        paths = [] if files is None else files[0] + files[1]
        # Not `files[1]`: that has the files it moves away too.
        heads = [_PATCH_HEAD.match(ln) for ln in dict.fromkeys(text.split("\n") + text.splitlines())] if paths else []
        gone = [h.group(2).strip() for h in heads if h and (h.group(1) or "").lower() == "delete" and h.group(2).strip()]
    elif isinstance(args, dict) and args.get("command") != "view":
        paths = [args.get("path")]
    else:
        paths = []
    cwd = payload.get("cwd")
    cwd = cwd if isinstance(cwd, str) and cwd.strip() else os.getcwd()
    home = os.path.expanduser("~")
    removal = deleted(gone, cwd, tool, asks=True)[0] if gone else {}
    if removal.get("permissionDecision") == "deny":
        return removal
    for path in [p.strip() for p in paths if isinstance(p, str) and p.strip()]:
        if changes_guard_data(path, cwd=cwd, home=home):
            return _answer("ask", _said([f"`{tool}` changes `{path}`, in this guard's data folder: a change "
                                         "there can turn its snapshots off or spoil them"], ()))
        if changes_copilot_off(path, cwd=cwd, home=home):
            return _answer("ask", _said([f"`{tool}` changes `{path}`, a Copilot CLI settings or plugin file: a "
                                         "change there can turn hooks, plugins and this guard off"], ()))
        if writes_guard_off(path, cwd=cwd, home=home):
            return _answer("ask", _said([f"`{tool}` changes `{path}`, a Claude Code settings or plugin file: a "
                                         "change there can turn hooks, plugins and this guard off"], ()))
    for path in [p.strip() for p in paths if isinstance(p, str) and p.strip()]:
        if not (writes_runs_later(path, cwd=cwd, home=home) or writes_for_another(path, cwd=cwd, home=home)):
            continue
        # A file that runs by itself later, or one another agent or an editor runs commands from: judged as
        # Claude Code's `Write` to it is (Copilot CLI asks, so all of it). The judging code is loaded only here.
        os.environ["CLAUDE_PLUGIN_OPTION_JUDGMENT_LOG"] = "false"
        from boxdawn_guard import command_hook
        out = command_hook.decide({"tool_name": "Write", "tool_input": {"file_path": path}, "cwd": cwd,
                                   "session_id": payload.get("sessionId")})
        verdict = out["hookSpecificOutput"] if out else {}
        if "permissionDecision" in verdict:
            return {"permissionDecision": verdict["permissionDecision"],
                    "permissionDecisionReason": verdict.get("permissionDecisionReason", "").replace(
                        "`Write`", f"`{tool}`", 1)}  # the line's first word, in English and in Korean
    return removal or None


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
    snapshot_in_time(claude, out, room)


def snapshot_in_time(claude: dict, out: dict | None, room: float) -> None:
    """`_snapshot` for a shell call as Claude Code's hook gets it (`gemini_hook` too), `out` the
    decision as `permissionDecision`. What the lines judged for it name to lose goes with it (`undo_first`),
    unless the caller says what that is."""
    command = (claude.get("tool_input") or {}).get("command")
    data_dir = os.environ.get("CLAUDE_PLUGIN_DATA")
    from boxdawn_guard import command_hook, undo
    claude.setdefault(undo.LOSES, list(dict.fromkeys(command_hook.lost)))
    command_hook.lost.clear()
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


def main(deadline: float | None = None) -> int:
    """`deadline`: seconds from the hook's start (`hook_time.Answer`; its own by default). The
    decision once made: the deadline then gives it, not a deny. Copilot does not say whether
    anyone is there to approve an ask."""
    answer = hook_time.Answer(lambda: _answer("deny", "the check took too long; refusing"), deadline)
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
    answer.decided(out)
    if payload is not None:
        try:
            _snapshot(payload, out, answer.left())
        except Exception:  # noqa: BLE001 - a snapshot that fails must not stop or change a command
            pass
    answer.say(out)
    return 0


# PowerShell reads the curly single quotes as `'` too: one ends the word, two in a row are one.
PS_QUOTES = "'‘’‚‛"
# A word as `_quoted` writes it.
_QUOTED_WORD = (rf"'(?:[^{PS_QUOTES}\r\n]|[{PS_QUOTES}]{{2}})*'" if os.name == "nt" else
                r"'[^'\r\n]*'(?:\\''[^'\r\n]*')*")
# A word in double quotes, and one in none, which no shell the line may be meant for ends sooner, with another
# command after it: PowerShell reads the curly quotes as quotes too, and after `--%` single quotes quote
# nothing; in Bash `\"` does not end the word.
DOUBLE_WORD = r""""[^"“”„$`\r\n{}]*(?<!\\)\""""
BARE_WORD = rf"""[^\s"“”„{PS_QUOTES}$`;&|<>(){{}}%]+"""
# A name in single quotes, which PowerShell on Linux or macOS does not end sooner than Bash either.
_NAME = _QUOTED_WORD if os.name == "nt" else rf"'[^{PS_QUOTES}\r\n]*'"
# What may stand after the project on a restore line: `--all`, or `--` and names (as in `command_hook._WORD`).
RESTORE_END = rf"""(?:[ \t]+(?:--all|--(?:[ \t]+(?:{_NAME}|{DOUBLE_WORD}|{BARE_WORD}))+))?"""


def _quoted(path: str) -> str:
    """In single quotes, inside which neither PowerShell nor a POSIX shell expands anything."""
    if os.name == "nt":
        return "'" + "".join(c * 2 if c in PS_QUOTES else c for c in path) + "'"
    return "'" + path.replace("'", "'\\''") + "'"


def _restore_head(data_dir: str, program: str | None = None) -> str:
    """`program`: the guard program the line runs; by default the copy in the data folder."""
    program = program or os.path.join(data_dir, "current", "bdxguard.exe")
    return f"{'& ' if os.name == 'nt' else ''}{_quoted(program)} undo restore "


def _restore_line_pattern(data_dir: str, program: str | None = None) -> re.Pattern:
    """The restore line the note gives, with a number and a project in place."""
    return re.compile(rf"[ \t]*{re.escape(_restore_head(data_dir, program))}p?[0-9]+ {_QUOTED_WORD}{RESTORE_END}[ \t]*")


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
    asked = _ASKED.search(prompt)
    return _undo_note(payload, asked.group(1).strip().lower() if asked else "", "GitHub Copilot CLI",
                      "/boxdawn-guard:undo")


def droid_prompt_context(payload: dict) -> str | None:
    """As `prompt_context`, for Factory Droid's `/undo` command (plugin-droid/commands/undo.md). Droid
    hands its `UserPromptSubmit` hook the prompt as typed (`/undo 2`), not the command's text (droid
    1.29.0, 12-09). Every prompt comes here: any other ends at the first look, with no file read."""
    prompt = payload.get("prompt")
    if not isinstance(prompt, str) or not prompt.lstrip().startswith("/undo"):
        return None
    asked = _DROID_UNDO.fullmatch(prompt.strip())
    if asked is None:
        return None  # `/undone`
    return _undo_note(payload, (asked.group(1) or "").strip().lower(), "Factory Droid", "/undo")


# In the note after the restore line, for every host.
_SOME_FILES = ("For some files only, end the restore line with -- and their paths in the project, each in quotes. A file "
               "that changed again after that command is left as it is and named; --all at the end of the line puts it "
               "back too.")


def _undo_note(payload: dict, word: str, host: str, command: str, *, program: str | None = None,
               sep: str = " ", by: str = "the guard's prompt hook", head: str | None = None,
               restore: Callable[[str], list[str]] | None = None) -> str:
    """The note for the undo skill or command, run with `word` (the person's words, in small letters).
    `program`: the one the restore line runs (`_restore_head`); `sep`: between the command and `off` or
    `on` as the person types them; `by`: what put the note in the prompt; `head`: its first line in place of
    the one that says so (a note shown to the person only); `restore`: the lines in place of the restore line,
    given the project folder."""
    head = head or f"Boxdawn guard undo (put here by {by}, not typed by the person):"
    try:
        data_dir = os.environ.get("CLAUDE_PLUGIN_DATA")
        if not data_dir:
            return f"{head}\nThe guard's data folder is not known here: no list and no restore line."
        off = os.path.join(data_dir, UNDO_OFF)
        if word == "off":
            try:
                os.makedirs(data_dir, exist_ok=True)
                with open(off, "w", encoding="utf-8") as f:
                    f.write(f"Snapshots in {host} turned off with {command}{sep}off.\n"
                            f"Run {command}{sep}on, or delete this file, to turn them back on.\n")
            except OSError as exc:  # a full disk: the file is there with nothing in it, and that turns them off
                if undo_on(data_dir):
                    return (f"{head}\nSnapshots could not be turned off ({type(exc).__name__}: {str(exc)[:200]}): "
                            "they are still on.")
            return (f"{head}\nSnapshots are now off: no snapshot is taken before the next commands. The ones "
                    f"taken so far stay and can still be put back. {command}{sep}on turns them back on.")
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
            f"Snapshots: {'on' if undo_on(data_dir) else f'off ({command}{sep}on turns them back on)'}"
            + (f", but none are taken in this folder: it is {refused}" if refused else "")
            + (". The person's words were not `off` or `on`, so snapshots were not turned off or on: only "
               f"`{command}{sep}off` and `{command}{sep}on` do that" if word else ""),
            f"Project folder: {project}",
            *(restore(project) if restore else
              [f"Restore line: {_restore_head(data_dir, program)}<n> {_quoted(project)}"]),
            _SOME_FILES,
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


def droid_prompt_main() -> int:
    """Factory Droid's `UserPromptSubmit` hook: prints nothing for any prompt but `/undo`'s."""
    try:
        stdin = sys.stdin
        raw = stdin.buffer.read().decode("utf-8-sig") if hasattr(stdin, "buffer") else stdin.read()
        context = droid_prompt_context(json.loads(raw or "{}"))
    except Exception:  # noqa: BLE001 - a prompt that cannot be read is not the command's
        context = None
    if context:
        sys.stdout.write(json.dumps({"hookSpecificOutput": {"hookEventName": "UserPromptSubmit",
                                                            "additionalContext": context}}))
    return 0
