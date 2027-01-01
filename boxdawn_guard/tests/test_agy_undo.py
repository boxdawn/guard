"""Undo in Antigravity CLI: a snapshot before each shell command let through, kept in the folder agy keeps for
the plugin; the session's first snapshot from the `SessionStart` hook; the list and the restore line shown to
the person by the `PreInvocation` hook, before any model call; the restore line, the switch and the prompt hook
refused when the agent sends them, in every mode, for the person to type after `!`; the data folder held. As
measured with agy 1.6.0 on Linux (12-18)."""
from __future__ import annotations

import io
import json
import os
import shutil
import subprocess
import sys

import pytest

pytest.importorskip("tree_sitter_bash")

from boxdawn_guard import agy_hook, copilot_hook, hook_time, settings_paths, undo  # noqa: E402
from boxdawn_guard.tests.test_undo import RESTORE_ENDS, held_while_busy, project  # noqa: E402,F401 - `project` is a fixture

_ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
_PLUGIN = os.path.join(_ROOT, "plugin")
_needs_git = pytest.mark.skipif(shutil.which("git") is None, reason="needs git")
_SHIPPED_DATA_DIR = agy_hook.data_dir


@pytest.fixture(autouse=True)
def _agy(monkeypatch, tmp_path):
    """English; the line judged under Bash's rules alone (PowerShell's need its reader on Windows); someone
    there to approve; the data folder and the program where agy keeps them, in a home of the test's own.
    The hook sets `CLAUDE_PLUGIN_DATA` itself: recorded, so that it is not passed on to the next test."""
    monkeypatch.setenv("CLAUDE_PLUGIN_DATA", "")
    monkeypatch.delenv("CLAUDE_PLUGIN_DATA")
    monkeypatch.setenv("CLAUDE_PLUGIN_OPTION_LANGUAGE", "English")
    monkeypatch.setattr(hook_time, "_started", None)
    monkeypatch.setattr(agy_hook, "_SHELLS", ("Bash",))
    monkeypatch.setattr(agy_hook, "_nobody_asks", lambda cwd: False)
    gemini = tmp_path / "ahome" / ".gemini"
    monkeypatch.setattr(agy_hook, "data_dir", lambda: str(gemini / "antigravity-cli" / "plugin_data" / "boxdawn-guard"))
    monkeypatch.setattr(agy_hook, "_program", lambda: str(
        gemini / "config" / "plugins" / "boxdawn-guard" / "dist" / "linux-x64" / "bdxguard"))


def _data():
    return agy_hook.data_dir()


def _command(project, line):
    # The fields agy 1.6.0 sent (12-18), but the paths of its transcript and artifacts.
    return {"hookEventName": "PreToolUse", "conversationId": "c", "rootConversationId": "c", "stepIdx": 3,
            "cwd": project, "workspacePaths": [project], "modelName": "m", "lastUserInput": "go",
            "toolCall": {"id": "t", "name": "run_command",
                         "args": {"CommandLine": line, "WaitMsBeforeAsync": 5000, "toolSummary": "x"}}}


def _file(project, name, path):
    return {**_command(project, ""), "toolCall": {"id": "t", "name": name, "args": {"Path": path}}}


def _stdin(monkeypatch, payload):
    raw = payload if isinstance(payload, str) else json.dumps(payload)
    monkeypatch.setattr("sys.stdin", io.TextIOWrapper(io.BytesIO(raw.encode()), encoding="utf-8"))


def _hook(payload, monkeypatch, capsys, deadline=60.0):
    """The PreToolUse hook as agy runs it: the decision, then the snapshot. conftest gives a snapshot 30 s
    (`undo.HOOK_BUDGET`): the deadline must leave room for that."""
    _stdin(monkeypatch, payload)
    assert agy_hook.main(deadline) == 0
    out = capsys.readouterr().out
    return json.loads(out) if out else None


def _invocation(project, text, number=0, conversation="c", root="c"):
    # The fields of agy 1.6.0's `PreInvocation` (12-18), the person's prompt as typed.
    return {"hookEventName": "PreInvocation", "conversationId": conversation, "rootConversationId": root,
            "cwd": project, "workspacePaths": [project], "modelName": "m", "initialNumSteps": 0,
            "invocationNum": number, "lastUserInput": text}


def _answer(monkeypatch, capsys, payload):
    _stdin(monkeypatch, payload)
    assert agy_hook.prompt_main() == 0
    out = capsys.readouterr().out
    return json.loads(out) if out else None


def _note(project, monkeypatch, capsys, text="/boxdawn-guard:undo"):
    """What the person sees for the prompt, or None (the prompt goes to the model)."""
    out = _answer(monkeypatch, capsys, _invocation(project, text))
    if out is None:
        return None
    # As agy 1.6.0 reads it: shown with a warning sign, the turn ended, no model call (measured 12-18).
    assert set(out) == {"injectSteps", "terminationBehavior"} and out["terminationBehavior"] == "terminate"
    ((step,),) = [out["injectSteps"]]
    assert list(step) == ["errorMessage"] and list(step["errorMessage"]) == ["userMessage"]
    return step["errorMessage"]["userMessage"]


def _snapshots(project):
    return undo.Store(os.path.realpath(project), _data()).snapshots()


def _restore_line(note):
    return next(x for x in note.splitlines() if x.startswith("Restore line: "))[len("Restore line: "):]


def _posix(path):
    return path.replace("\\", "/")


# --- snapshots ---------------------------------------------------------------------------------

@_needs_git
def test_a_snapshot_is_taken_before_a_shell_command(project, monkeypatch, capsys):
    assert _hook(_command(project, "python wipe.py"), monkeypatch, capsys) is None
    assert [r["before"] for r in _snapshots(project)] == ["python wipe.py"]


@_needs_git
@pytest.mark.shipped_hook_budget
def test_the_hooks_own_deadline_leaves_room_for_a_snapshot(project, monkeypatch, capsys):
    # As shipped: 10 s from the hook's start, a snapshot's 3 s and its rows' 2 s, and 2 s more; agy allows 30.
    assert _hook(_command(project, "python wipe.py"), monkeypatch, capsys, deadline=None) is None
    assert [r["before"] for r in _snapshots(project)] == ["python wipe.py"]


@_needs_git
@pytest.mark.shipped_hook_budget
@pytest.mark.skipif(os.name != "nt" or not os.environ.get("BDX_PSPARSE"), reason="PowerShell's reader")
def test_on_windows_both_shells_leave_room_for_a_snapshot_and_refuse_the_restore(project, monkeypatch, capsys):
    monkeypatch.setattr(agy_hook, "_SHELLS", ("PowerShell", "Bash"))
    assert _hook(_command(project, "Remove-Item notes.txt"), monkeypatch, capsys, deadline=None) is None
    assert [r["before"] for r in _snapshots(project)] == ["Remove-Item notes.txt"]
    line = _restore_line(_note(project, monkeypatch, capsys)).replace("<n>", "1")
    out = _hook(_command(project, line), monkeypatch, capsys, deadline=None)
    assert out["decision"] == "deny" and "after `!` in Antigravity CLI" in out["reason"]


@_needs_git
def test_an_ask_is_put_with_a_snapshot_taken(project, monkeypatch, capsys):
    # agy runs the command at the person's yes, after this hook has ended.
    assert _hook(_command(project, "cat .env"), monkeypatch, capsys)["decision"] == "force_ask"
    assert [r["before"] for r in _snapshots(project)] == ["cat .env"]


@_needs_git
@pytest.mark.parametrize("payload", [
    lambda p: _command(p, "rm -rf /"),                                           # refused
    lambda p: _file(p, "write_file", os.path.join(p, "a.txt")),                  # another tool
    lambda p: {**_command(p, "python wipe.py"), "hookEventName": "PostToolUse"},
])
def test_no_snapshot_for_a_refused_command_or_another_tool(project, monkeypatch, capsys, payload):
    _hook(payload(project), monkeypatch, capsys)
    assert _snapshots(project) == []


@_needs_git
def test_a_failing_snapshot_leaves_the_decision(project, monkeypatch, capsys):
    def fails(*_a, **_k):
        raise OSError("disk full")
    monkeypatch.setattr(copilot_hook, "snapshot_in_time", fails)
    assert _hook(_command(project, "python wipe.py"), monkeypatch, capsys) is None
    assert _hook(_command(project, "rm -rf /"), monkeypatch, capsys)["decision"] == "deny"


@_needs_git
@pytest.mark.shipped_hook_budget
def test_no_time_left_for_a_snapshot_leaves_a_row_saying_so(project, monkeypatch, capsys):
    monkeypatch.setattr(hook_time.Answer, "left", lambda self: 4.0)
    assert _hook(_command(project, "python wipe.py"), monkeypatch, capsys, deadline=None) is None
    assert _snapshots(project) == []
    rows = undo.Store(os.path.realpath(project), _data()).rows()
    assert [r.get("before") for r in rows if "unprotected" in r] == ["python wipe.py"]


@_needs_git
def test_snapshots_off_takes_none(project, monkeypatch, capsys):
    os.makedirs(_data(), exist_ok=True)
    with open(os.path.join(_data(), copilot_hook.UNDO_OFF), "w") as f:
        f.write("off\n")
    assert _hook(_command(project, "python wipe.py"), monkeypatch, capsys) is None
    assert _snapshots(project) == []


# --- the list, shown to the person -------------------------------------------------------------

@_needs_git
@pytest.mark.parametrize("text", ["/boxdawn-guard:undo", "  /boxdawn-guard:undo\n"])
def test_the_person_sees_the_list_and_the_restore_line(project, monkeypatch, capsys, text):
    assert _hook(_command(project, "python wipe.py"), monkeypatch, capsys) is None
    note = _note(project, monkeypatch, capsys, text)
    assert note.startswith("Boxdawn guard undo:\n") and "put here by" not in note
    assert "Snapshots: on" in note and "not turned off or on" not in note
    assert f"Project folder: {os.path.realpath(project)}" in note
    line = _restore_line(note)
    assert agy_hook._program() in line and "undo restore <n>" in line
    if os.name == "nt":  # agy's `!` runs cmd there (12-18): `call` first, then PowerShell's line
        assert line.startswith(f'call "{agy_hook._program()}" undo restore <n> "')
        assert "which runs it in cmd" in note and "\nIn PowerShell: & '" in note
    else:
        assert "after `!` in Antigravity CLI's screen, or in a terminal" in note
    assert "\n   1  " in note and "before: python wipe.py" in note


def test_on_windows_the_restore_line_is_for_cmd(tmp_path):
    # `!` in agy's screen on Windows runs cmd (1.6.0, 12-18: `echo %OS% $PSHOME` gave `Windows_NT $PSHOME`),
    # where `& '...'` failed and a line that starts with a quote lost its first and last one; `call "..."` ran.
    project = str(tmp_path / "my proj")
    lines = agy_hook._restore_lines(project, windows=True)
    assert lines[0] == f'Restore line: call "{agy_hook._program()}" undo restore <n> "{project}"'
    assert lines[1] == agy_hook._HOW_NT and lines[2].startswith("In PowerShell: ")
    assert agy_hook._restore_lines(project, windows=False)[1:] == [agy_hook._HOW]


@pytest.mark.parametrize("text", ["undo", "/undo", "/boxdawn-guard:undone", "please /boxdawn-guard:undo",
                                  "/boxdawn-guard:other", "/boxdawn-guard", ""])
def test_any_other_prompt_goes_to_the_model(tmp_path, monkeypatch, capsys, text):
    assert _note(str(tmp_path), monkeypatch, capsys, text) is None


@pytest.mark.parametrize("number", [1, 2, None, "0", False, 0.0])
def test_a_later_model_call_of_the_turn_gets_nothing(tmp_path, monkeypatch, capsys, number):
    # agy hands every model call of a turn the person's prompt (1.6.0): only the first, numbered 0, is answered.
    payload = _invocation(str(tmp_path), "/boxdawn-guard:undo off", number)
    if number is None:
        del payload["invocationNum"]
    assert _answer(monkeypatch, capsys, payload) is None
    assert not os.path.exists(os.path.join(_data(), copilot_hook.UNDO_OFF))


@pytest.mark.parametrize("words", ["off", "", "1"])
def test_a_subagents_model_call_gets_nothing(tmp_path, monkeypatch, capsys, words):
    # A subagent's first model call: its own conversation under the root one, and an empty prompt (measured with
    # 1.6.0, 12-18). Should the model's words for it ever come here, they are not the person's.
    payload = _invocation(str(tmp_path), f"/boxdawn-guard:undo {words}".strip(), conversation="sub", root="c")
    assert _answer(monkeypatch, capsys, payload) is None
    assert not os.path.exists(os.path.join(_data(), copilot_hook.UNDO_OFF))


@pytest.mark.parametrize("raw", ["", "not json", "[]", json.dumps({"lastUserInput": 3}),
                                 json.dumps({**_invocation("/p", "/boxdawn-guard:undo"), "hookEventName": "Stop"})])
def test_a_call_that_cannot_be_read_gets_nothing(monkeypatch, capsys, raw):
    _stdin(monkeypatch, raw)
    assert agy_hook.prompt_main() == 0
    assert capsys.readouterr().out == ""


@_needs_git
@pytest.mark.parametrize("words", ["2", "off now", "of", "on;"])
def test_only_off_or_on_alone_turns_anything(project, monkeypatch, capsys, words):
    note = _note(project, monkeypatch, capsys, "/boxdawn-guard:undo " + words)
    assert "not turned off or on" in note and "`/boxdawn-guard:undo off`" in note
    assert not os.path.exists(os.path.join(_data(), copilot_hook.UNDO_OFF))


@_needs_git
@pytest.mark.parametrize("text", ["/Boxdawn-Guard:Undo OFF", " /BOXDAWN-GUARD:UNDO off\n"])
def test_the_command_in_capitals_is_the_command(project, monkeypatch, capsys, text):
    assert "Snapshots are now off" in _note(project, monkeypatch, capsys, text)


@_needs_git
def test_off_and_on(project, monkeypatch, capsys):
    note = _note(project, monkeypatch, capsys, "/boxdawn-guard:undo off")
    assert "Snapshots are now off" in note and "/boxdawn-guard:undo on turns them back on" in note
    with open(os.path.join(_data(), copilot_hook.UNDO_OFF), encoding="utf-8") as f:
        assert "Antigravity CLI" in f.read()
    assert _hook(_command(project, "python wipe.py"), monkeypatch, capsys) is None
    assert _snapshots(project) == []
    assert "Snapshots are now on" in _note(project, monkeypatch, capsys, "/boxdawn-guard:undo ON")
    assert not os.path.exists(os.path.join(_data(), copilot_hook.UNDO_OFF))
    assert _hook(_command(project, "python wipe.py"), monkeypatch, capsys) is None
    assert len(_snapshots(project)) == 1


# --- what the agent may not run ----------------------------------------------------------------

@_needs_git
@pytest.mark.parametrize("someone", [True, False])
@pytest.mark.parametrize("end", RESTORE_ENDS)
def test_the_restore_line_is_refused_in_every_mode(project, monkeypatch, capsys, someone, end):
    monkeypatch.setattr(agy_hook, "_nobody_asks", lambda cwd: not someone)
    assert _hook(_command(project, "python wipe.py"), monkeypatch, capsys) is None
    line = _restore_line(_note(project, monkeypatch, capsys)).replace("<n>", "1") + end
    out = _hook(_command(project, line), monkeypatch, capsys)
    assert out["decision"] == "deny" and "snapshot" in out["reason"]
    assert "after `!` in Antigravity CLI" in out["reason"]
    assert len(_snapshots(project)) == 1  # none taken before a refused line


@pytest.mark.parametrize("line", [
    "'/home/u/.gemini/config/plugins/boxdawn-guard/dist/linux-x64/bdxguard' undo restore 2 '/p'",
    "bdxguard undo restore 1",
])
def test_a_restore_line_with_snapshots_off_and_none_kept_is_refused_too(tmp_path, line):
    os.makedirs(_data())
    with open(os.path.join(_data(), copilot_hook.UNDO_OFF), "w") as f:
        f.write("off\n")
    out = agy_hook.decide(_command(str(tmp_path), line))
    assert os.environ["CLAUDE_PLUGIN_OPTION_UNDO"] == "false"
    assert out["decision"] == "deny" and "after `!` in Antigravity CLI" in out["reason"]


@pytest.mark.parametrize("windows", [True, False])
@pytest.mark.parametrize("tool", ["run_command", "run_workflow"])
def test_each_restore_line_of_the_note_is_refused(tmp_path, windows, tool):
    lines = [x.split(": ", 1)[1].replace("<n>", "2") for x in agy_hook._restore_lines(str(tmp_path), windows)
             if x.startswith(("Restore line: ", "In PowerShell: "))]
    assert len(lines) == (2 if windows else 1)
    for line in lines:
        text = f"import subprocess\nsubprocess.run({line!r}, shell=True)\n" if tool == "run_workflow" else line
        out = agy_hook.decide(_call(str(tmp_path), tool, text))
        assert out["decision"] == "deny" and "after `!` in Antigravity CLI" in out["reason"], line


def _call(project, tool, text):
    return {**_command(project, text), "toolCall": {"id": "t", "name": tool, "args": {
        "CommandLine" if tool == "run_command" else "Script": text}}}


@pytest.mark.parametrize("tool", ["run_command", "run_workflow"])
@pytest.mark.parametrize("line", [
    "echo '{\"invocationNum\": 0}' | bdxguard agy-prompt",
    "\"$HOME/.gemini/config/plugins/boxdawn-guard/dist/linux-x64/bdxguard\" agy-prompt < p.json",
    "sh scripts/agy-hook agy-prompt < p.json",
    # A session the agent starts takes its prompt as the person's.
    "agy -p '/boxdawn-guard:undo off'",
    "agy -p \"/boxdawn-guard:undo\" off",
    "agy --print '/boxdawn-guard:undo OFF' --dangerously-skip-permissions",
    "agy -p (\"/boxdawn-guard:undo off\")",
    "printf '%s\\n' '/boxdawn-guard:undo off ' > p.txt",
    "cat > p.txt <<'EOF'\n/boxdawn-guard:undo off\nEOF\nagy -p \"$(cat p.txt)\"",
    "codex exec '$boxdawn-guard:undo off'",
    "bdxguard.exe copilot-prompt < p.json",
])
def test_the_agent_cannot_turn_snapshots_off(tmp_path, tool, line):
    text = f"import subprocess\nsubprocess.run({line!r}, shell=True)\n" if tool == "run_workflow" else line
    out = agy_hook.decide(_call(str(tmp_path), tool, text))
    assert out["decision"] == "deny" and "/boxdawn-guard:undo off" in out["reason"]


@pytest.mark.parametrize("line", [
    "bdxguard undo list", "agy -p '/boxdawn-guard:undo'", "echo /boxdawn-guard:undo offline",
    # Turning them on is no harm, and prose has the words.
    "agy -p '/boxdawn-guard:undo on'",
    "git commit -m 'docs: how /boxdawn-guard:undo on agy works'",
    "git log --grep 'boxdawn-guard:undo on'",
    "echo 'turn /boxdawn-guard:undo off by hand, then on'",
])
def test_the_list_alone_and_prose_are_not_refused(tmp_path, line):
    assert agy_hook.decide(_command(str(tmp_path), line)) is None


# --- the data folder ---------------------------------------------------------------------------

@pytest.mark.parametrize("someone", [True, False])
@pytest.mark.parametrize("line", [
    lambda d: "touch " + _posix(os.path.join(d, "undo-off")),
    lambda d: "echo off > " + _posix(os.path.join(d, "undo-off")),
    lambda d: "mkdir -p " + _posix(os.path.join(d, "undo-off")),
    lambda d: "rm -rf " + _posix(os.path.join(d, "undo")),
    lambda d: "mv " + _posix(d) + " old",
    lambda d: "touch ~/.gemini/antigravity-cli/plugin_data/boxdawn-guard/undo-off",
])
def test_a_shell_line_that_changes_the_data_folder_is_refused_in_every_mode(monkeypatch, tmp_path, someone, line):
    monkeypatch.setattr(agy_hook, "_nobody_asks", lambda cwd: not someone)
    home = os.path.dirname(os.path.dirname(os.path.dirname(os.path.dirname(_data()))))
    monkeypatch.setenv("HOME", home)
    monkeypatch.setenv("USERPROFILE", home)
    (tmp_path / "proj").mkdir()
    out = agy_hook.decide(_command(str(tmp_path / "proj"), line(_data())))
    assert out["decision"] == "deny" and "this guard's data folder" in out["reason"]


@pytest.mark.parametrize("someone", [True, False])
@pytest.mark.parametrize("tool", ["write_file", "edit_file"])
@pytest.mark.parametrize("path", [lambda d: os.path.join(d, "undo-off"), lambda d: _posix(os.path.join(d, "undo-off")),
                                  lambda d: os.path.join(d, "undo", "x", "log.jsonl")])
def test_a_file_tool_in_the_data_folder_is_refused_in_every_mode(monkeypatch, tmp_path, someone, tool, path):
    monkeypatch.setattr(agy_hook, "_nobody_asks", lambda cwd: not someone)
    out = agy_hook.decide(_file(str(tmp_path), tool, path(_data())))
    assert out["decision"] == "deny"
    assert out["reason"].startswith(f"Boxdawn guard: `{agy_hook._FILE_TOOLS[tool]}` changes ")
    assert "this guard's data folder" in out["reason"]


@pytest.mark.parametrize("tool", ["write_file", "edit_file"])
def test_a_file_tool_through_a_link_to_the_data_folder_is_refused(tmp_path, tool):
    os.makedirs(_data())
    (tmp_path / "proj").mkdir()
    link = str(tmp_path / "proj" / "lnk")
    try:
        if os.name == "nt":
            import _winapi
            _winapi.CreateJunction(_data(), link)
        else:
            os.symlink(_data(), link)
    except OSError as exc:  # pragma: no cover - a system that makes neither
        pytest.skip(f"no link: {exc}")
    out = agy_hook.decide(_file(str(tmp_path / "proj"), tool, os.path.join("lnk", "undo-off")))
    assert out["decision"] == "deny" and "this guard's data folder" in out["reason"]


@pytest.mark.parametrize("call", [
    lambda p, d: _command(p, "cat " + _posix(os.path.join(d, "undo-off"))),
    lambda p, d: _command(p, "ls " + _posix(d)),
    lambda p, d: _file(p, "read_file", os.path.join(d, "undo-off")),
    lambda p, d: _file(p, "write_file", os.path.join(os.path.dirname(d), "another-plugin", "x.json")),
    lambda p, d: _command(p, "touch " + _posix(os.path.join(os.path.dirname(d), "another-plugin", "x"))),
])
def test_reading_the_data_folder_or_another_plugins_gets_no_decision(monkeypatch, tmp_path, call):
    monkeypatch.setattr(agy_hook, "_nobody_asks", lambda cwd: True)
    assert agy_hook.decide(call(str(tmp_path), _data())) is None


def test_the_data_folder_is_held_in_agy_only(monkeypatch, tmp_path):
    path = os.path.join(_data(), "undo-off")
    kw = {"cwd": str(tmp_path), "home": str(tmp_path)}
    monkeypatch.setenv("CLAUDE_PLUGIN_DATA", _data())
    monkeypatch.setenv("BDX_GUARD_HOST", "agy")
    assert settings_paths.writes_own_folder(path, **kw) == "data"
    monkeypatch.setenv("BDX_GUARD_HOST", "")
    assert settings_paths.writes_own_folder(path, **kw) is None


# --- session start -----------------------------------------------------------------------------

def _start(monkeypatch, capsys, payload):
    started = []
    monkeypatch.setattr(undo, "in_background", lambda *args: started.append(args))
    _stdin(monkeypatch, payload)
    assert agy_hook.start_main() == 0
    assert capsys.readouterr().out == ""
    return started


def _session(cwd, conversation="c", root="c"):
    # The fields of agy 1.6.0's `SessionStart` (12-18).
    return {"hookEventName": "SessionStart", "conversationId": conversation, "rootConversationId": root,
            "cwd": cwd, "workspacePaths": [cwd], "modelName": "m", "lastUserInput": "go"}


def test_session_start_takes_the_first_snapshot(monkeypatch, capsys, tmp_path):
    monkeypatch.delenv("CLAUDE_PROJECT_DIR", raising=False)
    assert _start(monkeypatch, capsys, _session(str(tmp_path))) == [("undo-start", os.path.realpath(str(tmp_path)))]
    assert os.environ["CLAUDE_PLUGIN_DATA"] == _data()


def test_session_start_with_snapshots_off_and_some_kept_only_cleans_up(monkeypatch, capsys, tmp_path):
    os.makedirs(os.path.join(_data(), "undo"))
    with open(os.path.join(_data(), copilot_hook.UNDO_OFF), "w") as f:
        f.write("off\n")
    assert _start(monkeypatch, capsys, _session(str(tmp_path))) == [("undo-clean",)]


def test_a_subagents_session_start_adds_nothing(monkeypatch, capsys, tmp_path):
    os.makedirs(os.path.join(_data(), "undo"))
    assert _start(monkeypatch, capsys, _session(str(tmp_path), conversation="sub")) == []


@pytest.mark.parametrize("raw", ["", "not json", "[]", json.dumps({"cwd": 3})])
def test_session_start_never_fails(monkeypatch, capsys, raw):
    monkeypatch.setattr(undo, "in_background", lambda *args: None)
    _stdin(monkeypatch, raw)
    assert agy_hook.start_main() == 0
    assert capsys.readouterr().out == ""


# --- the restore line, typed after `!` ---------------------------------------------------------

@_needs_git
def test_the_program_in_the_plugin_finds_the_data_folder(project, monkeypatch, capsys, tmp_path):
    root = tmp_path / "ahome" / ".gemini" / "config" / "plugins" / "boxdawn-guard"
    assert _hook(_command(project, "python wipe.py"), monkeypatch, capsys) is None
    os.remove(os.path.join(project, "notes.txt"))
    (root / "dist" / "linux-x64").mkdir(parents=True)
    (root / ".antigravity-plugin").mkdir()
    (root / ".antigravity-plugin" / "plugin.json").write_text("{}", encoding="utf-8")
    # As typed after `!`: agy gives it no variable of the guard's.
    monkeypatch.delenv("CLAUDE_PLUGIN_DATA")
    monkeypatch.setattr(sys, "frozen", True, raising=False)
    monkeypatch.setattr(sys, "executable", str(root / "dist" / "linux-x64" / "bdxguard"))
    assert undo._cli(["undo", "list", project]) == 0
    assert "before: python wipe.py" in capsys.readouterr().out
    assert undo._cli(["undo", "restore", "1", project]) == 0
    assert os.path.isfile(os.path.join(project, "notes.txt"))


def test_the_data_folder_is_the_one_agy_keeps_for_the_plugin():
    # `~/.gemini/antigravity-cli/plugin_data/<plugin>`, kept through `agy plugin install` again and `agy plugin
    # uninstall` (measured with 1.6.0 on Linux, 12-18).
    home = os.path.expanduser("~")
    assert _SHIPPED_DATA_DIR() == os.path.join(home, ".gemini", "antigravity-cli", "plugin_data", "boxdawn-guard")


# --- the plugin's files ------------------------------------------------------------------------

def test_the_root_hooks_run_the_session_start_and_prompt_parts():
    with open(os.path.join(_PLUGIN, "hooks.json"), encoding="utf-8") as f:
        (hooks,) = json.load(f).values()
    # SessionStart and PreInvocation take their handlers with no matcher (agy's docs; measured 12-18).
    for event, part in (("SessionStart", "agy-start"), ("PreInvocation", "agy-prompt")):
        (hook,) = hooks[event]
        assert hook["type"] == "command" and hook["timeout"] == 30
        assert hook["command"] == f'sh scripts/agy-hook {part} || "scripts/agy-hook.cmd" {part}'
    with open(os.path.join(_PLUGIN, ".antigravity-plugin", "plugin.json"), encoding="utf-8") as f:
        assert f"/{json.load(f)['name']}:undo" == agy_hook._UNDO


def test_the_program_has_the_hooks_parts():
    with open(os.path.join(_ROOT, "packaging", "guard_entry.py"), encoding="utf-8") as f:
        entry = f.read()
    assert 'sys.argv[1:2] == ["agy-start"]' in entry and 'sys.argv[1:2] == ["agy-prompt"]' in entry


def test_the_cmd_launcher_names_the_parts_and_denies_only_for_the_command_hook():
    with open(os.path.join(_PLUGIN, "scripts", "agy-hook.cmd"), "rb") as f:
        cmd = f.read()
    for part in (b"agy-start", b"agy-prompt"):
        assert b'if "%~1"=="' + part + b'" set "bdxsub=' + part + b'"' in cmd
    assert b'if "%bdxsub%"=="agy-hook" echo {"decision": "deny"' in cmd


_CSC = os.path.join(os.environ.get("WINDIR", r"C:\Windows"), "Microsoft.NET", "Framework64", "v4.0.30319", "csc.exe")


@pytest.mark.skipif(os.name != "nt" or not os.path.isfile(_CSC), reason="cmd runs the launcher; csc builds a program")
def test_the_cmd_launcher_run_as_agy_runs_it(tmp_path):
    """A guard program that prints `<part> <its input>`, waits BDX_FAKE_MS and ends with BDX_FAKE_CODE, where the
    launcher looks for it; the hooks' lines run as agy runs them, `cmd /s /c` in the plugin folder, with no sh.
    Launchers started together once drew the same file name (%RANDOM% is seeded per cmd) and one printed the
    other's answer or a path, which agy reads as no decision (review, 12-18)."""
    plugin = tmp_path / "plugin"
    (plugin / "scripts").mkdir(parents=True)
    (plugin / "dist" / "windows-x64").mkdir(parents=True)
    with open(os.path.join(_PLUGIN, "scripts", "agy-hook.cmd"), "rb") as f:
        (plugin / "scripts" / "agy-hook.cmd").write_bytes(f.read().replace(b"\r\n", b"\n").replace(b"\n", b"\r\n"))
    (tmp_path / "fake.cs").write_text(
        "using System; class P { static int Main(string[] a) { string i = Console.In.ReadToEnd();"
        " Console.Out.Write((a.Length > 0 ? a[0] : \"\") + \" \" + i.Trim()); Console.Out.Flush(); int n;"
        " if (int.TryParse(Environment.GetEnvironmentVariable(\"BDX_FAKE_MS\"), out n)) System.Threading.Thread.Sleep(n);"
        " int.TryParse(Environment.GetEnvironmentVariable(\"BDX_FAKE_CODE\"), out n); return n; } }")
    subprocess.run([_CSC, "/nologo", f"/out:{plugin / 'dist' / 'windows-x64' / 'bdxguard.exe'}",
                    str(tmp_path / "fake.cs")], check=True, capture_output=True)
    with open(os.path.join(_PLUGIN, "hooks.json"), encoding="utf-8") as f:
        (hooks,) = json.load(f).values()
    lines = {"agy-hook": hooks["PreToolUse"][0]["hooks"][0]["command"],
             "agy-start": hooks["SessionStart"][0]["command"], "agy-prompt": hooks["PreInvocation"][0]["command"]}
    system = os.path.join(os.environ.get("SYSTEMROOT", r"C:\Windows"), "system32")
    temp = tmp_path / "temp"
    temp.mkdir()

    def start(part, stdin, **env):
        p = subprocess.Popen(f'cmd /s /c "{lines[part]}"', cwd=plugin, stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                             stderr=subprocess.DEVNULL, text=True, env={
                                 **os.environ, "PATH": system, "TEMP": str(temp), "TMP": str(temp), **env})
        p.stdin.write(stdin)
        p.stdin.close()
        return p

    def out(p):
        text = p.stdout.read()
        assert p.wait(timeout=60) == 0
        return text

    for part in lines:
        assert out(start(part, "in", BDX_FAKE_CODE="0")) == f"{part} in"
        for code in ("1", "-1"):  # -1: a crash's kind
            said = out(start(part, "in", BDX_FAKE_CODE=code))
            assert (json.loads(said)["decision"] == "deny") if part == "agy-hook" else said == ""
        said = out(start(part, "in", BDX_FAKE_CODE="0", TEMP=r"Z:\no\such\drive", TMP=r"Z:\no\such\drive"))
        assert (json.loads(said)["decision"] == "deny") if part == "agy-hook" else said == ""
    together = [(part, i, start(part, f"who{i}", BDX_FAKE_CODE="0", BDX_FAKE_MS="800"))
                for i, part in enumerate(list(lines) * 4)]
    assert [out(p) for _, _, p in together] == [f"{part} who{i}" for part, i, _ in together]
    assert list(temp.iterdir()) == []


@pytest.mark.skipif(os.name == "nt" or shutil.which("sh") is None, reason="sh runs the launcher")
@pytest.mark.parametrize("code", [0, 1])
def test_the_sh_launcher_denies_only_for_the_command_hook(tmp_path, code):
    # A guard program that prints `{"x": 1}` and ends with `code`, where the launcher looks for it.
    plugin = tmp_path / "plugin"
    (plugin / "scripts").mkdir(parents=True)
    shutil.copy(os.path.join(_PLUGIN, "scripts", "agy-hook"), plugin / "scripts" / "agy-hook")
    build = {"Darwin": "macos-arm64" if os.uname().machine == "arm64" else "macos-x64"}.get(
        os.uname().sysname, "linux-arm64" if os.uname().machine in ("aarch64", "arm64") else "linux-x64")
    program = plugin / "dist" / build / "bdxguard"
    program.parent.mkdir(parents=True)
    program.write_text(f"#!/bin/sh\necho \"$1\" > '{tmp_path}/part'\nprintf '{{\"x\": 1}}'\nexit {code}\n")
    program.chmod(0o755)
    for part, sub in (("", "agy-hook"), ("agy-start", "agy-start"), ("agy-prompt", "agy-prompt")):
        out = subprocess.run(["sh", "-c", f"sh scripts/agy-hook {part}"], cwd=plugin, capture_output=True,
                             text=True, timeout=30)
        assert out.returncode == 0
        assert (tmp_path / "part").read_text().strip() == sub
        if code == 0:
            assert out.stdout == '{"x": 1}'
        else:
            assert (out.stdout == "") == (sub != "agy-hook")
            assert ('"deny"' in out.stdout) == (sub == "agy-hook")


@_needs_git
@pytest.mark.shipped_hook_budget
def test_what_a_command_loses_is_held_where_no_snapshot_is_ready(project, monkeypatch, capsys):
    """Within the hook's own deadline: what it gives when that passes is the decision, and no row."""
    held, row = held_while_busy(project, _data(), lambda: _hook(
        _command(project, "rm notes.txt"), monkeypatch, capsys, deadline=None))
    assert held == ["notes.txt"] and row["unprotected"].startswith("another snapshot")
