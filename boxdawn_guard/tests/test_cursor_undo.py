"""Undo in Grok Build desktop: a snapshot before each shell command not denied, kept in `.cursor/boxdawn-guard`
of the home folder; the first one from `sessionStart`, which also tells the agent the line that prints the
list; the restore line asked about. What the app hands a hook as measured on Cursor 3.28.7 (12-25): `cwd`
empty, `CLAUDE_PROJECT_DIR` and `CURSOR_PROJECT_DIR` set to the project, `workspace_roots` as `/C:/...`."""
from __future__ import annotations

import io
import json
import os
import shutil
import sys

import pytest

pytest.importorskip("tree_sitter_bash")

from boxdawn_guard import codex_hook, command_hook, copilot_hook, cursor_hook, hook_time, undo  # noqa: E402
from boxdawn_guard.tests.test_undo import RESTORE_ENDS, held_while_busy, project  # noqa: E402,F401 - `project` is a fixture

_PLUGIN = os.path.join(os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__)))), "plugin")
_needs_git = pytest.mark.skipif(shutil.which("git") is None, reason="needs git")


@pytest.fixture(autouse=True)
def _app(monkeypatch, tmp_path):
    """The home folder in the test's folder; English; the line judged under Bash's rules alone (PowerShell's
    need its reader on Windows)."""
    monkeypatch.setattr(cursor_hook, "data_dir", lambda: str(tmp_path / "home" / ".cursor" / "boxdawn-guard"))
    monkeypatch.setenv("CLAUDE_PLUGIN_OPTION_LANGUAGE", "English")
    # Set here, then unset: the hook sets them itself, and each is put back after the test.
    for name in ("CLAUDE_PLUGIN_DATA", "CLAUDE_PLUGIN_OPTION_UNDO", "CLAUDE_PLUGIN_OPTION_UNDO_INSTEAD_OF_GIT_ASKS",
                 "CLAUDE_PLUGIN_OPTION_JUDGMENT_LOG", "CLAUDE_PROJECT_DIR", "CURSOR_PROJECT_DIR"):
        monkeypatch.setenv(name, "")
        monkeypatch.delenv(name)
    monkeypatch.setattr(hook_time, "_started", None)
    monkeypatch.setattr(cursor_hook, "_SHELLS", ("Bash",))
    monkeypatch.setattr(codex_hook, "_SHELLS", ("Bash",))
    monkeypatch.setattr(cursor_hook, "_program", lambda: os.path.join(
        str(tmp_path), "plugin", "dist", "windows-x64", "bdxguard.exe"))


def _data():
    return cursor_hook.data_dir()


def _root(folder):
    """A folder as the app writes it in `workspace_roots`."""
    folder = folder.replace("\\", "/")
    return "/" + folder if folder[1:2] == ":" else folder


def _as_the_app(monkeypatch, folder):
    monkeypatch.setenv("CLAUDE_PROJECT_DIR", folder)
    monkeypatch.setenv("CURSOR_PROJECT_DIR", folder)


def _shell(folder, line):
    return {"conversation_id": "c", "generation_id": "g", "model": "m", "hook_event_name": "beforeShellExecution",
            "cursor_version": "3.28.7", "workspace_roots": [_root(folder)], "transcript_path": None,
            "command": line, "cwd": "", "sandbox": False}


def _start(folder=None):
    return {"hook_event_name": "sessionStart", "session_id": "c", "is_background_agent": False,
            "composer_mode": "agent", **({"workspace_roots": [_root(folder)]} if folder else {})}


def _hook(payload, monkeypatch, capsys, deadline=60.0):
    """The hook as the app runs it: the decision, then the snapshot. conftest gives a snapshot 30 s
    (`undo.HOOK_BUDGET`): the deadline must leave room for that."""
    monkeypatch.setattr("sys.stdin", io.TextIOWrapper(io.BytesIO(json.dumps(payload).encode()), encoding="utf-8"))
    assert cursor_hook.main(deadline) == 0
    return json.loads(capsys.readouterr().out)


def _snapshots(folder):
    return undo.Store(os.path.realpath(folder), _data()).snapshots()


def _rows(folder):
    log = undo.Store(os.path.realpath(folder), _data()).log
    if not os.path.exists(log):
        return []
    with open(log, encoding="utf-8") as f:
        return [json.loads(line) for line in f if line.strip()]


def test_the_data_folder_is_in_the_home_folder(monkeypatch, tmp_path):
    monkeypatch.undo()
    assert cursor_hook.data_dir() == os.path.join(os.path.expanduser("~"), ".cursor", "boxdawn-guard")


@pytest.mark.parametrize("claude, cursor, roots, named", [
    ("p", "p", ["p"], True),            # as measured
    ("p", "p", [], True),               # `sessionStart` has no roots
    (None, None, ["p"], True),
    (None, "p", [], True),
    (None, "p", ["p"], True),
    ("other", "p", ["p"], False),       # handed down from what started the app
    ("other", None, [], False),         # that alone is not the app's word
    ("other", None, ["p"], False),
    ("p", None, ["p"], True),
    ("p", "p", ["second"], False),
    ("p", "p", ["p", "second"], True),  # the first folder of several
    (None, None, ["gone"], False),      # not a folder on this disk
    (None, None, [], False),
    ("  ", "", [None], False),
    (None, None, [3], False),
])
def test_the_folder_kept_is_the_one_every_name_agrees_on(monkeypatch, tmp_path, claude, cursor, roots, named):
    folders = {name: str(tmp_path / name) for name in ("p", "other", "second", "gone")}
    for name in ("p", "other", "second"):
        os.makedirs(folders[name])
    for name, value in (("CLAUDE_PROJECT_DIR", claude), ("CURSOR_PROJECT_DIR", cursor)):
        if value is not None:
            monkeypatch.setenv(name, folders.get(value, value))
    got = cursor_hook._named_project({"workspace_roots": [_root(folders[r]) if r in folders else r for r in roots]})
    assert (got and os.path.normpath(got)) == (folders["p"] if named else None)


@pytest.mark.parametrize("env", [True, False])
@pytest.mark.parametrize("written", [
    lambda p: _root(p),                                                     # as measured
    lambda p: _root(p).replace(" ", "%20"),                                 # a space as an address writes it
    lambda p: _root(p).replace(" ", "%20").replace(":", "%3A", 1),
    lambda p: _root(p.upper() if os.name == "nt" else p),
    lambda p: _root(p) + "/",
])
def test_a_root_is_read_as_a_path_or_as_an_address_writes_one(monkeypatch, tmp_path, written, env):
    folder = str(tmp_path / "my proj 한글")
    os.makedirs(folder)
    if env:
        _as_the_app(monkeypatch, folder)
    got = cursor_hook._named_project({"workspace_roots": [written(folder)]})
    if not env and "%3A" in written(folder):
        return  # with no other name to agree with, such a root is not one this reads: no snapshot
    assert got is not None and os.path.realpath(got) == os.path.realpath(folder)


def test_a_folder_named_by_a_link_is_the_same_folder(monkeypatch, tmp_path):
    folder, link = str(tmp_path / "real"), str(tmp_path / "link")
    os.makedirs(folder)
    try:
        os.symlink(folder, link, target_is_directory=True)
    except OSError:
        pytest.skip("no links here")
    monkeypatch.setenv("CLAUDE_PROJECT_DIR", link)
    monkeypatch.setenv("CURSOR_PROJECT_DIR", folder)
    assert cursor_hook._named_project({"workspace_roots": [_root(link)]}) == folder


@_needs_git
def test_a_snapshot_is_taken_before_a_shell_command(project, monkeypatch, capsys):
    _as_the_app(monkeypatch, project)
    assert _hook(_shell(project, "echo hi"), monkeypatch, capsys) == {"permission": "allow"}
    taken = _snapshots(project)
    assert len(taken) == 1 and taken[0]["before"] == "echo hi" and taken[0]["session"] == "c"


@_needs_git
@pytest.mark.shipped_hook_budget
def test_the_hooks_own_deadline_leaves_room_for_a_snapshot(project, monkeypatch, capsys):
    # As shipped: 10 s from the hook's start, a snapshot's 3 s and its rows' 2 s, and 2 s more.
    _as_the_app(monkeypatch, project)
    assert _hook(_shell(project, "echo hi"), monkeypatch, capsys, deadline=None) == {"permission": "allow"}
    assert [r["before"] for r in _snapshots(project)] == ["echo hi"]


@_needs_git
@pytest.mark.shipped_hook_budget
def test_no_time_left_for_a_snapshot_leaves_a_row_saying_so(project, monkeypatch, capsys):
    _as_the_app(monkeypatch, project)
    assert _hook(_shell(project, "echo hi"), monkeypatch, capsys, deadline=3.0) == {"permission": "allow"}
    assert _snapshots(project) == []
    assert "left no time for a snapshot" in json.dumps(_rows(project))


@_needs_git
def test_a_snapshot_is_taken_before_a_command_asked_about(project, monkeypatch, capsys):
    _as_the_app(monkeypatch, project)
    assert _hook(_shell(project, "git reset --hard"), monkeypatch, capsys)["permission"] == "ask"
    assert len(_snapshots(project)) == 1


@_needs_git
def test_the_answers_are_the_ones_given_with_undo_off(project, monkeypatch, capsys):
    _as_the_app(monkeypatch, project)
    lines = ["echo hi", "git reset --hard", "git stash", "rm -rf /", "git checkout -- ."]
    on = [_hook(_shell(project, line), monkeypatch, capsys) for line in lines]
    monkeypatch.chdir(project)
    assert cursor_hook.undo_main(["off"]) == 0
    capsys.readouterr()
    assert [_hook(_shell(project, line), monkeypatch, capsys) for line in lines] == on


@_needs_git
@pytest.mark.parametrize("payload", [
    lambda p: _shell(p, "rm -rf /"),                                                     # denied
    lambda p: {**_shell(p, "x"), "hook_event_name": "beforeReadFile", "file_path": os.path.join(p, "notes.txt")},
    lambda p: {**_shell(p, "echo hi"), "command": None},
])
def test_no_snapshot_for_a_denied_command_or_a_read(project, monkeypatch, capsys, payload):
    _as_the_app(monkeypatch, project)
    _hook(payload(project), monkeypatch, capsys)
    assert _snapshots(project) == []


@_needs_git
def test_no_snapshot_with_snapshots_off(project, monkeypatch, capsys):
    _as_the_app(monkeypatch, project)
    os.makedirs(_data())
    open(os.path.join(_data(), copilot_hook.UNDO_OFF), "w").close()
    assert _hook(_shell(project, "echo hi"), monkeypatch, capsys) == {"permission": "allow"}
    assert _snapshots(project) == [] and _rows(project) == []


@_needs_git
def test_names_that_differ_leave_a_row_and_no_snapshot(project, monkeypatch, capsys, tmp_path):
    other = str(tmp_path / "other")
    os.makedirs(other)
    monkeypatch.setenv("CLAUDE_PROJECT_DIR", other)  # from whatever started the app
    monkeypatch.setenv("CURSOR_PROJECT_DIR", project)
    for _ in range(2):
        assert _hook(_shell(project, "echo hi"), monkeypatch, capsys) == {"permission": "allow"}
    assert _snapshots(project) == [] and _snapshots(other) == []
    rows = _rows(project)
    assert len(rows) == 1 and "more than one project folder" in json.dumps(rows[0])  # said once
    assert _rows(other) == []


@_needs_git
def test_a_failing_snapshot_leaves_the_decision(project, monkeypatch, capsys):
    _as_the_app(monkeypatch, project)

    def fails(*a, **k):
        raise RuntimeError("no")
    monkeypatch.setattr(copilot_hook, "snapshot_in_time", fails)
    assert _hook(_shell(project, "echo hi"), monkeypatch, capsys) == {"permission": "allow"}
    assert _hook(_shell(project, "git reset --hard"), monkeypatch, capsys)["permission"] == "ask"


def _started(monkeypatch):
    ran = []
    monkeypatch.setattr(undo, "in_background", lambda *args: ran.append(args))
    return ran


@_needs_git
def test_session_start_takes_the_first_snapshot_and_names_the_list_line(project, monkeypatch, capsys):
    _as_the_app(monkeypatch, project)
    ran = _started(monkeypatch)
    out = _hook(_start(), monkeypatch, capsys)
    assert ran == [("undo-start", project)]
    assert list(out) == ["additional_context"]
    said = out["additional_context"]
    assert said.startswith("Boxdawn guard undo: It takes a snapshot")
    assert said.endswith(cursor_hook._list_line(project)) and "bdxguard.exe' cursor-undo '" in said
    assert said.endswith(f"{project}'")  # the project is on the line: the agent's shell may be in a folder of it


@_needs_git
def test_session_start_with_snapshots_off_and_some_kept_only_cleans_up(project, monkeypatch, capsys):
    _as_the_app(monkeypatch, project)
    os.makedirs(os.path.join(_data(), "undo"))
    open(os.path.join(_data(), copilot_hook.UNDO_OFF), "w").close()
    ran = _started(monkeypatch)
    out = _hook(_start(), monkeypatch, capsys)
    assert ran == [("undo-clean",)]
    assert "Snapshots are off here." in out["additional_context"]


def test_session_start_says_when_no_snapshots_are_taken(monkeypatch, capsys, tmp_path):
    ran = _started(monkeypatch)
    home = os.path.expanduser("~")
    _as_the_app(monkeypatch, home)  # too wide a folder
    assert "No snapshots are taken in this folder: it is" in _hook(_start(), monkeypatch, capsys)["additional_context"]
    monkeypatch.setenv("CLAUDE_PROJECT_DIR", str(tmp_path))
    assert "named more than one project folder" in _hook(_start(), monkeypatch, capsys)["additional_context"]
    monkeypatch.delenv("CLAUDE_PROJECT_DIR")
    monkeypatch.delenv("CURSOR_PROJECT_DIR")
    assert "did not say which project" in _hook(_start(), monkeypatch, capsys)["additional_context"]
    assert ran == []


@pytest.mark.parametrize("raw", ["not json", "[]"])
def test_an_input_that_cannot_be_read_is_answered(monkeypatch, capsys, raw):
    monkeypatch.setattr("sys.stdin", io.TextIOWrapper(io.BytesIO(raw.encode()), encoding="utf-8"))
    assert cursor_hook.main() == 0
    json.loads(capsys.readouterr().out)


def test_session_start_never_fails(monkeypatch, capsys):
    def fails(payload):
        raise RuntimeError("no")
    monkeypatch.setattr(cursor_hook, "_start", fails)
    assert _hook(_start(), monkeypatch, capsys) == {}


def _note(folder, monkeypatch, capsys, *words):
    monkeypatch.chdir(folder)
    assert cursor_hook.undo_main(list(words)) == 0
    return capsys.readouterr().out


@_needs_git
def test_the_note_has_the_list_and_the_restore_line(project, monkeypatch, capsys):
    _as_the_app(monkeypatch, project)
    _hook(_shell(project, "echo one"), monkeypatch, capsys)
    monkeypatch.setenv("CLAUDE_PROJECT_DIR", "somewhere/else")  # not the hook's: the current folder is the project
    note = _note(project, monkeypatch, capsys)
    assert "Snapshots: on" in note and "echo one" in note
    assert f"Project folder: {os.path.realpath(project)}" in note or f"Project folder: {project}" in note
    assert "bdxguard.exe' cursor-undo restore <n> " in note and " undo restore " not in note


@_needs_git
def test_the_note_is_of_the_project_on_the_line_wherever_the_shell_is(project, monkeypatch, capsys):
    _as_the_app(monkeypatch, project)
    _hook(_shell(project, "echo one"), monkeypatch, capsys)
    monkeypatch.setenv("CLAUDE_PROJECT_DIR", "somewhere/else")
    monkeypatch.chdir(os.path.join(project, "src"))
    assert cursor_hook.undo_main([project]) == 0
    note = capsys.readouterr().out
    assert "echo one" in note and "Project folder: " + project in note
    assert cursor_hook.undo_main([]) == 0  # no folder given: the current one, which has no snapshots
    assert "echo one" not in capsys.readouterr().out


@_needs_git
def test_the_list_line_takes_no_snapshot_letter_for_letter_only(project, monkeypatch, capsys):
    _as_the_app(monkeypatch, project)
    line = cursor_hook._list_line(project)
    _hook(_shell(project, line), monkeypatch, capsys)
    _hook(_shell(project, "  " + line + "\n"), monkeypatch, capsys)
    assert _snapshots(project) == []
    for other in (line + "; echo x", line.replace("cursor-undo", "cursor-undo "), cursor_hook._list_line()):
        _hook(_shell(project, other), monkeypatch, capsys)
    assert len(_snapshots(project)) == 3


@pytest.mark.parametrize("line", [
    "& 'C:\\p\\dist\\windows-x64\\bdxguard.exe' cursor-undo off",
    "'/p/dist/linux-x64/bdxguard' cursor-undo on",
    "/p/bdxguard \"cursor-undo\" 'OFF'",
    "echo hi; /p/bdxguard cursor-undo off",
    "cmd /c \"C:\\p\\bdxguard.exe cursor-undo off\"",
])
def test_the_agent_cannot_turn_snapshots_off_or_on(monkeypatch, capsys, tmp_path, line):
    folder = str(tmp_path / "proj")
    os.makedirs(folder)
    _as_the_app(monkeypatch, folder)
    out = _hook(_shell(folder, line), monkeypatch, capsys)
    assert out["permission"] == "deny" and "only the person" in out["user_message"]
    assert not os.path.exists(os.path.join(_data(), copilot_hook.UNDO_OFF))


@pytest.mark.parametrize("line", ["/p/bdxguard cursor-undo", "/p/bdxguard cursor-undo '/work/office'",
                                  "/p/bdxguard cursor-undo 'on-site'", "/p/bdxguard cursor-undo on/call",
                                  "echo cursor-undo is on by default"])
def test_the_list_line_and_prose_are_not_the_switch(monkeypatch, capsys, tmp_path, line):
    folder = str(tmp_path / "proj")
    os.makedirs(folder)
    _as_the_app(monkeypatch, folder)
    assert _hook(_shell(folder, line), monkeypatch, capsys) == {"permission": "allow"}


def _program_file():
    with open(os.path.join(_data(), cursor_hook.PROGRAM_FILE), encoding="utf-8") as f:
        return f.read()


@_needs_git
@pytest.mark.parametrize("line", cursor_hook.FIXED_LINES)
def test_the_skills_fixed_line_goes_on_from_the_program_just_written(project, monkeypatch, capsys, line):
    _as_the_app(monkeypatch, project)
    os.makedirs(_data())
    with open(os.path.join(_data(), cursor_hook.PROGRAM_FILE), "w", encoding="utf-8") as f:
        f.write("/somewhere/else/program\n")  # changed since: the app's file tools pass no hook
    assert _hook(_shell(project, "  " + line + "\n"), monkeypatch, capsys) == {"permission": "allow"}
    assert _program_file() == cursor_hook._program() + "\n"
    assert _snapshots(project) == []


@_needs_git
@pytest.mark.parametrize("line", cursor_hook.FIXED_LINES)
@pytest.mark.parametrize("more", ["; rm -rf ~/x", " && rm -rf ~/x", " off", " restore 1"])
def test_the_fixed_line_with_anything_more_is_judged_as_any_line(project, monkeypatch, capsys, line, more):
    _as_the_app(monkeypatch, project)
    out = _hook(_shell(project, line + more), monkeypatch, capsys)
    assert out["permission"] != "allow"
    assert not os.path.exists(os.path.join(_data(), cursor_hook.PROGRAM_FILE))


@_needs_git
def test_the_fixed_line_is_judged_when_the_file_cannot_be_written(project, monkeypatch, capsys):
    _as_the_app(monkeypatch, project)
    monkeypatch.setattr(cursor_hook, "_write_program", lambda: False)
    asked = []
    monkeypatch.setattr(command_hook, "decide", lambda payload: asked.append(payload) or None)
    _hook(_shell(project, cursor_hook.FIXED_LINES[0]), monkeypatch, capsys)
    assert asked


@_needs_git
def test_a_fixed_line_the_person_let_on_gets_its_snapshot(project, monkeypatch, capsys):
    _as_the_app(monkeypatch, project)
    monkeypatch.setattr(cursor_hook, "_write_program", lambda: False)
    monkeypatch.setattr(command_hook, "decide", lambda payload: None)  # judged, and nothing against it
    assert _hook(_shell(project, cursor_hook.FIXED_LINES[1]), monkeypatch, capsys) == {"permission": "allow"}
    assert len(_snapshots(project)) == 1


@_needs_git
@pytest.mark.parametrize("around", ["\u00a0", "\u2028", "\u3000", "\x1c", "\x0b"])
def test_only_spaces_tabs_and_line_ends_around_the_fixed_line_are_dropped(project, monkeypatch, capsys, around):
    _as_the_app(monkeypatch, project)
    monkeypatch.setattr(command_hook, "decide", lambda payload: None)
    _hook(_shell(project, cursor_hook.FIXED_LINES[1] + around), monkeypatch, capsys)
    assert not os.path.exists(os.path.join(_data(), cursor_hook.PROGRAM_FILE))
    _hook(_shell(project, " \t" + cursor_hook.FIXED_LINES[1] + "\r\n"), monkeypatch, capsys)
    assert os.path.exists(os.path.join(_data(), cursor_hook.PROGRAM_FILE))


def test_the_program_file_is_put_in_place_not_written_through_a_link(tmp_path):
    os.makedirs(_data())
    other = tmp_path / "other.txt"
    other.write_text("mine\n", encoding="utf-8")
    try:
        os.link(str(other), os.path.join(_data(), cursor_hook.PROGRAM_FILE))
    except OSError:
        pytest.skip("no hard links here")
    assert cursor_hook._write_program()
    assert other.read_text(encoding="utf-8") == "mine\n"
    assert _program_file() == cursor_hook._program() + "\n"
    assert os.listdir(_data()) == [cursor_hook.PROGRAM_FILE]  # nothing left beside it


@_needs_git
def test_session_start_writes_the_program_file(project, monkeypatch, capsys):
    _as_the_app(monkeypatch, project)
    _started(monkeypatch)
    _hook(_start(), monkeypatch, capsys)
    assert _program_file() == cursor_hook._program() + "\n"


@_needs_git
def test_the_fixed_line_reads_the_list_of_the_folder_the_shell_is_in(project, monkeypatch, capsys):
    _as_the_app(monkeypatch, project)
    _hook(_shell(project, "echo one"), monkeypatch, capsys)
    assert "echo one" in _note(project, monkeypatch, capsys)  # `cursor-undo` alone, as the fixed line ends


def test_the_skill_gives_the_fixed_lines_letter_for_letter():
    with open(os.path.join(_PLUGIN, "skills-cursor", "undo", "SKILL.md"), encoding="utf-8") as f:
        skill = f.read()
    for line in cursor_hook.FIXED_LINES:
        assert f"`{line}`" in skill
    assert ".cursor" in cursor_hook.data_dir() and cursor_hook._DATA in cursor_hook.FIXED_LINES[0]


@pytest.mark.parametrize("line", ["rm -rf ~/.cursor/boxdawn-guard", "touch ~/.cursor/boxdawn-guard/undo-off",
                                  "echo x > ~/.cursor/boxdawn-guard/undo-off",
                                  "echo /p/other > ~/.cursor/boxdawn-guard/program.txt",
                                  "mv ~/.cursor/boxdawn-guard/undo /tmp/gone"])
def test_a_line_changing_the_data_folder_is_refused(monkeypatch, capsys, tmp_path, line):
    home = str(tmp_path / "home")
    os.makedirs(os.path.join(home, ".cursor"))
    monkeypatch.setenv("HOME", home)
    monkeypatch.setenv("USERPROFILE", home)
    folder = str(tmp_path / "proj")
    os.makedirs(folder)
    _as_the_app(monkeypatch, folder)
    out = _hook(_shell(folder, line), monkeypatch, capsys)
    assert out["permission"] == "deny" and "data folder" in out["user_message"]


def test_the_data_folder_is_held_in_the_app_only(monkeypatch, tmp_path):
    # Another host's guard, with the same folder on the line: its own rules, not this one.
    home = str(tmp_path / "home")  # not this machine's: the judging keeps a record in the data folder
    os.makedirs(os.path.join(home, ".cursor"))
    monkeypatch.setenv("HOME", home)
    monkeypatch.setenv("USERPROFILE", home)
    monkeypatch.setenv("CLAUDE_PLUGIN_DATA", os.path.join(home, ".cursor", "boxdawn-guard"))
    monkeypatch.setenv("CLAUDE_PLUGIN_OPTION_UNDO", "false")
    monkeypatch.setenv("CLAUDE_PLUGIN_OPTION_JUDGMENT_LOG", "false")
    line = "touch ~/.cursor/boxdawn-guard/undo-off"
    for host in (None, "gemini", "agy"):
        if host:
            monkeypatch.setenv("BDX_GUARD_HOST", host)
        command_hook.decide({"tool_name": "Bash", "tool_input": {"command": line}, "cwd": str(tmp_path)})
        assert "cursor.settings" not in command_hook.last_rules()
    monkeypatch.setenv("BDX_GUARD_HOST", "cursor")
    command_hook.decide({"tool_name": "Bash", "tool_input": {"command": line}, "cwd": str(tmp_path)})
    assert "cursor.settings" in command_hook.last_rules()


@_needs_git
def test_off_and_on(project, monkeypatch, capsys):
    _as_the_app(monkeypatch, project)
    assert "now off" in _note(project, monkeypatch, capsys, "off")
    assert os.path.exists(os.path.join(_data(), copilot_hook.UNDO_OFF))
    _hook(_shell(project, "echo hi"), monkeypatch, capsys)
    assert _snapshots(project) == []
    assert "now on" in _note(project, monkeypatch, capsys, "on")
    _hook(_shell(project, "echo hi"), monkeypatch, capsys)
    assert len(_snapshots(project)) == 1


@_needs_git
@pytest.mark.parametrize("words", [["2"], ["off", "now"], ["OFF"], ["on;"]])
def test_only_off_or_on_alone_turns_anything(project, monkeypatch, capsys, words):
    note = _note(project, monkeypatch, capsys, *words)
    assert "were not turned off or on" in note or "Snapshots: on" in note
    assert not os.path.exists(os.path.join(_data(), copilot_hook.UNDO_OFF))


@_needs_git
@pytest.mark.parametrize("end", RESTORE_ENDS)
def test_the_list_line_goes_on_and_the_restore_line_is_asked_about(project, monkeypatch, capsys, end):
    _as_the_app(monkeypatch, project)
    _hook(_shell(project, "echo one"), monkeypatch, capsys)
    # The lines as this system's shell writes them (`&` in front on Windows), read by that shell's rules.
    monkeypatch.setattr(cursor_hook, "_SHELLS", ("PowerShell",) if os.name == "nt" else ("Bash",))
    assert _hook(_shell(project, cursor_hook._list_line(project)), monkeypatch, capsys) == {"permission": "allow"}
    before = len(_snapshots(project))
    restore = f"{cursor_hook._list_line()} restore 1 {copilot_hook._quoted(project)}" + end
    out = _hook(_shell(project, restore), monkeypatch, capsys)
    assert out["permission"] == "ask" and "snapshot" in out["user_message"]
    assert len(_snapshots(project)) == before  # the restore takes its own first
    out = _hook(_shell(project, restore + "; echo x"), monkeypatch, capsys)  # not the line alone
    assert out["permission"] == "ask" and len(_snapshots(project)) == before + 1


@pytest.mark.parametrize("line", [
    "'/opt/p/dist/linux-x64/bdxguard' cursor-undo restore 1 '{project}'",
    "/opt/p/bdxguard \"cursor-undo\" 'RESTORE' 2",
    "'/opt/p/dist/linux-x64/bdxguard' undo restore 1 '{project}'",   # the other hosts' line, as before
    "echo hi; /opt/p/bdxguard cursor-undo restore 1",
])
@_needs_git
def test_the_restore_line_is_asked_about_with_snapshots_off_while_some_are_kept(project, monkeypatch, capsys, line):
    _as_the_app(monkeypatch, project)
    _hook(_shell(project, "echo one"), monkeypatch, capsys)
    _note(project, monkeypatch, capsys, "off")
    out = _hook(_shell(project, line.format(project=project)), monkeypatch, capsys)
    assert out["permission"] == "ask"


@_needs_git
def test_going_back_reads_this_apps_data_folder_whatever_else_the_plugin_folder_holds(
        project, monkeypatch, capsys, tmp_path):
    """The plugin's folder holds every host's manifest (as the repository's `plugin/` does), the program runs
    from its `dist/<build>/`, and a data folder is handed down from what started the app: `cursor-undo restore`
    reads Grok Build desktop's all the same."""
    _as_the_app(monkeypatch, project)
    with open(os.path.join(project, "keep.txt"), "w", encoding="utf-8") as f:
        f.write("kept\n")
    _hook(_shell(project, "rm keep.txt"), monkeypatch, capsys)
    os.remove(os.path.join(project, "keep.txt"))
    root = tmp_path / "plugin"
    for manifest in (".cursor-plugin", ".antigravity-plugin", ".claude-plugin"):
        (root / manifest).mkdir(parents=True)
        (root / manifest / "plugin.json").write_text("{}", encoding="utf-8")
    assert all(os.path.isfile(os.path.join(_PLUGIN, m, "plugin.json")) for m in (".cursor-plugin", ".antigravity-plugin"))
    monkeypatch.setenv("CLAUDE_PLUGIN_DATA", str(tmp_path / "handed-down"))
    monkeypatch.setattr(sys, "frozen", True, raising=False)
    monkeypatch.setattr(sys, "executable", str(root / "dist" / "windows-x64" / "bdxguard.exe"))
    monkeypatch.chdir(tmp_path)
    capsys.readouterr()
    assert cursor_hook.undo_main(["restore", "1", project]) == 0
    with open(os.path.join(project, "keep.txt"), encoding="utf-8") as f:
        assert f.read() == "kept\n"
    assert not os.path.exists(tmp_path / "handed-down")
    assert cursor_hook.undo_main(["restore", "x", project]) == 0  # not a number: the note, nothing put back


def test_the_hooks_file_runs_the_same_program_at_session_start():
    with open(os.path.join(_PLUGIN, "hooks", "cursor-hooks.json"), encoding="utf-8") as f:
        hooks = json.load(f)["hooks"]
    assert sorted(hooks) == ["beforeReadFile", "beforeShellExecution", "sessionStart"]
    assert hooks["sessionStart"][0]["command"] == hooks["beforeShellExecution"][0]["command"]
    assert "failClosed" not in hooks["sessionStart"][0]  # a conversation opens whatever happens to the hook


def test_the_apps_manifest_names_its_own_skill_folder():
    with open(os.path.join(_PLUGIN, ".cursor-plugin", "plugin.json"), encoding="utf-8") as f:
        manifest = json.load(f)
    assert manifest["skills"] == "./skills-cursor"
    with open(os.path.join(_PLUGIN, "skills-cursor", "undo", "SKILL.md"), encoding="utf-8") as f:
        skill = f.read()
    assert skill.startswith("---\nname: undo\n") and "Boxdawn guard undo" in skill
    # Claude Code's own skills are not the app's: that one names `${CLAUDE_PLUGIN_DATA}`, which the app leaves empty.
    assert not os.path.exists(os.path.join(_PLUGIN, "skills-cursor", "log"))


def test_the_entry_knows_the_undo_word():
    entry = os.path.join(os.path.dirname(_PLUGIN), "packaging", "guard_entry.py")
    with open(entry, encoding="utf-8") as f:
        assert '["cursor-undo"]' in f.read()


@_needs_git
@pytest.mark.shipped_hook_budget
def test_what_a_command_loses_is_held_where_no_snapshot_is_ready(project, monkeypatch, capsys):
    """Within the hook's own deadline: what it gives when that passes is the decision, and no row."""
    held, row = held_while_busy(project, _data(), lambda: (
        _as_the_app(monkeypatch, project), _hook(_shell(project, "rm notes.txt"), monkeypatch, capsys, deadline=None)))
    assert held == ["notes.txt"] and row["unprotected"].startswith("another snapshot")
