"""`undo restore <n>` leaves a file that changed again after the command it goes back before, and names it; `--all`
puts those back too, and `-- <file or folder> ...` puts back what it names and nothing else."""
from __future__ import annotations

import json
import os
import re
import shutil
import time

import pytest

from boxdawn_guard import command_hook, copilot_hook, cursor_hook, undo
from boxdawn_guard.tests.test_undo import _payload, _state, _store, _write, project  # noqa: F401 - `project` is a fixture

pytestmark = pytest.mark.skipif(shutil.which("git") is None, reason="needs git")
KEPT = "left as it is, changed after that command: "
ADD_ALL = "To put these back too, add --all to the same line."


def _read(root, rel):
    with open(os.path.join(root, rel), "rb") as f:
        return f.read()


def _take(project, command="ls"):
    undo.before_command(_payload(project, command), os.environ["CLAUDE_PLUGIN_DATA"])
    return _store(project).snapshots()[-1]["n"]


def _restore(capsys, *words):
    capsys.readouterr()
    code = undo._cli(["undo", "restore", *map(str, words)])
    out, err = capsys.readouterr()
    return code, out + err


def _kept(said):
    return [line.split(KEPT, 1)[1] for line in said.splitlines() if KEPT in line]


@pytest.fixture
def later(project):
    """Snapshot 1, a command that deletes `gone.txt` and rewrites `cmd.txt`, snapshot 2, then an edit of `edited.txt`,
    `both.txt` (the command had changed it too) and `made.txt` (deleted by the command, made anew since)."""
    for name in ("gone", "cmd", "edited", "both", "made", "same"):
        _write(project, f"{name}.txt", b"then " + name.encode())
    before = _state(project)
    assert _take(project, "python tidy.py") == 1
    for name in ("gone", "made"):
        os.remove(os.path.join(project, f"{name}.txt"))
    for name in ("cmd", "both"):
        _write(project, f"{name}.txt", b"by the command")
    assert _take(project, "ls") == 2
    for name in ("edited", "both", "made"):
        _write(project, f"{name}.txt", b"an hour of work")
    _write(project, "new.txt", b"not in snapshot 1")
    return before


# -- which files go back ----------------------------------------------------------------------
def test_what_the_command_did_is_undone_and_what_came_after_it_stays(project, later, capsys):
    code, said = _restore(capsys, 1, project)
    assert code == 0
    assert _read(project, "gone.txt") == b"then gone" and _read(project, "cmd.txt") == b"then cmd"
    assert [_read(project, f"{n}.txt") for n in ("edited", "both", "made")] == [b"an hour of work"] * 3
    assert _read(project, "new.txt") == b"not in snapshot 1"
    assert _kept(said) == [f"both.txt, edited.txt, made.txt. {ADD_ALL}"], said
    assert "came back: gone.txt" in said and "now as they were then: cmd.txt." in said


def test_all_puts_every_file_back_byte_for_byte(project, later, capsys):
    code, said = _restore(capsys, 1, project, "--all")
    assert code == 0 and not _kept(said) and "--all" not in said
    assert {k: v for k, v in _state(project).items() if k != "new.txt"} == later


def test_all_after_the_plain_line_puts_back_the_ones_that_were_left(project, later, capsys):
    _restore(capsys, 1, project)
    code, said = _restore(capsys, 1, project, "--all")
    assert code == 0 and "now as they were then: both.txt, edited.txt, made.txt." in said
    assert {k: v for k, v in _state(project).items() if k != "new.txt"} == later


def test_with_no_later_snapshot_every_file_goes_back_and_is_named(project, capsys):
    _write(project, "a.txt", b"then")
    _take(project, "python tidy.py")
    _write(project, "a.txt", b"now")
    code, said = _restore(capsys, 1, project)
    assert code == 0 and _read(project, "a.txt") == b"then" and not _kept(said)
    assert "now as they were then: a.txt. What they held just before this is in snapshot 2." in said


def test_going_back_can_be_undone_after_more_commands(project, later, capsys):
    _restore(capsys, 1, project)  # snapshot 3 is the state just before it
    _take(project, "ls")
    _write(project, "same.txt", b"changed since")
    code, said = _restore(capsys, 3, project)
    assert code == 0 and _read(project, "cmd.txt") == b"by the command"
    # Snapshot 3 was not taken before a command.
    assert f"  left as it is, changed later: same.txt. {ADD_ALL}" in said.splitlines(), said


def test_the_next_snapshot_is_the_one_after_it_in_a_record_with_gaps_and_other_rows(project, later, capsys):
    """Rows of an older guard and of commands without a snapshot; the clean-up has dropped some numbers."""
    store = _store(project)
    row = {**store.snapshots()[-1], "n": 7}
    with open(store.log, encoding="utf-8") as f:
        rows = [json.loads(line) for line in f if line.strip()]
    rows = [{k: r[k] for k in ("n", "commit", "at", "before") if k in r} for r in (*rows[:-1], row)]
    rows.insert(1, {"at": row["at"], "unprotected": "the first one is still being taken", "before": "x"})
    with open(store.log, "w", encoding="utf-8") as f:
        f.writelines(json.dumps(r) + "\n" for r in rows)
    code, said = _restore(capsys, 1, project)
    assert code == 0 and _kept(said) == [f"both.txt, edited.txt, made.txt. {ADD_ALL}"], said


@pytest.mark.skipif(os.name == "nt", reason="whether a file can be run")
def test_a_file_made_runnable_later_stays_so(project, capsys):
    _write(project, "run.sh", b"echo\n")
    _take(project, "one")
    _take(project, "two")
    os.chmod(os.path.join(project, "run.sh"), 0o755)
    _, said = _restore(capsys, 1, project)
    assert os.access(os.path.join(project, "run.sh"), os.X_OK) and _kept(said) == [f"run.sh. {ADD_ALL}"]


# -- what it says when nothing went back --------------------------------------------------------
def test_only_files_that_stay(project, capsys):
    _write(project, "a.txt", b"then")
    _take(project, "one")
    _take(project, "two")
    _write(project, "a.txt", b"later")
    code, said = _restore(capsys, 1, project)
    assert code == 0 and _read(project, "a.txt") == b"later"
    assert "No other file was different." in said and _kept(said) == [f"a.txt. {ADD_ALL}"], said


def test_a_project_of_one_file_that_stays(tmp_path, project, monkeypatch, capsys):
    one = str(tmp_path / "one")
    _write(one, "a.txt", b"then")
    monkeypatch.setenv("CLAUDE_PROJECT_DIR", one)
    _take(one, "one")
    _take(one, "two")
    _write(one, "a.txt", b"later")
    code, said = _restore(capsys, 1, one)
    assert code == 1 and "Nothing was put back" in said and _kept(said) == [f"a.txt. {ADD_ALL}"], said


def test_many_files_that_stay_are_named_up_to_fifty(project, capsys):
    """The list to look at before `--all`."""
    for i in range(54):
        _write(project, f"many/{i:02d}.txt", b"then")
    _take(project, "one")
    _take(project, "two")
    for i in range(54):
        _write(project, f"many/{i:02d}.txt", b"later")
    _, said = _restore(capsys, 1, project)
    assert _kept(said) == [", ".join(f"many/{i:02d}.txt" for i in range(50)) + f" and 4 more. {ADD_ALL}"]


@pytest.mark.parametrize("row, unsure", [({"unreadable": ["held.txt"]}, ["held.txt"]), ({"too_large": ["held.txt"]}, ["held.txt"]),
                                         ({"unreadable": ["other.txt"]}, []),
                                         ({"unreadable": ["other.txt"], "unreadable_more": 1}, ["held.txt", "made.txt"])])
def test_a_file_the_next_snapshot_could_not_save_is_not_said_to_have_changed_later(project, capsys, row, unsure):
    """What the command did to it is not known. Of names the row only counts, any file missing there may be one."""
    for name in ("held", "made", "edited"):
        _write(project, f"{name}.txt", b"then")
    _take(project, "one")
    for name in ("held", "made"):
        os.remove(os.path.join(project, f"{name}.txt"))
    _take(project, "two")  # as when another program held `held.txt`: not in it
    store = _store(project)
    with open(store.log, encoding="utf-8") as f:
        rows = [json.loads(line) for line in f if line.strip()]
    rows[-1].update(row)
    with open(store.log, "w", encoding="utf-8") as f:
        f.writelines(json.dumps(r) + "\n" for r in rows)
    for name in ("held", "made", "edited"):
        _write(project, f"{name}.txt", b"now")
    code, said = _restore(capsys, 1, project)
    assert code == 0 and [_read(project, f"{n}.txt") for n in ("held", "made", "edited")] == [b"now"] * 3
    later = [f"{n}.txt" for n in ("edited", "held", "made") if f"{n}.txt" not in unsure]
    assert _kept(said) == [f"{', '.join(later)}. {ADD_ALL}"], said
    assert (f"  left as it is, could not be saved in the snapshot after that command, so whether it changed later is not "
            f"known: {', '.join(unsure)}. {ADD_ALL}" in said.splitlines()) == bool(unsure), said
    assert _restore(capsys, 1, project, "--all")[0] == 0 and _read(project, "held.txt") == b"then"


# -- some files only ------------------------------------------------------------------------------
def test_one_file_changed_later_or_not(project, later, capsys):
    code, said = _restore(capsys, 1, project, "--", "both.txt")
    assert code == 0 and _read(project, "both.txt") == b"then both"
    assert not os.path.exists(os.path.join(project, "gone.txt")) and _read(project, "cmd.txt") == b"by the command"
    assert "1 of the 1 files named are as they were in snapshot 1." in said
    assert "both.txt" in said and not [n for n in ("gone", "cmd", "edited", "made") if n in said], said


def test_a_folder_and_a_name_in_another_language_with_a_space(project, capsys):
    name = "\ubb38\uc11c/\ud55c\uae00 \ud30c\uc77c.txt"
    for rel in ("docs/a.txt", "docs/deep/b.txt", "docs2/c.txt", name):
        _write(project, rel, b"then")
    _take(project, "one")
    for rel in ("docs/a.txt", "docs/deep/b.txt", "docs2/c.txt", name):
        os.remove(os.path.join(project, rel))
    code, said = _restore(capsys, 1, project, "--", "docs", name)
    assert code == 0 and "3 of the 3 files named" in said
    assert _read(project, "docs/a.txt") == _read(project, "docs/deep/b.txt") == _read(project, name) == b"then"
    assert not os.path.exists(os.path.join(project, "docs2", "c.txt"))


@pytest.mark.parametrize("form", ["./src/../gone.txt", "{project}/gone.txt", "gone.txt"])
def test_the_ways_to_write_one_path(project, later, capsys, form):
    code, _ = _restore(capsys, 1, project, "--", form.format(project=project))
    assert code == 0 and _read(project, "gone.txt") == b"then gone"
    assert not os.path.exists(os.path.join(project, "src", "gone.txt"))


@pytest.mark.skipif(os.name != "nt", reason="Windows file names")
@pytest.mark.parametrize("form", ["SRC\\APP.PY", "src\\", ".\\src\\app.py"])
def test_a_windows_path_as_windows_reads_it(project, capsys, form):
    was = _read(project, "src/app.py")
    _take(project, "one")
    os.remove(os.path.join(project, "src", "app.py"))
    assert _restore(capsys, 1, project, "--", form)[0] == 0 and _read(project, "src/app.py") == was


@pytest.mark.parametrize("form", ["SRC", "Src/App.py", "{other}/src/app.py"])
def test_a_name_in_another_letter_case_is_the_file_only_where_the_disk_says_so(project, capsys, form):
    was, other = _read(project, "src/app.py"), os.path.join(os.path.dirname(project), "PROJ")
    one = os.path.exists(other)
    _take(project, "one")
    os.remove(os.path.join(project, "src", "app.py"))
    code, said = _restore(capsys, 1, project, "--", form.format(other=other))
    assert (code == 0) == one == os.path.exists(os.path.join(project, "src", "app.py")), said
    assert not one or _read(project, "src/app.py") == was


def test_the_home_folder_is_refused_in_another_letter_case_too(project, tmp_path, monkeypatch):
    other = os.path.join(os.path.dirname(project), "PROJ")
    one = os.path.exists(other)
    os.makedirs(os.path.join(other, "home"))
    for name in ("HOME", "USERPROFILE"):
        monkeypatch.setenv(name, os.path.join(other, "home"))
    assert (undo._refused(project, str(tmp_path / "data")) == "the home folder or above it") == one


@pytest.mark.parametrize("name", ["missing.txt", "new.txt", "../outside.txt", "", "  ", "*.txt", "node_modules",
                                  ".git", "gone.txt/x", "gone"])
def test_a_name_the_snapshot_does_not_hold_stops_before_anything_is_written(project, later, capsys, name):
    _write(os.path.dirname(project), "outside.txt", b"outside")
    was, rows = _state(project), len(_store(project).rows())
    code, said = _restore(capsys, 1, project, "--", "both.txt", name)
    assert code == 1 and "not in snapshot 1: " in said and "Nothing was written." in said
    assert "both.txt" not in said and (name.strip() or repr(name)) in said
    assert _state(project) == was and len(_store(project).rows()) == rows


def test_a_whole_path_outside_the_project_is_not_in_the_snapshot(project, later, capsys, tmp_path):
    _write(str(tmp_path), "elsewhere/gone.txt", b"x")
    code, said = _restore(capsys, 1, project, "--", str(tmp_path / "elsewhere" / "gone.txt"))
    assert code == 1 and "not in snapshot 1" in said and _read(str(tmp_path), "elsewhere/gone.txt") == b"x"


# -- the line itself --------------------------------------------------------------------------------
def test_without_the_project_the_current_folder_is_it(project, later, monkeypatch, capsys):
    monkeypatch.chdir(project)
    assert _restore(capsys, 1, "--", "gone.txt")[0] == 0 and _read(project, "gone.txt") == b"then gone"
    assert _restore(capsys, 1, "--all")[0] == 0 and _read(project, "both.txt") == b"then both"


@pytest.mark.parametrize("end", [["--"], ["--all", "a.txt"], ["--all", "--", "a.txt"], ["a.txt"], ["--al"], ["all"]])
def test_any_other_end_prints_how_and_writes_nothing(project, later, capsys, end):
    was = _state(project)
    code, said = _restore(capsys, 1, project, *end)
    assert code == 1 and "[--all | -- <file or folder> ...]" in said and _state(project) == was


_EXE = "C:/data/current/bdxguard.exe"
_OWN = [f'"{_EXE}" undo restore 2 "/p q" --all', f'"{_EXE}" undo restore 2 "/p q" -- "a b.txt" src \'c d\'',
        f"& '{_EXE}' undo restore 2 'C:\\p' -- 'a.txt'", f"{_EXE} undo restore 2 --all", f"{_EXE} undo restore 2 -- a.txt"]


@pytest.mark.parametrize("line", _OWN)
def test_the_new_lines_are_the_guards_own(project, line):
    assert command_hook._UNDO_ONLY.fullmatch(line) and command_hook._UNDO_RESTORE.search(line)
    for more in ("; rm -rf src", " && rm -rf src", "\nrm -rf src", " $(rm -rf src)", " > a.txt", " | sh", " & del a"):
        assert not command_hook._UNDO_ONLY.fullmatch(line + more), more
    _take(project)
    tool = "PowerShell" if line.startswith("&") else "Bash"
    payload = _payload(project, line, tool)
    out = command_hook.decide(payload)
    assert out["hookSpecificOutput"]["permissionDecision"] == "ask"
    command_hook._snapshot_before(payload, out)
    assert len(_store(project).rows()) == 1  # the restore takes its own, first


# What stands after `undo restore 1` in lines a shell reads as two commands (each run in PowerShell 5.1 or Git Bash).
_TWO = ['"/p" -- "no\u201d; del a; \u201c"', '"/p" -- "no\u201e; del a; \u201e"', "'/p' -- 'no\u2019; del a; \u2018'",
        '"/p\u201d; del a; \u201c"', "\"/p\" -- --% 'no|del a #'", "--% -- 'no|del a #'", '"/p" -- "a\\" "b; rm a #"',
        '"/p\\" -- "b; rm a #"']


@pytest.mark.parametrize("end", _TWO)
def test_a_line_with_another_command_in_it_gets_its_snapshot(project, end):
    line = f'& "{_EXE}" undo restore 1 {end}'
    assert not command_hook._UNDO_ONLY.fullmatch(line) and not command_hook._UNDO_ONLY.fullmatch(line[2:])
    if end[1:4] == "/p" + end[0]:  # the other hosts' line has the project as the guard wrote it
        assert not re.fullmatch(copilot_hook.RESTORE_END, end[4:])
    _take(project)
    _write(project, "a", b"work")
    payload = _payload(project, line, "PowerShell")
    command_hook._snapshot_before(payload, {"hookSpecificOutput": {"permissionDecision": "ask"}})
    assert len(_store(project).snapshots()) == 2


@pytest.mark.parametrize("word", ["'a'", '"a"', "a", "'a b'"])
def test_a_long_line_of_names_is_read_at_once(word):
    head = copilot_hook._restore_head("/d") + "2 " + copilot_hook._quoted("/p") + " --"
    names = f" {word}" * 3000
    started = time.perf_counter()
    assert copilot_hook._restore_line_pattern("/d").fullmatch(head + names)
    assert not copilot_hook._restore_line_pattern("/d").fullmatch(head + names + " ;")
    assert command_hook._UNDO_ONLY.fullmatch("bdxguard undo restore 2 /p --" + names)
    assert not command_hook._UNDO_ONLY.fullmatch("bdxguard undo restore 2 /p --" + names + " ;")
    assert time.perf_counter() - started < 5


def test_the_note_says_how_to_name_files_and_what_all_does(project):
    note = copilot_hook._undo_note({"cwd": project}, "", "X", "/undo")
    line = next(x for x in note.splitlines() if x.startswith("For some files only"))
    assert " -- " in line and "--all" in line


def test_grok_builds_line_takes_the_same_ends(project, later, monkeypatch, capsys):
    monkeypatch.setattr(cursor_hook, "_as_guard", lambda: os.environ["CLAUDE_PLUGIN_DATA"])
    assert cursor_hook.undo_main(["restore", "1", project, "--", "gone.txt"]) == 0
    assert _read(project, "gone.txt") == b"then gone" and _read(project, "cmd.txt") == b"by the command"
    assert cursor_hook.undo_main(["restore", "1", project]) == 0
    assert _read(project, "cmd.txt") == b"then cmd" and _read(project, "both.txt") == b"an hour of work"
    assert cursor_hook.undo_main(["restore", "1", project, "--all"]) == 0 and _read(project, "both.txt") == b"then both"
