"""`undo`: files that go away while a snapshot is taken, what a restore says of the files it wrote, a disk with no
room, and the permissions of a file that only its owner may read. Found by breaking it with OpenCode (12-29)."""
from __future__ import annotations

import collections
import json
import os
import shutil
import stat
import subprocess
import sys

import pytest

from boxdawn_guard import command_hook, copilot_hook, undo
from boxdawn_guard.tests.test_undo import _hook, _payload, _store, _write, project  # noqa: F401 - `project` is a fixture

pytestmark = pytest.mark.skipif(shutil.which("git") is None, reason="needs git")
posix = pytest.mark.skipif(os.name == "nt", reason="permission bits")
Usage = collections.namedtuple("Usage", "total used free")
MB = 1024 * 1024


def _data():
    return os.environ["CLAUDE_PLUGIN_DATA"]


def _said(payload, monkeypatch, capsys):
    out = _hook(payload, monkeypatch, capsys)
    return json.loads(out) if out else None


def _read(root, rel):
    with open(os.path.join(root, rel), "rb") as f:
        return f.read()


def _take(project, command="ls"):
    undo.before_command(_payload(project, command), _data())
    return _store(project).rows()[-1]


def _counted(monkeypatch, at=None, do=None):
    """The names of the gits run on the store. `do` runs just before the first git named `at`."""
    calls, real, waiting = [], undo.Store.git, [do]

    def git(self, *args, **kw):
        name = next(a for i, a in enumerate(args) if not a.startswith("-") and (i == 0 or args[i - 1] != "-c"))
        if name == at and waiting[0]:
            waiting.pop()()
            waiting.append(None)
        calls.append(name)
        return real(self, *args, **kw)
    monkeypatch.setattr(undo.Store, "git", git)
    return calls


# -- files that go away while a snapshot is taken ---------------------------------------------
def test_files_that_go_away_meanwhile_do_not_cost_a_git_each(project, monkeypatch):
    for i in range(60):
        _write(project, f"many/f{i}.txt", b"x%d" % i)
    calls = _counted(monkeypatch, "add", lambda: [os.remove(os.path.join(project, "many", f"f{i}.txt")) for i in range(0, 60, 2)])
    row = _take(project)
    assert calls.count("add") <= 3, calls
    names = _store(project)._names(row["commit"])
    assert {f"many/f{i}.txt" for i in range(1, 60, 2)} <= names and "many/f0.txt" not in names
    # They were in the project when it looked and are not in the snapshot: named, as before.
    assert sorted(row["unreadable"]) == sorted(f"many/f{i}.txt" for i in range(0, 60, 2))


def test_a_folder_that_goes_away_before_the_list_is_gone_through_costs_nothing_more(project, monkeypatch):
    for i in range(20):
        _write(project, f"many/f{i}.txt", b"x%d" % i)
    real = undo.Store._changed

    def changed(self, *args):
        got = real(self, *args)
        shutil.rmtree(os.path.join(project, "many"), ignore_errors=True)
        return got
    monkeypatch.setattr(undo.Store, "_changed", changed)
    calls = _counted(monkeypatch)
    row = _take(project)
    assert calls.count("add") == 1 and len(row["unreadable"]) == 20


def test_files_saved_before_and_gone_now_are_a_deletion_and_not_named(project, monkeypatch):
    _take(project)
    os.remove(os.path.join(project, "notes.txt"))
    for i in range(10):
        _write(project, f"many/f{i}.txt", b"x")
    _counted(monkeypatch, "add", lambda: shutil.rmtree(os.path.join(project, "many")))
    row = _take(project)
    assert "notes.txt" not in _store(project)._names(row["commit"])
    assert all(rel.startswith("many/") for rel in row["unreadable"]) and len(row["unreadable"]) == 10


@pytest.mark.parametrize("language", ["de_DE.UTF-8", "ko_KR.UTF-8"])
def test_git_answers_in_english_and_names_stay_as_they_are(project, monkeypatch, language):
    """`_add` reads git's `fatal:`, which git translates."""
    monkeypatch.setenv("LC_ALL", language)
    monkeypatch.setenv("LANGUAGE", language[:2])
    name = "\ud55c\uae00 \ud3f4\ub354/\ud30c\uc77c \u00e9.txt"
    _write(project, name, b"1")
    for i in range(10):
        _write(project, f"many/f{i}.txt", b"x")
    calls = _counted(monkeypatch, "add", lambda: shutil.rmtree(os.path.join(project, "many")))
    row = _take(project)
    assert undo.Store._env()["LC_ALL"] == "C"
    assert calls.count("add") <= 2 and len(row["unreadable"]) == 10 and name in _store(project)._names(row["commit"])
    os.remove(os.path.join(project, name))
    assert undo._cli(["undo", "restore", str(row["n"]), project]) == 0
    assert _read(project, name) == b"1"


def test_everything_goes_away_is_still_not_called_a_snapshot(tmp_path, monkeypatch):
    root = str(tmp_path / "proj")
    _write(root, "a.txt", b"a")
    monkeypatch.setattr(undo, "SUPPORTED", (sys.platform,))
    store = undo.Store(os.path.realpath(root), str(tmp_path / "data"))
    _counted(monkeypatch, "add", lambda: os.remove(os.path.join(root, "a.txt")))
    assert store.acquire()
    try:
        with pytest.raises(RuntimeError, match="no file could be saved: a.txt"):
            store.snapshot({"note": "x"})
    finally:
        store.release()


# -- what a restore says ------------------------------------------------------------------------
def test_a_restore_names_what_came_back_and_what_went_back(project, capsys):
    _write(project, "other.txt", b"same")
    _take(project, "rm notes.txt")
    os.remove(os.path.join(project, "notes.txt"))
    _write(project, "src/app.py", b"later work\n")
    _write(project, "made.txt", b"made since")
    capsys.readouterr()
    assert undo._cli(["undo", "restore", "1", project]) == 0
    out = capsys.readouterr().out
    lines = out.splitlines()
    assert any("came back" in x and "notes.txt" in x and "app.py" not in x for x in lines), out
    older = next(x for x in lines if "src/app.py" in x)
    assert "changed after snapshot 1" in older and "snapshot 2" in older and "notes.txt" not in older
    assert "other.txt" not in out and "made.txt" not in out
    assert _read(project, "src/app.py") == b"print('v2, not committed')\n"


def test_a_restore_says_which_command_its_snapshot_was_taken_before(project, capsys):
    _take(project, "rm notes.txt\necho x")
    os.remove(os.path.join(project, "notes.txt"))
    capsys.readouterr()
    assert undo._cli(["undo", "restore", "1", project]) == 0
    assert "  Snapshot 1 was taken before: rm notes.txt\\necho x" in capsys.readouterr().out.splitlines()


def test_a_snapshot_of_a_sessions_start_names_no_command(project, capsys):
    undo.start(project, _data())
    capsys.readouterr()
    assert undo._cli(["undo", "restore", "1", project]) == 0
    assert "was taken before" not in capsys.readouterr().out


def test_a_restore_that_changes_nothing_says_so(project, capsys):
    _take(project)
    capsys.readouterr()
    assert undo._cli(["undo", "restore", "1", project]) == 0
    out = capsys.readouterr().out
    assert "No file was different." in out and "came back" not in out


def test_many_names_are_the_first_few_and_a_number(project, capsys):
    for i in range(30):
        _write(project, f"many/f{i:02d}.txt", b"1")
    _take(project)
    for i in range(30):
        _write(project, f"many/f{i:02d}.txt", b"later")
    capsys.readouterr()
    assert undo._cli(["undo", "restore", "1", project]) == 0
    out = capsys.readouterr().out
    assert "many/f00.txt" in out and f"and {30 - undo.SHOWN} more" in out and "many/f29.txt" not in out


def test_a_skipped_file_is_not_called_changed(project, capsys):
    _write(project, "x", b"a file")
    _take(project)
    os.remove(os.path.join(project, "x"))
    os.makedirs(os.path.join(project, "x"))
    capsys.readouterr()
    assert undo._cli(["undo", "restore", "1", project]) == 0
    out = capsys.readouterr().out
    assert "left as it is: x" in out and "came back" not in out


# -- a restore that stops part way ----------------------------------------------------------------
def _stops(monkeypatch, then):
    real = undo.Store.git

    def git(self, *args, **kw):
        if "checkout" in args:
            real(self, "checkout", args[args.index("checkout") + 1], "--", "a.txt")
            then()
            raise RuntimeError("git checkout: error: unable to write file b.txt")
        return real(self, *args, **kw)
    monkeypatch.setattr(undo.Store, "git", git)


def _two(project):
    for name in ("a", "b", "c"):
        _write(project, name + ".txt", b"then, a longer text")
    _take(project)
    for name in ("a", "b", "c"):
        _write(project, name + ".txt", b"now")


def test_a_file_written_in_part_is_named_with_the_way_back(project, monkeypatch, capsys):
    _two(project)
    with monkeypatch.context() as m:
        _stops(m, lambda: _write(project, "b.txt", b"then, a"))
        capsys.readouterr()
        assert undo._cli(["undo", "restore", "1", project]) == 1
    err = capsys.readouterr().err
    broken = [x for x in err.splitlines() if "in part" in x]
    assert len(broken) == 1 and "b.txt" in broken[0] and "c.txt" not in err.split("in part")[1].split("\n")[0], err
    assert "not put back: c.txt" in err and "undo restore 2" in err
    assert undo._cli(["undo", "restore", "2", project]) == 0
    assert [_read(project, n) for n in ("a.txt", "b.txt", "c.txt")] == [b"now"] * 3


def test_a_file_taken_away_and_not_written_is_named_too(project, monkeypatch, capsys):
    _two(project)
    _stops(monkeypatch, lambda: os.remove(os.path.join(project, "b.txt")))
    capsys.readouterr()
    assert undo._cli(["undo", "restore", "1", project]) == 1
    err = capsys.readouterr().err
    assert any("in part or gone" in x and "b.txt" in x for x in err.splitlines()), err


def test_a_deleted_file_written_in_part_has_the_other_way_back(project, monkeypatch, capsys):
    """The snapshot of the state just before does not hold it: going back there leaves the half of it."""
    _two(project)
    os.remove(os.path.join(project, "b.txt"))
    with monkeypatch.context() as m:
        _stops(m, lambda: _write(project, "b.txt", b"then"))
        capsys.readouterr()
        assert undo._cli(["undo", "restore", "1", project]) == 1
    err = capsys.readouterr().err
    said = [x for x in err.splitlines() if "in part" in x]
    assert len(said) == 1 and "b.txt" in said[0] and "undo restore 1" in said[0] and "undo restore 2" not in said[0], err
    assert "not put back: b.txt" not in err
    # The half of it is there now and in no snapshot: without its name it would be left as changed later.
    assert "with -- and what is named here" in said[0]
    assert undo._cli(["undo", "restore", "1", project, "--", "b.txt"]) == 0
    assert _read(project, "b.txt") == b"then, a longer text"


def test_both_kinds_of_half_written_files_each_have_their_way_back(project, monkeypatch, capsys):
    _two(project)
    os.remove(os.path.join(project, "b.txt"))
    _stops(monkeypatch, lambda: [_write(project, n, b"then") for n in ("b.txt", "c.txt")])
    capsys.readouterr()
    assert undo._cli(["undo", "restore", "1", project]) == 1
    said = {("b.txt" in x, "c.txt" in x): x for x in capsys.readouterr().err.splitlines() if "in part" in x}
    assert "undo restore 1" in said[(True, False)] and "undo restore 2" in said[(False, True)]


def test_files_left_whole_are_not_called_broken(project, monkeypatch, capsys):
    _two(project)
    _stops(monkeypatch, lambda: None)
    capsys.readouterr()
    assert undo._cli(["undo", "restore", "1", project]) == 1
    err = capsys.readouterr().err
    assert "in part" not in err and "not put back: b.txt" in err


# -- a disk with little room -------------------------------------------------------------------------
def _disk(monkeypatch, free, total=100 * 1024 * MB):
    monkeypatch.setattr(undo.shutil, "disk_usage", lambda path: Usage(total, total - free, free))


def test_with_little_room_no_snapshot_is_taken_and_the_store_does_not_grow(project, monkeypatch):
    _take(project)
    _disk(monkeypatch, 300 * MB)
    _write(project, "new.bin", os.urandom(4096))
    before = _store(project).size()
    row = _take(project, "rm new.bin")
    assert "n" not in row and row["before"] == "rm new.bin"
    assert "little room" in row["unprotected"] and "300 MB" in row["unprotected"]
    assert _store(project).size() == before


def test_what_the_new_files_take_counts(project, monkeypatch):
    _take(project)
    _disk(monkeypatch, undo.KEEP_FREE_BYTES + 5 * MB)
    _write(project, "small.txt", b"s")
    assert "n" in _take(project)
    _write(project, "new.bin", os.urandom(6 * MB))
    assert "little room" in _take(project)["unprotected"]


def test_a_small_disk_keeps_a_share_of_it_free(project, monkeypatch):
    _disk(monkeypatch, 60 * MB, total=1000 * MB)
    assert "n" in _take(project)
    _disk(monkeypatch, 49 * MB, total=1000 * MB)
    _write(project, "more.txt", b"m")
    assert "little room" in _take(project)["unprotected"]


def test_a_disk_that_cannot_be_measured_is_as_before(project, monkeypatch):
    def fails(path):
        raise OSError("no")
    monkeypatch.setattr(undo.shutil, "disk_usage", fails)
    assert "n" in _take(project)


def test_going_back_is_not_refused_for_the_share_kept_free(project, monkeypatch, capsys):
    _take(project)
    os.remove(os.path.join(project, "notes.txt"))
    _disk(monkeypatch, 300 * MB)
    assert undo._cli(["undo", "restore", "1", project]) == 0
    assert _read(project, "notes.txt") == b"untracked\n"


def test_going_back_with_no_room_at_all_writes_nothing(project, monkeypatch, capsys):
    _take(project)
    _write(project, "notes.txt", b"later" * 100)
    _disk(monkeypatch, 100)
    capsys.readouterr()
    assert undo._cli(["undo", "restore", "1", project]) == 1
    err = capsys.readouterr().err
    assert "little room" in err and "Nothing was written." in err
    assert _read(project, "notes.txt") == b"later" * 100


def test_the_person_is_told_once_in_a_session(project, monkeypatch, capsys):
    _disk(monkeypatch, 300 * MB)
    first = _said(_payload(project, "echo 1"), monkeypatch, capsys)
    second = _said(_payload(project, "echo 2"), monkeypatch, capsys)
    other = _said({**_payload(project, "echo 3"), "session_id": "another"}, monkeypatch, capsys)
    assert "without a snapshot" in first["systemMessage"] and "hookSpecificOutput" not in first
    assert not second and "without a snapshot" in other["systemMessage"]
    assert len([r for r in _store(project).rows() if "unprotected" in r]) == 3  # the list still has each command


def test_what_the_person_is_told_leaves_an_ask_an_ask(project, monkeypatch, capsys):
    _disk(monkeypatch, 300 * MB)
    out = _said(_payload(project, "git clean -fdx"), monkeypatch, capsys)
    assert out["hookSpecificOutput"]["permissionDecision"] == "ask" and "systemMessage" in out


@pytest.mark.parametrize("which", ["droid", "grok", "another host"])
def test_only_claude_code_is_given_the_notice(project, monkeypatch, capsys, which):
    """The other hosts that run this hook: what they do with the field was not measured."""
    _disk(monkeypatch, 300 * MB)
    payload = _payload(project, "echo 1")
    if which == "droid":
        payload["permission_mode"] = sorted(command_hook._DROID_MODES)[0]
    elif which == "grok":
        monkeypatch.setattr(command_hook, "_as_claude", lambda p: {**p, command_hook._GROK_CUT: False})
    else:
        monkeypatch.setenv("BDX_GUARD_HOST", "x")
    assert "systemMessage" not in (_said(payload, monkeypatch, capsys) or {})
    assert "little room" in _store(project).rows()[-1]["unprotected"]


def test_with_room_nothing_is_said(project, monkeypatch, capsys):
    assert not _hook(_payload(project, "echo 1"), monkeypatch, capsys)


def test_at_a_sessions_start_with_little_room_the_clean_up_still_runs(project, monkeypatch):
    store = _store(project)
    _take(project)
    left = subprocess.run(["git", f"--git-dir={store.shadow}", "hash-object", "-w", "--stdin"], input=b"left by a stopped copy",
                          capture_output=True, check=True).stdout.decode().strip()
    _disk(monkeypatch, 300 * MB)
    assert "little room" in undo.start(project, _data())
    there = subprocess.run(["git", f"--git-dir={store.shadow}", "cat-file", "-e", left], capture_output=True).returncode
    assert there != 0  # what no snapshot holds is gone
    assert "little room" in store.rows()[-1]["unprotected"]
    _disk(monkeypatch, 50 * 1024 * MB)
    assert undo._cli(["undo", "restore", "1", project]) == 0


def test_a_disk_that_fills_up_meanwhile_does_not_run_git_for_every_file(project, monkeypatch):
    for i in range(40):
        _write(project, f"many/f{i}.txt", b"x%d" % i)
    real, calls, room = undo.Store.git, [], [50 * 1024 * MB]
    monkeypatch.setattr(undo.shutil, "disk_usage", lambda path: Usage(100 * 1024 * MB, 0, room[0]))

    def git(self, *args, **kw):
        if "add" in args:
            calls.append(args)
            room[0] = 0
            return 128, b"", b"fatal: unable to write new index file"
        return real(self, *args, **kw)
    monkeypatch.setattr(undo.Store, "git", git)
    assert "little room" in _take(project)["unprotected"] and len(calls) == 1


def test_off_on_a_full_disk_says_that_it_is_off(tmp_path, monkeypatch):
    monkeypatch.setenv("CLAUDE_PLUGIN_DATA", str(tmp_path))
    real = open

    class Full:
        def __init__(self, f):
            self.f = f

        def __enter__(self):
            return self

        def __exit__(self, *a):
            self.f.close()

        def write(self, text):
            raise OSError(28, "No space left on device")
    monkeypatch.setattr("builtins.open", lambda path, *a, **k: Full(real(path, *a, **k)) if str(path).endswith("undo-off")
                        else real(path, *a, **k))
    note = copilot_hook._undo_note({"cwd": str(tmp_path)}, "off", "X", "/undo")
    assert "Snapshots are now off" in note and not copilot_hook.undo_on(str(tmp_path))


def test_off_that_cannot_be_written_at_all_does_not_say_off(tmp_path, monkeypatch):
    (tmp_path / "file").write_text("x")
    monkeypatch.setenv("CLAUDE_PLUGIN_DATA", str(tmp_path / "file" / "data"))
    note = copilot_hook._undo_note({"cwd": str(tmp_path)}, "off", "X", "/undo")
    assert "Snapshots are now off" not in note and "still on" in note


# -- permissions ----------------------------------------------------------------------------------------
def _mode(root, rel):
    return stat.S_IMODE(os.lstat(os.path.join(root, rel)).st_mode)


@posix
@pytest.mark.parametrize("mode", [0o600, 0o400, 0o640, 0o700])
def test_a_file_others_may_not_read_comes_back_so(project, mode):
    os.chmod(os.path.join(project, ".env"), mode)
    row = _take(project)
    os.remove(os.path.join(project, ".env"))
    assert undo._cli(["undo", "restore", str(row["n"]), project]) == 0
    assert _mode(project, ".env") == mode and _read(project, ".env") == b"KEY=not-a-real-key\n"
    assert _mode(project, "notes.txt") == 0o666 & ~_umask()


def _umask():
    now = os.umask(0)
    os.umask(now)
    return now


@posix
def test_a_file_closed_to_others_since_stays_closed_when_it_goes_back(project):
    row = _take(project)
    _write(project, ".env", b"KEY=newer\n")
    os.chmod(os.path.join(project, ".env"), 0o600)
    assert undo._cli(["undo", "restore", str(row["n"]), project]) == 0
    assert _mode(project, ".env") == 0o600 and _read(project, ".env") == b"KEY=not-a-real-key\n"


@posix
def test_a_change_of_permission_alone_is_kept(project):
    first = _take(project)
    os.chmod(os.path.join(project, ".env"), 0o600)
    second = _take(project)
    assert first["tree"] == second["tree"] and first["commit"] != second["commit"]
    os.remove(os.path.join(project, ".env"))
    assert undo._cli(["undo", "restore", str(second["n"]), project]) == 0
    assert _mode(project, ".env") == 0o600


@posix
def test_the_file_is_never_open_to_others_on_the_way(project, monkeypatch):
    os.chmod(os.path.join(project, ".env"), 0o600)
    row = _take(project)
    os.remove(os.path.join(project, ".env"))
    seen, real = [], undo.os.chmod
    monkeypatch.setattr(undo.os, "chmod", lambda path, mode, **k: seen.append((path, stat.S_IMODE(os.lstat(path).st_mode))) or real(path, mode, **k))
    assert undo._cli(["undo", "restore", str(row["n"]), project]) == 0
    assert [m for p, m in seen if p.endswith(".env")] in ([], [0o600])


@pytest.mark.parametrize("mode, umask, closed", [
    (0o644, 0o022, False), (0o644, 0o002, False), (0o755, 0o002, False), (0o644, 0o077, False), (0o600, 0o077, False),
    (0o600, 0o022, True), (0o600, 0o002, True), (0o640, 0o022, True), (0o640, 0o027, False), (0o700, 0o022, True)])
def test_closed_is_about_reading(mode, umask, closed):
    assert undo._closed(mode, umask) is closed


@posix
def test_the_set_user_bit_does_not_come_back_and_does_not_open_the_file(project):
    env = os.path.join(project, ".env")
    os.chmod(env, 0o4600)
    row = _take(project)
    os.remove(env)
    assert undo._cli(["undo", "restore", str(row["n"]), project]) == 0
    assert _mode(project, ".env") == 0o600


@posix
def test_a_mode_with_more_bits_in_a_snapshot_is_cut_and_not_dropped(project, monkeypatch):
    row = _take(project)
    real = undo.Store.git
    said = b"tree x\n\n" + json.dumps({"modes": {".env": 0o4600}}).encode()
    monkeypatch.setattr(undo.Store, "git", lambda self, *a, **k: said if a[:2] == ("cat-file", "commit") else real(self, *a, **k))
    assert _store(project)._modes_of({**row, "modes": "x"}) == {".env": 0o600}


@posix
def test_the_same_state_with_a_closed_file_takes_no_new_commit(project):
    os.chmod(os.path.join(project, ".env"), 0o600)
    assert _take(project)["commit"] == _take(project)["commit"]


def test_a_snapshot_of_an_older_guard_still_goes_back(project):
    """Its commit says `snapshot` and its row nothing of permissions."""
    row = _take(project)
    store = _store(project)
    lines = [json.loads(x) for x in open(store.log, encoding="utf-8")]
    for r in lines:
        r.pop("modes", None)
    store._write_new(store.log, [json.dumps(r) + "\n" for r in lines], append=False)
    os.remove(os.path.join(project, ".env"))
    assert undo._cli(["undo", "restore", str(row["n"]), project]) == 0
    assert _read(project, ".env") == b"KEY=not-a-real-key\n"


def test_command_hook_has_the_words_in_korean():
    assert command_hook.messages_ko.NO_ROOM and "{" not in command_hook.messages_ko.NO_ROOM
