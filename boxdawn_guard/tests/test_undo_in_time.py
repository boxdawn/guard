"""`undo`: what makes a snapshot ready before its command, each as a test."""
from __future__ import annotations

import json
import os
import shutil
import subprocess
import time

import pytest

from boxdawn_guard import undo
from boxdawn_guard.tests.test_undo import _payload, _store, _write, project  # noqa: F401 - `project` is a fixture

pytestmark = pytest.mark.skipif(shutil.which("git") is None, reason="needs git")


def _data():
    return os.environ["CLAUDE_PLUGIN_DATA"]


def _take(project, command="echo"):
    row = undo.before_command(_payload(project, command), _data())
    assert row, _store(project).rows()[-1]
    return row


def _held(project, row, rel):
    return _store(project).git("cat-file", "-p", f"{row['tree']}:{rel}")


def _start(project, late):
    return undo.start(project, _data(), "note", late_for="echo" if late else None)


def _pruned(monkeypatch):
    calls, real = [], undo.Store.prune
    monkeypatch.setattr(undo.Store, "prune", lambda self, now=None: calls.append(1) or real(self, now))
    return calls


def _last_cleaned(project, ago):
    then = time.time() - ago
    os.utime(os.path.join(_store(project).shadow, "cleaned"), (then, then))


# -- the clean-up, once a day -----------------------------------------------------------------
def test_the_clean_up_runs_once_a_day(project, monkeypatch):
    calls = _pruned(monkeypatch)
    assert _start(project, late=False).endswith("0 old dropped") and len(calls) == 1  # none yet
    for late in (False, True, True):
        assert _start(project, late).endswith("not cleaned up again yet")
    _last_cleaned(project, -3)
    assert _start(project, late=False).endswith("not cleaned up again yet")  # a disk whose clock is a little ahead
    assert len(calls) == 1
    _last_cleaned(project, 25 * 3600)
    _start(project, late=True)
    assert len(calls) == 1  # commands follow one that was late: the next session's start has the first chance
    _start(project, late=False)
    assert len(calls) == 2
    _last_cleaned(project, 49 * 3600)
    _start(project, late=True)
    assert len(calls) == 3  # no session has started for two days
    _last_cleaned(project, -3600)
    _start(project, late=True)
    assert len(calls) == 4  # a clock that was put back does not put it off


def test_a_store_over_its_size_is_cleaned_up_at_once(project, monkeypatch):
    _start(project, late=False)
    calls = _pruned(monkeypatch)
    monkeypatch.setattr(undo, "MAX_STORE_BYTES", 1)
    _start(project, late=True)
    assert len(calls) == 1


@pytest.mark.parametrize("late", [False, True])
def test_a_clean_up_that_failed_is_tried_again_in_an_hour(project, monkeypatch, late):
    calls = []

    def broken(self, now=None):
        calls.append(1)
        raise OSError("held")
    monkeypatch.setattr(undo.Store, "prune", broken)
    assert "clean-up left for next time" in _start(project, late)
    assert _start(project, late).endswith("not cleaned up again yet") and len(calls) == 1
    stamp = os.path.join(_store(project).shadow, "cleaned")
    an_hour_on = os.path.getmtime(stamp) - 3700
    os.utime(stamp, (an_hour_on, an_hour_on))
    assert "clean-up left for next time" in _start(project, late) and len(calls) == 2


def test_a_disk_with_no_room_is_cleaned_up_at_once(project, monkeypatch):
    _start(project, late=False)
    calls = _pruned(monkeypatch)

    def full(self, size, going_back):
        raise undo.NoRoom("too little room")
    monkeypatch.setattr(undo.Store, "_room_for", full)
    assert _start(project, late=True).startswith("failed: too little room") and len(calls) == 1


# -- the record, read from its end ------------------------------------------------------------
def _fill(store, rows):
    with open(store.log, "a", encoding="utf-8") as f:
        f.writelines(json.dumps({"at": round(time.time(), 1), **r}) + "\n" for r in rows)


@pytest.mark.parametrize("rows", [0, 3, 3000])
def test_the_next_number_follows_the_last_snapshot(project, monkeypatch, rows):
    first = _take(project)
    _fill(_store(project), [{"unprotected": "x" * 200}] * rows)
    monkeypatch.setattr(undo.Store, "_read_rows", lambda self: pytest.fail("the whole record was read"))
    store = _store(project)
    assert store.acquire()
    try:
        second = store.snapshot({})
    finally:
        store.release()
    assert (first["n"], second["n"]) == (1, 2)
    assert first["commit"] == second["commit"]  # nothing changed: the last one's commit was found


def test_a_higher_number_further_up_is_not_given_again(project):
    first = _take(project)
    store = _store(project)
    store.git("update-ref", "refs/snap/3", first["commit"])
    _fill(store, [{"n": 3, "commit": first["commit"], "tree": first["tree"], "seconds": 1}, *[{"unprotected": "x" * 200}] * 400,
                  {"n": 2, "commit": first["commit"], "tree": first["tree"], "seconds": 1}])
    assert _take(project)["n"] == 4


def test_a_line_cut_short_at_the_end_does_not_hide_the_last_snapshot(project):
    _take(project)
    with open(_store(project).log, "ab") as f:
        f.write(b'{"at": 1, "n": 7, "comm')
    assert _take(project)["n"] == 2


# -- files whose time alone changed -----------------------------------------------------------
def test_a_file_whose_time_alone_changed_is_looked_at_once(project):
    first = _take(project)
    for rel in ("src/app.py", "notes.txt"):
        os.utime(os.path.join(project, rel), (1_600_000_000, 1_600_000_000))
    store = _store(project)
    assert store._differing(None).split(b"\0")[:-1] == [b"notes.txt", b"src/app.py"]
    second = _take(project)
    assert second["tree"] == first["tree"] and store._differing(None) == b""


def test_what_takes_no_room_is_not_counted(project, monkeypatch):
    _write(project, "large.bin", os.urandom(300_000))
    _take(project)
    os.utime(os.path.join(project, "large.bin"), (1_600_000_000, 1_600_000_000))
    _write(project, "new.txt", b"new")
    asked = []

    def room(self, size, going_back):
        asked.append(size)
        if size > 100_000:
            raise undo.NoRoom("too little room")
    monkeypatch.setattr(undo.Store, "_room_for", room)
    row = _take(project)
    assert asked[-1] == 3 + 4096 and _held(project, row, "new.txt") == b"new"


def _content_alone(project, rel, data):
    """Other bytes, the same size and the same modified time."""
    path = os.path.join(project, rel)
    st = os.stat(path)
    assert st.st_size == len(data)
    with open(path, "r+b") as f:
        f.write(data)
    os.utime(path, ns=(st.st_atime_ns, st.st_mtime_ns))


@pytest.mark.parametrize("time_changed_before", [False, True])
def test_content_that_changed_with_neither_size_nor_time(project, time_changed_before):
    """Decided, not overlooked: git goes by size and time, and on Windows it knows no other time that such a
    write moves, so the snapshot holds the old bytes. Up to 0.4.59 a file whose time alone had changed before
    was read again each time, and its new bytes were seen; to read those again before every command made
    the snapshots late. Elsewhere the inode's change time tells."""
    _write(project, "a.txt", b"one")
    _take(project)
    if time_changed_before:
        os.utime(os.path.join(project, "a.txt"), (1_600_000_000, 1_600_000_000))
    time.sleep(1.1)  # the index is written later than the file: one of the same moment is read again
    _write(project, "b.txt", b"b")
    _take(project)
    _content_alone(project, "a.txt", b"two")
    assert _held(project, _take(project), "a.txt") == (b"one" if os.name == "nt" else b"two")


# -- the walk ---------------------------------------------------------------------------------
@pytest.mark.parametrize("name", ["inner", "build", "deep/er/inner"])
@pytest.mark.parametrize("kind", ["folder", "file"])
def test_a_repository_in_the_project_is_left_out(project, name, kind):
    _write(project, f"{name}/x.txt", b"x")
    first = _take(project)
    assert _held(project, first, f"{name}/x.txt") == b"x"
    if kind == "folder":
        os.mkdir(os.path.join(project, name, ".git"))
    else:
        _write(project, f"{name}/.git", b"gitdir: elsewhere\n")
    second = _take(project)
    assert f"{name} (repository)" in second["folders"]
    assert name.encode() not in _store(project).git("ls-tree", "-r", "--name-only", second["tree"])


def test_a_folder_left_out_since_under_another_case_stays_out(project):
    """The files git lists as changed were listed while they were still in the index."""
    if not os.path.exists(os.path.join(project, "SRC")):
        pytest.skip("names here differ by case")
    _write(project, "Inner/x.txt", b"x")
    _take(project)
    os.rename(os.path.join(project, "Inner"), os.path.join(project, "inner"))
    os.mkdir(os.path.join(project, "inner", ".git"))
    _write(project, "inner/x.txt", b"changed")
    row = _take(project)
    assert b"nner" not in _store(project).git("ls-tree", "-r", "--name-only", row["tree"])


@pytest.mark.parametrize("name, other", [("Inner", "inner"), ("in/Inner", "in/inner"), ("Stra\u00dfe", "strasse")])
def test_a_folder_whose_name_is_like_that_of_one_left_out_stays_in(project, name, other):
    """Two folders on this disk, though their names are the same once letter case is folded."""
    _write(project, f"{name}/x.txt", b"x")
    if os.path.exists(os.path.join(project, other)):
        pytest.skip("one folder under both names here")
    _take(project)
    _write(project, f"{other}/y.txt", b"y")
    os.mkdir(os.path.join(project, other, ".git"))
    _write(project, f"{name}/x.txt", b"changed")
    row = _take(project)
    assert f"{other} (repository)" in row["folders"] and f"{name} (repository)" not in row["folders"]
    assert _held(project, row, f"{name}/x.txt") == b"changed"
    assert other.encode() not in _store(project).git("ls-tree", "-r", "-z", "--name-only", row["tree"])


def test_a_walk_that_runs_out_of_time_leaves_no_git_running(project, monkeypatch):
    _take(project)
    ended = []
    real = undo.Store._differing

    def slow(self, timeout):
        time.sleep(0.3)
        out = real(self, timeout)
        ended.append(1)
        return out

    def over(self, left):
        raise subprocess.TimeoutExpired("walk", 1)
    monkeypatch.setattr(undo.Store, "_differing", slow)
    monkeypatch.setattr(undo.Store, "_folders_left_out", over)
    store = _store(project)
    assert store.acquire()
    try:
        with pytest.raises(subprocess.TimeoutExpired):
            store.snapshot({}, budget=5)
        assert ended == ([1] if os.name == "nt" else [])
    finally:
        store.release()


# -- an index that is not as git wrote it -----------------------------------------------------
@pytest.mark.parametrize("broken", [lambda data: bytes(len(data)), lambda data: data[:len(data) // 2], lambda data: b"",
                                    lambda data: data[:100]], ids=["zeros", "half", "empty", "its first 100 bytes"])
def test_a_broken_index_is_made_anew(project, broken):
    """The last of them was worse than no snapshot: one was listed as any other, without most of the files."""
    files = {f"d{i % 3}/file{i}" for i in range(8)}
    for rel in files:
        _write(project, rel, rel.encode())
    _write(project, "b.txt", b"one")
    first = _take(project)
    index = os.path.join(_store(project).shadow, "index")
    with open(index, "rb") as f:
        data = f.read()
    with open(index, "wb") as f:
        f.write(broken(data))
    _write(project, "b.txt", b"two!")
    row = _take(project)
    assert _held(project, row, "b.txt") == b"two!"
    assert files <= _store(project)._names(row["commit"]) == _store(project)._names(first["commit"])
    assert _held(project, first, "b.txt") == b"one"
    _store(project).git("fsck", "--no-dangling", row["commit"])


def test_a_broken_index_whose_new_one_takes_too_long_is_said_to_be_late(project, monkeypatch):
    _write(project, "b.txt", b"one")
    _take(project)
    with open(os.path.join(_store(project).shadow, "index"), "r+b") as f:
        f.write(bytes(100))
    later = []
    monkeypatch.setattr(undo, "start_in_background", lambda *a: later.append(a))

    def slow(self, paths, exclude_file, left):
        raise subprocess.TimeoutExpired("git", 1)
    with monkeypatch.context() as during:
        during.setattr(undo.Store, "_add", slow)
        assert undo.before_command(_payload(project, "echo"), _data()) is None
    assert later and "finishing in the background" in _store(project).rows()[-1]["unprotected"]
    assert _start(project, late=True).startswith("snapshot 2 ")
    assert _held(project, _store(project).snapshots()[-1], "b.txt") == b"one"


def test_an_index_as_git_wrote_it_stays(project):
    _write(project, "b.txt", b"one")
    _take(project)
    store = _store(project)
    index = os.path.join(store.shadow, "index")
    before = os.stat(index).st_mtime_ns
    store._drop_broken_index()
    assert os.stat(index).st_mtime_ns == before


def test_what_git_said_is_told_with_the_name_of_its_command(project):
    _take(project)
    with pytest.raises(RuntimeError, match="^git diff-files: "):
        _store(project).git("-c", "core.preloadIndex=true", "diff-files", "--no-such-option")
