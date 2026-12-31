"""`undo restore` goes by what a file holds, not by its size and modified time."""
import os

import pytest

from boxdawn_guard import undo
from boxdawn_guard.tests.test_undo_keep_later import _read, _restore, _store, _take, _write, project  # noqa: F401

windows = pytest.mark.skipif(os.name != "nt", reason="elsewhere a file's third time shows the change")


def _old(project, name, data):
    """Written long ago: git reads a file that is as new as its index by itself."""
    _write(project, name, data)
    os.utime(os.path.join(project, name), (1_700_000_000, 1_700_000_000))


def _quiet(project, name, data):
    """Other bytes of the same length, and the time put back."""
    path = os.path.join(project, name)
    st = os.stat(path)
    assert st.st_size == len(data)
    with open(path, "r+b") as f:
        f.write(data)
    os.utime(path, ns=(st.st_atime_ns, st.st_mtime_ns))


def _in_present(project, name):
    store = _store(project)
    return store.git("cat-file", "-p", f"{store.snapshots()[-1]['tree']}:{name}")


@pytest.mark.parametrize("words", [(), ("--all",), ("--", "quiet.txt")])
def test_a_change_that_left_size_and_time_comes_back(project, capsys, words):
    _old(project, "quiet.txt", b"one")
    _old(project, "same.txt", b"same")
    _take(project, "one")
    _quiet(project, "quiet.txt", b"two")
    before = os.stat(os.path.join(project, "same.txt"))
    code, said = _restore(capsys, 1, project, *words)
    assert code == 0 and _read(project, "quiet.txt") == b"one" and "now as they were then: quiet.txt" in said, said
    assert _in_present(project, "quiet.txt") == b"two"
    after = os.stat(os.path.join(project, "same.txt"))
    assert (after.st_mtime_ns, after.st_ino) == (before.st_mtime_ns, before.st_ino)  # not written anew


@pytest.mark.parametrize("words", [("--all",), ("--", "quiet.txt")])
def test_what_is_written_over_is_kept_first(project, capsys, words):
    _old(project, "quiet.txt", b"one")
    _take(project, "one")
    _old(project, "quiet.txt", b"second")
    _take(project, "two")
    _quiet(project, "quiet.txt", b"THIRD!")
    assert _restore(capsys, 1, project, *words)[0] == 0
    assert _read(project, "quiet.txt") == b"one" and _in_present(project, "quiet.txt") == b"THIRD!"


@windows
def test_one_no_snapshot_saw_is_left_and_said(project, capsys):
    for name in ("quiet.txt", "edited.txt", "kept.txt"):
        _old(project, name, b"one")
    _take(project, "one")
    _quiet(project, "quiet.txt", b"two")
    _write(project, "other.txt", b"other")
    _take(project, "two")
    _write(project, "edited.txt", b"edited later")
    code, said = _restore(capsys, 1, project)
    assert code == 0 and _read(project, "quiet.txt") == b"two", said
    assert "so when is not known: quiet.txt. To put these back too, add --all" in said, said
    assert "changed after that command: edited.txt." in said or "changed later: edited.txt." in said, said


@windows
def test_out_of_time_it_says_what_it_did_not_read(project, capsys, monkeypatch):
    monkeypatch.setattr(undo, "READ_SECONDS", -1.0)
    for name in ("quiet.txt", "over.txt"):
        _old(project, name, b"one")
    _take(project, "one")
    _old(project, "over.txt", b"second")
    _take(project, "two")
    _quiet(project, "over.txt", b"THIRD!")  # it would be written over: read all the same
    _quiet(project, "quiet.txt", b"two")
    code, said = _restore(capsys, 1, project, "--all")
    assert code == 0 and _read(project, "over.txt") == b"one" and _in_present(project, "over.txt") == b"THIRD!"
    assert "compared by size and modified time only" in said and "quiet.txt" in said and _read(project, "quiet.txt") == b"two"
    code, said = _restore(capsys, 1, project, "--", "quiet.txt")  # named: always read
    assert code == 0 and _read(project, "quiet.txt") == b"one" and "size and modified time only" not in said, said


@windows
def test_one_that_cannot_be_read_is_not_said_to_be_the_same(project, capsys, monkeypatch):
    _old(project, "held.txt", b"one")
    _take(project, "one")
    real = open

    def refuse(path, *args, **kwargs):
        if str(path).endswith("held.txt"):
            raise PermissionError(13, "in use")
        return real(path, *args, **kwargs)
    monkeypatch.setattr(undo, "open", refuse, raising=False)
    code, said = _restore(capsys, 1, project)
    assert "compared by size and modified time only" in said and "held.txt" in said and "No file was different" not in said, said


@windows
@pytest.mark.parametrize("words, now", [((), b"two"), (("--all",), b"one"), (("--", "quiet.txt"), b"one")])
def test_one_that_changed_before_the_snapshot_is_not_said_to_have_changed_after_it(project, capsys, words, now):
    _old(project, "quiet.txt", b"one")
    _take(project, "one")
    _quiet(project, "quiet.txt", b"two")
    _write(project, "gone.txt", b"gone")
    assert _take(project, "rm gone.txt") == 2  # it did not see that change
    os.remove(os.path.join(project, "gone.txt"))
    code, said = _restore(capsys, 2, project, *words)
    assert code == 0 and _read(project, "quiet.txt") == now, said
    if not words:
        assert "came back: gone.txt" in said and "so when is not known: quiet.txt." in said and "changed after" not in said, said


@windows
def test_where_that_time_is_not_known_the_file_is_left(project, capsys, monkeypatch):
    monkeypatch.setattr(undo, "_changed_at", lambda full: None)
    _old(project, "quiet.txt", b"one")
    _take(project, "one")
    _quiet(project, "quiet.txt", b"two")
    _, said = _restore(capsys, 1, project)
    assert _read(project, "quiet.txt") == b"two" and "so when is not known: quiet.txt." in said, said
