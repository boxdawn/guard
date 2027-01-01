"""`undo_first`: what a command is about to lose is held before it, where no snapshot may be ready."""
from __future__ import annotations

import json
import os
import shutil
import subprocess
import sys
import threading
import time

import pytest

from boxdawn_guard import command_guard, command_hook, opencode_hook, undo, undo_first
from boxdawn_guard.command_rules_source import default_command_rules
from boxdawn_guard.powershell_guard import evaluate_powershell
from boxdawn_guard.tests.test_undo import _payload, _store, _write, project  # noqa: F401 - `project` is a fixture

pytestmark = pytest.mark.skipif(shutil.which("git") is None, reason="needs git")


def _data():
    return os.environ["CLAUDE_PLUGIN_DATA"]


def _hook(project, command, tool="Bash"):
    """The hook's own way: judged, then the snapshot. The row the record has of it."""
    payload = {**_payload(project, command), "tool_name": tool}
    out = command_hook.decide(payload)
    command_hook._snapshot_before(payload, out)
    return _store(project).rows()[-1], out


@pytest.fixture
def busy(project, monkeypatch):
    """Another snapshot is being taken all the while."""
    monkeypatch.setattr(undo, "HOOK_BUDGET", 0.4)
    other = _store(project)
    assert other.acquire()
    yield other
    other.release()


def _undo(project, *words, capsys):
    code = undo._cli(["undo", *words[:2], project, *words[2:]])
    said = capsys.readouterr()
    return code, said.out + said.err


def _text(project, rel):
    with open(os.path.join(project, rel), "rb") as f:
        return f.read()


def test_a_folder_deleted_while_another_snapshot_is_taken_comes_back(project, busy, capsys):
    for i in range(30):
        _write(project, f"notes/d{i % 3}/f{i}", b"%d" % i)
    _write(project, "other.txt", b"kept")
    row, _ = _hook(project, "rm -rf notes")
    assert row["unprotected"].startswith("another snapshot") and row["p"] == 1 and row["held"] == 30
    shutil.rmtree(os.path.join(project, "notes"))
    _write(project, "other.txt", b"changed by a person")
    code, said = _undo(project, "restore", "p1", capsys=capsys)
    assert code == 0 and "30 of the 30 files held as p1" in said
    assert all(_text(project, f"notes/d{i % 3}/f{i}") == b"%d" % i for i in range(30))
    assert _text(project, "other.txt") == b"changed by a person"


def test_the_first_command_of_a_project_too_large_to_be_ready(project, monkeypatch, capsys):
    monkeypatch.setattr(undo, "start_in_background", lambda *a: None)

    def slow(self, why, budget=None, empty_ok=False):
        raise subprocess.TimeoutExpired("snapshot", budget)
    monkeypatch.setattr(undo.Store, "snapshot", slow)
    _write(project, "a.txt", b"a")
    row, _ = _hook(project, "rm a.txt")
    assert "finishing in the background" in row["unprotected"] and row["held"] == 1
    os.remove(os.path.join(project, "a.txt"))
    assert _undo(project, "restore", "p1", capsys=capsys)[0] == 0 and _text(project, "a.txt") == b"a"


def test_nothing_is_held_where_the_snapshot_should_be_ready(project):
    _write(project, "a.txt", b"a")
    assert _hook(project, "echo one")[0]["n"] == 1
    row, _ = _hook(project, "rm a.txt")
    assert row["n"] == 2 and "p" not in row and undo_first._numbers(_store(project)) == []


def test_what_was_held_goes_when_the_snapshot_was_ready_after_all(project):
    _write(project, "a.txt", b"a")
    row, _ = _hook(project, "rm a.txt")  # the first: there was none to go by
    at = undo_first.folder(_store(project))
    assert row["n"] == 1 and "p" not in row and os.listdir(os.path.join(at, "1")) == []


def test_a_command_that_names_nothing_to_lose_holds_nothing(project, busy):
    _write(project, "a.txt", b"a")
    for line in ("cat a.txt", "python x.py", "rm not-there.txt", "echo x > new.txt"):
        assert "p" not in _hook(project, line)[0], line


@pytest.mark.parametrize("link", [True, False])
@pytest.mark.parametrize("line, lost", [("echo new > f", "f"), ("cp g f", "f"), ("mv g f", "f"), ("mv g d", "d/g"),
                                        ("sed -i s/old/new/ f", "f"), ("find . -name f -delete", "f"), ("ln -sf g f", "f"),
                                        ("sort -o f g", "f"), ("sort -uof g", "f"), ("cp -r s/. d", "d/g"),
                                        ("cp -a s/d .", "d/g"), ("cp -r s/* .", "d/g")])
def test_each_way_of_losing_a_file(project, busy, monkeypatch, capsys, line, lost, link):
    if not link:
        def no(*a, **k):
            raise OSError("another disk")
        monkeypatch.setattr(os, "link", no)
    _write(project, "s/g", b"new")
    _write(project, "s/d/g", b"new")
    for rel in ("f", "g", "d/g"):
        _write(project, rel, b"old " + rel.encode())
    row, _ = _hook(project, line)
    assert row["held"] >= 1
    with open(os.path.join(project, lost), "r+b") as f:  # written into, the worst for a second name
        f.write(b"new content")
    code, said = _undo(project, "restore", "p1", "--all", capsys=capsys)
    assert code == 0 and _text(project, lost) == b"old " + lost.encode(), said
    assert "What stood in their place is held as p2" in said
    assert _undo(project, "restore", "p2", "--all", capsys=capsys)[0] == 0
    assert _text(project, lost) == b"new content"


def test_a_second_name_written_through_is_never_put_back(project, busy, monkeypatch, capsys):
    """Only the second name is there, and a program wrote into the file before it was deleted."""
    monkeypatch.setattr(undo_first, "_read", lambda full, st: None)
    _write(project, "f", b"old")
    assert _hook(project, ": > f; rm f")[0]["held"] == 1
    with open(os.path.join(project, "f"), "r+b") as f:
        f.write(b"\0\0\0\0")
    os.remove(os.path.join(project, "f"))
    code, said = _undo(project, "restore", "p1", capsys=capsys)
    assert code == 1 and "not certain" in said and not os.path.exists(os.path.join(project, "f"))


def test_held_bytes_that_are_damaged_are_never_put_back(project, busy, monkeypatch, capsys):
    monkeypatch.setattr(os, "link", lambda *a, **k: (_ for _ in ()).throw(OSError()))
    _write(project, "f", b"old")
    _hook(project, "rm f")
    os.remove(os.path.join(project, "f"))
    with open(os.path.join(undo_first.folder(_store(project)), "1", "data"), "wb") as f:
        f.write(b"\0\0\0")
    assert _undo(project, "restore", "p1", capsys=capsys)[0] == 1 and not os.path.exists(os.path.join(project, "f"))


def test_a_file_that_is_there_again_is_left_without_all(project, busy, capsys):
    _write(project, "f", b"old")
    _hook(project, "rm f")
    os.remove(os.path.join(project, "f"))
    _write(project, "f", b"made anew")
    code, said = _undo(project, "restore", "p1", capsys=capsys)
    assert code == 1 and "something else is there now: f" in said and _text(project, "f") == b"made anew"
    assert _undo(project, "restore", "p1", "--", "f", capsys=capsys)[0] == 0 and _text(project, "f") == b"old"


@pytest.mark.parametrize("names, missing", [(["f", "g"], "g"), (["g", "f", "h"], "g, h"), ([""], "''")])
def test_a_name_that_is_not_held_stops_before_anything_is_written(project, busy, capsys, names, missing):
    """An empty one is a variable that was not set: not the whole project."""
    _write(project, "f", b"old")
    _hook(project, "rm f")
    _write(project, "f", b"made anew")
    code, said = _undo(project, "restore", "p1", "--", *names, capsys=capsys)
    assert code == 1 and f"not held as p1: {missing}. Nothing was written." in said
    assert _text(project, "f") == b"made anew" and undo_first._numbers(_store(project)) == [1]


def test_the_disk_says_whether_a_name_in_another_letter_case_is_the_same(project, busy, capsys):
    other = os.path.join(os.path.dirname(project), "PROJ")
    one = os.path.exists(other)
    _write(project, "notes/a", b"a")
    _write(other, "notes/a", b"a")  # the same file, or one of another project
    found = undo_first._Finder(_store(project), time.perf_counter() + 5)
    found.look([(os.path.join(other, "notes"), "gone", None, False)])
    assert list(found.files) == (["notes/a"] if one else [])
    assert opencode_hook._project_files([os.path.join(other, "notes", "a")], project, project) == (["notes/a"] if one else [])
    _hook(project, "rm -rf notes")
    shutil.rmtree(os.path.join(project, "notes"))
    code, _ = _undo(project, "restore", "p1", "--", "NOTES", capsys=capsys)
    assert (code == 0) == one == os.path.exists(os.path.join(project, "notes", "a"))


def test_what_is_put_back_is_a_file_of_its_own(project, busy, monkeypatch, capsys):
    monkeypatch.setattr(undo_first, "_read", lambda full, st, real=undo_first._read:
                        None if threading.current_thread() is not threading.main_thread() else real(full, st))
    _write(project, "f", b"old")
    _hook(project, "rm f")
    os.remove(os.path.join(project, "f"))
    assert _undo(project, "restore", "p1", capsys=capsys)[0] == 0
    with open(os.path.join(project, "f"), "r+b") as f:
        f.write(b"later")
    os.remove(os.path.join(project, "f"))
    assert _undo(project, "restore", "p1", capsys=capsys)[0] == 0 and _text(project, "f") == b"old"


def test_folders_a_snapshot_leaves_out_are_left_out_here(project, busy):
    subprocess.run(["git", "init", "-q", project], check=True)
    _write(project, ".gitignore", b"dist/\n")
    for rel in ("node_modules/a/x.js", "dist/x.js", "inner/.git/HEAD", "inner/x", "src/x", "bin/x"):
        _write(project, rel, b"x")
    row, _ = _hook(project, "rm -rf node_modules dist inner src bin .git/hooks")
    held = undo_first._names(_store(project), row["p"])["files"]
    assert set(held) == {"src/x", "src/app.py", "bin/x"}


def test_nothing_outside_the_project_is_held(project, busy, tmp_path):
    outside = tmp_path / "outside"
    outside.mkdir()
    (outside / "x").write_bytes(b"x")
    found = undo_first._Finder(_store(project), time.perf_counter() + 5)
    found.look([(str(outside / "x"), "gone", None, False), (os.path.join(project, "..", "outside"), "gone", None, False)])
    if os.name != "nt":
        os.symlink(outside, os.path.join(project, "way"))
        found.look([(os.path.join(project, "way", "x"), "gone", None, False)])
    assert not found.files


@pytest.mark.skipif(os.name == "nt", reason="links and modes")
def test_links_and_modes_come_back(project, busy, capsys):
    _write(project, "t/run.sh", b"#!/bin/sh\n")
    _write(project, "t/.env", b"k")
    os.chmod(os.path.join(project, "t/run.sh"), 0o755)
    os.chmod(os.path.join(project, "t/.env"), 0o600)
    os.symlink("run.sh", os.path.join(project, "t/link"))
    os.mkfifo(os.path.join(project, "t/pipe"))
    _hook(project, "rm -rf t")
    shutil.rmtree(os.path.join(project, "t"))
    assert _undo(project, "restore", "p1", capsys=capsys)[0] == 0
    assert os.readlink(os.path.join(project, "t/link")) == "run.sh"
    assert [os.stat(os.path.join(project, "t", n)).st_mode & 0o777 for n in ("run.sh", ".env")] == [0o755, 0o600]


@pytest.mark.skipif(os.name != "nt", reason="the read-only mark of Windows")
def test_a_read_only_file_keeps_its_mark(project, busy):
    _write(project, "f", b"old")
    os.chmod(os.path.join(project, "f"), 0o444)
    row, _ = _hook(project, "rm -f f")
    assert row["held"] == 1
    undo_first.drop(_store(project), row["p"])
    assert not os.access(os.path.join(project, "f"), os.W_OK)
    os.chmod(os.path.join(project, "f"), 0o666)


# -- the record, the list and the ask ---------------------------------------------------------
def test_it_does_not_stand_in_for_a_snapshot(project, busy, monkeypatch):
    """`git checkout -- f` goes without an ask where a snapshot holds what it writes over. What is held is not one."""
    subprocess.run(["git", "init", "-q", project], check=True)
    _write(project, "f", b"old")
    subprocess.run(["git", "-C", project, "add", "f"], check=True)
    row, out = _hook(project, "git reset --hard; rm f")
    assert out["hookSpecificOutput"]["permissionDecision"] == "ask" and "unprotected" in row
    assert undo.before_command({**_payload(project, "rm f"), undo.LOSES: [(os.path.join(project, "f"), "gone", None, False)]},
                               _data()) is None


def test_the_list_says_what_it_is(project, busy, capsys):
    _write(project, "f", b"old")
    _hook(project, "rm f $X")
    _, said = _undo(project, "list", capsys=capsys)
    line = next(ln for ln in said.splitlines() if ln.lstrip().startswith("p1"))
    assert "NO SNAPSHOT (another snapshot was still being taken; 1 file this line names to delete or write over is held" in line
    assert "some are known only when it runs" in line and "before: rm f $X" in line


def test_the_list_says_why_nothing_is_held(project, busy, monkeypatch, capsys):
    _write(project, "f", b"old")
    monkeypatch.setattr(undo, "MAX_FILE_BYTES", 2)
    assert _hook(project, "rm f")[0]["missed"] == ["f"]
    _hook(project, "rm $(cat names)")
    _hook(project, "python x.py")
    _, said = _undo(project, "list", capsys=capsys)
    lines = {ln.split("before: ")[1]: ln for ln in said.splitlines() if "before: " in ln}
    assert "nothing is held: could not be held: f)" in lines["rm f"]
    assert "nothing is held: some are known only when it runs)" in lines["rm $(cat names)"]
    assert "is held" not in lines["python x.py"] and all("NO SNAPSHOT" in ln for ln in lines.values())


def test_a_number_of_a_snapshot_means_what_it_did(project, capsys):
    _write(project, "f", b"old")
    _hook(project, "echo one")
    os.remove(os.path.join(project, "f"))
    assert _undo(project, "restore", "1", capsys=capsys)[0] == 0 and _text(project, "f") == b"old"
    code, said = _undo(project, "restore", "p1", capsys=capsys)
    assert code == 1 and "nothing is held as p1" in said


def test_going_back_to_it_is_asked_about(project, busy):
    _write(project, "f", b"old")
    _hook(project, "rm f")
    line = f'"{_data()}/current/bdxguard.exe" undo restore p1 "{project}"'
    assert command_hook._UNDO_ONLY.fullmatch(line)
    out = command_hook.decide(_payload(project, line))
    assert out["hookSpecificOutput"]["permissionDecision"] == "ask"


# -- keeping it small --------------------------------------------------------------------------
def _hold(project, *rels):
    n, _, _ = undo_first.hold(_store(project), {rel: (os.lstat(os.path.join(project, rel)), "gone") for rel in rels}, 5)
    return n


def test_a_command_that_did_not_run_leaves_nothing_after_the_next_snapshot(project, monkeypatch):
    monkeypatch.setattr(undo_first, "MOST_READ", 0)
    _write(project, "f", b"old")
    n = _hold(project, "f")
    assert os.stat(os.path.join(project, "f")).st_nlink == 2
    time.sleep(0.05)
    assert _hook(project, "echo")[0]["n"] == 1
    assert os.stat(os.path.join(project, "f")).st_nlink == 1 and undo_first._names(_store(project), n) is None


def test_what_was_deleted_stays_and_what_was_not_loses_its_second_name(project, monkeypatch, capsys):
    monkeypatch.setattr(undo_first, "MOST_READ", 0)
    _write(project, "f", b"old")
    _write(project, "g", b"old g")
    n = _hold(project, "f", "g")
    os.remove(os.path.join(project, "f"))
    time.sleep(0.05)
    _hook(project, "echo")
    assert os.stat(os.path.join(project, "g")).st_nlink == 1
    assert _undo(project, "restore", f"p{n}", capsys=capsys)[0] == 0 and _text(project, "f") == b"old"


def test_a_command_still_waiting_keeps_what_is_held_for_it(project):
    """Two at the same moment: the snapshot of one began before the other's files were held."""
    _write(project, "f", b"old")
    began = time.time()
    time.sleep(0.05)
    n = _hold(project, "f")
    undo_first.tidy(_store(project), began)
    assert undo_first._names(_store(project), n)


def test_old_ones_go_with_the_clean_up_and_count_in_the_size(project, monkeypatch):
    _write(project, "f", b"x" * 100_000)
    _hook(project, "echo")
    store = _store(project)
    before = store.size()
    first, second = _hold(project, "f"), _hold(project, "f")
    assert store.size() >= before + 200_000
    assert store.acquire()
    store.prune()
    assert undo_first._names(store, first) and undo_first._names(store, second)
    store.prune(now=time.time() + undo.KEEP_SECONDS + 60)
    store.release()
    assert undo_first._names(store, first) is None and undo_first._names(store, second) is None
    assert _hold(project, "f") > second  # a number is not used again


def test_a_project_not_used_any_more_loses_them_too(project):
    _write(project, "f", b"x")
    _hook(project, "echo")
    _hold(project, "f")
    assert undo.clean_stale(_data(), time.time() + undo.FORGET_SECONDS + 60) == 1
    assert not os.path.exists(undo_first.folder(_store(project)))


def test_one_left_half_made_holds_nothing_and_goes_with_time(project):
    _write(project, "f", b"x")
    store = _store(project)
    n, at = undo_first._new_folder(store)
    os.link(os.path.join(project, "f"), os.path.join(at, "0"))
    assert undo_first._names(store, n) is None
    undo_first.drop_old(store, time.time() + undo.KEEP_SECONDS + 60)
    assert os.stat(os.path.join(project, "f")).st_nlink == 1


def test_two_at_once_get_two_numbers(project):
    store, got = _store(project), []
    some = [threading.Thread(target=lambda: got.append(undo_first._new_folder(store)[0])) for _ in range(12)]
    [t.start() for t in some]
    [t.join() for t in some]
    assert sorted(got) == list(range(1, 13))


# -- in time ------------------------------------------------------------------------------------
def test_it_stops_when_its_time_is_up_and_says_so(project, monkeypatch):
    for i in range(400):
        _write(project, f"n/f{i}", b"x")
    real = os.link

    def slow(*a, **k):
        time.sleep(0.01)
        real(*a, **k)
    monkeypatch.setattr(os, "link", slow)
    started = time.perf_counter()
    said = undo_first.take(_store(project), [(os.path.join(project, "n"), "gone", None, False)], 0.5)
    assert time.perf_counter() - started < 2 and 0 < said["held"] < 400
    assert len(said["missed"]) + said.get("missed_more", 0) + said["held"] == 400


def test_a_failure_here_costs_nothing(project, monkeypatch):
    monkeypatch.setattr(undo_first, "take", lambda *a: 1 / 0)
    _write(project, "f", b"x")
    assert _hook(project, "rm f")[0]["n"] == 1


# -- room on the disk -------------------------------------------------------------------------
def _free(monkeypatch, *free):
    """The disk says it has so much free, one after the other; the last from then on."""
    left = list(free)
    monkeypatch.setattr(undo.shutil, "disk_usage", lambda where: (500 * 2 ** 30, 0, left.pop(0) if len(left) > 1 else left[0]))


def test_with_the_disk_low_nothing_is_held_and_the_list_says_so(project, busy, monkeypatch, capsys):
    _write(project, "a.txt", b"a")
    _free(monkeypatch, 100 * 2 ** 20)
    row, _ = _hook(project, "rm a.txt")
    assert row["full"] and "p" not in row and not undo_first._numbers(_store(project))
    assert "nothing is held: the disk has too little room" in _undo(project, "list", capsys=capsys)[1]


def test_when_the_disk_gets_low_the_oldest_go_until_there_is_room(project, busy, monkeypatch):
    for name in "abc":
        _write(project, name, b"x")
        assert _hook(project, f"rm {name}")[0]["held"] == 1
        os.remove(os.path.join(project, name))
    store = _store(project)
    _free(monkeypatch, 2 ** 20, 2 ** 20, 2 ** 40)
    _hook(project, "ls")
    assert [undo_first._names(store, n) is not None for n in (1, 2, 3)] == [False, False, True]


def test_the_oldest_go_for_the_next_ones(project, busy, monkeypatch):
    monkeypatch.setattr(undo_first, "MOST_HELD", 5000)
    monkeypatch.setattr(undo_first, "_read", lambda full, st: None)  # second names only: each file counts once
    store = _store(project)
    for name in "abc":
        _write(project, name, name.encode() * 2000)
        assert _hook(project, f"rm {name}")[0]["held"] == 1
        os.remove(os.path.join(project, name))
    assert [undo_first._names(store, n) is not None for n in (1, 2, 3)] == [False, True, True]
    assert sum(undo_first._bytes(store, n) for n in undo_first._numbers(store)) == 4000


def test_what_is_still_in_the_project_stops_counting_after_the_next_snapshot(project, monkeypatch):
    monkeypatch.setattr(undo_first, "_read", lambda full, st: None)
    for name in ("gone", "stays"):
        _write(project, name, b"x" * 1000)
    store, n = _store(project), _hold(project, "gone", "stays")
    assert undo_first._bytes(store, n) == 2000
    os.remove(os.path.join(project, "gone"))
    undo_first.tidy(store, time.time() + 1)
    assert undo_first._bytes(store, n) == 1000


# -- what is not held is named ------------------------------------------------------------------
def test_a_folder_no_snapshot_holds_is_named_in_the_list_and_by_the_restore(project, busy, capsys):
    _write(project, "notes/a", b"a")
    _write(project, "node_modules/m/index.js", b"m")
    _write(project, "sub/node_modules/x.js", b"x")
    row, _ = _hook(project, "rm -rf notes node_modules sub")
    assert row["held"] == 1 and sorted(row["apart"]) == ["node_modules", "sub/node_modules"]
    said = _undo(project, "list", capsys=capsys)[1]
    assert "in no snapshot either: " in said and "node_modules" in said
    for name in ("notes", "node_modules", "sub"):
        shutil.rmtree(os.path.join(project, name))
    code, said = _undo(project, "restore", "p1", capsys=capsys)
    assert code == 0 and "not held here: in no snapshot either: " in said and "sub/node_modules" in said, said


@pytest.mark.parametrize("line", ["rm -rf notes notes/way", "rm -rf notes"])
def test_a_pipe_or_a_folder_that_is_a_link_is_named(project, busy, line):
    _write(project, "notes/a", b"a")
    _write(project, "real/b", b"b")
    way = os.path.join(project, "notes", "way")
    if os.name == "nt":
        subprocess.run(["cmd", "/c", "mklink", "/J", way, os.path.join(project, "real")], check=True, capture_output=True)
    else:
        os.mkfifo(way)
    row, _ = _hook(project, line)
    assert row["held"] == 1 and row["apart"] == ["notes/way"]


def test_a_list_of_the_held_that_is_damaged_is_said_to_be(project, busy, capsys):
    _write(project, "a.txt", b"a")
    _hook(project, "rm a.txt")
    with open(os.path.join(undo_first.folder(_store(project)), "1", "names.json"), "w") as f:
        f.write("{")
    code, said = _undo(project, "restore", "p1", capsys=capsys)
    assert code == 1 and "is damaged" in said and "any more" not in said


def test_one_whose_hook_was_stopped_goes_after_ten_minutes(project):
    store = _store(project)
    _write(project, "a.txt", b"a")
    for age in (undo_first.HALF_MADE - 60, undo_first.HALF_MADE + 60):
        n, at = undo_first._new_folder(store)
        os.link(os.path.join(project, "a.txt"), os.path.join(at, "0"))
        os.utime(at, (time.time() - age,) * 2)
    undo_first._new_folder(store)
    undo_first.tidy(store, time.time())
    assert [os.path.exists(os.path.join(undo_first.folder(store), str(n), "0")) for n in (1, 2)] == [True, False]


@pytest.mark.parametrize("line", ["git clean -fd", "git reset --hard", "git restore .", "git checkout -f main", "git switch --discard-changes main"])
def test_what_only_git_knows_is_said_not_to_be_held(project, busy, line):
    _write(project, "a.txt", b"a")
    row, _ = _hook(project, line)
    assert row["unknown"] and "p" not in row


@pytest.mark.parametrize("line", ["git restore a.txt", "git checkout -- a.txt", "git rm -f a.txt"])
def test_a_file_git_is_given_by_name_is_held(project, busy, line):
    _write(project, "a.txt", b"a")
    row, _ = _hook(project, line)
    assert row["held"] == 1 and "unknown" not in row


# -- what is no longer held -------------------------------------------------------------------------
def _no_longer(project, capsys, n=1):
    """What the list and a restore say of it."""
    listed = next(line for line in _undo(project, "list", capsys=capsys)[1].splitlines() if line.lstrip().startswith(f"p{n} "))
    code, said = _undo(project, "restore", f"p{n}", capsys=capsys)
    assert code == 1 and "is held)" not in listed and "are held)" not in listed, listed
    return listed, said


def _held_and_deleted(project, name="a.txt"):
    _write(project, name, b"x" * 2000)
    row, _ = _hook(project, f"rm {name}")
    os.remove(os.path.join(project, name))
    return row["p"]


@pytest.mark.parametrize("why", ["room", "later", "old", "size", None])
def test_the_list_and_a_restore_say_why_it_is_no_longer_held(project, busy, monkeypatch, capsys, why):
    n = _held_and_deleted(project)
    assert "write over is held)" in _undo(project, "list", capsys=capsys)[1]
    store = _store(project)
    if why == "room":
        with monkeypatch.context() as low:
            _free(low, 2 ** 20)
            undo_first.free_room(store)
    elif why == "later":
        monkeypatch.setattr(undo_first, "MOST_HELD", undo_first._bytes(store, n) + 1)
        _held_and_deleted(project, "b.txt")
    elif why == "old":
        undo_first.drop_old(store, time.time() + undo.KEEP_SECONDS + 60)
    elif why == "size":
        undo_first.drop_old(store, time.time(), most=1)
    else:
        shutil.rmtree(os.path.join(undo_first.folder(store), str(n)))
    for said in _no_longer(project, capsys, n):
        assert "no longer" in said and undo_first.GONE.get(why, "why is not known") in said and "still in place" not in said, said


def test_only_what_was_still_in_place_is_said_to_be_in_a_snapshot(project, busy, capsys):
    _write(project, "a.txt", b"a")
    _hook(project, "rm a.txt")  # it did not run
    undo_first.tidy(_store(project), time.time() + 1)
    for said in _no_longer(project, capsys):
        assert "all of it was still in place when the next snapshot was taken" in said, said


def test_why_one_went_is_forgotten_after_the_record_has_forgotten_it(project, busy):
    n = _held_and_deleted(project)
    store = _store(project)
    undo_first.drop(store, n, why="room")
    undo_first.drop_old(store, time.time() + undo.KEEP_SECONDS)
    assert undo_first._why_gone(store, n) == undo_first.GONE["room"]
    undo_first.drop_old(store, time.time() + 2 * undo.KEEP_SECONDS + 60)
    assert undo_first._why_gone(store, n) == "why is not known"


def _held(project, command, tool="Bash", cwd=None):
    """The files held for the line, and the record's row."""
    payload = {**_payload(project, command), "tool_name": tool, **({"cwd": cwd} if cwd else {})}
    command_hook._snapshot_before(payload, command_hook.decide(payload))
    row = _store(project).rows()[-1]
    return sorted(undo_first._names(_store(project), row["p"])["files"]) if "p" in row else [], row


@pytest.mark.parametrize("line, wanted", [
    ("shopt -s globstar; rm -f notes/**/*.md", "0.md a/1.md a/b/2.md"), ("bash -O globstar -c 'rm -f notes/**/*.md'", "0.md a/1.md a/b/2.md"),
    ("rm -f notes/**/*.md", "0.md a/1.md a/b/2.md"),  # set in another place, or zsh
    ("shopt -s globstar; rm -f **/2.md", "a/b/2.md"), ("shopt -s globstar dotglob; rm -f notes/**/*.md", ".h/3.md 0.md a/1.md a/b/2.md"),
    ("shopt -s globstar; sed -i s/k/x/ notes/a/**", "a/1.md a/b/2.md a/b/c.txt"),
    ("shopt -s globstar; rm -rf notes/**", ".h/3.md 0.md a/1.md a/b/2.md a/b/c.txt"),  # `notes/` is one of its names
    ("rm -f notes/a/*.md", "a/1.md"), ("rm -f notes/a**/*.md", "a/1.md")])
def test_two_stars_are_any_depth(project, busy, line, wanted):
    for name in ("0.md", "a/1.md", "a/b/2.md", "a/b/c.txt", ".h/3.md"):
        _write(project, f"notes/{name}", b"k")
    _write(project, "node_modules/x/2.md", b"k")
    held, row = _held(project, line)
    assert held == [f"notes/{name}" for name in wanted.split()]
    assert row.get("apart", []) == (["node_modules"] if " **/" in line else [])


@pytest.mark.parametrize("line", ["rm -f **/*.md notes/z.txt", "rm -f notes/z.txt **/*.md", "rm -f notes/**/*.md notes/z.txt"])
def test_what_needs_no_deep_look_is_held_when_there_is_no_time_for_one(project, busy, monkeypatch, line):
    """In a project of 6,000 folders the look for `**` took all the time, and not even the file named in full was held."""
    for name in ("z.txt", "1.md", "a/2.md", "a/b/3.md"):
        _write(project, f"notes/{name}", b"k")
    real = undo_first._Finder._deep

    def slow(self, *args):
        for one in real(self, *args):
            time.sleep(0.7)
            yield one
    monkeypatch.setattr(undo_first._Finder, "_deep", slow)
    held, row = _held(project, line)
    assert set(held) >= {"notes/z.txt", "notes/a/2.md" if "notes/**" in line else "notes/1.md"} and row["cut"] is True


@pytest.mark.skipif(os.name != "nt", reason="names of Windows")
@pytest.mark.parametrize("way", ["short", "dot", "link"])
def test_the_session_may_be_in_the_project_under_another_name(project, busy, tmp_path, way):
    """The folder came as `C:\\...\\LONGNA~1\\proj`: all of it was taken to be outside."""
    _write(project, "sub/a.txt", b"k")
    _write(project, "b.txt", b"k")
    if way == "short":
        import ctypes
        told = ctypes.create_unicode_buffer(1000)
        ctypes.windll.kernel32.GetShortPathNameW(project, told, 1000)
        other = told.value
        if "~" not in other:
            pytest.skip("no short names on this disk")
    elif way == "dot":
        other = project + "."
    else:
        other = str(tmp_path / "other")
        subprocess.run(["cmd", "/c", "mklink", "/J", other, project], check=True, capture_output=True)
    found = undo_first._Finder(_store(project), time.perf_counter() + 5, (other,))
    found.look([(os.path.join(other, "sub"), "gone", None, None), (os.path.join(other, "b.txt"), "gone", None, None)])
    assert sorted(found.files) == ["b.txt", "sub/a.txt"] and not found.outside


@pytest.mark.skipif(os.name != "nt", reason="names of Windows")
@pytest.mark.parametrize("said", ["NOTES./A.TXT", "notes/a.txt.", "Notes/LONGNA~1.TXT"])
def test_other_ways_windows_has_to_say_a_name(project, busy, said):
    _write(project, "notes/a.txt", b"k")
    _write(project, "notes/longname of a file.txt", b"k")
    full = "\\\\?\\" + os.path.join(project, "notes", "LONGNA~1.TXT")
    if "~" in said and not os.path.exists(full):
        pytest.skip("no short names on this disk")
    for first in (None, "notes/a.txt"):  # asked for one name, and from the folder's list
        found = undo_first._Finder(_store(project), time.perf_counter() + 5)
        found._one(os.path.join(project, first), "gone", None) if first else None
        assert found._as_listed(said) == ("notes/longname of a file.txt" if "~" in said else "notes/a.txt")


@pytest.mark.skipif(os.name != "nt" or not os.environ.get("BDX_PSPARSE"), reason="PowerShell's reader")
def test_two_stars_are_one_folder_in_powershell(project, busy):
    for name in ("a/1.md", "a/b/2.md"):
        _write(project, f"notes/{name}", b"k")
    assert _held(project, "Remove-Item notes/**/*.md", "PowerShell")[0] == ["notes/a/1.md"]


@pytest.mark.parametrize("tool", ["Bash", pytest.param("PowerShell", marks=pytest.mark.skipif(
    os.name != "nt" or not os.environ.get("BDX_PSPARSE"), reason="PowerShell's reader"))])
@pytest.mark.parametrize("line, wanted", [
    ("rm -r NOTES", ["notes/Sub/A.txt", "notes/Sub/b.txt"]), ("rm Notes/SUB/a.TXT", ["notes/Sub/A.txt"]), ("rm NOTES/sub/*.txt", ["notes/Sub/A.txt", "notes/Sub/b.txt"]),
    ("rm -r 'R\u00c9SUM\u00c9'", ["r\u00e9sum\u00e9/c.txt"]), ("rm NOTES/sub/A.txt notes/Sub/a.txt", ["notes/Sub/A.txt"]),
    ("echo x > NOTES/sub/B.TXT", ["notes/Sub/b.txt"])])
def test_a_file_is_held_under_the_name_the_disk_has(project, busy, capsys, tool, line, wanted):
    """The line says `NOTES` of a folder `notes`: it came back as `NOTES`."""
    for name in ("notes/Sub/A.txt", "notes/Sub/b.txt", "r\u00e9sum\u00e9/c.txt"):
        _write(project, name, b"k")
    if not os.path.exists(os.path.join(project, "NOTES")):
        pytest.skip("a disk that tells letter case apart")
    assert _held(project, line, tool)[0] == wanted
    for name in ("notes", "r\u00e9sum\u00e9"):
        shutil.rmtree(os.path.join(project, name))
    assert _undo(project, "restore", "p1", capsys=capsys)[0] == 0
    there = [os.path.relpath(os.path.join(at, name), project).replace(os.sep, "/") for at, _, names in os.walk(project) for name in names]
    assert sorted(name for name in there if name.casefold().startswith(("notes/", "r\u00e9"))) == wanted


def test_where_letter_case_is_told_apart_the_other_one_is_left(project, busy):
    _write(project, "notes/a", b"k")
    if os.path.exists(os.path.join(project, "NOTES")):
        pytest.skip("a disk that does not")
    _write(project, "NOTES/a", b"k")
    assert _held(project, "rm -r NOTES")[0] == ["NOTES/a"]


_needs_reader = pytest.mark.skipif(os.name != "nt" or not os.environ.get("BDX_PSPARSE"), reason="PowerShell's reader")


@pytest.mark.parametrize("tool, line, dots", [
    pytest.param("PowerShell", "Remove-Item -Force sub/*", True, marks=_needs_reader),
    pytest.param("PowerShell", "Move-Item -Force new/* sub", True, marks=_needs_reader),
    pytest.param("PowerShell", "Copy-Item -Force -Recurse new/* sub", True, marks=_needs_reader),
    ("Bash", "shopt -s dotglob; rm sub/*", True), ("Bash", "bash -O dotglob -c 'rm sub/*'", True),
    ("Bash", "setopt globdots; rm sub/*", True), ("Bash", "GLOBIGNORE=x; rm sub/*", True),
    ("Bash", "cmd /c 'del /q sub\\*.*'", True),
    ("Bash", "rm sub/*", False), ("Bash", "rm sub/.*", None)])
def test_a_pattern_names_what_its_shell_takes_it_for(project, busy, tool, line, dots):
    """Bash leaves out the names that begin with a dot unless it is told not to; PowerShell and cmd do not."""
    for name in ("sub/.env", "sub/plain", "new/.env", "new/plain"):
        _write(project, name, b"k")
    if "cmd" in line and os.name != "nt":
        pytest.skip("cmd")
    held, _ = _held(project, line, tool)
    wanted = {True: ["sub/.env", "sub/plain"], False: ["sub/plain"], None: ["sub/.env"]}[dots]
    assert [n for n in held if n.startswith("sub/")] == wanted


@pytest.mark.parametrize("line, cwd", [("rm *.tsx", "app/[id]"), ("cd 'app/[id]' && rm *.tsx", ""), ("rm 'app/[id]/'*.tsx", ""),
                                       ("rm 'app/[id]/a.tsx' 'app/[id]/b.tsx'", ""), ("rm app/*/*.tsx", "")])
def test_a_folder_with_brackets_in_its_name(project, busy, line, cwd):
    for name in ("a.tsx", "b.tsx", "c.css"):
        _write(project, f"app/[id]/{name}", b"k")
    assert _held(project, line, cwd=os.path.join(project, cwd))[0] == ["app/[id]/a.tsx", "app/[id]/b.tsx"]


@_needs_reader
@pytest.mark.parametrize("line", ["Set-Location -LiteralPath 'app/[id]'; Remove-Item *.tsx", "cd 'app/[id]'; Remove-Item *.tsx",
                                  "Remove-Item 'app/`[id`]/*.tsx'", "Remove-Item -LiteralPath 'app/[id]/a.tsx', 'app\\[id]\\b.tsx'"])
def test_a_folder_with_brackets_in_powershell(project, busy, line):
    for name in ("a.tsx", "b.tsx", "c.css"):
        _write(project, f"app/[id]/{name}", b"k")
    assert _held(project, line, "PowerShell")[0] == ["app/[id]/a.tsx", "app/[id]/b.tsx"]


def test_a_project_with_brackets_in_its_name(project, busy, monkeypatch, tmp_path):
    there = str(tmp_path / "proj[1]")
    _write(there, "a.txt", b"k")
    _write(str(tmp_path / "proj1"), "a.txt", b"another project's")
    monkeypatch.setenv("CLAUDE_PROJECT_DIR", there)
    other = _store(there)
    assert other.acquire()
    try:
        assert _held(there, "rm *.txt")[0] == ["a.txt"]
    finally:
        other.release()


def test_a_pattern_that_names_nothing_is_said_to(project, busy, capsys):
    assert _held(project, "rm -f src/*.pyc")[1]["none"] == ["src/*.pyc"]
    assert "nothing found for: src/*.pyc" in _undo(project, "list", capsys=capsys)[1]
    assert "none" not in _held(project, "rm -f src/*.pyc notes.txt")[1]


@pytest.mark.skipif(os.name == "nt", reason="links")
@pytest.mark.parametrize("line", ["echo x > link", "cp mixed.txt link", "echo x | tee link", "truncate -s 0 link", "sort -o link mixed.txt",
                                  "sed -i --follow-symlinks s/a/b/ link"])
def test_what_is_written_through_a_link_is_the_file_it_leads_to(project, busy, capsys, line):
    os.symlink("src/app.py", os.path.join(project, "link"))
    was = _text(project, "src/app.py")
    held, _ = _held(project, line)
    assert held == ["src/app.py"]
    _write(project, "src/app.py", b"x")
    assert _undo(project, "restore", "p1", "--all", capsys=capsys)[0] == 0
    assert _text(project, "src/app.py") == was and os.readlink(os.path.join(project, "link")) == "src/app.py"


@pytest.mark.skipif(os.name == "nt", reason="links")
def test_one_that_leads_out_of_the_project_is_said_not_to_be_held(project, busy, tmp_path):
    (tmp_path / "outside").write_bytes(b"x")
    for name, to in (("link", tmp_path / "outside"), ("nowhere", tmp_path / "none"), ("null", "/dev/null"), ("way", tmp_path)):
        os.symlink(to, os.path.join(project, name))
    held, row = _held(project, "echo x | tee link nowhere null way")
    assert held == [] and row["missed"] == ["link"]


@pytest.mark.skipif(os.name == "nt", reason="links")
@pytest.mark.parametrize("line", ["rm link", "mv mixed.txt link", "sed -i s/a/b/ link", "install mixed.txt link",
                                  "cp --remove-destination mixed.txt link"])
def test_what_takes_the_link_away_is_held_as_the_link(project, busy, line):
    os.symlink("src/app.py", os.path.join(project, "link"))
    held, _ = _held(project, line)
    assert "link" in held and "src/app.py" not in held


def test_what_is_outside_by_its_name_is_not_asked_of_the_disk(project, busy, monkeypatch, capsys):
    """It may be on a server that does not answer."""
    asked = []
    for name in ("lstat", "stat", "scandir"):
        real = getattr(os, name)
        monkeypatch.setattr(os, name, lambda path, *a, real=real, **k: (asked.append(str(path)), real(path, *a, **k))[1])
    away = "//server.invalid/share" if os.name == "nt" else "/server.invalid/share"
    there = away.replace("/", os.sep)
    found = undo_first._Finder(_store(project), time.perf_counter() + 5)
    found.look([(os.path.join(there, "x"), "written", None, False), (os.path.join(there, "*"), "gone", None, True),
                (there, "into", os.path.join(project, "src"), False)])
    assert not [path for path in asked if "server.invalid" in path] and not found.files and found.outside
    asked.clear()
    if os.name == "nt":
        found.look([(project, "into", there, False)])
        assert not [path for path in asked if "server.invalid" in path] and found.unknown
    assert undo_first.said_in_list(_store(project), {"outside": True}).endswith("nothing is held: some are outside the project")


def test_the_folder_may_be_named_in_another_way_than_the_project_is(project, busy, tmp_path):
    """macOS: the session is in `/tmp/x`, and the project is known as `/private/tmp/x`."""
    if os.name == "nt":
        import _winapi
        _winapi.CreateJunction(project, str(tmp_path / "way"))
    else:
        os.symlink(project, tmp_path / "way")
    assert _held(project, "rm notes.txt", cwd=str(tmp_path / "way"))[0] == ["notes.txt"]


def test_a_file_the_command_did_not_touch_is_not_said_to_be_changed(project, busy, monkeypatch, capsys):
    """Only its second name was made in time, and that went with the next snapshot."""
    monkeypatch.setattr(undo_first, "MOST_READ", 0)
    _held(project, "rm notes.txt mixed.txt")
    was = _text(project, "mixed.txt")
    os.remove(os.path.join(project, "notes.txt"))
    time.sleep(0.05)
    undo_first.tidy(_store(project), time.time(), 5)
    code, said = _undo(project, "restore", "p1", capsys=capsys)
    assert code == 0 and "2 of the 2 files" in said and "written into" not in said
    _write(project, "mixed.txt", was + b"more")
    said = _undo(project, "restore", "p1", "--all", capsys=capsys)[1]
    assert "mixed.txt (it was still there when the next snapshot was taken: that one has it)" in said and "written into" not in said


def test_what_is_read_takes_its_room_once(project, busy):
    _write(project, "f", b"x" * 100_000)
    _held(project, "rm f")
    store = _store(project)
    assert os.stat(os.path.join(project, "f")).st_nlink == 1 and undo_first._bytes(store, 1) == 100_000
    before = store.size()
    _held(project, "rm f"), _held(project, "rm f")
    undo_first.drop_old(store, time.time(), store.size() - 1)
    assert [bool(undo_first._names(store, n)) for n in (1, 2, 3)] == [False, True, True] and store.size() > before


def test_no_more_is_read_than_is_allowed(project, busy, monkeypatch):
    for i in range(32):
        _write(project, f"f{i:02}", b"x" * 100)
    monkeypatch.setattr(undo_first, "MOST_READ", 250)
    _held(project, "rm f*")
    assert os.path.getsize(os.path.join(undo_first.folder(_store(project)), "1", "data")) == 200


def test_the_time_is_looked_at_between_the_files_that_were_read(project, monkeypatch):
    for i in range(20):
        _write(project, f"f{i:02}", b"x" * 100)
    real = undo_first._read

    def slow(full, st):
        time.sleep(0.05)
        return real(full, st)
    monkeypatch.setattr(undo_first, "_read", slow)
    monkeypatch.setattr(undo_first.hashlib, "sha256", lambda data, real=undo_first.hashlib.sha256: (time.sleep(0.05), real(data))[1])
    files = {f"f{i:02}": (os.lstat(os.path.join(project, f"f{i:02}")), "gone") for i in range(20)}
    started = time.perf_counter()
    undo_first.hold(_store(project), files, 0.3)
    assert time.perf_counter() - started < 0.8


def test_old_snapshots_go_before_what_is_held(project, monkeypatch):
    _write(project, "big", os.urandom(300_000))
    _hook(project, "echo one")
    os.remove(os.path.join(project, "big"))
    _hook(project, "echo two")
    store = _store(project)
    assert store.acquire() and len(store.snapshots()) == 2
    monkeypatch.setattr(undo, "HOOK_BUDGET", 0.4)  # only now: the two above had all the time they needed
    _held(project, "rm notes.txt")
    rows = store.rows()
    rows[0]["at"] -= undo.KEEP_SECONDS + 60
    store._write_new(store.log, [json.dumps(r) + "\n" for r in rows], append=False)
    monkeypatch.setattr(undo, "MAX_STORE_BYTES", 200_000)
    assert store.size() > 200_000
    store.prune()
    assert undo_first._names(store, 1) and store.size() <= 200_000
    monkeypatch.setattr(undo, "MAX_STORE_BYTES", 10)
    store.prune()
    store.release()
    assert undo_first._names(store, 1) is None and len(store.snapshots()) == 1


def _noted(line, cwd, judge=command_guard.evaluate, noted=True):
    """What the line names to lose, its verdict, and the seconds of this thread's own work it took."""
    notes = [] if noted else None
    token = command_guard.LOSES.set(notes)
    try:
        began = time.thread_time()
        verdict = judge(line, cwd=cwd, home=cwd, rules=default_command_rules(), started=time.monotonic() + 600)
        return notes, verdict, time.thread_time() - began
    finally:
        command_guard.LOSES.reset(token)


def test_noting_what_a_long_line_names_takes_no_time_of_its_own(tmp_path, monkeypatch):
    """Each name used to have the whole line searched: 1,500 names were asked about as a line that takes too long."""
    def line(n):
        return "rm " + " ".join(f"src/components/part{i}/index_file_{i}.tsx" for i in range(n))

    searched, search = [], command_guard.re.search
    monkeypatch.setattr(command_guard.re, "search", lambda pattern, text, flags=0: (
        searched.append(len(text)) if "GLOBIGNORE" in str(pattern) else None, search(pattern, text, flags))[1])
    notes, verdict, _ = _noted(line(1500), str(tmp_path))
    assert len(notes) == 1500 and verdict.decision is None
    assert 0 < sum(searched) <= 4 * len(line(1500))
    monkeypatch.undo()
    with_notes, without = (min(_noted(line(600), str(tmp_path), noted=noted)[2] for _ in range(3)) for noted in (True, False))
    assert with_notes < 1.7 * without + 0.1  # 2.5 times it before


def test_a_line_that_goes_into_the_same_bracketed_folder_again_and_again_names_a_file_once_for_each(tmp_path):
    notes, _, _ = _noted("cd 'a[1]'; " * 300 + "rm x", str(tmp_path))
    assert 0 < len(notes) <= 3


@pytest.mark.parametrize("tool", ["Bash", pytest.param("PowerShell", marks=_needs_reader)])
@pytest.mark.parametrize("line", ["ls 2>/dev/null", "ls > /dev/null 2>&1", "ls | tee /dev/null", "cp notes.txt /dev/null", "curl -o /dev/null https://example.com"]
                         + (["ls 2>NUL", "ls > nul", "cp notes.txt NUL", "ls 2>$null", "ls *> $null", "ls | Out-File NUL"] if os.name == "nt" else []))
def test_what_goes_to_the_null_device_is_no_file_to_lose(project, tool, line):
    judge = command_guard.evaluate if tool == "Bash" else evaluate_powershell
    assert _noted(line, project, judge)[0] == []
    if "2>" in line:
        assert [os.path.basename(one[0]) for one in _noted("rm notes.txt; " + line, project, judge)[0]] == ["notes.txt"]
