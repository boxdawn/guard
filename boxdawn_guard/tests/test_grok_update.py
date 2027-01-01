"""The plugin in Grok's terminal: what its hooks start, and the copies of the project from one version to the next."""
from __future__ import annotations

import json
import os
import re
import shutil
import subprocess
import time

import pytest

from boxdawn_guard import command_hook, undo, undo_first
from boxdawn_guard.tests.test_undo import _payload, _state, held_while_busy, project  # noqa: F401 - `project` is a fixture

_REPO = os.path.join(os.path.dirname(undo.__file__), os.pardir)
_PLUGIN = os.path.join(_REPO, "plugin")
PROGRAM = "${CLAUDE_PLUGIN_ROOT}/dist/windows-x64/bdxguard"


def _hooks(name):
    with open(os.path.join(_PLUGIN, "hooks", name), encoding="utf-8") as f:
        return json.load(f)["hooks"]


# --- what Grok starts -------------------------------------------------------------------------

def test_grok_reads_a_manifest_and_hooks_of_its_own():
    with open(os.path.join(_PLUGIN, ".grok-plugin", "plugin.json"), encoding="utf-8") as f:
        manifest = json.load(f)
    assert manifest["name"] == "boxdawn-guard" and manifest["hooks"] == "./hooks/grok-hooks.json"
    grok, claude = _hooks("grok-hooks.json"), _hooks("hooks.json")
    assert grok["SessionStart"] == claude["SessionStart"]
    calls = [h for event, groups in grok.items() if event != "SessionStart" for g in groups for h in g["hooks"]]
    assert calls and all(h["command"] == PROGRAM and "args" in h for h in calls)
    # fields Grok does not have are load errors on its screen
    assert all(set(h) <= {"type", "command", "args", "timeout", "onFailure"} for h in calls)


def test_grok_hands_over_the_same_calls_as_before():
    def lines(hooks, event):
        return {(g["matcher"], tuple(h["args"]), h.get("onFailure")) for g in hooks[event] for h in g["hooks"]
                if h["command"].endswith("/current/bdxguard.exe") or h["command"] == PROGRAM}
    grok, claude = _hooks("grok-hooks.json"), _hooks("hooks.json")
    more, = lines(claude, "PreToolUse") - lines(grok, "PreToolUse")
    # Grok names such a call `<server>__<tool>`, which this line never met there
    assert lines(grok, "PreToolUse") < lines(claude, "PreToolUse") and more[0].startswith("mcp__.+__.*(") and more[1] == ("mcp-hook",)
    assert lines(grok, "PostToolUseFailure") == lines(claude, "PostToolUseFailure")
    # `ci-notice` waits for a CI run, and Grok has no hook that goes on in the background
    assert lines(claude, "PostToolUse") - lines(grok, "PostToolUse") == {("Bash|PowerShell", ("ci-notice",), None)}


def test_the_release_puts_the_launcher_where_the_hooks_look_and_only_there():
    with open(os.path.join(_REPO, ".github", "workflows", "build.yml"), encoding="utf-8") as f:
        build = f.read()
    put = build.index("install -m 755 plugin/scripts/grok-hook plugin/dist/windows-x64/bdxguard")
    packed = build.index("zip -qr ../boxdawn-guard-plugin.zip .")
    taken_away = build.index("rm plugin/dist/windows-x64/bdxguard")
    assert put < packed < taken_away < build.index("cp -R plugin/dist copilot/dist")
    with open(os.path.join(_REPO, ".gitattributes"), encoding="utf-8") as f:
        assert "plugin/scripts/grok-hook text eol=lf" in f.read()
    with open(os.path.join(_PLUGIN, "scripts", "grok-hook"), "rb") as f:
        text = f.read()
    assert b"\r" not in text and max(text) < 128
    assert set(re.findall(rb"\$d/([a-z0-9-]+)/", text)) == \
        {b"windows-x64", b"macos-arm64", b"macos-x64", b"linux-arm64", b"linux-x64"}


@pytest.mark.skipif(os.name == "nt", reason="Windows starts bdxguard.exe itself")
def test_the_launcher_becomes_this_machines_program(tmp_path):
    arm = os.uname().machine in ("arm64", "aarch64")
    build = ("macos-" if os.uname().sysname == "Darwin" else "linux-") + ("arm64" if arm else "x64")
    dist = tmp_path / "with space" / "dist"
    for folder in {"windows-x64", build}:
        (dist / folder).mkdir(parents=True)
    launcher, program = dist / "windows-x64" / "bdxguard", dist / build / "bdxguard"
    shutil.copy(os.path.join(_PLUGIN, "scripts", "grok-hook"), launcher)
    program.write_text('#!/bin/sh\nprintf "%s|" "$#" "$@"\ncat\nexit 7\n')
    launcher.chmod(0o755)
    program.chmod(0o755)
    out = subprocess.run([str(launcher), "record", "a b"], input="the call", capture_output=True, text=True, timeout=30)
    assert (out.stdout, out.returncode) == ("2|record|a b|the call", 7)


# --- the copies -------------------------------------------------------------------------------

def _data(tmp_path, version, name="boxdawn-guard"):
    path = tmp_path / ".grok" / "plugin-data" / "user" / version / name
    path.mkdir(parents=True, exist_ok=True)
    return str(path)


def _before(project, data):  # noqa: F811
    return [r.get("before") for r in undo.Store(os.path.realpath(project), data).snapshots()]


def test_the_copies_of_the_version_before_go_on(project, tmp_path):  # noqa: F811
    old, new = _data(tmp_path, "7489b240"), _data(tmp_path, "c78251f6")
    was = _state(project)
    undo.before_command(_payload(project, "rm notes.txt"), old)
    os.remove(os.path.join(project, "notes.txt"))
    row = undo.before_command(_payload(project, "ls"), new)
    assert row["n"] == 2 and _before(project, new) == ["rm notes.txt", "ls"] and _before(project, old) == []
    assert not [n for n in os.listdir(os.path.join(old, "undo")) if n.endswith((".git", ".jsonl"))]
    store = undo.Store(os.path.realpath(project), new)
    assert store.acquire()
    store.restore(1)
    store.release()
    assert _state(project) == was


def test_the_list_shows_them_before_any_command(project, tmp_path, monkeypatch, capsys):  # noqa: F811
    old, new = _data(tmp_path, "7489b240"), _data(tmp_path, "c78251f6")
    undo.before_command(_payload(project, "rm notes.txt"), old)
    monkeypatch.setenv("CLAUDE_PLUGIN_DATA", new)
    assert undo._cli(["undo", "list", project]) == 0
    assert "before: rm notes.txt" in capsys.readouterr().out


def test_of_several_versions_the_last_one_used(project, tmp_path):  # noqa: F811
    first, second, new = (_data(tmp_path, v) for v in ("aa", "bb", "cc"))
    undo.before_command(_payload(project, "in bb"), second)
    store = undo.Store(os.path.realpath(project), second)
    ago = time.time() - 3600
    os.utime(store.log, (ago, ago))
    os.rename(os.path.dirname(first), os.path.dirname(first) + "-away")  # else it would take over bb's
    undo.before_command(_payload(project, "in aa"), _data(tmp_path, "dd", "other"))
    os.rename(_data(tmp_path, "dd", "other"), os.path.join(os.path.dirname(_data(tmp_path, "dd", "other")), "boxdawn-guard"))
    undo.before_command(_payload(project, "now"), new)
    assert _before(project, new) == ["in aa", "now"] and _before(project, second) == ["in bb"]


def test_a_store_in_use_stays_and_comes_the_next_time(project, tmp_path):  # noqa: F811
    old, new = _data(tmp_path, "7489b240"), _data(tmp_path, "c78251f6")
    undo.before_command(_payload(project, "before"), old)
    held = undo.Store(os.path.realpath(project), old)
    assert held.acquire()
    store = undo.Store(os.path.realpath(project), new)
    assert store.acquire()
    store.release()
    assert _before(project, new) == []
    held.release()
    undo.before_command(_payload(project, "after"), new)
    assert _before(project, new) == ["before", "after"]


def test_the_list_says_where_the_copies_are_that_did_not_come(project, tmp_path, monkeypatch, capsys):  # noqa: F811
    old, new = _data(tmp_path, "7489b240"), _data(tmp_path, "c78251f6")
    undo.before_command(_payload(project, "before"), old)
    held = undo.Store(os.path.realpath(project), old)
    assert held.acquire()
    undo.before_command(_payload(project, "after"), new)
    held.release()
    monkeypatch.setenv("CLAUDE_PLUGIN_DATA", new)
    assert undo._cli(["undo", "list", project]) == 0
    said = capsys.readouterr().out
    assert "before: after" in said and "before: before" not in said and "has 1 more snapshot of this project" in said
    assert f'"{os.path.join(os.path.realpath(old), "current", "bdxguard.exe")}" undo list "{os.path.realpath(project)}"' in said
    monkeypatch.setenv("CLAUDE_PLUGIN_DATA", old)  # as that program finds it
    assert undo._cli(["undo", "list", project]) == 0
    assert "before: before" in capsys.readouterr().out


@pytest.mark.parametrize("fails", [False, True])
def test_what_was_held_for_single_commands_comes_without_any_snapshot_too(project, tmp_path, monkeypatch, capsys, fails):  # noqa: F811
    from boxdawn_guard import undo_first
    old, new = _data(tmp_path, "7489b240"), _data(tmp_path, "c78251f6")
    store = undo.Store(os.path.realpath(project), old)
    with monkeypatch.context() as slow:
        slow.setattr(undo, "HOOK_BUDGET", 0.4)
        assert store.acquire()
        undo.before_command({**_payload(project, "rm notes.txt"), undo.LOSES: [(os.path.join(project, "notes.txt"), "gone", None, False)]}, old)
        store.release()
    assert undo_first._numbers(store) == [1] and not os.path.exists(store.shadow)
    os.remove(os.path.join(project, "notes.txt"))
    monkeypatch.setenv("CLAUDE_PLUGIN_DATA", new)
    if fails:  # the record cannot move: what was held stays with it
        real = os.rename
        monkeypatch.setattr(os, "rename", lambda a, b: real(a, b) if not str(a).endswith(".jsonl") else (_ for _ in ()).throw(PermissionError(a)))
        undo._cli(["undo", "list", project])
        assert undo_first._names(store, 1) and os.path.exists(store.log)
        return
    assert undo._cli(["undo", "list", project]) == 0
    assert "  p1  " in capsys.readouterr().out
    assert undo._cli(["undo", "restore", "p1", project]) == 0 and os.path.exists(os.path.join(project, "notes.txt"))


def test_a_move_that_was_stopped_half_way_is_finished(project, tmp_path):  # noqa: F811
    old, new = (undo.Store(os.path.realpath(project), _data(tmp_path, v)) for v in ("7489b240", "c78251f6"))
    undo.before_command(_payload(project, "before"), _data(tmp_path, "7489b240"))
    os.makedirs(new.root)
    os.rename(old.shadow, new.shadow)
    row = undo.before_command(_payload(project, "after"), _data(tmp_path, "c78251f6"))
    assert row["n"] == 2 and _before(project, _data(tmp_path, "c78251f6")) == ["before", "after"]
    assert not os.path.exists(old.log)


def test_a_record_that_cannot_move_leaves_both_where_they_are(project, tmp_path, monkeypatch):  # noqa: F811
    old, new = _data(tmp_path, "7489b240"), _data(tmp_path, "c78251f6")
    undo.before_command(_payload(project, "before"), old)
    real = os.rename

    def rename(a, b):
        if str(a).endswith(".jsonl"):
            raise PermissionError(a)
        real(a, b)
    monkeypatch.setattr(os, "rename", rename)
    undo.before_command(_payload(project, "after"), new)
    monkeypatch.setattr(os, "rename", real)
    assert _before(project, old) == ["before"] and _before(project, new) == ["after"]
    assert os.path.isdir(undo.Store(os.path.realpath(project), old).shadow)


@pytest.mark.parametrize("there, here", [
    ("plugins/data/boxdawn-guard-other", "plugins/data/boxdawn-guard-boxdawn"),  # Claude Code
    ("plugin-data/user/aa/another-plugin", "plugin-data/user/bb/boxdawn-guard"),
    ("plugin-data/user/aa/boxdawn-guard", "plugin-data/user/bb/another-plugin"),
    ("elsewhere/user/aa/boxdawn-guard", "elsewhere/user/bb/boxdawn-guard"),
])
def test_no_other_folder_is_looked_into(project, tmp_path, there, here):  # noqa: F811
    old, new = str(tmp_path / there), str(tmp_path / here)
    undo.before_command(_payload(project, "before"), old)
    undo.before_command(_payload(project, "after"), new)
    assert _before(project, old) == ["before"] and _before(project, new) == ["after"]


def test_copies_an_earlier_version_kept_are_cleaned_up_too(project, tmp_path, monkeypatch, capsys):  # noqa: F811
    old, new = _data(tmp_path, "7489b240"), _data(tmp_path, "c78251f6")
    undo.before_command(_payload(project, "before"), old)
    store = undo.Store(os.path.realpath(project), old)
    ago = time.time() - undo.FORGET_SECONDS - 60
    os.utime(store.log, (ago, ago))
    monkeypatch.setenv("CLAUDE_PLUGIN_DATA", new)
    assert undo._cli(["undo-clean"]) == 0
    assert "1 projects" in capsys.readouterr().err and not os.path.exists(store.shadow)


def _rm_while_busy(project, name, data, monkeypatch):  # noqa: F811
    monkeypatch.setenv("CLAUDE_PLUGIN_DATA", data)
    return held_while_busy(project, data, lambda: undo.before_command(
        {**_payload(project, f"rm {name}"), undo.LOSES: [(os.path.join(project, name), "gone", None, False)]}, data))


@pytest.mark.parametrize("moved_first", [True, False])
def test_what_was_held_for_a_command_comes_too_under_its_own_number(project, tmp_path, monkeypatch, capsys, moved_first):  # noqa: F811
    monkeypatch.setattr(undo, "HOOK_BUDGET", 0.4)
    old, new = _data(tmp_path, "7489b240"), _data(tmp_path, "c78251f6")
    undo.before_command(_payload(project, "ls"), old)
    monkeypatch.setattr(undo, "HOOK_BUDGET", 0.4)
    assert _rm_while_busy(project, "notes.txt", old, monkeypatch)[1]["p"] == 1
    os.remove(os.path.join(project, "notes.txt"))
    store = undo.Store(os.path.realpath(project), new)
    if not moved_first:  # a hook that holds its files before whoever has the lock has moved the old ones
        loses = [(os.path.join(project, "mixed.txt"), "gone", None, False)]
        assert undo_first.take(store, loses)["p"] == 2
    row = _rm_while_busy(project, "mixed.txt", new, monkeypatch)[1]
    assert row["p"] == (2 if moved_first else 3)
    os.remove(os.path.join(project, "mixed.txt"))
    assert undo._cli(["undo", "restore", "p1", project]) == 0
    assert "came back: notes.txt" in capsys.readouterr().out and not os.path.exists(os.path.join(project, "mixed.txt"))
    assert undo_first._numbers(undo.Store(os.path.realpath(project), old)) == []


@pytest.mark.shipped_hook_budget
def test_the_file_groks_own_tool_deletes_is_held(project, tmp_path, monkeypatch):  # noqa: F811
    data = os.environ["CLAUDE_PLUGIN_DATA"]
    payload = command_hook._as_claude({**_payload(project, ""), "tool_name": command_hook._GROK_DELETE, "tool_input": {"file_path": "notes.txt"}})
    held, _ = held_while_busy(project, data, lambda: command_hook._snapshot_before(payload, command_hook.decide(payload)))
    assert held == ["notes.txt"]
