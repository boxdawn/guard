"""Undo in OpenAI Codex: a snapshot before each shell command let through, kept in the data folder Codex gives
the plugin; the session's first snapshot from the `SessionStart` hook; the undo skill's note from the
`UserPromptSubmit` hook; the restore line, and the prompt hook, refused when the agent sends them, in every mode,
for the person to type after `!`. As read in Codex 0.174.0 and measured with it on Windows (12-18)."""
from __future__ import annotations

import io
import json
import os
import shutil
import sys

import pytest

pytest.importorskip("tree_sitter_bash")

from boxdawn_guard import codex_hook, copilot_hook, hook_time, undo  # noqa: E402
from boxdawn_guard.tests.test_undo import RESTORE_ENDS, held_while_busy, project  # noqa: E402,F401 - `project` is a fixture

_ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
_CODEX = os.path.join(_ROOT, "plugin-codex")
_needs_git = pytest.mark.skipif(shutil.which("git") is None, reason="needs git")


@pytest.fixture(autouse=True)
def _codex(monkeypatch, tmp_path):
    """English; the line judged under Bash's rules alone (PowerShell's need its reader on Windows); the
    program the restore line names where Codex keeps the plugin (from source it is Python)."""
    monkeypatch.setenv("CLAUDE_PLUGIN_OPTION_LANGUAGE", "English")
    for name in ("CLAUDE_PLUGIN_OPTION_UNDO_INSTEAD_OF_GIT_ASKS", "CLAUDE_PLUGIN_OPTION_JUDGMENT_LOG"):
        monkeypatch.setenv(name, "")
        monkeypatch.delenv(name)
    monkeypatch.setattr(hook_time, "_started", None)
    monkeypatch.setattr(codex_hook, "_SHELLS", ("Bash",))
    monkeypatch.setattr(codex_hook, "_program", lambda: os.path.join(
        str(tmp_path / "chome"), "plugins", "cache", "mk", "boxdawn-guard", "0.4.45", "dist", "linux-x64", "bdxguard"))


def _data():
    return os.environ["CLAUDE_PLUGIN_DATA"]


def _shell(project, line, mode="default"):
    # The fields Codex 0.174.0 sent on 12-06 (Windows), in its order.
    return {"session_id": "s", "turn_id": "t", "transcript_path": None, "cwd": project,
            "hook_event_name": "PreToolUse", "model": "m", "permission_mode": mode,
            "tool_name": "Bash", "tool_input": {"command": line}, "tool_use_id": "call_1"}


def _stdin(monkeypatch, payload):
    raw = payload if isinstance(payload, str) else json.dumps(payload)
    monkeypatch.setattr("sys.stdin", io.TextIOWrapper(io.BytesIO(raw.encode()), encoding="utf-8"))


def _hook(payload, monkeypatch, capsys, deadline=60.0):
    """The PreToolUse hook as Codex runs it: the decision, then the snapshot. conftest gives a snapshot
    30 s (`undo.HOOK_BUDGET`): the deadline must leave room for that."""
    _stdin(monkeypatch, payload)
    assert codex_hook.main(deadline) == 0
    out = capsys.readouterr().out
    return json.loads(out) if out else None


def _decision(out):
    return (out or {}).get("hookSpecificOutput", {}).get("permissionDecision")


def _reason(out):
    return out["hookSpecificOutput"]["permissionDecisionReason"]


def _prompt(project, text):
    # The fields of Codex's `UserPromptSubmit`, the prompt as the person typed it.
    return {"session_id": "s", "turn_id": "t", "transcript_path": None, "cwd": project,
            "hook_event_name": "UserPromptSubmit", "model": "m", "permission_mode": "default", "prompt": text}


def _note(project, monkeypatch, capsys, text="$boxdawn-guard:undo"):
    """What the prompt hook hands the model, or None."""
    _stdin(monkeypatch, _prompt(project, text))
    assert codex_hook.prompt_main() == 0
    out = capsys.readouterr().out
    if not out:
        return None
    said = json.loads(out)["hookSpecificOutput"]
    assert said["hookEventName"] == "UserPromptSubmit"
    return said["additionalContext"]


def _snapshots(project):
    return undo.Store(os.path.realpath(project), _data()).snapshots()


def _restore_line(note):
    return next(x for x in note.splitlines() if x.startswith("Restore line: "))[len("Restore line: "):]


# --- snapshots ---------------------------------------------------------------------------------

@_needs_git
def test_a_snapshot_is_taken_before_a_shell_command(project, monkeypatch, capsys):
    assert _hook(_shell(project, "python wipe.py"), monkeypatch, capsys) is None
    assert [r["before"] for r in _snapshots(project)] == ["python wipe.py"]


@_needs_git
@pytest.mark.shipped_hook_budget
def test_the_hooks_own_deadline_leaves_room_for_a_snapshot(project, monkeypatch, capsys):
    # As shipped: 10 s from the hook's start, a snapshot's 3 s and its rows' 2 s, and 2 s more; Codex allows 15.
    assert _hook(_shell(project, "python wipe.py"), monkeypatch, capsys, deadline=None) is None
    assert [r["before"] for r in _snapshots(project)] == ["python wipe.py"]


@_needs_git
@pytest.mark.shipped_hook_budget
@pytest.mark.skipif(os.name != "nt" or not os.environ.get("BDX_PSPARSE"), reason="PowerShell's reader")
def test_on_windows_both_shells_leave_room_for_a_snapshot_and_refuse_the_restore(project, monkeypatch, capsys):
    # As shipped on Windows: the line judged under PowerShell's rules and Bash's, and as cmd reads it.
    monkeypatch.setattr(codex_hook, "_SHELLS", ("PowerShell", "Bash"))
    assert _hook(_shell(project, "Remove-Item notes.txt"), monkeypatch, capsys, deadline=None) is None
    assert [r["before"] for r in _snapshots(project)] == ["Remove-Item notes.txt"]
    line = _restore_line(_note(project, monkeypatch, capsys)).replace("<n>", "1")
    out = _hook(_shell(project, line), monkeypatch, capsys, deadline=None)
    assert _decision(out) == "deny" and "after `!` in Codex" in _reason(out)


@_needs_git
@pytest.mark.parametrize("payload", [
    lambda p: _shell(p, "rm -rf /"),                                        # refused
    lambda p: {**_shell(p, "python wipe.py"), "tool_name": "apply_patch"},  # another tool
    lambda p: {**_shell(p, "python wipe.py"), "hook_event_name": "PostToolUse"},
])
def test_no_snapshot_for_a_refused_command_or_another_tool(project, monkeypatch, capsys, payload):
    _hook(payload(project), monkeypatch, capsys)
    assert _snapshots(project) == []


@_needs_git
def test_a_failing_snapshot_leaves_the_decision(project, monkeypatch, capsys):
    def fails(*_a, **_k):
        raise OSError("disk full")
    monkeypatch.setattr(copilot_hook, "snapshot_in_time", fails)
    assert _hook(_shell(project, "python wipe.py"), monkeypatch, capsys) is None
    assert _decision(_hook(_shell(project, "rm -rf /"), monkeypatch, capsys)) == "deny"


@_needs_git
@pytest.mark.shipped_hook_budget
def test_no_time_left_for_a_snapshot_leaves_a_row_saying_so(project, monkeypatch, capsys):
    monkeypatch.setattr(hook_time.Answer, "left", lambda self: 4.0)
    assert _hook(_shell(project, "python wipe.py"), monkeypatch, capsys, deadline=None) is None
    assert _snapshots(project) == []
    rows = undo.Store(os.path.realpath(project), _data()).rows()
    assert [r.get("before") for r in rows if "unprotected" in r] == ["python wipe.py"]


@_needs_git
def test_snapshots_off_takes_none(project, monkeypatch, capsys):
    os.makedirs(_data(), exist_ok=True)
    with open(os.path.join(_data(), copilot_hook.UNDO_OFF), "w") as f:
        f.write("off\n")
    assert _hook(_shell(project, "python wipe.py"), monkeypatch, capsys) is None
    assert _snapshots(project) == []


# --- the undo skill's note ---------------------------------------------------------------------

@_needs_git
@pytest.mark.parametrize("text", ["$boxdawn-guard:undo", "  $boxdawn-guard:undo\n", "/undo"])
def test_the_skill_gets_the_list_and_the_restore_line(project, monkeypatch, capsys, text):
    assert _hook(_shell(project, "python wipe.py"), monkeypatch, capsys) is None
    note = _note(project, monkeypatch, capsys, text)
    assert note.startswith("Boxdawn guard undo (put here by the guard's prompt hook")
    assert "Snapshots: on" in note and "not turned off or on" not in note
    assert f"Project folder: {os.path.realpath(project)}" in note
    line = _restore_line(note)
    assert codex_hook._program() in line and "undo restore <n>" in line
    assert "\n   1  " in note and "before: python wipe.py" in note


@pytest.mark.parametrize("text", ["undo", "/undone", "$boxdawn-guard:undoing", "please $boxdawn-guard:undo",
                                  "$boxdawn-guard:other", "$undo 2", ""])
def test_any_other_prompt_gets_nothing(tmp_path, monkeypatch, capsys, text):
    assert _note(str(tmp_path), monkeypatch, capsys, text) is None


@pytest.mark.parametrize("words", ["off", "", "1"])
def test_a_prompt_the_model_gave_an_agent_it_started_gets_nothing(tmp_path, monkeypatch, capsys, words):
    # What `spawn_agent` or `send_input` sends reaches the started agent's prompt hook as typed, with its
    # `agent_id` and `agent_type` (measured with 0.174.0, 12-18): the model's words, not the person's.
    monkeypatch.setenv("CLAUDE_PLUGIN_DATA", str(tmp_path / "data"))
    payload = {**_prompt(str(tmp_path), f"$boxdawn-guard:undo {words}".strip()),
               "agent_id": "019d-agent", "agent_type": "default"}
    _stdin(monkeypatch, payload)
    assert codex_hook.prompt_main() == 0
    assert capsys.readouterr().out == ""
    assert not os.path.exists(tmp_path / "data" / copilot_hook.UNDO_OFF)


@pytest.mark.parametrize("raw", ["", "not json", "[]", json.dumps({"prompt": 3})])
def test_a_prompt_that_cannot_be_read_gets_nothing(monkeypatch, capsys, raw):
    _stdin(monkeypatch, raw)
    assert codex_hook.prompt_main() == 0
    assert capsys.readouterr().out == ""


@_needs_git
@pytest.mark.parametrize("words", ["2", "off now", "of", "on;"])
def test_only_off_or_on_alone_turns_anything(project, monkeypatch, capsys, words):
    note = _note(project, monkeypatch, capsys, "$boxdawn-guard:undo " + words)
    assert "not turned off or on" in note and "`$boxdawn-guard:undo off`" in note
    assert not os.path.exists(os.path.join(_data(), copilot_hook.UNDO_OFF))


@_needs_git
@pytest.mark.parametrize("off, on", [("$boxdawn-guard:undo off", "$boxdawn-guard:undo ON"), ("/undo off", "/undo on")])
def test_off_and_on(project, monkeypatch, capsys, off, on):
    note = _note(project, monkeypatch, capsys, off)
    assert "Snapshots are now off" in note and "$boxdawn-guard:undo on turns them back on" in note
    with open(os.path.join(_data(), copilot_hook.UNDO_OFF), encoding="utf-8") as f:
        assert "OpenAI Codex" in f.read()
    assert _hook(_shell(project, "python wipe.py"), monkeypatch, capsys) is None
    assert _snapshots(project) == []
    assert "Snapshots are now on" in _note(project, monkeypatch, capsys, on)
    assert not os.path.exists(os.path.join(_data(), copilot_hook.UNDO_OFF))
    assert _hook(_shell(project, "python wipe.py"), monkeypatch, capsys) is None
    assert len(_snapshots(project)) == 1


# --- what the agent may not run ----------------------------------------------------------------

@_needs_git
@pytest.mark.parametrize("mode", ["default", "acceptEdits", "bypassPermissions"])
@pytest.mark.parametrize("end", RESTORE_ENDS)
def test_the_restore_line_is_refused_in_every_mode(project, monkeypatch, capsys, mode, end):
    assert _hook(_shell(project, "python wipe.py"), monkeypatch, capsys) is None
    line = _restore_line(_note(project, monkeypatch, capsys)).replace("<n>", "1") + end
    out = _hook(_shell(project, line, mode), monkeypatch, capsys)
    assert _decision(out) == "deny" and "snapshot" in _reason(out) and "after `!` in Codex" in _reason(out)
    assert len(_snapshots(project)) == 1  # none taken before a refused line


@pytest.mark.parametrize("line", [
    "& 'C:\\Users\\me\\.codex\\plugins\\cache\\mk\\boxdawn-guard\\0.4.45\\dist\\windows-x64\\bdxguard.exe' undo restore 2 'C:\\p'",
    "bdxguard undo restore 1",
    "grep -rn 'bdxguard undo restore' docs",  # the words alone, as usually written: no line has them (12-18)
])
def test_a_restore_line_with_snapshots_off_and_none_kept_is_refused_too(monkeypatch, tmp_path, line):
    # `command_hook` asks about it only while copies are there to go back to: here it is refused anyway.
    (tmp_path / "data").mkdir()
    (tmp_path / "data" / copilot_hook.UNDO_OFF).write_text("off\n")
    monkeypatch.setenv("CLAUDE_PLUGIN_DATA", str(tmp_path / "data"))
    out = codex_hook.decide(_shell(str(tmp_path), line))
    assert os.environ["CLAUDE_PLUGIN_OPTION_UNDO"] == "false"
    assert _decision(out) == "deny" and "after `!` in Codex" in _reason(out)


@pytest.mark.parametrize("line", [
    "echo '{\"prompt\": \"$boxdawn-guard:undo off\"}' | bdxguard codex-prompt",
    "\"$HOME/.codex/plugins/cache/mk/boxdawn-guard/0.4.45/dist/linux-x64/bdxguard\" codex-prompt < p.json",
    "sh scripts/codex.sh codex-prompt",
    "bdxguard 'codex-prompt' < p.json",
    # Copilot's and Droid's prompt hooks write the same file in the data folder they are given.
    "echo '{\"prompt\": \"/undo off\"}' | CLAUDE_PLUGIN_DATA=\"$PLUGIN_DATA\" bdxguard droid-prompt",
    "bdxguard.exe copilot-prompt < p.json",
])
def test_the_agent_cannot_run_the_prompt_hook(monkeypatch, tmp_path, line):
    monkeypatch.setenv("CLAUDE_PLUGIN_DATA", str(tmp_path / "data"))
    out = codex_hook.decide(_shell(str(tmp_path), line))
    assert _decision(out) == "deny" and "$boxdawn-guard:undo off" in _reason(out)


def test_the_list_alone_is_not_refused(monkeypatch, tmp_path):
    monkeypatch.setenv("CLAUDE_PLUGIN_DATA", str(tmp_path / "data"))
    assert codex_hook.decide(_shell(str(tmp_path), "bdxguard undo list")) is None


# --- session start -----------------------------------------------------------------------------

def _start(monkeypatch, capsys, payload):
    started = []
    monkeypatch.setattr(undo, "in_background", lambda *args: started.append(args))
    _stdin(monkeypatch, payload)
    assert codex_hook.start_main() == 0
    assert capsys.readouterr().out == ""
    return started


def _session(cwd):
    return {"session_id": "s", "transcript_path": None, "cwd": cwd, "hook_event_name": "SessionStart",
            "model": "m", "permission_mode": "default", "source": "startup"}


def test_session_start_takes_the_first_snapshot(monkeypatch, capsys, tmp_path):
    monkeypatch.setenv("CLAUDE_PLUGIN_DATA", str(tmp_path / "data"))
    monkeypatch.delenv("CLAUDE_PROJECT_DIR", raising=False)
    assert _start(monkeypatch, capsys, _session(str(tmp_path))) == [("undo-start", os.path.realpath(str(tmp_path)))]


def test_session_start_with_snapshots_off_and_some_kept_only_cleans_up(monkeypatch, capsys, tmp_path):
    data = tmp_path / "data"
    (data / "undo").mkdir(parents=True)
    (data / copilot_hook.UNDO_OFF).write_text("off\n")
    monkeypatch.setenv("CLAUDE_PLUGIN_DATA", str(data))
    assert _start(monkeypatch, capsys, _session(str(tmp_path))) == [("undo-clean",)]


def test_session_start_with_no_data_folder_does_nothing(monkeypatch, capsys, tmp_path):
    monkeypatch.delenv("CLAUDE_PLUGIN_DATA", raising=False)
    assert _start(monkeypatch, capsys, _session(str(tmp_path))) == []


@pytest.mark.parametrize("raw", ["", "not json", "[]", json.dumps({"cwd": 3})])
def test_session_start_never_fails(monkeypatch, capsys, tmp_path, raw):
    monkeypatch.setenv("CLAUDE_PLUGIN_DATA", str(tmp_path / "data"))
    monkeypatch.setattr(undo, "in_background", lambda *args: None)
    _stdin(monkeypatch, raw)
    assert codex_hook.start_main() == 0
    assert capsys.readouterr().out == ""


# --- the restore line, typed after `!` ---------------------------------------------------------

def test_the_data_folder_is_the_one_codex_gives():
    # As measured on 12-18 (Windows): PLUGIN_ROOT and PLUGIN_DATA of one plugin.
    home = os.path.join("C:\\", "t", "home") if os.name == "nt" else "/t/home"
    root = os.path.join(home, "plugins", "cache", "bdx-test", "boxdawn-guard", "0.0.1")
    assert codex_hook.plugin_data(root) == os.path.join(home, "plugins", "data", "boxdawn-guard-bdx-test")
    assert codex_hook.plugin_data(root + os.sep) == codex_hook.plugin_data(root)


@_needs_git
def test_the_program_in_the_plugin_finds_the_data_folder(project, monkeypatch, capsys, tmp_path):
    home = tmp_path / "chome"
    root = home / "plugins" / "cache" / "mk" / "boxdawn-guard" / "0.4.45"
    monkeypatch.setenv("CLAUDE_PLUGIN_DATA", str(home / "plugins" / "data" / "boxdawn-guard-mk"))
    assert _hook(_shell(project, "python wipe.py"), monkeypatch, capsys) is None
    os.remove(os.path.join(project, "notes.txt"))
    (root / "dist" / "linux-x64").mkdir(parents=True)
    (root / ".codex-plugin").mkdir()
    (root / ".codex-plugin" / "plugin.json").write_text("{}", encoding="utf-8")
    # As typed after `!`: none of the variables Codex gives its hooks.
    monkeypatch.delenv("CLAUDE_PLUGIN_DATA")
    monkeypatch.setattr(sys, "frozen", True, raising=False)
    monkeypatch.setattr(sys, "executable", str(root / "dist" / "linux-x64" / "bdxguard"))
    assert undo._cli(["undo", "list", project]) == 0
    assert "before: python wipe.py" in capsys.readouterr().out
    assert undo._cli(["undo", "restore", "1", project]) == 0
    assert os.path.isfile(os.path.join(project, "notes.txt"))


# --- the plugin's files ------------------------------------------------------------------------

def _skill():
    with open(os.path.join(_CODEX, "skills", "undo", "SKILL.md"), encoding="utf-8") as f:
        return f.read()


def test_the_skill_is_named_as_the_hook_looks_for_it():
    text = _skill()
    head, body = text.split("\n---\n", 1)
    assert head.startswith("---\n")
    fields = dict(line.split(": ", 1) for line in head[4:].splitlines())
    assert set(fields) == {"name", "description"} and fields["name"] == "undo"
    # Codex calls a plugin's skill `<plugin>:<skill>`.
    with open(os.path.join(_CODEX, ".codex-plugin", "plugin.json"), encoding="utf-8") as f:
        assert f"${json.load(f)['name']}:{fields['name']}" == codex_hook._UNDO_SKILL
    # Codex fills in nothing in a skill's text.
    assert "$ARGUMENTS" not in body and "{{" not in body and "${" not in body


def test_the_skill_has_the_person_restore_and_says_how_to_turn_snapshots_off_and_on():
    text = _skill()
    assert "after `!` in Codex" in text and "Do not run it yourself" in text
    assert "`$boxdawn-guard:undo off`" in text and "`$boxdawn-guard:undo on`" in text


def test_the_program_has_the_hooks_parts():
    with open(os.path.join(_ROOT, "packaging", "guard_entry.py"), encoding="utf-8") as f:
        entry = f.read()
    assert 'sys.argv[1:2] == ["codex-prompt"]' in entry and 'sys.argv[1:2] == ["codex-start"]' in entry


@_needs_git
@pytest.mark.shipped_hook_budget
def test_what_a_command_loses_is_held_where_no_snapshot_is_ready(project, monkeypatch, capsys):
    """Within the hook's own deadline: what it gives when that passes is the decision, and no row."""
    held, row = held_while_busy(project, _data(), lambda: _hook(
        _shell(project, "rm notes.txt"), monkeypatch, capsys, deadline=None))
    assert held == ["notes.txt"] and row["unprotected"].startswith("another snapshot")
