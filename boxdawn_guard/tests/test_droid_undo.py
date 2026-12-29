"""Undo in Factory Droid: a snapshot before each command, turned off by a file in the data folder as in
Copilot, and the `/undo` command's list and restore line handed to the model by the prompt hook. Droid
fills only `$ARGUMENTS` into a command's text, and hands the hook the prompt as typed (`/undo 2`)
(droid 1.29.0). Droid cannot ask: the restore line is refused, for the person to run."""
from __future__ import annotations

import io
import json
import os
import shutil
import sys
import time

import pytest

pytest.importorskip("tree_sitter_bash")

from boxdawn_guard import command_hook, copilot_hook, undo  # noqa: E402
from boxdawn_guard.tests.test_undo import RESTORE_ENDS, project  # noqa: E402,F401 - `project` is a fixture

pytestmark = pytest.mark.skipif(shutil.which("git") is None, reason="needs git")

_DROID = os.path.join(os.path.dirname(__file__), "..", "..", "plugin-droid")
COMMAND = os.path.join(_DROID, "commands", "undo.md")


def _execute(project, command):
    return {"session_id": "s", "cwd": project, "permission_mode": "auto-high", "hook_event_name": "PreToolUse",
            "tool_name": "Execute", "tool_input": {"command": command, "summary": "Run it", "riskLevel": "low"}}


def _hook(payload, monkeypatch, capsys):
    """The PreToolUse hook as Droid runs it: decision, then the snapshot."""
    monkeypatch.setattr("sys.stdin", io.StringIO(json.dumps(payload)))
    assert command_hook.main() == 0
    out = capsys.readouterr().out
    return json.loads(out)["hookSpecificOutput"] if out else None


def _context(project, prompt, monkeypatch, capsys):
    monkeypatch.setattr("sys.stdin", io.StringIO(json.dumps({
        "session_id": "s", "cwd": project, "permission_mode": "auto-high", "hook_event_name": "UserPromptSubmit",
        "message_id": "m", "prompt": prompt, "has_images": False})))
    assert copilot_hook.droid_prompt_main() == 0
    out = capsys.readouterr().out
    if not out:
        return None
    said = json.loads(out)["hookSpecificOutput"]
    assert said["hookEventName"] == "UserPromptSubmit"
    return said["additionalContext"]


def _snapshots(project):
    return undo.Store(os.path.realpath(project), os.environ["CLAUDE_PLUGIN_DATA"]).snapshots()


def test_a_snapshot_is_taken_before_a_command(project, monkeypatch, capsys):
    assert _hook(_execute(project, "python wipe.py"), monkeypatch, capsys) is None
    assert [r["before"] for r in _snapshots(project)] == ["python wipe.py"]


def test_other_prompts_end_at_the_first_look(project, monkeypatch, capsys):
    # Kept, not raised: the hook turns any error into no output.
    reached = []
    monkeypatch.setattr(copilot_hook, "_undo_note", lambda *a, **_k: reached.append(a) or "")
    for prompt in ("please fix the build", "/undone", "/undo-it", "say /undo", "", "/boxdawn-guard:undo"):
        assert _context(project, prompt, monkeypatch, capsys) is None
    monkeypatch.setattr("sys.stdin", io.StringIO("not json"))
    assert copilot_hook.droid_prompt_main() == 0
    assert capsys.readouterr().out == ""
    # Every prompt runs this hook: an ordinary one, however long, costs about what reading its JSON does.
    # Both are timed here, so a slow machine is slow at both (a macOS runner took 2.1 s for 20 calls).
    payload = json.dumps({"session_id": "s", "cwd": project, "prompt": "fix it " * 150_000})

    def hook():
        # Set here, not with monkeypatch, which keeps each value it replaces until the test ends (thirty texts
        # of a megabyte here): a cost of this test's, not of the hook's. The monkeypatch above puts stdin back.
        sys.stdin = io.StringIO(payload)
        assert copilot_hook.droid_prompt_main() == 0

    def read():
        json.loads(io.StringIO(payload).read())

    def best(run):  # of three rounds of ten calls
        rounds = []
        for _ in range(3):
            start = time.perf_counter()
            for _ in range(10):
                run()
            rounds.append(time.perf_counter() - start)
        return min(rounds)

    assert best(hook) < 3 * best(read) + 0.05
    assert capsys.readouterr().out == "" and reached == []


@pytest.mark.parametrize("prompt", ["/undo", "/undo ", " /undo\n", "/undo my notes.txt"])
def test_the_command_gets_the_list_and_the_restore_line(project, monkeypatch, capsys, prompt):
    undo.before_command({"tool_name": "Bash", "tool_input": {"command": "python wipe.py"}, "cwd": project},
                        os.environ["CLAUDE_PLUGIN_DATA"])
    text = _context(project, prompt, monkeypatch, capsys)
    program = os.path.join(os.environ["CLAUDE_PLUGIN_DATA"], "current", "bdxguard.exe")
    assert text.startswith("Boxdawn guard undo")
    assert "Snapshots: on" in text
    assert f"Project folder: {os.path.realpath(project)}" in text
    line = next(x for x in text.splitlines() if x.startswith("Restore line: "))[len("Restore line: "):]
    assert program in line and "undo restore <n>" in line
    assert "\n   1  " in text and "before: python wipe.py" in text
    assert ("snapshots were not turned off or on" in text) == (prompt.strip() != "/undo")
    assert "/boxdawn-guard:undo" not in text


@pytest.mark.parametrize("end", RESTORE_ENDS)
def test_the_restore_line_is_refused_for_the_person_to_run(project, monkeypatch, capsys, end):
    undo.before_command({"tool_name": "Bash", "tool_input": {"command": "ls"}, "cwd": project},
                        os.environ["CLAUDE_PLUGIN_DATA"])
    text = _context(project, "/undo", monkeypatch, capsys)
    line = next(x for x in text.splitlines() if x.startswith("Restore line: "))[len("Restore line: "):]
    out = _hook(_execute(project, line.replace("<n>", "1") + end), monkeypatch, capsys)
    assert out["permissionDecision"] == "deny"
    assert "run it yourself" in out["permissionDecisionReason"]
    assert len(_snapshots(project)) == 1  # none taken before a refused line


@pytest.mark.parametrize("word", ["off", "OFF "])
def test_off_and_on(project, monkeypatch, capsys, word):
    data = os.environ["CLAUDE_PLUGIN_DATA"]
    text = _context(project, f"/undo {word}", monkeypatch, capsys)
    assert "Snapshots are now off" in text and "/undo on turns them back on" in text
    with open(os.path.join(data, copilot_hook.UNDO_OFF), encoding="utf-8") as f:
        assert "Factory Droid" in f.read()
    assert _hook(_execute(project, "python wipe.py"), monkeypatch, capsys) is None
    assert _snapshots(project) == []
    assert "Snapshots: off (/undo on turns them back on)" in _context(project, "/undo", monkeypatch, capsys)
    assert "Snapshots are now on" in _context(project, "/undo on", monkeypatch, capsys)
    assert not os.path.exists(os.path.join(data, copilot_hook.UNDO_OFF))
    assert _hook(_execute(project, "python wipe.py"), monkeypatch, capsys) is None
    assert len(_snapshots(project)) == 1


def test_the_command_carries_the_persons_words_and_no_program_path():
    with open(COMMAND, encoding="utf-8") as f:
        text = f.read()
    head, body = text.split("---", 2)[1:]
    assert "description:" in head
    assert "The person asked for: [$ARGUMENTS]" in body
    assert "${" not in body  # Droid fills in only $ARGUMENTS
    assert "/undo off" in body and "/undo on" in body


def test_the_prompt_hook_is_registered_and_never_blocks():
    with open(os.path.join(_DROID, "hooks", "hooks.json"), encoding="utf-8") as f:
        hooks = json.load(f)["hooks"]
    (entry,) = hooks["UserPromptSubmit"]
    (hook,) = entry["hooks"]
    assert hook["command"] == "${CLAUDE_PLUGIN_DATA}/current/bdxguard.exe" and hook["args"] == ["droid-prompt"]
    assert "onFailure" not in hook  # a prompt goes on when the guard cannot run
    with open(os.path.join(os.path.dirname(__file__), "..", "..", "packaging", "guard_entry.py"),
              encoding="utf-8") as f:
        assert 'sys.argv[1:2] == ["droid-prompt"]' in f.read()
