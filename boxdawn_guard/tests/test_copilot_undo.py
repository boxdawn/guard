"""Undo in GitHub Copilot CLI: a snapshot before each shell command, turned off by a file in the
data folder, and the undo skill's list and restore line handed to the model by the prompt hook
(Copilot does not fill `${CLAUDE_PLUGIN_DATA}` into a skill's text; measured on 1.0.121)."""
from __future__ import annotations

import io
import json
import os
import platform
import shutil
import subprocess
import sys
import threading

import pytest

pytest.importorskip("tree_sitter_bash")

from boxdawn_guard import command_hook, copilot_hook, undo  # noqa: E402
from boxdawn_guard.tests.test_undo import project  # noqa: E402,F401 - `project` is a fixture

pytestmark = pytest.mark.skipif(shutil.which("git") is None, reason="needs git")

SKILL = os.path.join(os.path.dirname(__file__), "..", "..", "plugin-copilot", "skills", "undo", "SKILL.md")


def _call(project, command, tool="bash"):
    return {"sessionId": "s", "timestamp": 1, "cwd": project, "toolCallId": "c", "toolName": tool,
            "toolArgs": {"command": command, "description": "d"}}


def _main(payload, monkeypatch, capsys, **kwargs):
    monkeypatch.setattr("sys.stdin", io.StringIO(json.dumps(payload)))
    assert copilot_hook.main(**kwargs) == 0
    out = capsys.readouterr().out
    return json.loads(out) if out else None


def _snapshots(project):
    return undo.Store(os.path.realpath(project), os.environ["CLAUDE_PLUGIN_DATA"]).snapshots()


def _skill_prompt(asked=""):
    """What Copilot hands the prompt hook when the person types /boxdawn-guard:undo <asked>."""
    with open(SKILL, encoding="utf-8") as f:
        body = f.read().split("---", 2)[2].replace("$ARGUMENTS", asked)
    return ('The user explicitly invoked the "/boxdawn-guard:undo" skill. Follow its instructions now.\n\n'
            '<skill-context name="undo">\nBase directory for this skill: C:\\x\\skills\\undo\n\n'
            f'{body}\n</skill-context>')


def _context(project, prompt, monkeypatch, capsys):
    monkeypatch.setattr("sys.stdin", io.StringIO(json.dumps({"sessionId": "s", "cwd": project, "prompt": prompt})))
    assert copilot_hook.prompt_main() == 0
    out = capsys.readouterr().out
    return json.loads(out)["additionalContext"] if out else None


def test_a_snapshot_is_taken_before_a_command_by_default(project, monkeypatch, capsys):
    assert _main(_call(project, "python wipe.py"), monkeypatch, capsys) is None
    assert len(_snapshots(project)) == 1


def test_no_snapshot_before_a_denied_command(project, monkeypatch, capsys):
    assert _main(_call(project, "rm -rf /"), monkeypatch, capsys)["permissionDecision"] == "deny"
    assert _snapshots(project) == []


def test_no_snapshot_for_other_tools(project, monkeypatch, capsys):
    assert _main({"toolName": "view", "toolArgs": {"path": "x"}, "cwd": project}, monkeypatch, capsys) is None
    assert _snapshots(project) == []


def test_the_off_file_stops_snapshots(project, monkeypatch, capsys):
    data = os.environ["CLAUDE_PLUGIN_DATA"]
    os.makedirs(data, exist_ok=True)
    open(os.path.join(data, copilot_hook.UNDO_OFF), "w").close()
    assert _main(_call(project, "python wipe.py"), monkeypatch, capsys) is None
    assert _snapshots(project) == []


def test_a_snapshot_never_stands_in_for_an_ask(project, monkeypatch, capsys):
    # Claude Code lets the person choose that; Copilot has no setting for it.
    monkeypatch.setenv("CLAUDE_PLUGIN_OPTION_UNDO_INSTEAD_OF_GIT_ASKS", "true")
    assert _main(_call(project, "git reset --hard"), monkeypatch, capsys)["permissionDecision"] == "ask"
    assert len(_snapshots(project)) == 1  # still taken, after the decision


def test_a_failing_snapshot_leaves_the_decision(project, monkeypatch, capsys):
    def boom(*_):
        raise RuntimeError
    monkeypatch.setattr(command_hook, "_snapshot_before", boom)
    assert _main(_call(project, "echo hello"), monkeypatch, capsys) is None
    assert _main(_call(project, "rm -rf /"), monkeypatch, capsys)["permissionDecision"] == "deny"


@pytest.mark.parametrize("command,expected", [("echo hello", None), ("git reset --hard", "ask")])
def test_a_deadline_during_the_snapshot_gives_the_decision_not_a_deny(project, monkeypatch, capsys, command, expected):
    exited, release = threading.Event(), threading.Event()
    monkeypatch.setattr(copilot_hook.os, "_exit", lambda code: (exited.set(), release.set()))
    monkeypatch.setattr(command_hook, "_snapshot_before", lambda *_: release.wait(5))
    out = _main(_call(project, command), monkeypatch, capsys, deadline=2.0)
    assert exited.is_set()
    assert (out or {}).get("permissionDecision") == expected


def test_other_prompts_get_nothing(project, monkeypatch, capsys):
    assert _context(project, "please fix the build", monkeypatch, capsys) is None
    assert _context(project, "/boxdawn-guard:undo", monkeypatch, capsys) is None  # -p: not expanded
    monkeypatch.setattr("sys.stdin", io.StringIO("not json"))
    assert copilot_hook.prompt_main() == 0
    assert capsys.readouterr().out == ""


def test_the_skill_gets_the_list_the_program_and_the_restore_line(project, monkeypatch, capsys):
    undo.before_command({"tool_name": "Bash", "tool_input": {"command": "python wipe.py"}, "cwd": project},
                        os.environ["CLAUDE_PLUGIN_DATA"])
    text = _context(project, _skill_prompt(), monkeypatch, capsys)
    program = os.path.join(os.environ["CLAUDE_PLUGIN_DATA"], "current", "bdxguard.exe")
    assert text.startswith("Boxdawn guard undo")
    assert "Snapshots: on" in text
    assert f"Project folder: {os.path.realpath(project)}" in text
    line = next(x for x in text.splitlines() if x.startswith("Restore line: "))[len("Restore line: "):]
    assert program in line and "undo restore <n>" in line
    assert line.startswith("& '") if os.name == "nt" else line.startswith("'")
    assert "\n   1  " in text and "before: python wipe.py" in text  # the list itself, as it is printed


def test_the_restore_line_is_asked(project, monkeypatch, capsys):
    undo.before_command({"tool_name": "Bash", "tool_input": {"command": "ls"}, "cwd": project},
                        os.environ["CLAUDE_PLUGIN_DATA"])
    text = _context(project, _skill_prompt(), monkeypatch, capsys)
    line = next(x for x in text.splitlines() if x.startswith("Restore line: "))[len("Restore line: "):]
    line = line.replace("<n>", "1").removeprefix("& ")  # as the bash tool runs it
    out = copilot_hook.decide(_call(project, line))
    assert out["permissionDecision"] == "ask"


@pytest.mark.parametrize("word", ["off", "OFF "])
def test_off_and_on(project, monkeypatch, capsys, word):
    data = os.environ["CLAUDE_PLUGIN_DATA"]
    text = _context(project, _skill_prompt(word), monkeypatch, capsys)
    assert "Snapshots are now off" in text
    assert os.path.exists(os.path.join(data, copilot_hook.UNDO_OFF))
    assert _main(_call(project, "python wipe.py"), monkeypatch, capsys) is None
    assert _snapshots(project) == []
    assert "Snapshots: off" in _context(project, _skill_prompt(), monkeypatch, capsys)
    assert "Snapshots are now on" in _context(project, _skill_prompt("on"), monkeypatch, capsys)
    assert not os.path.exists(os.path.join(data, copilot_hook.UNDO_OFF))
    assert _main(_call(project, "python wipe.py"), monkeypatch, capsys) is None
    assert len(_snapshots(project)) == 1


def test_other_words_only_list(project, monkeypatch, capsys):
    text = _context(project, _skill_prompt("my notes.txt is gone, turn it off later"), monkeypatch, capsys)
    assert "Restore line: " in text
    assert not os.path.exists(os.path.join(os.environ["CLAUDE_PLUGIN_DATA"], copilot_hook.UNDO_OFF))


def test_without_the_data_folder_the_model_is_told(project, monkeypatch, capsys):
    monkeypatch.delenv("CLAUDE_PLUGIN_DATA")
    assert "not known" in _context(project, _skill_prompt(), monkeypatch, capsys)


def test_a_long_list_keeps_its_newest_rows(project, monkeypatch):
    monkeypatch.setattr(copilot_hook, "_LIST_CHARS", 300)
    monkeypatch.setattr(undo, "_cli", lambda argv: print("\n".join(f"{n:4d}  row {n}" for n in range(1, 200))))
    text = copilot_hook._listed(os.path.realpath(project))
    assert text.startswith("(older rows left out)\n") and text.endswith(" 199  row 199")
    assert len(text) <= 330


def test_the_skill_starts_with_the_mark_the_hook_looks_for():
    with open(SKILL, encoding="utf-8") as f:
        body = f.read().split("---", 2)[2]
    assert copilot_hook.SKILL_MARK in body
    assert copilot_hook._ASKED.search(body.replace("$ARGUMENTS", "off")).group(1) == "off"
    assert "disable-model-invocation: true" in open(SKILL, encoding="utf-8").read()


def test_the_prompt_hook_is_registered():
    path = os.path.join(os.path.dirname(__file__), "..", "..", "plugin-copilot", "hooks", "hooks.json")
    with open(path, encoding="utf-8") as f:
        hooks = json.load(f)["hooks"]
    (entry,) = hooks["userPromptSubmitted"]
    assert entry["bash"].endswith(" copilot-prompt") and entry["powershell"].endswith(" copilot-prompt")


@pytest.mark.skipif(sys.platform == "win32", reason="place.sh; place.ps1 runs only in a real session")
@pytest.mark.parametrize("off", [False, True])
def test_place_starts_the_first_snapshot_unless_off(tmp_path, off):
    root, data, proj = tmp_path / "root", tmp_path / "data", tmp_path / "proj"
    scripts = os.path.join(os.path.dirname(__file__), "..", "..", "plugin", "scripts")
    shutil.copytree(scripts, root / "scripts")
    arch = "arm64" if platform.machine().lower() in ("arm64", "aarch64") else "x64"
    dist = root / "dist" / (("macos" if sys.platform == "darwin" else "linux") + "-" + arch)
    dist.mkdir(parents=True)
    (dist / "BUILD_ID").write_text("a\n")
    seen = tmp_path / "seen.txt"
    (dist / "bdxguard").write_text(f'#!/bin/sh\necho "$@" >> "{seen}"\n')
    os.chmod(dist / "bdxguard", 0o755)
    proj.mkdir()
    data.mkdir()
    if off:
        (data / copilot_hook.UNDO_OFF).write_text("")
    (data / "undo").mkdir()  # copies from before: cleaned up either way
    env = {k: v for k, v in os.environ.items() if not k.startswith("CLAUDE_PLUGIN_OPTION_")}
    env.update(CLAUDE_PLUGIN_ROOT=str(root), CLAUDE_PLUGIN_DATA=str(data), CLAUDE_PROJECT_DIR=str(proj))
    done = subprocess.run(["sh", str(root / "scripts" / "place.sh"), "copilot"], env=env, capture_output=True,
                          text=True, timeout=60)
    assert done.returncode == 0, done.stderr
    for _ in range(100):  # the script starts them in the background
        lines = seen.read_text().splitlines() if seen.exists() else []
        if len(lines) == (1 if off else 2):
            break
        threading.Event().wait(0.05)
    assert sorted(lines) == (["undo-clean"] if off else sorted(["undo-clean", f"undo-start {proj}"]))
