"""Grok Build runs this plugin's hooks with its own tool names and input keys
(`run_terminal_command` with `command` and `working_directory`, `read_file` with `target_file`,
`grep`, `search_replace`, `write`). They are judged as the Claude Code tools they stand for."""
from __future__ import annotations

import io
import json

import pytest

pytest.importorskip("tree_sitter_bash")

from boxdawn_guard import command_hook  # noqa: E402

CWD = "/home/me/proj"


def grok(tool, mode="default", **tool_input):
    return {"hook_event_name": "PreToolUse", "hookEventName": "PreToolUse", "tool_name": tool, "toolName": tool,
            "tool_input": tool_input, "toolInput": tool_input, "cwd": CWD, "permission_mode": mode}


def decision(out):
    return None if out is None else out["hookSpecificOutput"].get("permissionDecision")


@pytest.fixture(autouse=True)
def _shell_read(monkeypatch):
    monkeypatch.setattr(command_hook, "_GROK_SHELL_READ", True)
    monkeypatch.setenv("HOME", "/home/me")
    monkeypatch.setenv("USERPROFILE", "/home/me")
    monkeypatch.setattr(command_hook.os.path, "expanduser",
                        lambda p: "/home/me" + p[1:] if p.startswith("~") else p)


@pytest.mark.parametrize("command, mode, expected", [
    ("dd if=/dev/zero of=/dev/null count=1", "default", "deny"),
    ("rm -rf ~", "default", "deny"),
    ("git reset --hard", "default", "ask"),
    ("git reset --hard", "bypassPermissions", "deny"),
    ("ls -la", "default", None),
])
def test_a_grok_shell_call_is_judged_as_bash(command, mode, expected):
    assert decision(command_hook.decide(grok("run_terminal_command", mode, command=command,
                                             description="x"))) == expected


def test_the_same_line_gets_the_same_decision_as_from_claude_code():
    line = "cd .. && rm -rf proj"
    claude = {"tool_name": "Bash", "tool_input": {"command": line}, "cwd": CWD, "permission_mode": "default"}
    assert decision(command_hook.decide(grok("run_terminal_command", command=line))) == \
        decision(command_hook.decide(claude)) is not None


def test_the_shell_runs_in_its_working_directory():
    inside = grok("run_terminal_command", command="rm -rf build")
    elsewhere = grok("run_terminal_command", command="rm -rf build", working_directory="/home/me")
    relative = grok("run_terminal_command", command="rm -rf build", working_directory="../other")
    assert decision(command_hook.decide(inside)) is None
    assert decision(command_hook.decide(elsewhere)) == "deny"
    assert decision(command_hook.decide(relative)) == "deny"


@pytest.mark.parametrize("cwd, expected", [
    ("/", "deny"),                       # run in another folder: `build` there is outside the project
    ("/home/me", "deny"),
    ("/home/me/proj/sub", None),         # a folder of the project
    ("/home/me/proj", None),
])
def test_grok_gives_the_folder_as_cwd_and_the_project_as_workspace_root(cwd, expected):
    p = {**grok("run_terminal_command", command="rm -rf build"), "cwd": cwd, "workspaceRoot": CWD}
    assert decision(command_hook.decide(p)) == expected


def test_a_rewritten_grep_goes_back_without_the_folder_put_in_front(tmp_path):
    (tmp_path / "sub").mkdir()
    p = {**grok("run_terminal_command", command="grep -rn KEY ."), "cwd": str(tmp_path / "sub").replace("\\", "/"),
         "workspaceRoot": str(tmp_path).replace("\\", "/")}
    out = command_hook.decide(p)
    command = out["hookSpecificOutput"]["updatedInput"]["command"]
    assert command.startswith("grep ") and "--exclude" in command and not command.startswith("cd ")


def test_a_grok_read_of_a_secret_file_asks():
    assert decision(command_hook.decide(grok("read_file", target_file="/home/me/proj/.env"))) == "ask"
    assert command_hook.decide(grok("read_file", target_file="/home/me/proj/README.md")) is None


def test_where_the_shell_is_not_known_it_is_left_as_before(monkeypatch):
    monkeypatch.setattr(command_hook, "_GROK_SHELL_READ", False)
    assert command_hook.decide(grok("run_terminal_command", command="rm -rf ~")) is None


def test_claude_code_input_is_left_as_it_is():
    p = {"tool_name": "Bash", "tool_input": {"command": "rm -rf ~"}, "cwd": CWD}
    assert command_hook._as_claude(p) is p
    assert command_hook._as_claude([]) == []


def test_a_broken_guard_lets_a_grok_read_through_and_stops_a_grok_shell_call(monkeypatch, capsys):
    monkeypatch.setattr(command_hook, "decide", lambda payload: 1 / 0)
    monkeypatch.setattr("sys.stdin", io.StringIO(json.dumps(grok("read_file", target_file="a.txt"))))
    assert command_hook.main() == 0
    assert capsys.readouterr().out == ""
    monkeypatch.setattr("sys.stdin", io.StringIO(json.dumps(grok("run_terminal_command", command="ls"))))
    assert command_hook.main() == 0
    assert '"deny"' in capsys.readouterr().out


@pytest.mark.parametrize("command", [
    "cd - && rm -rf build",
    "cd ~-; rm -rf build",
    "cd - && rm -rf *",
])
def test_cd_back_from_a_subfolder_is_not_the_project(command):
    # The `cd` put in front for judging was never run by Grok's shell: the folder before is unknown.
    p = {**grok("run_terminal_command", command=command), "cwd": CWD + "/sub", "workspaceRoot": CWD}
    assert decision(command_hook.decide(p)) == "deny"


@pytest.mark.parametrize("command, mode, expected", [
    ("echo " + "A" * 64 + " #cut", "default", "ask"),
    ("echo " + "A" * 64 + " #cut", "bypassPermissions", "deny"),
    ("rm -rf ~", "default", "deny"),  # a deny stays a deny
])
def test_an_input_grok_cut_short_is_not_waved_through(command, mode, expected):
    p = {**grok("run_terminal_command", mode, command=command), "toolInputTruncated": True}
    assert decision(command_hook.decide(p)) == expected


@pytest.mark.parametrize("tool, tool_input, expected", [
    ("hashline_read", {"path": CWD + "/.env"}, "ask"),
    ("Read", {"path": CWD + "/.env"}, "ask"),
    ("Shell", {"command": "rm -rf ~"}, "deny"),
])
def test_other_grok_tool_names(tool, tool_input, expected):
    assert decision(command_hook.decide(grok(tool, **tool_input))) == expected
