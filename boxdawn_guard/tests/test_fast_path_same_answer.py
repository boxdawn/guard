"""The way through before the judging code loads (`settings_paths.ordinary_change`, `not_judged`, used by
`packaging/guard_entry.py`) and the judging code give the same answer for every path shape the file tool
rules know: a file that runs by itself later, a file another agent or an editor runs commands from, a rule
file of this guard. The lists are those rules' own tests'."""
from __future__ import annotations

import importlib.util
import json
import os

import pytest

from boxdawn_guard import command_hook, settings_paths

HERE = os.path.dirname(os.path.abspath(__file__))
CWD = "/work/proj"
HOME = "/home/me"


def _lists(name):
    spec = importlib.util.spec_from_file_location(f"_lists_{name}", os.path.join(HERE, f"{name}.py"))
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


another, later, policy = _lists("test_write_for_another"), _lists("test_write_runs_later"), _lists(
    "test_policy_file_guarded")
ASKED = [path for path, _ in another.ASKED] + list(later.ASKED) + list(policy.FILES)
NOT_ASKED = list(another.NOT_ASKED) + list(later.NOT_ASKED) + list(policy.NOT_FILES)
SHELL = [(tool, line) for tool, line, _ in another.SHELL_ASKED] + list(another.SHELL_NOT_ASKED)


@pytest.fixture(autouse=True)
def _plain(monkeypatch):
    for name in ("CLAUDE_CONFIG_DIR", "CLAUDE_CODE_PLUGIN_CACHE_DIR", "CLAUDE_PLUGIN_ROOT", "CLAUDE_PLUGIN_DATA",
                 "CLAUDE_PLUGIN_OPTION_NEVER_ASK", "BOXDAWN_GUARD_ORG_POLICY", "BDX_GUARD_HOST",
                 # GitHub's Linux runners set it: OpenCode's global folder is then there, not in the test's home.
                 "XDG_CONFIG_HOME"):
        monkeypatch.delenv(name, raising=False)
    monkeypatch.setenv("CLAUDE_PLUGIN_OPTION_LANGUAGE", "English")
    monkeypatch.setattr(command_hook.os.path, "expanduser", lambda p: HOME + p[1:] if p.startswith("~") else p)


def payload(tool, path):
    return {"hook_event_name": "PreToolUse", "tool_name": tool, "tool_input": {"file_path": path, "content": "x"},
            "cwd": CWD, "permission_mode": "default"}


def test_the_lists_are_there():
    assert len(ASKED) > 150 and len(NOT_ASKED) > 60 and len(SHELL) > 20


@pytest.mark.parametrize("tool", sorted(settings_paths.WRITING_TOOLS))
@pytest.mark.parametrize("path", ASKED)
def test_a_path_that_is_asked_about_is_not_let_through_before_the_judging_code(tool, path):
    given = payload(tool, path)
    raw = json.dumps(given).encode()
    assert not settings_paths.ordinary_change(raw) and not settings_paths.not_judged(raw), path
    out = command_hook.decide(given)
    assert out and out["hookSpecificOutput"]["permissionDecision"] == "ask", path


@pytest.mark.parametrize("path", sorted(set(ASKED + NOT_ASKED)))
def test_the_two_ways_give_the_same_answer(path):
    for tool in sorted(settings_paths.WRITING_TOOLS):
        given = payload(tool, path)
        raw = json.dumps(given).encode()
        fast = settings_paths.ordinary_change(raw) or settings_paths.not_judged(raw)
        decided = command_hook.decide(given)
        assert fast == (decided is None), (tool, path, fast, decided)


@pytest.mark.parametrize("tool,line", SHELL)
def test_a_shell_line_always_reaches_the_judging_code(tool, line):
    raw = json.dumps({"hook_event_name": "PreToolUse", "tool_name": tool, "tool_input": {"command": line},
                      "cwd": CWD, "permission_mode": "default"}).encode()
    assert not settings_paths.ordinary_change(raw) and not settings_paths.not_judged(raw)


@pytest.mark.parametrize("tool", ["ApplyPatch", "apply_patch", "search_replace", "write", "Create"])
def test_another_hosts_writing_tool_reaches_the_judging_code(tool):
    raw = json.dumps(payload(tool, "/work/proj/.cursor/mcp.json")).encode()
    assert not settings_paths.ordinary_change(raw) and not settings_paths.not_judged(raw)
