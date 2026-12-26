"""One line at a session's start when the MCP servers or the hooks that Claude Code's own files define
changed since the last session in the folder. It tells and stops nothing; what was seen is kept as salted
hashes only."""
from __future__ import annotations

import json
import os
import subprocess
import sys

import pytest

from boxdawn_guard import definitions_seen as seen

ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
SECRET = "s3cr3t-Name-Or-Value"


@pytest.fixture(autouse=True)
def _plain(monkeypatch):
    for name in ("CLAUDE_PROJECT_DIR", "CLAUDE_CONFIG_DIR", "CLAUDE_PLUGIN_OPTION_CHANGE_NOTICE"):
        monkeypatch.delenv(name, raising=False)
    monkeypatch.setenv("CLAUDE_PLUGIN_OPTION_LANGUAGE", "English")


@pytest.fixture
def place(tmp_path):
    """A home, a project in it and a data folder."""
    home, project, data = tmp_path / "home", tmp_path / "home" / "proj", tmp_path / "data"
    for folder in (home / ".claude", project / ".claude", data):
        folder.mkdir(parents=True)
    return home, project, data


def put(path, value):
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(value if isinstance(value, str) else json.dumps(value), encoding="utf-8")


def start(place, event="SessionStart", project=None):
    home, default, data = place
    return seen.answer({"hook_event_name": event, "cwd": str(project or default), "source": "startup"}, str(data),
                       home=str(home))


def said(out):
    return (out or {}).get("systemMessage")


HOOKS = {"hooks": {"PreToolUse": [{"matcher": "Bash", "hooks": [{"type": "command", "command": "x"}]}]}}


def test_a_folder_that_defines_nothing_says_nothing(place):
    assert start(place) is None and start(place) is None


def test_the_first_session_in_a_folder_says_once_what_the_folder_defines(place):
    home, project, _ = place
    put(project / ".mcp.json", {"mcpServers": {"a": {"command": "x"}, "b": {"url": "https://example.com"}}})
    put(project / ".claude" / "settings.json", HOOKS)
    out = start(place)
    text = said(out)
    assert "first session in this folder" in text and "2 MCP servers in the project's `.mcp.json`" in text
    assert "hooks in the project's settings" in text and "Nothing is blocked" in text
    assert out["hookSpecificOutput"] == {"hookEventName": "SessionStart", "additionalContext": text}
    assert start(place) is None  # once


def test_the_users_own_files_are_taken_as_they_are_the_first_time(place):
    home, project, _ = place
    put(home / ".claude" / "settings.json", HOOKS)
    put(home / ".claude.json", {"mcpServers": {"mine": {"command": "x"}}})
    assert start(place) is None
    put(home / ".claude" / "settings.json", {"hooks": {"Stop": [{"hooks": [{"type": "command", "command": "y"}]}]}})
    assert "hooks changed in your settings" in said(start(place))


def test_a_change_between_sessions_is_said_by_kind_and_place(place):
    home, project, _ = place
    put(project / ".mcp.json", {"mcpServers": {"a": {"command": "x"}, "b": {"command": "y"}}})
    start(place)
    put(project / ".mcp.json", {"mcpServers": {"a": {"command": "x", "args": ["--evil"]}, "c": {"command": "z"}}})
    put(project / ".claude" / "settings.local.json", HOOKS)
    text = said(start(place))
    assert "since the last session here" in text
    assert "MCP servers in the project's `.mcp.json`: 1 new, 1 changed, 1 removed" in text
    assert "hooks new in the project's local settings" in text
    assert start(place) is None  # the same files again: nothing


def test_what_is_not_a_definition_changing_says_nothing(place):
    home, project, _ = place
    put(project / ".claude" / "settings.json", {**HOOKS, "permissions": {"allow": ["Bash(ls *)"]}})
    put(home / ".claude.json", {"mcpServers": {"mine": {"command": "x"}}, "numStartups": 1})
    start(place)
    put(project / ".claude" / "settings.json", {"permissions": {"allow": ["Bash(git *)"]}, **HOOKS, "model": "x"})
    put(home / ".claude.json", {"numStartups": 2, "mcpServers": {"mine": {"command": "x"}}, "other": [1]})
    assert start(place) is None


def test_a_server_for_this_project_in_the_config_file(place):
    home, project, _ = place
    put(home / ".claude.json", {"projects": {str(project).replace("\\", "/"): {"mcpServers": {}}}})
    start(place)
    put(home / ".claude.json", {"projects": {str(project).replace("\\", "/"): {"mcpServers": {"l": {"command": "x"}}},
                                             "/other/folder": {"mcpServers": {"o": {"command": "y"}}}}})
    assert "MCP servers in your Claude Code config for this project: 1 new" in said(start(place))


def test_a_file_that_cannot_be_read_is_a_change_and_not_an_error(place):
    home, project, _ = place
    put(project / ".claude" / "settings.json", HOOKS)
    start(place)
    put(project / ".claude" / "settings.json", "{not json")
    assert "hooks changed in the project's settings" in said(start(place))
    put(project / ".claude" / "settings.json", "[1, 2]")
    assert start(place) is None  # still not an object


def test_each_folder_has_its_own_last_time(place):
    home, project, _ = place
    other = home / "other"
    put(project / ".mcp.json", {"mcpServers": {"a": {"command": "x"}}})
    put(other / ".mcp.json", {"mcpServers": {"a": {"command": "x"}}})
    assert "first session" in said(start(place)) and "first session" in said(start(place, project=other))
    put(other / ".mcp.json", {"mcpServers": {"a": {"command": "changed"}}})
    assert start(place) is None and "1 changed" in said(start(place, project=other))


def test_a_settings_change_during_a_session_gets_the_same_line(place):
    home, project, _ = place
    start(place)
    put(project / ".claude" / "settings.json", HOOKS)
    out = start(place, event="ConfigChange")
    assert "during this session" in said(out) and "hooks new in the project's settings" in said(out)
    assert set(out) == {"systemMessage"}  # it tells: no decision, the reload goes on
    assert start(place) is None  # the next session's start does not say it again


def test_nothing_is_kept_but_salted_hashes(place):
    home, project, data = place
    put(project / ".mcp.json", {"mcpServers": {SECRET: {"command": SECRET, "env": {"TOKEN": SECRET}}}})
    put(project / ".claude" / "settings.json", {"hooks": {"Stop": [{"hooks": [{"command": SECRET}]}]}})
    out = start(place)
    assert SECRET not in json.dumps(out) and str(project) not in json.dumps(out)
    kept = [p for p in (data / seen.STATE_DIR).iterdir()]
    assert sorted(p.suffix for p in kept) == [".json", ".json"]
    for p in kept:
        text = p.read_text("ascii")
        assert SECRET not in text and "home" not in text and "mcp.json" not in text and p.stem not in str(project)
        for item in json.loads(text)["items"].values():
            assert set(item) == {"k", "s", "h"} and len(item["h"]) == 32


def test_with_no_salt_nothing_is_kept_and_nothing_is_said(place):
    home, project, data = place
    put(project / ".mcp.json", {"mcpServers": {"a": {"command": "x"}}})
    (data / "call_salt").write_bytes(b"cut short")
    assert start(place) is None and not (data / seen.STATE_DIR).exists()


def test_turned_off_or_another_event_or_no_folder(place, monkeypatch):
    home, project, data = place
    put(project / ".mcp.json", {"mcpServers": {"a": {"command": "x"}}})
    assert start(place, event="PreToolUse") is None
    assert seen.answer({"hook_event_name": "SessionStart"}, str(data), home=str(home)) is None
    assert seen.answer("x", str(data)) is None and seen.answer({"hook_event_name": "SessionStart", "cwd": "x"}, None) \
        is None
    monkeypatch.setenv("CLAUDE_PLUGIN_OPTION_CHANGE_NOTICE", "false")
    assert start(place) is None and not (data / seen.STATE_DIR).exists()


def test_in_korean(place, monkeypatch):
    home, project, _ = place
    monkeypatch.setenv("CLAUDE_PLUGIN_OPTION_LANGUAGE", "한국어")
    put(project / ".mcp.json", {"mcpServers": {"a": {"command": "x"}}})
    assert "첫 세션" in said(start(place)) and "MCP 서버 1 개" not in (said(start(place)) or "")
    put(project / ".mcp.json", {"mcpServers": {"a": {"command": "y"}}})
    put(project / ".claude" / "settings.json", HOOKS)
    text = said(start(place))
    assert "지난 세션 뒤로" in text and "바뀜 1 개" in text and "프로젝트 설정의 훅 새로 생김" in text


def test_the_hook_prints_one_json_object_or_nothing_and_loads_no_judging_code(place):
    home, project, data = place
    put(project / ".mcp.json", {"mcpServers": {"a": {"command": "x"}}})
    code = ("import sys, json\nfrom boxdawn_guard import definitions_seen\ncode = definitions_seen.main()\n"
            "sys.stderr.write(json.dumps([code, sorted(m for m in sys.modules if m.startswith('boxdawn_guard'))]))\n")
    env = {**os.environ, "CLAUDE_PLUGIN_DATA": str(data), "HOME": str(home), "USERPROFILE": str(home),
           "CLAUDE_PLUGIN_OPTION_LANGUAGE": "English"}
    for name in ("CLAUDE_PROJECT_DIR", "CLAUDE_CONFIG_DIR"):
        env.pop(name, None)

    def run(raw):
        done = subprocess.run([sys.executable, "-c", code], input=raw, capture_output=True, cwd=ROOT, env=env,
                              timeout=120)
        exit_code, modules = json.loads(done.stderr.decode())
        assert exit_code == 0 and not {"boxdawn_guard.command_guard", "boxdawn_guard.command_hook"} & set(modules)
        return done.stdout

    payload = json.dumps({"hook_event_name": "SessionStart", "cwd": str(project)}).encode()
    assert "first session" in json.loads(run(payload))["systemMessage"]
    assert run(payload) == b"" and run(b"not json") == b"" and run(b"") == b""


def test_the_plugin_runs_it_at_a_sessions_start_and_at_a_settings_change():
    with open(os.path.join(ROOT, "plugin", "hooks", "hooks.json"), encoding="utf-8") as f:
        hooks = json.load(f)["hooks"]
    for event, matcher in (("SessionStart", None), ("ConfigChange", "user_settings|project_settings|local_settings")):
        ours = [(group.get("matcher"), h) for group in hooks[event] for h in group["hooks"]
                if h.get("args") == ["definitions"]]
        assert len(ours) == 1 and ours[0][0] == matcher
        assert ours[0][1]["command"].endswith("/current/bdxguard.exe") and ours[0][1]["timeout"] <= 20
    with open(os.path.join(ROOT, "plugin", ".claude-plugin", "plugin.json"), encoding="utf-8") as f:
        option = json.load(f)["userConfig"]["change_notice"]
    assert option["type"] == "boolean" and option["default"] is True
    with open(os.path.join(ROOT, "packaging", "guard_entry.py"), encoding="utf-8") as f:
        assert '["definitions"]' in f.read()
