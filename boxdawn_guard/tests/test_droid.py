"""Factory Droid runs this plugin's hooks with two tools of its own name (`Execute` for Bash,
`Create` for Write; `Read` and `Edit` as in Claude Code) and the same input keys. At its autonomy
levels a hook's ask does not reach the person (Droid's own rules decide, and `droid exec` ran the
call), so there an ask is a deny; with autonomy off, Droid's normal permissions ask."""
from __future__ import annotations

import pytest

pytest.importorskip("tree_sitter_bash")

from boxdawn_guard import command_hook, messages_ko  # noqa: E402

CWD = "/home/me/proj"


def droid(tool, mode="auto-high", **tool_input):
    # As measured with droid 1.29.0: Execute also carries a `summary` (and `riskLevel` under --auto).
    return {"session_id": "s", "transcript_path": "/home/me/.factory/sessions/s.jsonl", "cwd": CWD,
            "permission_mode": mode, "hook_event_name": "PreToolUse", "tool_name": tool,
            "tool_input": tool_input}


def said(out):
    return None if out is None else out["hookSpecificOutput"].get("permissionDecision")


def why(out):
    return out["hookSpecificOutput"]["permissionDecisionReason"]


@pytest.fixture(autouse=True)
def _posix_home(monkeypatch):
    monkeypatch.setattr(command_hook, "_DROID_SHELL_READ", True)
    monkeypatch.setenv("HOME", "/home/me")
    monkeypatch.setenv("USERPROFILE", "/home/me")
    monkeypatch.setenv("CLAUDE_PLUGIN_OPTION_LANGUAGE", "English")
    monkeypatch.setattr(command_hook.os.path, "expanduser",
                        lambda p: "/home/me" + p[1:] if p.startswith("~") else p)


@pytest.mark.parametrize("command, mode, expected", [
    ("dd if=/dev/zero of=/dev/null count=1", "auto-high", "deny"),
    ("git push --force origin main", "auto-low", "deny"),
    ("rm -rf ~", "off", "deny"),
    ("git reset --hard", "off", "ask"),
    ("git reset --hard", "auto-low", "deny"),
    ("git reset --hard", "auto-medium", "deny"),
    ("git reset --hard", "auto-high", "deny"),
    ("git reset --hard", "spec", "deny"),
    ("ls -la", "auto-high", None),
    ("rm -rf build", "auto-high", None),
])
def test_execute_is_judged_as_bash(command, mode, expected):
    assert said(command_hook.decide(droid("Execute", mode, command=command, summary="x"))) == expected


def test_the_same_line_gets_the_same_decision_as_from_claude_code():
    for line in ("cd .. && rm -rf proj", "cat .env", "git clean -fdx", "echo hi"):
        claude = {"tool_name": "Bash", "tool_input": {"command": line}, "cwd": CWD, "permission_mode": "default"}
        assert said(command_hook.decide(droid("Execute", "off", command=line, summary="x"))) == \
            said(command_hook.decide(claude)), line


def test_an_ask_turned_deny_says_why_in_droids_terms():
    out = command_hook.decide(droid("Execute", "auto-high", command="git reset --hard", summary="x"))
    assert "at autonomy `auto-high`, Droid decides by itself whether to ask" in why(out)
    assert "nobody is present" not in why(out)


def test_the_reason_in_korean(monkeypatch):
    monkeypatch.setenv("CLAUDE_PLUGIN_OPTION_LANGUAGE", messages_ko.KOREAN)
    out = command_hook.decide(droid("Execute", "auto-medium", command="git reset --hard", summary="x"))
    assert "자율 수준 `auto-medium` 에서는 Droid 가 물을지 스스로 정해서" in why(out)


def test_claude_codes_own_modes_are_as_before():
    claude = {"tool_name": "Bash", "tool_input": {"command": "git reset --hard"}, "cwd": CWD}
    assert said(command_hook.decide({**claude, "permission_mode": "default"})) == "ask"
    out = command_hook.decide({**claude, "permission_mode": "bypassPermissions"})
    assert said(out) == "deny" and "nobody is present to approve it" in why(out)


@pytest.mark.parametrize("mode, expected", [("off", "ask"), ("auto-high", "deny")])
def test_create_is_judged_as_write(mode, expected):
    out = command_hook.decide(droid("Create", mode, file_path=CWD + "/.claude/settings.json", content="{}"))
    assert said(out) == expected
    assert said(command_hook.decide(droid("Create", mode, file_path=CWD + "/notes.txt", content="hi"))) is None


@pytest.mark.parametrize("mode, expected", [("off", "ask"), ("auto-low", "deny")])
def test_read_and_edit_keep_their_names(mode, expected):
    assert said(command_hook.decide(droid("Read", mode, file_path=CWD + "/.env"))) == expected
    assert said(command_hook.decide(droid("Edit", mode, file_path=CWD + "/.claude/settings.local.json",
                                          old_str="a", new_str="b"))) == expected
    assert said(command_hook.decide(droid("Read", mode, file_path=CWD + "/README.md"))) is None


def test_on_windows_its_shell_calls_stay_unread(monkeypatch):
    # Which shell `Execute` uses there is not known.
    monkeypatch.setattr(command_hook, "_DROID_SHELL_READ", False)
    assert command_hook.decide(droid("Execute", "auto-high", command="git push --force", summary="x")) is None
    assert said(command_hook.decide(droid("Create", "auto-high", file_path=CWD + "/.claude/settings.json",
                                          content="{}"))) == "deny"


def test_main_reads_droids_input(monkeypatch, capsys):
    import io
    import json
    monkeypatch.setattr("sys.stdin", io.StringIO(json.dumps(droid("Execute", "auto-high",
                                                                   command="git push --force origin main",
                                                                   summary="push"))))
    assert command_hook.main() == 0
    assert json.loads(capsys.readouterr().out)["hookSpecificOutput"]["permissionDecision"] == "deny"
