"""Factory Droid runs this plugin's hooks with two tools of its own name (`Execute` for Bash,
`Create` for Write; `Read` and `Edit` as in Claude Code) and the same input keys, but for `Grep`'s globs
(`glob_pattern`). In none of its
permission modes does a hook's ask reach the person (Droid's own permissions decide, they let
read-only tools through, and `droid exec` ran the call), so a Droid call's ask is a deny."""
from __future__ import annotations

import os

import pytest

pytest.importorskip("tree_sitter_bash")

from boxdawn_guard import command_hook, copilot_hook, messages_ko, secret_files  # noqa: E402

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
    monkeypatch.setattr(command_hook, "_DROID_POWERSHELL", False)
    monkeypatch.setenv("HOME", "/home/me")
    monkeypatch.setenv("USERPROFILE", "/home/me")
    monkeypatch.setenv("CLAUDE_PLUGIN_OPTION_LANGUAGE", "English")
    monkeypatch.setattr(command_hook.os.path, "expanduser",
                        lambda p: "/home/me" + p[1:] if p.startswith("~") else p)


MODES = ("off", "spec", "auto-low", "auto-medium", "auto-high")


@pytest.mark.parametrize("command, mode, expected", [
    ("dd if=/dev/zero of=/dev/sda count=1", "auto-high", "deny"),
    ("git push --force origin main", "auto-low", "deny"),
    ("rm -rf ~", "off", "deny"),
    *[("git reset --hard", m, "deny") for m in MODES],
    ("ls -la", "auto-high", None),
    ("rm -rf build", "auto-high", None),
])
def test_execute_is_judged_as_bash(command, mode, expected):
    assert said(command_hook.decide(droid("Execute", mode, command=command, summary="x"))) == expected


def test_the_same_line_gets_what_claude_code_gets_with_nobody_to_ask():
    for line in ("cd .. && rm -rf proj", "cat .env", "git clean -fdx", "git reset --hard", "echo hi"):
        claude = {"tool_name": "Bash", "tool_input": {"command": line}, "cwd": CWD,
                  "permission_mode": "bypassPermissions"}
        for mode in MODES:
            assert said(command_hook.decide(droid("Execute", mode, command=line, summary="x"))) == \
                said(command_hook.decide(claude)), (line, mode)


@pytest.mark.parametrize("mode", [None, "", "auto", "Auto-High", "auto-max", 3])
def test_a_droid_tool_with_a_mode_not_known_is_still_droids(mode):
    out = command_hook.decide(droid("Execute", mode, command="git reset --hard", summary="x"))
    assert said(out) == "deny" and "at autonomy `" in why(out)
    out = command_hook.decide(droid("Create", mode, file_path=CWD + "/.claude/settings.json", content="{}"))
    assert said(out) == "deny"


def test_without_a_droid_name_or_mode_a_call_is_claude_codes():
    # `Read` and `Edit` share Claude Code's names: only a Droid mode tells them apart.
    out = command_hook.decide({"tool_name": "Read", "tool_input": {"file_path": CWD + "/.env"}, "cwd": CWD})
    assert said(out) == "ask"


def test_an_ask_turned_deny_says_why_in_droids_terms():
    out = command_hook.decide(droid("Execute", "auto-high", command="git reset --hard", summary="x"))
    assert "at autonomy `auto-high`, Droid decides by itself whether to ask" in why(out)
    assert why(out).endswith("run it yourself if you mean it")
    assert "nobody is present" not in why(out)


def test_the_reason_in_korean(monkeypatch):
    monkeypatch.setenv("CLAUDE_PLUGIN_OPTION_LANGUAGE", messages_ko.KOREAN)
    out = command_hook.decide(droid("Execute", "auto-medium", command="git reset --hard", summary="x"))
    assert "자율 수준 `auto-medium` 에서는 Droid 가 물을지 스스로 정해서" in why(out)
    assert "하려면 직접 실행하세요" in why(out)


def test_claude_codes_own_modes_are_as_before():
    claude = {"tool_name": "Bash", "tool_input": {"command": "git reset --hard"}, "cwd": CWD}
    for mode in ("default", "acceptEdits", "plan", "auto", None):
        assert said(command_hook.decide({**claude, "permission_mode": mode})) == "ask", mode
    for mode in ("bypassPermissions", "dontAsk"):
        out = command_hook.decide({**claude, "permission_mode": mode})
        assert said(out) == "deny" and "nobody is present to approve it" in why(out)


@pytest.mark.parametrize("mode", MODES)
def test_create_is_judged_as_write_and_named_create(mode):
    out = command_hook.decide(droid("Create", mode, file_path=CWD + "/.claude/settings.json", content="{}"))
    assert said(out) == "deny"
    assert why(out).startswith("Boxdawn guard: `Create` changes ")
    assert said(command_hook.decide(droid("Create", mode, file_path=CWD + "/notes.txt", content="hi"))) is None


@pytest.mark.parametrize("mode", MODES)
def test_read_and_edit_keep_their_names(mode):
    assert said(command_hook.decide(droid("Read", mode, file_path=CWD + "/.env"))) == "deny"
    assert said(command_hook.decide(droid("Edit", mode, file_path=CWD + "/.claude/settings.local.json",
                                          old_str="a", new_str="b"))) == "deny"
    assert said(command_hook.decide(droid("Read", mode, file_path=CWD + "/README.md"))) is None


def test_a_recursive_grep_keeps_secret_files_out():
    # Measured: droid 1.29.0 runs the rewritten command (`updatedInput`).
    out = command_hook.decide(droid("Execute", "auto-high", command="grep -rn SECRET .", summary="x"))
    assert said(out) is None
    command = out["hookSpecificOutput"]["updatedInput"]["command"]
    assert "--exclude=.env" in command and out["hookSpecificOutput"]["updatedInput"]["summary"] == "x"


EXCLUDES = list(secret_files.SEARCH_EXCLUDES)


@pytest.mark.parametrize("given, kept", [
    (None, []),
    ("*.ts", ["*.ts"]),
    (["*.ts", "*.tsx"], ["*.ts", "*.tsx"]),
    ("", []),
])
@pytest.mark.parametrize("mode", MODES)
def test_droids_grep_gets_the_secret_files_left_out_in_glob_pattern(given, kept, mode):
    # Measured with droid 1.29.0: its Grep reads `glob_pattern` (each one ripgrep `--glob`) and not `glob`.
    tool_input = {"pattern": "KEY", "output_mode": "content", **({} if given is None else {"glob_pattern": given})}
    out = command_hook.decide(droid("Grep", mode, **tool_input))["hookSpecificOutput"]
    assert "permissionDecision" not in out
    changed = out["updatedInput"]
    assert changed["glob_pattern"] == kept + EXCLUDES and "glob" not in changed
    assert {k: v for k, v in changed.items() if k != "glob_pattern"} == \
        {k: v for k, v in tool_input.items() if k != "glob_pattern"}


def test_droids_grep_sent_back_as_changed_is_not_changed_again():
    changed = command_hook.decide(droid("Grep", pattern="KEY"))["hookSpecificOutput"]["updatedInput"]
    assert command_hook.decide(droid("Grep", **changed)) is None


def test_a_glob_pattern_cannot_hide_behind_the_excludes():
    out = command_hook.decide(droid("Grep", pattern="KEY", glob_pattern=[*EXCLUDES, ".env"]))["hookSpecificOutput"]
    assert out["updatedInput"]["glob_pattern"][-len(EXCLUDES):] == EXCLUDES


def test_claude_codes_grep_still_gets_glob():
    claude = {"tool_name": "Grep", "tool_input": {"pattern": "KEY"}, "cwd": CWD, "permission_mode": "default",
              "hook_event_name": "PreToolUse"}
    changed = command_hook.decide(claude)["hookSpecificOutput"]["updatedInput"]
    assert changed["glob"] == " ".join(EXCLUDES) and "glob_pattern" not in changed


def test_going_back_to_a_snapshot_says_why_in_droids_terms():
    out = command_hook.decide(droid("Execute", "auto-high", command="bdxguard undo restore 1", summary="x"))
    assert said(out) == "deny"
    assert "at autonomy `auto-high`" in why(out) and "nobody is present" not in why(out)


def test_on_windows_execute_is_a_powershell_call(monkeypatch):
    # There `Execute` runs PowerShell: pwsh.exe, else Windows PowerShell (measured with droid 1.29.0).
    monkeypatch.setattr(command_hook, "_DROID_POWERSHELL", True)
    seen = command_hook._as_claude(droid("Execute", "auto-high", command="git push --force", summary="x"))
    assert seen["tool_name"] == "PowerShell" and seen[command_hook._DROID_TOOL] == "Execute"
    assert command_hook._as_claude(droid("Create", "auto-high", file_path="x", content=""))["tool_name"] == "Write"


@pytest.mark.skipif(not (os.environ.get("BDX_PSPARSE") and os.path.isfile(os.environ["BDX_PSPARSE"])),
                    reason="BDX_PSPARSE (bdxpsparse.exe) not built")
def test_on_windows_a_powershell_line_is_judged_and_named_as_droid_names_the_tool(monkeypatch):
    monkeypatch.setattr(command_hook, "_DROID_POWERSHELL", True)
    out = command_hook.decide(droid("Execute", "auto-high", command="git push --force origin main", summary="x"))
    assert said(out) == "deny" and "`PowerShell`" not in why(out)
    out = command_hook.decide(droid("Execute", "auto-high", command="git reset --hard", summary="x"))
    assert said(out) == "deny" and "at autonomy `auto-high`" in why(out)
    assert said(command_hook.decide(droid("Execute", "auto-high", command="Get-ChildItem", summary="x"))) is None


def test_main_reads_droids_input(monkeypatch, capsys):
    import io
    import json
    monkeypatch.setattr("sys.stdin", io.StringIO(json.dumps(droid("Execute", "auto-high",
                                                                   command="git push --force origin main",
                                                                   summary="push"))))
    assert command_hook.main() == 0
    assert json.loads(capsys.readouterr().out)["hookSpecificOutput"]["permissionDecision"] == "deny"


@pytest.fixture
def snapshots(monkeypatch):
    taken = []
    monkeypatch.delenv("CLAUDE_PLUGIN_OPTION_UNDO", raising=False)  # undo on, as by default
    monkeypatch.setattr(command_hook.undo, "before_command",
                        lambda payload, data_dir: taken.append(payload["tool_input"]["command"]) or {"n": 1})
    return taken


@pytest.mark.parametrize("mode", MODES)
def test_droid_takes_a_snapshot_before_a_command_unless_undo_off(snapshots, mode, monkeypatch, tmp_path):
    # Droid has no plugin settings: as in Copilot, a file in the data folder turns snapshots off.
    monkeypatch.setenv("CLAUDE_PLUGIN_DATA", str(tmp_path))
    command_hook._snapshot_before(command_hook._as_claude(droid("Execute", mode, command="echo hi")), None)
    assert snapshots == ["echo hi"]
    (tmp_path / copilot_hook.UNDO_OFF).write_text("")
    command_hook._snapshot_before(command_hook._as_claude(droid("Execute", mode, command="echo off")), None)
    # Known by its mode alone too: a call that carries no Droid tool name.
    for tool in ("Bash", "PowerShell"):
        command_hook._snapshot_before({**droid(tool, mode, command="echo off")}, None)
    assert snapshots == ["echo hi"]
    # Claude Code's own setting is not that file.
    claude = {"tool_name": "Bash", "tool_input": {"command": "echo cc"}, "cwd": CWD, "permission_mode": "default"}
    command_hook._snapshot_before(claude, None)
    assert snapshots == ["echo hi", "echo cc"]


@pytest.mark.parametrize("call", [
    droid("Execute", "auto-high", command="git push --force origin main", summary="x"),
    droid("Execute", "auto-low", command="git reset --hard", summary="x"),
    droid("Execute", None, command="git push --force origin main", summary="x"),  # known by its tool name alone
    droid("Bash", "auto-high", command="git push --force origin main"),  # known by its mode alone
    droid("Create", "auto-high", file_path=CWD + "/.claude/settings.json", content="{}"),
])
def test_droid_keeps_no_deny_and_ask_record(call, monkeypatch, tmp_path):
    # PRIVACY.md and the README say so: nothing in Droid shows the record or turns it off.
    monkeypatch.setenv("CLAUDE_PLUGIN_DATA", str(tmp_path))
    assert said(command_hook.decide(call)) == "deny"
    assert not (tmp_path / "judged").exists()


def test_claude_code_keeps_its_record_as_before(monkeypatch, tmp_path):
    monkeypatch.setenv("CLAUDE_PLUGIN_DATA", str(tmp_path))
    claude = {"tool_name": "Bash", "tool_input": {"command": "git push --force origin main"}, "cwd": CWD,
              "permission_mode": "default"}
    assert said(command_hook.decide(claude)) == "deny"
    assert len(list((tmp_path / "judged").iterdir())) == 1


def test_droid_takes_no_snapshot_before_a_denied_command(snapshots, monkeypatch, tmp_path):
    monkeypatch.setenv("CLAUDE_PLUGIN_DATA", str(tmp_path))
    call = command_hook._as_claude(droid("Execute", "auto-high", command="git push --force origin main", summary="x"))
    out = command_hook.decide(call)
    assert said(out) == "deny"
    command_hook._snapshot_before(call, out)
    assert snapshots == []


def test_droid_has_no_snapshot_in_place_of_an_ask(snapshots, monkeypatch):
    # The setting that lets a snapshot stand in for a `git reset --hard` ask is Claude Code's; in Droid
    # the deny stays and no snapshot is taken.
    monkeypatch.setattr(command_hook, "_undo_can_take", lambda payload, tool, verdict: True)
    monkeypatch.setattr(command_hook, "_left_out_untracked", lambda project, row: True)
    assert said(command_hook.decide(droid("Execute", "auto-high", command="git reset --hard", summary="x"))) == "deny"
    assert snapshots == []
    claude = {"tool_name": "Bash", "tool_input": {"command": "git reset --hard"}, "cwd": CWD,
              "permission_mode": "default"}
    assert command_hook.decide(claude) is None
    assert snapshots == ["git reset --hard"]
