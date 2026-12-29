"""The record of tool calls in OpenAI Codex CLI (`bdxguard codex-record`, its `PostToolUse` hook).

The inputs are those Codex 0.174.0 handed the hook on Windows with a stand-in model (12-29)."""
import io
import json
import os
import sys

import pytest

from boxdawn_guard import call_log, codex_hook

SECRET = "hunter2-words"


def _call(tool, tool_input, response="", **more):
    return {"session_id": "s-1", "turn_id": "t-1", "transcript_path": f"/x/{SECRET}.jsonl", "cwd": os.path.join(os.sep, "w", "proj"),
            "hook_event_name": "PostToolUse", "model": "stand-in", "permission_mode": "default", "tool_name": tool,
            "tool_input": tool_input, "tool_response": response, "tool_use_id": "call_0", **more}


def _record(monkeypatch, data, payload):
    if data is None:
        monkeypatch.delenv("CLAUDE_PLUGIN_DATA", raising=False)
    else:
        monkeypatch.setenv("CLAUDE_PLUGIN_DATA", str(data))
    raw = payload if isinstance(payload, bytes) else json.dumps(payload).encode()
    monkeypatch.setattr(sys, "stdin", io.TextIOWrapper(io.BytesIO(raw), encoding="utf-8"))
    assert call_log._cli(["codex-record"]) == 0


def _lines(data):
    return call_log.read(str(data))


def test_a_shell_call(tmp_path, monkeypatch, capsys):
    _record(monkeypatch, tmp_path, _call("Bash", {"command": f"echo {SECRET}"}, f"{SECRET}\r\n"))
    (line,) = _lines(tmp_path)
    assert isinstance(line.pop("t"), float)
    assert line == {"v": 1, "agent_host": "codex", "phase": "post", "kind": "shell", "tool": "Bash", "effect": "run",
                    "session": "s-1", "call": "call_0", "mode": "default", "chars": len(SECRET) + 2}
    assert capsys.readouterr() == ("", "")
    assert all(SECRET not in p.read_text("ascii") for p in (tmp_path / "calls").iterdir())


@pytest.mark.parametrize("patch, where", [
    ("*** Begin Patch\n*** Add File: new.txt\n+x\n*** End Patch", "inside"),
    ("*** Begin Patch\n*** Update File: a.txt\n@@\n-a\n+b\n*** Delete File: sub/b.txt\n*** End Patch", "inside"),
    ("*** Begin Patch\n*** Add File: new.txt\n+x\n*** Delete File: ../out.txt\n*** End Patch", "outside"),
    ("*** Begin Patch\n*** Update File: a.txt\n*** Move to: ../out.txt\n@@\n-a\n+b\n*** End Patch", "outside"),
    ("*** Begin Patch\r\n*** Add File: new.txt\r\n+x\r\n*** End Patch\r\n", "inside"),
    ("*** Begin Patch\n*** Add File: new.txt\n+*** Delete File: ../out.txt\n*** End Patch", "inside"),
    ("not a patch", "unknown"),
])
def test_a_patch_says_inside_or_outside_and_no_name(tmp_path, monkeypatch, patch, where):
    _record(monkeypatch, tmp_path, _call("apply_patch", {"command": patch}, "Exit code: 0"))
    (line,) = _lines(tmp_path)
    assert (line["kind"], line["tool"], line["effect"], line["where"]) == ("file_write", "apply_patch", "write", where)
    assert "txt" not in json.dumps(line)


def test_the_folder_of_another_agent_is_not_the_project(tmp_path, monkeypatch):
    monkeypatch.setenv("CLAUDE_PROJECT_DIR", str(tmp_path))
    _record(monkeypatch, tmp_path, _call("apply_patch", {"command": "*** Begin Patch\n*** Add File: n\n+x\n*** End Patch"}))
    assert _lines(tmp_path)[0]["where"] == "inside"


def test_a_server_tool(tmp_path, monkeypatch):
    _record(monkeypatch, tmp_path, _call("mcp__demo_db__look_up", {"q": SECRET}, {"content": [{"type": "text", "text": SECRET}]},
                                         agent_id="a-1"))
    (line,) = _lines(tmp_path)
    assert (line["kind"], line["server"], line["from"], line["agent"]) == ("mcp", "demo_db", "mcp", "a-1")
    assert SECRET not in json.dumps(line)


@pytest.mark.parametrize("payload", [
    _call("view_image", {"path": "a.png"}), _call("Read", {"file_path": "a"}), _call(None, {}), b"", b"not json", b"[]",
    {**_call("Bash", {"command": "x"}), "hook_event_name": "Stop"}])
def test_no_line_for_what_is_not_a_call_it_knows(tmp_path, monkeypatch, capsys, payload):
    _record(monkeypatch, tmp_path, payload)
    assert _lines(tmp_path) == [] and capsys.readouterr() == ("", "")


def test_with_no_data_folder_nothing_is_written(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    _record(monkeypatch, None, _call("Bash", {"command": "x"}))
    assert list(tmp_path.iterdir()) == []


def test_the_persons_file_turns_it_off_and_stays(tmp_path, monkeypatch):
    # Claude Code's setting says nothing here, and its hook's `keep_off` would take the file away.
    monkeypatch.setenv("CLAUDE_PLUGIN_OPTION_CALL_LOG", "true")
    off = tmp_path / call_log.CALLS_OFF
    off.write_bytes(b"")
    _record(monkeypatch, tmp_path, _call("Bash", {"command": "x"}))
    assert off.exists() and _lines(tmp_path) == []
    off.unlink()
    monkeypatch.setenv("CLAUDE_PLUGIN_OPTION_CALL_LOG", "false")
    _record(monkeypatch, tmp_path, _call("Bash", {"command": "x"}))
    assert len(_lines(tmp_path)) == 1 and not off.exists()


def test_the_summary_says_failures_are_not_told(tmp_path, monkeypatch):
    call_log.record(str(tmp_path), {"hook_event_name": "PostToolUse", "tool_name": "Bash", "tool_input": {}})
    assert "Codex" not in call_log.show(str(tmp_path))
    _record(monkeypatch, tmp_path, _call("Bash", {"command": "x"}))
    assert "Codex CLI does not say which calls failed" in call_log.show(str(tmp_path))


def test_run_by_hand_it_finds_codexs_data_folder(tmp_path, monkeypatch):
    root = tmp_path / "plugins" / "cache" / "boxdawn" / "boxdawn-guard" / "0.4.58"
    program = root / "dist" / "linux-x64" / "bdxguard"
    program.parent.mkdir(parents=True)
    (root / ".codex-plugin").mkdir()
    (root / ".codex-plugin" / "plugin.json").write_text("{}")
    monkeypatch.delenv("CLAUDE_PLUGIN_DATA", raising=False)
    monkeypatch.setattr(sys, "frozen", True, raising=False)
    monkeypatch.setattr(sys, "executable", str(program))
    data = tmp_path / "plugins" / "data" / "boxdawn-guard-boxdawn"
    assert os.path.realpath(call_log._data_dir()) == os.path.realpath(data)
    data.mkdir(parents=True)
    (data / call_log.CALLS_OFF).write_bytes(b"")
    assert "turned off (the file `calls-off`)" in call_log.show(str(data))
    (data / call_log.CALLS_OFF).unlink()
    (program.parent / "BUILD_ID").write_text("ab12cd34\n")
    _record(monkeypatch, data, _call("Bash", {"command": "x"}))
    assert _lines(data)[0]["build"] == "ab12cd34"


def test_the_undo_note_says_whether_the_record_is_kept(tmp_path, monkeypatch):
    monkeypatch.setenv("CLAUDE_PLUGIN_DATA", str(tmp_path / "data"))
    project = tmp_path / "proj"
    project.mkdir()
    ask = {"prompt": "$boxdawn-guard:undo", "cwd": str(project)}
    off = tmp_path / "data" / call_log.CALLS_OFF
    head, said = codex_hook.prompt_context(ask).split("\n")[:2]
    assert head.startswith("Boxdawn guard undo") and said.startswith("Tool call record: on.") and str(off) in said
    off.parent.mkdir(exist_ok=True)
    off.write_bytes(b"")
    assert codex_hook.prompt_context(ask).split("\n")[1].startswith("Tool call record: off.")


def test_the_agent_may_not_turn_it_off_or_write_a_line(tmp_path, monkeypatch):
    data = tmp_path / "codex" / "plugins" / "data" / "boxdawn-guard-boxdawn"
    data.mkdir(parents=True)
    monkeypatch.setenv("CLAUDE_PLUGIN_DATA", str(data))
    call = {"hook_event_name": "PreToolUse", "tool_name": "Bash", "cwd": str(tmp_path)}
    path = (data / call_log.CALLS_OFF).as_posix()
    # The second is an ask, which with someone there goes on to Codex's own approvals (as every ask does there).
    for command, mode in ((f"touch '{path}'", "default"), ("echo '{}' | bdxguard codex-record", "bypassPermissions")):
        out = codex_hook.decide({**call, "tool_input": {"command": command}, "permission_mode": mode})
        said = (out or {}).get("hookSpecificOutput", {})
        assert said.get("permissionDecision") == "deny", command
