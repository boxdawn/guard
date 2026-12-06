"""The OpenAI Codex CLI hook: inputs as read in Codex 0.174.0 and measured with it on Windows."""
from __future__ import annotations

import io
import json
import os

import pytest

pytest.importorskip("tree_sitter_bash")

from boxdawn_guard import codex_hook, command_hook

_helper = os.environ.get("BDX_PSPARSE")
needs_helper = pytest.mark.skipif(not (_helper and os.path.isfile(_helper)),
                                  reason="BDX_PSPARSE (bdxpsparse.exe) not built")
_ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
_CODEX = os.path.join(_ROOT, "plugin-codex")


def _call(command, cwd="/work/proj", mode="default", tool="Bash"):
    # The fields Codex 0.174.0 sent on 12-06 (Windows), in its order.
    return {"session_id": "s", "turn_id": "t", "transcript_path": None, "cwd": cwd,
            "hook_event_name": "PreToolUse", "model": "m", "permission_mode": mode,
            "tool_name": tool, "tool_input": {"command": command}, "tool_use_id": "call_1"}


def _run(monkeypatch, capsys, stdin):
    monkeypatch.setattr("sys.stdin", io.StringIO(stdin))
    assert codex_hook.main() == 0
    out = capsys.readouterr().out
    return json.loads(out) if out else None


def _decision(out):
    return (out or {}).get("hookSpecificOutput", {}).get("permissionDecision")


def _verdicts(monkeypatch, by_shell, rules_by_shell=None):
    """Each shell's rules say `by_shell[shell]` in an attended session, finding `rules_by_shell[shell]`;
    with nobody there an ask is a deny."""
    last = {"rules": frozenset()}

    def decide(payload):
        said = by_shell[payload["tool_name"]]
        last["rules"] = frozenset((rules_by_shell or {}).get(payload["tool_name"], ()))
        if said == "ask" and payload.get("permission_mode") in ("bypassPermissions", "dontAsk"):
            said = "deny"
        return None if said is None else {"hookSpecificOutput": {
            "permissionDecision": said, "permissionDecisionReason": f"Boxdawn guard: {payload['tool_name']}"}}
    monkeypatch.setattr(codex_hook, "_SHELLS", tuple(by_shell))
    monkeypatch.setattr(command_hook, "decide", decide)
    monkeypatch.setattr(command_hook, "last_rules", lambda: last["rules"])


def test_a_denied_command_says_why():
    out = codex_hook.decide(_call("rm -rf /"))
    assert _decision(out) == "deny"
    assert out["hookSpecificOutput"]["hookEventName"] == "PreToolUse"
    assert out["hookSpecificOutput"]["permissionDecisionReason"].startswith("Boxdawn guard: ")


def test_an_ordinary_command_prints_nothing(monkeypatch, capsys):
    assert _run(monkeypatch, capsys, json.dumps(_call("echo hello"))) is None


@needs_helper
@pytest.mark.parametrize("command", [
    "Remove-Item -Recurse -Force C:\\Users\\someone\\Documents",
    "ri -r -fo C:\\Users\\someone\\Documents",
])
def test_powershell_rules_run_though_codex_says_bash(monkeypatch, command):
    # Measured on Windows: Codex runs these in PowerShell and calls the tool Bash.
    monkeypatch.setattr(codex_hook, "_SHELLS", ("PowerShell", "Bash"))
    assert _decision(codex_hook.decide(_call(command, cwd="C:\\work\\proj"))) == "deny"


def test_one_deny_among_the_shells_is_enough(monkeypatch):
    _verdicts(monkeypatch, {"PowerShell": None, "Bash": "deny"})
    out = codex_hook.decide(_call("anything"))
    assert out["hookSpecificOutput"] == {"hookEventName": "PreToolUse", "permissionDecision": "deny",
                                         "permissionDecisionReason": "Boxdawn guard: Bash"}


def test_an_ask_with_someone_there_is_no_decision(monkeypatch):
    # Codex runs a command whose hook asks; the guard leaves it to Codex's own sandbox and approvals.
    _verdicts(monkeypatch, {"PowerShell": "ask", "Bash": "ask"})
    assert codex_hook.decide(_call("anything", mode="default")) is None


@pytest.mark.parametrize("mode", ["bypassPermissions", "dontAsk"])
def test_an_ask_with_nobody_there_is_a_deny(monkeypatch, mode):
    _verdicts(monkeypatch, {"PowerShell": "ask", "Bash": "ask"})
    assert _decision(codex_hook.decide(_call("anything", mode=mode))) == "deny"


def test_an_ask_from_one_shell_alone_is_no_decision_even_with_nobody_there(monkeypatch):
    # One set of rules asks about most commands written for the other shell.
    _verdicts(monkeypatch, {"PowerShell": "ask", "Bash": None})
    assert codex_hook.decide(_call("anything", mode="bypassPermissions")) is None


@pytest.mark.parametrize("mode", ["default", "bypassPermissions", "dontAsk", None])
@pytest.mark.parametrize("said", [None, "ask", "deny"])
def test_an_ask_is_never_printed(monkeypatch, capsys, mode, said):
    # Codex takes no ask: it would run the command, or refuse it without the reason.
    _verdicts(monkeypatch, {"Bash": said})
    assert _decision(_run(monkeypatch, capsys, json.dumps(_call("anything", mode=mode)))) in (None, "deny")


@pytest.mark.parametrize("mode", ["default", "bypassPermissions"])
def test_a_secret_file_read_by_a_shell_command_is_denied_with_someone_there_too(tmp_path, mode):
    # Measured on Linux before this: with someone there `cat .env` ran and the model got the file.
    (tmp_path / ".env").write_text("X=1", encoding="utf-8")
    out = codex_hook.decide(_call("cat .env", cwd=str(tmp_path), mode=mode))
    assert _decision(out) == "deny"
    assert ".env" in out["hookSpecificOutput"]["permissionDecisionReason"]


@pytest.mark.parametrize("rule", ["secret.read", "secret.send"])
def test_a_secret_ask_is_a_deny_with_someone_there(monkeypatch, rule):
    _verdicts(monkeypatch, {"PowerShell": "ask", "Bash": "ask"}, {"Bash": {rule}})
    assert _decision(codex_hook.decide(_call("anything", mode="default"))) == "deny"


@pytest.mark.parametrize("rule", ["git.reset_hard", "git.clean", "rm.outside", "claude.settings"])
def test_another_ask_stays_no_decision_with_someone_there(monkeypatch, rule):
    _verdicts(monkeypatch, {"PowerShell": "ask", "Bash": "ask"}, {"PowerShell": {rule}, "Bash": {rule}})
    assert codex_hook.decide(_call("anything", mode="default")) is None


def test_a_secret_ask_from_one_shell_alone_is_no_decision(monkeypatch):
    # An ask still needs both sets of rules, secret or not.
    _verdicts(monkeypatch, {"PowerShell": None, "Bash": "ask"}, {"Bash": {"secret.read"}})
    assert codex_hook.decide(_call("anything", mode="default")) is None


def test_the_guard_says_which_rules_its_last_call_found(tmp_path):
    (tmp_path / ".env").write_text("X=1", encoding="utf-8")
    command_hook.decide({"tool_name": "Bash", "tool_input": {"command": "cat .env"}, "cwd": str(tmp_path)})
    assert "secret.read" in command_hook.last_rules()
    command_hook.decide({"tool_name": "Bash", "tool_input": {"command": "echo hi"}, "cwd": str(tmp_path)})
    assert command_hook.last_rules() == frozenset()
    command_hook.decide({"tool_name": "Glob", "tool_input": {"pattern": "*"}, "cwd": str(tmp_path)})
    assert command_hook.last_rules() == frozenset()


def test_the_folder_codex_sends_is_the_one_judged(monkeypatch):
    seen = []
    monkeypatch.setattr(command_hook, "decide", lambda p: seen.append(p))
    codex_hook.decide(_call("echo hi", cwd="C:\\Users\\me\\한글폴더"))
    assert {p["cwd"] for p in seen} == {"C:\\Users\\me\\한글폴더"}


@pytest.mark.parametrize("tool", ["apply_patch", "spawn_agent", "mcp__server__tool"])
def test_other_tools_get_no_decision(tool):
    assert codex_hook.decide(_call("rm -rf /", tool=tool)) is None


def test_another_event_gets_no_decision():
    assert codex_hook.decide({**_call("rm -rf /"), "hook_event_name": "PostToolUse"}) is None


def test_no_snapshot_and_no_record(monkeypatch):
    monkeypatch.setattr(command_hook, "decide", lambda p: None)
    codex_hook.decide(_call("echo hi"))
    assert os.environ["CLAUDE_PLUGIN_OPTION_UNDO"] == "false"
    assert os.environ["CLAUDE_PLUGIN_OPTION_JUDGMENT_LOG"] == "false"


def test_a_bom_is_read(monkeypatch, capsys):
    class Bytes:
        buffer = io.BytesIO(b"\xef\xbb\xbf" + json.dumps(_call("rm -rf /")).encode("utf-8"))

    monkeypatch.setattr("sys.stdin", Bytes)
    assert codex_hook.main() == 0
    assert _decision(json.loads(capsys.readouterr().out)) == "deny"


@pytest.mark.parametrize("stdin", ["not json", "[]", "", "{}"])
def test_an_input_that_cannot_be_read_is_refused(monkeypatch, capsys, stdin):
    # Only PreToolUse calls this and Codex always names the event.
    assert _decision(_run(monkeypatch, capsys, stdin)) == "deny"


def test_a_crash_in_the_rules_is_refused(monkeypatch, capsys):
    def broken(_):
        raise RuntimeError("boom")

    monkeypatch.setattr(command_hook, "decide", broken)
    assert _decision(_run(monkeypatch, capsys, json.dumps(_call("echo hi")))) == "deny"


@pytest.mark.parametrize("tool_input", [None, {}, {"command": None}, {"command": ["rm", "-rf", "/"]}])
def test_no_command_is_refused(tool_input):
    assert _decision(codex_hook.decide({**_call("x"), "tool_input": tool_input})) == "deny"


@pytest.mark.parametrize("cwd", [None, "", "  "])
def test_no_folder_is_refused(cwd):
    assert _decision(codex_hook.decide(_call("echo hi", cwd=cwd))) == "deny"


def test_the_codex_plugin_reads_its_own_manifest_and_hooks():
    with open(os.path.join(_CODEX, ".codex-plugin", "plugin.json"), encoding="utf-8") as f:
        manifest = json.load(f)
    assert manifest["name"] == "boxdawn-guard"
    with open(os.path.join(_CODEX, manifest["hooks"]), encoding="utf-8") as f:
        hooks = json.load(f)["hooks"]
    assert list(hooks) == ["PreToolUse"]
    (group,) = hooks["PreToolUse"]
    assert group["matcher"] == "Bash"
    (entry,) = group["hooks"]
    # Without it Codex runs a command when the hook fails, times out or prints what it cannot read.
    assert entry["onFailure"] == "block"
    assert entry["command"] == 'sh "${PLUGIN_ROOT}/scripts/codex.sh"'
    # Codex runs a hook in the session's shell, PowerShell on Windows (measured with 0.174.0): a line
    # that starts with a quoted path is a syntax error there, and `call` is not a command.
    assert entry["commandWindows"] == '& "${PLUGIN_ROOT}\\dist\\windows-x64\\bdxguard.exe" codex-hook'
    # The skills call Claude Code's data folder, which Codex does not fill: with no skills folder
    # Codex loads none (it falls back to `skills/` when the manifest names none).
    assert not os.path.exists(os.path.join(_CODEX, "skills"))


def test_the_codex_plugin_carries_the_same_version():
    with open(os.path.join(_CODEX, ".codex-plugin", "plugin.json"), encoding="utf-8") as f:
        codex = json.load(f)["version"]
    with open(os.path.join(_ROOT, "plugin", ".claude-plugin", "plugin.json"), encoding="utf-8") as f:
        claude = json.load(f)["version"]
    assert codex == claude


def test_the_launcher_runs_a_build_the_plugin_carries():
    with open(os.path.join(_CODEX, "scripts", "codex.sh"), "rb") as f:
        text = f.read()
    assert b"\r" not in text and max(text) < 128
    assert text.startswith(b"#!/bin/sh\n")
    assert b'exec "$r/dist/$b/bdxguard" codex-hook' in text
    for build in (b"macos-arm64", b"macos-x64", b"linux-arm64", b"linux-x64"):
        assert b"b=" + build in text
