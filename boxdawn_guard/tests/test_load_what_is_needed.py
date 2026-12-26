"""The hook loads only the modules a call needs: a tool that is not judged ends before the judging code
loads (`settings_paths.not_judged`, used by `packaging/guard_entry.py`), and `command_hook` loads
`messages_ko`, `never_ask`, `commit_secrets` and `powershell_guard` when they are first used.
What is decided is the same."""
from __future__ import annotations

import json
import os
import subprocess
import sys

import pytest

from boxdawn_guard import command_hook, never_ask, settings_paths

ROOT = os.path.join(os.path.dirname(command_hook.__file__), os.pardir)
ENTRY = os.path.join(ROOT, "packaging", "guard_entry.py")
LATER = ("messages_ko", "never_ask", "commit_secrets", "powershell_guard")


def test_the_judged_names_are_the_hooks_own_tables():
    own = {"Bash", "PowerShell", *command_hook._FILE_TOOLS, *command_hook._PATCH_TOOLS,
           *command_hook._GROK_TOOLS, *command_hook._DROID_TOOLS}
    assert settings_paths.JUDGED_TOOLS == own


def call(tool, tool_input, **extra):
    return {"hook_event_name": "PreToolUse", "tool_name": tool, "tool_input": tool_input, "cwd": "/work/proj",
            "permission_mode": "default", **extra}


NOT_JUDGED = [
    call("mcp__gmail__send_message", {"to": "a@b.c"}),
    call("WebFetch", {"url": "https://example.com/", "prompt": "x"}),
    call("Glob", {"pattern": "**/.env"}),
    call("Agent", {"prompt": "rm -rf ~"}),
    call("bash", {"command": "rm -rf ~"}),  # not a name any host gives its shell
    call("mcp__x__y", {"command": "rm -rf ~"}, permission_mode="auto-high"),  # Droid's mode
    call("mcp__x__y", {"command": "rm -rf ~"}, toolInputTruncated=True),
]


@pytest.mark.parametrize("payload", NOT_JUDGED)
def test_a_tool_that_is_not_judged_ends_early_where_the_hook_decides_nothing(payload):
    assert settings_paths.not_judged(json.dumps(payload).encode())
    assert command_hook.decide(payload) is None


@pytest.mark.parametrize("tool", sorted(settings_paths.JUDGED_TOOLS))
def test_a_judged_tool_never_ends_early(tool):
    assert not settings_paths.not_judged(json.dumps(call(tool, {"command": "ls", "file_path": "a"})).encode())


@pytest.mark.parametrize("raw", [b"", b"{", b"\xff\xfe", b"[]", b"{}", b'{"tool_name": 5}', b'{"tool_name": ""}',
                                 b'{"tool_name": null}', b'{"tool_name": ["Bash"]}'])
def test_odd_input_does_not_end_early(raw):
    assert not settings_paths.not_judged(raw)


def test_never_ask_reads_its_setting_in_one_place(monkeypatch):
    assert never_ask.on is settings_paths.never_ask_on
    for value, on in (("true", True), ("1", True), ("YES", True), ("", False), ("false", False), ("on", False)):
        monkeypatch.setenv("CLAUDE_PLUGIN_OPTION_NEVER_ASK", value)
        assert never_ask.on() is on
    monkeypatch.delenv("CLAUDE_PLUGIN_OPTION_NEVER_ASK")
    assert never_ask.on() is False


def test_the_late_answer_loads_nothing_to_say_never_ask(monkeypatch):
    assert never_ask.TOLD is settings_paths.NEVER_ASK_TOLD
    code = ("import sys\n"
            "from boxdawn_guard import command_hook, settings_paths\n"
            "command_hook._unattended = False\n"
            "command_hook._said = lambda reasons, places: 1 / 0\n"  # the wording fails: the answer still goes out
            "out = command_hook._late({'tool_name': 'Bash', command_hook._NEVER_ASK: True})['hookSpecificOutput']\n"
            "assert out['permissionDecision'] == 'deny' and settings_paths.NEVER_ASK_TOLD in "
            "out['permissionDecisionReason'], out\n"
            "print(sorted(m for m in ('boxdawn_guard.never_ask', 'boxdawn_guard.messages_ko') if m in sys.modules))\n")
    done = subprocess.run([sys.executable, "-c", code], cwd=ROOT, capture_output=True, text=True, timeout=120)
    assert done.stdout.strip() == "[]", done.stderr


def loaded(payload, env_extra=None):
    """The entry point's answer to `payload`, and which of the guard's modules it loaded."""
    code = ("import json, runpy, sys\n"
            "try:\n"
            "    runpy.run_path(sys.argv[1], run_name='__main__')\n"
            "except SystemExit as done:\n"
            "    code = done.code\n"
            "sys.stderr.write(json.dumps([code, sorted(m[14:] for m in sys.modules "
            "if m.startswith('boxdawn_guard.'))]))\n")
    env = {k: v for k, v in os.environ.items() if not k.startswith(("CLAUDE_", "BDX_"))}
    env["PYTHONPATH"] = os.path.abspath(ROOT) + os.pathsep + env.get("PYTHONPATH", "")
    env["CLAUDE_PLUGIN_OPTION_LANGUAGE"] = "English"
    env.update(env_extra or {})
    done = subprocess.run([sys.executable, "-c", code, ENTRY], input=json.dumps(payload).encode(), cwd=ROOT, env=env,
                          capture_output=True, timeout=120)
    code, modules = json.loads(done.stderr.decode().splitlines()[-1])
    return code, done.stdout, set(modules)


def test_a_tool_that_is_not_judged_loads_no_judging_code():
    code, out, modules = loaded(call("mcp__x__y", {"q": "1"}))
    assert (code, out) == (0, b"") and modules <= {"hook_time", "settings_paths"}, modules


def test_a_file_tool_loads_none_of_the_later_modules(tmp_path):
    code, out, modules = loaded(call("Read", {"file_path": str(tmp_path / "a.txt")}, cwd=str(tmp_path)))
    assert (code, out) == (0, b"") and "command_guard" in modules and not modules & set(LATER), modules


def test_a_plain_shell_line_loads_what_it_uses_only(tmp_path):
    env = {"CLAUDE_PLUGIN_OPTION_UNDO": "false", "CLAUDE_PLUGIN_OPTION_NEVER_ASK": "true"}
    code, out, modules = loaded(call("Bash", {"command": "ls"}, cwd=str(tmp_path)), env)
    assert (code, out) == (0, b"") and not modules & set(LATER), modules
    code, out, modules = loaded(call("PowerShell", {"command": "Get-ChildItem"}, cwd=str(tmp_path)),
                                {"CLAUDE_PLUGIN_OPTION_UNDO": "false"})
    # No reader beside the source: the line asks, and its reason reads the language (`messages_ko`).
    assert code == 0 and modules & set(LATER) - {"messages_ko"} == {"powershell_guard"}, modules


def test_what_is_loaded_later_still_answers(tmp_path):
    env = {"CLAUDE_PLUGIN_OPTION_UNDO": "false", "CLAUDE_PLUGIN_OPTION_LANGUAGE": "한국어"}
    code, out, modules = loaded(call("Bash", {"command": "dd if=/dev/zero of=/dev/sda count=1"}, cwd=str(tmp_path)), env)
    answer = json.loads(out)["hookSpecificOutput"]
    assert answer["permissionDecision"] == "deny" and "messages_ko" in modules
    assert "디스크 장치를 덮어씁니다" in answer["permissionDecisionReason"]
