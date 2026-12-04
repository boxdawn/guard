"""An ordinary Write or Edit is let through before the judging code loads (`settings_paths.
ordinary_change`, used by `packaging/guard_entry.py`): only where `command_hook.decide` gives no
decision too, and without importing the judging code."""
from __future__ import annotations

import json
import os
import subprocess
import sys

import pytest

from boxdawn_guard import command_hook, settings_paths

ROOT = os.path.join(os.path.dirname(command_hook.__file__), os.pardir)
ENTRY = os.path.join(ROOT, "packaging", "guard_entry.py")
DIRS = ("CLAUDE_CONFIG_DIR", "CLAUDE_CODE_PLUGIN_CACHE_DIR", "CLAUDE_PLUGIN_ROOT", "CLAUDE_PLUGIN_DATA")


@pytest.fixture(autouse=True)
def _no_claude_dirs(monkeypatch):
    for name in DIRS:
        monkeypatch.delenv(name, raising=False)


def write(path, tool="Write", **extra):
    return {"hook_event_name": "PreToolUse", "tool_name": tool, "tool_input": {"file_path": path, "content": "x"},
            "cwd": "/work/proj", "permission_mode": "default", **extra}


PAYLOADS = [
    write("/work/proj/src/app.py"),
    write("/work/proj/src/app.py", tool="Edit"),
    write("/work/proj/src/app.py", tool="MultiEdit"),
    write("C:\\proj\\notes.md", cwd="C:\\proj"),
    write("/work/proj/.claude/settings.json"),
    write("/work/proj/.claude/settings.json", tool="Edit", permission_mode="bypassPermissions"),
    write("C:.claude\\settings.json", cwd="C:\\src\\proj"),
    write("/home/me/.claude/plugins/installed_plugins.json"),
    write("/home/me/.claude/a\\../../settings.json"),
    write("/work/proj/big.txt", toolInputTruncated=True),
    {"tool_name": "write", "tool_input": {"file_path": "/work/proj/a.txt"}, "cwd": "/work/proj",
     "workspaceRoot": "/work/proj", "toolInputTruncated": True},
    {"tool_name": "Write", "tool_input": {}, "cwd": "/work/proj"},
    {"tool_name": "Write", "tool_input": "x", "cwd": "/work/proj"},
    {"tool_name": "Write", "tool_input": {"file_path": "a.txt"}, "cwd": 5},
    {"tool_name": "Read", "tool_input": {"file_path": "/work/proj/.env"}, "cwd": "/work/proj"},
    {"tool_name": "Bash", "tool_input": {"command": "rm -rf ~"}, "cwd": "/work/proj"},
]


@pytest.mark.parametrize("payload", PAYLOADS)
def test_let_through_early_only_where_the_hook_decides_nothing(payload):
    if settings_paths.ordinary_change(json.dumps(payload).encode()):
        assert command_hook.decide(payload) is None


@pytest.mark.parametrize("path", ["/work/proj/.claude/settings.json", "/home/me/.claude/plugins/x.json",
                                  "C:.claude\\settings.json"])
def test_a_settings_or_plugin_file_is_never_let_through_early(path):
    assert not settings_paths.ordinary_change(json.dumps(write(path, cwd="C:\\src\\proj")).encode())


@pytest.mark.parametrize("raw", [b"", b"{", b"\xff\xfe", b"[]", b'{"tool_name": "Write"}'])
def test_odd_input_is_not_let_through_early(raw):
    assert not settings_paths.ordinary_change(raw)


def test_the_light_module_does_not_load_the_judging_code():
    code = ("import sys; import boxdawn_guard.settings_paths; "
            "print([m for m in ('boxdawn_guard.command_guard', 'boxdawn_guard.command_hook', 'tree_sitter') "
            "if m in sys.modules])")
    out = subprocess.run([sys.executable, "-c", code], cwd=ROOT, capture_output=True, text=True, timeout=60)
    assert out.stdout.strip() == "[]", out.stderr


def entry(payload, env_extra=None):
    env = {k: v for k, v in os.environ.items() if k not in DIRS and not k.startswith("CLAUDE_PLUGIN_OPTION_")}
    env["PYTHONPATH"] = os.path.abspath(ROOT) + os.pathsep + env.get("PYTHONPATH", "")  # this checkout
    env.update(env_extra or {})
    return subprocess.run([sys.executable, ENTRY], input=json.dumps(payload).encode(), cwd=ROOT, env=env,
                          capture_output=True, timeout=120)


def test_the_entry_point_lets_an_ordinary_write_through_and_judges_the_rest():
    out = entry(write("/work/proj/src/app.py"))
    assert out.returncode == 0 and out.stdout == b""
    out = entry(write("/work/proj/.claude/settings.json"))
    assert json.loads(out.stdout)["hookSpecificOutput"]["permissionDecision"] == "ask"
    out = entry({"tool_name": "Bash", "tool_input": {"command": "dd if=/dev/zero of=/dev/null count=1"},
                 "cwd": "/work/proj", "permission_mode": "default"})
    assert json.loads(out.stdout)["hookSpecificOutput"]["permissionDecision"] == "deny"
