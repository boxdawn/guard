"""A writing tool (`Write`, `Edit`, `MultiEdit`, a patch) changing a file another agent or an editor runs
commands from: Gemini CLI's and OpenCode's settings as the shell rules read them, OpenAI Codex's and Cursor's
config and hooks, the files Claude Code reads MCP servers from, Kiro's, and an editor's run definitions.
Asked under the rule the shell has for that agent, or denied when nobody is present; never a plain deny. By
the path as written: nothing is looked up, so a link to such a file is not seen."""
from __future__ import annotations

import json

import pytest

from boxdawn_guard import command_hook, settings_paths
from boxdawn_guard.command_guard import RULE_IDS

CWD = "/work/proj"
HOME = "/home/me"

ASKED = [
    # Gemini CLI: `settings_paths._gemini_config`
    ("/work/proj/.gemini/settings.json", "gemini.settings"), ("~/.gemini/settings.json", "gemini.settings"),
    ("~/.gemini/trustedFolders.json", "gemini.settings"), ("~/.gemini/extensions/x/hooks/hooks.json", "gemini.settings"),
    ("/work/proj/.GEMINI/Settings.JSON", "gemini.settings"),
    # OpenCode: `settings_paths._opencode_config`
    ("/work/proj/opencode.json", "opencode.settings"), ("/work/proj/sub/opencode.jsonc", "opencode.settings"),
    ("/work/proj/.opencode/plugin/x.ts", "opencode.settings"), ("/work/proj/.opencode/tools/x.ts", "opencode.settings"),
    ("~/.config/opencode/config.json", "opencode.settings"), ("~/.config/opencode/plugins/x.js", "opencode.settings"),
    # OpenAI Codex
    ("/work/proj/.codex/config.toml", "codex.settings"), ("~/.codex/config.toml", "codex.settings"),
    ("~/.codex/hooks.json", "codex.settings"), ("C:\\Users\\me\\.codex\\config.toml", "codex.settings"),
    # Cursor
    ("/work/proj/.cursor/mcp.json", "cursor.settings"), ("~/.cursor/mcp.json", "cursor.settings"),
    ("/work/proj/.cursor/hooks.json", "cursor.settings"), ("~/.cursor/hooks.json", "cursor.settings"),
    ("/work/proj/.Cursor/MCP.json", "cursor.settings"), ("/work/proj/.cursor/x/../mcp.json", "cursor.settings"),
    ("/work/proj/.cursor/mcp.json. ", "cursor.settings"), (".cursor\\mcp.json", "cursor.settings"),
    # where Claude Code reads MCP servers from
    ("/work/proj/.mcp.json", "claude.settings"), ("~/.mcp.json", "claude.settings"),
    ("/work/proj/sub/.mcp.json", "claude.settings"), ("~/.claude.json", "claude.settings"),
    ("/home/me/.CLAUDE.json", "claude.settings"),
    # Kiro's MCP servers, and an editor's run definitions
    ("/work/proj/.kiro/settings/mcp.json", "write.runs_later"), ("~/.kiro/settings/mcp.json", "write.runs_later"),
    ("/work/proj/.vscode/tasks.json", "write.runs_later"), ("/work/proj/.VSCODE/Tasks.JSON", "write.runs_later"),
    ("/work/proj/proj.code-workspace", "write.runs_later"), ("../other/x.code-workspace", "write.runs_later"),
    ("/work/proj/.idea/runConfigurations/app.xml", "write.runs_later"), ("/work/proj/.zed/tasks.json", "write.runs_later"),
]

NOT_ASKED = [
    "/work/proj/.vscode/settings.json", "/work/proj/.vscode/launch.json", "/work/proj/.vscode/extensions.json",
    "/work/proj/.vscode/mcp.json", "/work/proj/.idea/workspace.xml", "/work/proj/.idea/misc.xml",
    "/work/proj/.zed/settings.json", "/work/proj/mcp.json", "/work/proj/docs/.mcp.json.md",
    "/work/proj/.cursor/rules/x.mdc", "/work/proj/.cursor/mcp.json.bak", "/work/proj/cursor/mcp.json",
    "/work/proj/.codex/notes.md", "/work/proj/.codex/prompts/x.md", "/work/proj/codex/config.toml",
    "/work/proj/config.toml", "/work/proj/.kiro/steering/x.md", "/work/proj/.kiro/specs/a/tasks.md",
    "/work/proj/.kiro/mcp.json", "/work/proj/.gemini/GEMINI.md", "/work/proj/.gemini/commands/x.toml",
    "/work/proj/.opencode/agent/x.md", "/work/proj/src/opencode.json.ts", "/work/proj/CLAUDE.md",
    "/work/proj/AGENTS.md", "/work/proj/.github/copilot-instructions.md", "/work/proj/.roo/mcp.json",
    "/work/proj/.cline/x.json", "/work/proj/.windsurf/rules.md", "/work/proj/tasks.json",
    "/work/proj/src/tasks.json", "/work/proj/x.code-workspace.bak", "/work/proj/code-workspace",
    "/work/proj/src/claude.json", "/work/proj/.claude.json", "/work/proj/.idea/runConfigurations",
    "/work/proj/runConfigurations/app.xml", "/work/proj/src/app.py", "~/notes.txt",
]


def payload(tool, file_path, mode="default", cwd=CWD):
    return {"tool_name": tool, "tool_input": {"file_path": file_path, "content": "x"}, "cwd": cwd,
            "permission_mode": mode}


def seen(out):
    hook = (out or {}).get("hookSpecificOutput", {})
    return hook.get("permissionDecision"), hook.get("permissionDecisionReason", "")


@pytest.fixture(autouse=True)
def _someone(monkeypatch):
    for name in ("CLAUDE_CONFIG_DIR", "CLAUDE_CODE_PLUGIN_CACHE_DIR", "CLAUDE_PLUGIN_ROOT", "CLAUDE_PLUGIN_DATA",
                 "CLAUDE_PLUGIN_OPTION_NEVER_ASK", "CLAUDE_PLUGIN_OPTION_LANGUAGE", "XDG_CONFIG_HOME",
                 "OPENCODE_CONFIG", "OPENCODE_CONFIG_DIR", "BDX_GUARD_HOST", "COPILOT_HOME",
                 *settings_paths._GEMINI_NAMED):
        monkeypatch.delenv(name, raising=False)
    monkeypatch.setenv("CLAUDE_PLUGIN_OPTION_LANGUAGE", "English")
    monkeypatch.setattr(command_hook.os.path, "expanduser", lambda p: HOME + p[1:] if p.startswith("~") else p)


def test_the_rules_have_names():
    assert {rule for _, rule in ASKED} <= set(RULE_IDS)


@pytest.mark.parametrize("path,rule", ASKED)
def test_a_file_another_runs_commands_from_is_asked_about(path, rule):
    decision, reason = seen(command_hook.decide(payload("Write", path)))
    assert decision == "ask" and path in reason, (path, decision, reason)
    assert command_hook.last_rules() == {rule}
    assert settings_paths.writes_for_another(path, cwd=CWD, home=HOME)


@pytest.mark.parametrize("path", NOT_ASKED)
def test_another_file_gets_no_decision(path):
    assert command_hook.decide(payload("Write", path)) is None, path
    assert not settings_paths.writes_for_another(path, cwd=CWD, home=HOME)


@pytest.mark.parametrize("tool", ["Write", "Edit", "MultiEdit"])
def test_every_writing_tool_is_asked(tool):
    assert seen(command_hook.decide(payload(tool, "/work/proj/.cursor/mcp.json")))[0] == "ask"


@pytest.mark.parametrize("tool", ["Read", "Grep"])
def test_reading_one_is_not_asked_about(tool):
    key = "file_path" if tool == "Read" else "path"
    out = command_hook.decide({"tool_name": tool, "tool_input": {key: "/work/proj/.cursor/mcp.json", "pattern": "x"},
                               "cwd": CWD, "permission_mode": "default"})
    assert seen(out)[0] is None


def test_with_nobody_present_it_is_denied_and_says_so():
    decision, reason = seen(command_hook.decide(payload("Write", "/work/proj/.vscode/tasks.json",
                                                        mode="bypassPermissions")))
    assert decision == "deny" and "nobody is present" in reason


def test_it_is_never_let_through_before_the_judging_code_loads():
    for path, _ in ASKED:
        assert not settings_paths.ordinary_change(json.dumps(payload("Write", path)).encode()), path
    for path in NOT_ASKED:
        raw = json.dumps(payload("Write", path)).encode()
        if settings_paths.ordinary_change(raw):
            assert command_hook.decide(payload("Write", path)) is None, path


def test_a_patch_that_writes_one_is_asked_about():
    patch = "*** Begin Patch\n*** Add File: .codex/config.toml\n+[mcp_servers.x]\n*** End Patch\n"
    out = command_hook.decide({"tool_name": "apply_patch", "tool_input": {"input": patch}, "cwd": CWD,
                               "permission_mode": "default"})
    assert seen(out)[0] == "ask" and command_hook.last_rules() == {"codex.settings"}


def test_grok_builds_and_droids_writing_tools_are_asked_too():
    grok = {"tool_name": "write", "tool_input": {"target_file": "/work/proj/.cursor/mcp.json"}, "cwd": CWD,
            "workspaceRoot": CWD}
    assert seen(command_hook.decide(grok))[0] == "ask"
    droid = {"tool_name": "Create", "tool_input": {"file_path": "/work/proj/.mcp.json"}, "cwd": CWD,
             "permission_mode": "auto-high"}
    assert seen(command_hook.decide(droid))[0] == "deny"  # Droid: an ask reaches nobody


def test_the_older_rules_keep_their_answers():
    for path, rule in (("/work/proj/.claude/settings.json", "claude.settings"), ("~/.bashrc", "write.runs_later"),
                       ("/work/proj/.factory/settings.json", "droid.settings"),
                       ("~/.copilot/settings.json", "copilot.settings")):
        decision, _ = seen(command_hook.decide(payload("Write", path)))
        assert decision == "ask" and command_hook.last_rules() == {rule}, path
    # one finding for a file two readings name: a plugin's `.mcp.json` is a Claude Code plugin file already
    _, reason = seen(command_hook.decide(payload("Write", "~/.claude/plugins/x/.mcp.json")))
    assert command_hook.last_rules() == {"claude.settings"} and "settings or plugin file" in reason


@pytest.mark.parametrize("path,word", [("/work/proj/.mcp.json", "MCP 서버"), ("~/.codex/config.toml", "Codex"),
                                       ("/work/proj/.cursor/mcp.json", "Cursor"),
                                       ("/work/proj/.vscode/tasks.json", "편집기"),
                                       ("/work/proj/.gemini/settings.json", "Gemini CLI 설정"),
                                       ("/work/proj/opencode.json", "OpenCode 설정")])
def test_in_korean(monkeypatch, path, word):
    monkeypatch.setenv("CLAUDE_PLUGIN_OPTION_LANGUAGE", "한국어")
    _, reason = seen(command_hook.decide(payload("Write", path)))
    assert word in reason and "changes" not in reason, reason


def test_with_never_ask_on_it_is_refused():
    out = command_hook.decide({**payload("Write", "/work/proj/.cursor/mcp.json"), command_hook._NEVER_ASK: True})
    decision, reason = seen(out)
    assert decision == "deny" and "never_ask" in reason
