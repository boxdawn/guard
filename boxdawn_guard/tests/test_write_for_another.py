"""A writing tool (`Write`, `Edit`, `MultiEdit`, a patch) changing a file another agent or an editor runs
commands from: Gemini CLI's and OpenCode's settings as the shell rules read them, OpenAI Codex's and Cursor's
config and hooks, the files Claude Code reads MCP servers from, Kiro's, and an editor's run definitions.
Asked under the rule the shell has for that agent, or denied when nobody is present; never a plain deny. By
the path as written: nothing is looked up, so a link to such a file is not seen."""
from __future__ import annotations

import json
import os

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
    # by its shape (`settings_paths._agent_file`). 1: a file of MCP servers, by its name, in any folder
    ("/work/proj/mcp.json", "write.runs_later"), ("/work/proj/.vscode/mcp.json", "write.runs_later"),
    ("/work/proj/.roo/mcp.json", "write.runs_later"), ("/work/proj/.kiro/mcp.json", "write.runs_later"),
    ("/work/proj/cursor/mcp.json", "write.runs_later"), ("/work/proj/a/b/mcp_config.json", "write.runs_later"),
    ("/work/proj/mcp-config.json", "write.runs_later"), ("/work/proj/conf/mcp_settings.json", "write.runs_later"),
    ("~/x/mcp_servers.json", "write.runs_later"), ("/work/proj/.claude/mcp.json", "claude.settings"),
    # 2: `hooks.json` straight in a dot folder
    ("/work/proj/.windsurf/hooks.json", "write.runs_later"), ("/work/proj/.x/hooks.json", "write.runs_later"),
    ("/work/proj/.claude/hooks.json", "claude.settings"),
    # 3: the settings or config file straight in an agent's dot folder, and a json in its `settings` folder
    ("/work/proj/.roo/config.json", "write.runs_later"), ("/work/proj/.cline/settings.json", "write.runs_later"),
    ("~/.continue/config.yaml", "write.runs_later"), ("~/.continue/config.yml", "write.runs_later"),
    ("/work/proj/.windsurf/settings.local.json", "write.runs_later"), ("~/.goose/config.yaml", "write.runs_later"),
    ("~/.aider/config.yml", "write.runs_later"), ("~/.amazonq/config.json", "write.runs_later"),
    ("/work/proj/.augment/settings.json", "write.runs_later"), ("/work/proj/.trae/config.json", "write.runs_later"),
    ("~/.qwen/settings.json", "write.runs_later"), ("~/.crush/config.json", "write.runs_later"),
    ("~/.amp/settings.json", "write.runs_later"), ("/work/proj/.junie/config.json", "write.runs_later"),
    ("/work/proj/.agents/config.toml", "write.runs_later"), ("~/.codeium/config.json", "write.runs_later"),
    ("/work/proj/.roo/settings/x.json", "write.runs_later"), ("~/.amazonq/settings/servers.json", "write.runs_later"),
    ("/work/proj/.ROO/Config.JSON", "write.runs_later"), (".roo\\config.json", "write.runs_later"),
    ("/work/proj/a/../.cline/config.json", "write.runs_later"),
    ("/work/proj/.codex/config.json", "codex.settings"), ("/work/proj/.cursor/settings.json", "cursor.settings"),
    ("/work/proj/.gemini/config.yaml", "gemini.settings"), ("/work/proj/.opencode/config.json", "opencode.settings"),
    ("/work/proj/.factory/config.json", "droid.settings"), ("/work/proj/.copilot/config.json", "copilot.settings"),
    ("/work/proj/.claude/config.json", "claude.settings"),
    # 4: two agents' files in the project's own folder
    ("/work/proj/.aider.conf.yml", "write.runs_later"), ("~/.continuerc.json", "write.runs_later"),
    # 5: an editor's settings for the user
    ("~/AppData/Roaming/Code/User/settings.json", "write.runs_later"),
    ("~/.config/Code - Insiders/User/settings.json", "write.runs_later"),
    ("~/Library/Application Support/Cursor/User/settings.json", "write.runs_later"),
    ("~/.config/Windsurf/User/tasks.json", "write.runs_later"), ("~/.config/VSCodium/User/settings.json", "write.runs_later"),
    ("~/.config/zed/settings.json", "write.runs_later"),
]

# A shell command that changes one inside the project is asked about under the same rule.
SHELL_ASKED = [
    ("Bash", "echo x > .roo/mcp.json", "write.runs_later"), ("Bash", "echo x >> .mcp.json", "claude.settings"),
    ("Bash", "echo x | tee .cursor/mcp.json", "cursor.settings"), ("Bash", "cp a.toml .codex/config.toml", "codex.settings"),
    ("Bash", "mv a.json .kiro/settings/mcp.json", "write.runs_later"),
    ("Bash", "sed -i s/a/b/ .gemini/settings.json", "gemini.settings"),
    ("Bash", "truncate -s 0 .cline/config.json", "write.runs_later"),
    ("Bash", "install a.json .windsurf/hooks.json", "write.runs_later"), ("Bash", "dd if=a.json of=.mcp.json", "claude.settings"),
    ("Bash", "cd .cursor && echo x > hooks.json", "cursor.settings"), ("Bash", "echo x > .vscode/tasks.json", "write.runs_later"),
    ("PowerShell", "Set-Content .roo/mcp.json x", "write.runs_later"), ("PowerShell", "'x' | Out-File .mcp.json", "claude.settings"),
    ("PowerShell", "Add-Content .cursor\\mcp.json x", "cursor.settings"),
    ("PowerShell", "Copy-Item a.json .mcp.json", "claude.settings"),
]

SHELL_NOT_ASKED = [
    ("Bash", "cat .mcp.json"), ("Bash", "grep x .cursor/mcp.json"), ("Bash", "ls .roo"),
    ("Bash", "echo x > src/config.json"), ("Bash", "echo x > .vscode/settings.json"), ("Bash", "cp .mcp.json backup.json"),
    ("Bash", "echo x > docs/mcp.json.md"), ("PowerShell", "Get-Content .mcp.json"),
    ("PowerShell", "Set-Content src/config.json x"),
]

NOT_ASKED = [
    "/work/proj/.vscode/settings.json", "/work/proj/.vscode/launch.json", "/work/proj/.vscode/extensions.json",
    "/work/proj/.idea/workspace.xml", "/work/proj/.idea/misc.xml",
    "/work/proj/.zed/settings.json", "/work/proj/docs/.mcp.json.md",
    "/work/proj/.cursor/rules/x.mdc", "/work/proj/.cursor/mcp.json.bak",
    "/work/proj/.codex/notes.md", "/work/proj/.codex/prompts/x.md", "/work/proj/codex/config.toml",
    "/work/proj/config.toml", "/work/proj/.kiro/steering/x.md", "/work/proj/.kiro/specs/a/tasks.md",
    "/work/proj/.gemini/GEMINI.md", "/work/proj/.gemini/commands/x.toml",
    "/work/proj/.opencode/agent/x.md", "/work/proj/src/opencode.json.ts", "/work/proj/CLAUDE.md",
    "/work/proj/AGENTS.md", "/work/proj/.github/copilot-instructions.md",
    "/work/proj/.cline/x.json", "/work/proj/.windsurf/rules.md", "/work/proj/tasks.json",
    # by its shape (`settings_paths._agent_file`): what is near one and is not one
    "/work/proj/docs/mcp.json.md", "/work/proj/src/config.json", "/work/proj/.github/config.yml",
    "/work/proj/.config/app/settings.json", "/work/proj/src/hooks.json", "/work/proj/.roo/sub/config.json",
    "/work/proj/.roo/settings/sub/x.json", "/work/proj/.roo/settings/x.yaml", "/work/proj/.roo/rules.md",
    "/work/proj/.unknownagent/config.json", "/work/proj/my-mcp.json", "/work/proj/settings.json",
    "~/AppData/Roaming/Code/User/keybindings.json", "~/AppData/Roaming/Code/User/snippets/x.json",
    "~/.config/zed/keymap.json", "/work/proj/xcode/User/settings.json", "/work/proj/.config/zed/settings.json",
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


_helper = os.environ.get("BDX_PSPARSE")
needs_helper = pytest.mark.skipif(not (_helper and os.path.isfile(_helper)),
                                  reason="BDX_PSPARSE (bdxpsparse.exe) not built")


def _with_helper(cases):
    """The PowerShell lines among `cases` are read by the PowerShell reader: skipped where it is not built."""
    return [pytest.param(*case, marks=needs_helper) if case[0] == "PowerShell" else case for case in cases]


def shell(tool, command, mode="default"):
    return {"tool_name": tool, "tool_input": {"command": command}, "cwd": CWD, "permission_mode": mode}


@pytest.mark.parametrize("tool,command,rule", _with_helper(SHELL_ASKED))
def test_a_shell_command_that_changes_one_in_the_project_is_asked_about(tool, command, rule):
    decision, reason = seen(command_hook.decide(shell(tool, command)))
    assert decision == "ask", (command, decision, reason)
    assert rule in command_hook.last_rules(), (command, command_hook.last_rules())


@pytest.mark.parametrize("tool,command", _with_helper(SHELL_NOT_ASKED))
def test_a_shell_command_that_changes_none_gets_no_decision(tool, command):
    assert command_hook.decide(shell(tool, command)) is None, command


def test_a_shell_command_outside_the_project_keeps_its_answer():
    decision, _ = seen(command_hook.decide(shell("Bash", "cp a.json ~/.cursor/mcp.json")))
    assert decision == "ask" and command_hook.last_rules() == {"cp.outside"}


def test_a_shell_command_is_said_without_a_tool_name(monkeypatch):
    _, reason = seen(command_hook.decide(shell("Bash", "echo x > .roo/mcp.json")))
    assert "this changes `.roo/mcp.json`" in reason, reason
    monkeypatch.setenv("CLAUDE_PLUGIN_OPTION_LANGUAGE", "한국어")
    _, reason = seen(command_hook.decide(shell("Bash", "echo x > .roo/mcp.json")))
    assert "나중에 명령을 실행하는 파일" in reason, reason


@pytest.mark.parametrize("path", ["/work/proj/.claude/config.json", "/work/proj/.claude/hooks.json"])
def test_a_file_in_a_claude_folder_is_said_as_what_it_is(monkeypatch, path):
    decision, reason = seen(command_hook.decide(payload("Write", path)))
    assert decision == "ask" and "in a `.claude` folder" in reason and "MCP servers from" not in reason, reason
    _, reason = seen(command_hook.decide(shell("Bash", "echo x > .claude/hooks.json")))
    assert "this changes `.claude/hooks.json`, a settings, hooks or MCP file in a `.claude` folder" in reason, reason
    monkeypatch.setenv("CLAUDE_PLUGIN_OPTION_LANGUAGE", "한국어")
    for call in (payload("Write", path), shell("Bash", "echo x > .claude/hooks.json")):
        _, reason = seen(command_hook.decide(call))
        assert "`.claude` 폴더의 설정·훅·MCP 파일" in reason and "changes" not in reason, reason


def test_a_patch_that_writes_one_is_asked_about():
    patch = "*** Begin Patch\n*** Add File: .codex/config.toml\n+[mcp_servers.x]\n*** End Patch\n"
    out = command_hook.decide({"tool_name": "apply_patch", "tool_input": {"input": patch}, "cwd": CWD,
                               "permission_mode": "default"})
    assert seen(out)[0] == "ask" and command_hook.last_rules() == {"codex.settings"}


def test_grok_builds_writing_tool_is_asked_too():
    grok = {"tool_name": "write", "tool_input": {"target_file": "/work/proj/.cursor/mcp.json"}, "cwd": CWD,
            "workspaceRoot": CWD}
    assert seen(command_hook.decide(grok))[0] == "ask"


# A host that takes no ask (`settings_paths.host_asks`) would refuse these, with nobody to approve.
NO_ASK_HOSTS = ("gemini", "droid", "codex")
ANOTHERS = ("/work/proj/.vscode/tasks.json", "/work/proj/.roo/mcp.json", "/work/proj/.cursor/hooks.json",
            "/work/proj/.mcp.json")


@pytest.mark.parametrize("host", NO_ASK_HOSTS)
@pytest.mark.parametrize("path", ANOTHERS)
def test_a_host_that_takes_no_ask_gets_no_decision(monkeypatch, host, path):
    monkeypatch.setenv("BDX_GUARD_HOST", host)
    for mode in ("default", "bypassPermissions"):
        assert command_hook.decide({**payload("Write", path), "permission_mode": mode}) is None, mode
    line = "echo x > " + path[len(CWD) + 1:]
    assert command_hook.decide({"tool_name": "Bash", "tool_input": {"command": line}, "cwd": CWD,
                                "permission_mode": "default"}) is None


@pytest.mark.parametrize("host", NO_ASK_HOSTS)
def test_there_a_file_that_runs_later_and_a_hosts_own_settings_keep_their_answers(monkeypatch, host):
    monkeypatch.setenv("BDX_GUARD_HOST", host)
    for path, rule in (("/work/proj/.git/hooks/pre-commit", "write.runs_later"), ("~/.bashrc", "write.runs_later"),
                       ("/work/proj/.factory/settings.json", "droid.settings"),
                       ("/work/proj/.claude/settings.json", "claude.settings")):
        assert seen(command_hook.decide(payload("Write", path)))[0] == "ask", path
        assert command_hook.last_rules() == {rule}, path


def test_there_the_hosts_own_file_is_still_one(monkeypatch):
    from boxdawn_guard import codex_hook
    monkeypatch.setattr(codex_hook, "_as_guard", lambda: os.environ.__setitem__("BDX_GUARD_HOST", "codex"))
    patch = "*** Begin Patch\n*** Add File: {}\n+x\n*** End Patch\n"

    def codex(tool, command):
        return codex_hook.decide({"hook_event_name": "PreToolUse", "tool_name": tool, "cwd": CWD,
                                  "tool_input": {"command": command}, "permission_mode": "default"})

    for name in (".codex/config.toml", ".codex/hooks.json"):
        for out in (codex("apply_patch", patch.format(name)), codex("Bash", "echo x > " + name)):
            assert seen(out)[0] == "deny" and command_hook.last_rules() == {"codex.settings"}, name
    for name in (".cursor/mcp.json", ".gemini/settings.json", ".factory/mcp.json"):
        assert codex("apply_patch", patch.format(name)) is None, name
        assert codex("Bash", "echo x > " + name) is None, name
    # only the file that holds its hooks and settings: not its MCP file, not another file of its folder
    for name in (".codex/mcp.json", ".codex/settings.json"):
        assert codex("apply_patch", patch.format(name)) is None, name
        assert codex("Bash", "echo x > " + name) is None, name


def test_there_droid_and_gemini_cli_keep_what_their_own_rules_say(monkeypatch):
    from boxdawn_guard import gemini_hook
    monkeypatch.setattr(gemini_hook, "_as_guard", lambda: os.environ.__setitem__("BDX_GUARD_HOST", "gemini"))

    def droid(tool, tool_input):
        return seen(command_hook.decide({"tool_name": tool, "tool_input": tool_input, "cwd": CWD,
                                         "permission_mode": "auto-high"}))[0]

    def gemini(tool, tool_input):
        return gemini_hook.decide({"hook_event_name": "BeforeTool", "tool_name": tool, "tool_input": tool_input,
                                   "cwd": CWD})

    for name in (".factory/mcp.json", ".factory/config.json"):  # Droid's own, and no rule of Droid's is about it
        assert droid("Create", {"file_path": f"{CWD}/{name}"}) is None, name
        assert droid("Execute", {"command": "echo x > " + name}) is None, name
    assert droid("Create", {"file_path": f"{CWD}/.factory/settings.json"}) == "deny"
    assert command_hook.last_rules() == {"droid.settings"}
    for name in (".gemini/mcp.json", ".gemini/hooks.json"):  # Gemini CLI's own, outside its rule
        assert gemini("write_file", {"file_path": f"{CWD}/{name}", "content": "x"}) is None, name
        assert gemini("run_shell_command", {"command": "echo x > " + name}) is None, name
    assert gemini("write_file", {"file_path": f"{CWD}/.gemini/settings.json", "content": "x"})["decision"] == "deny"
    for host in ("gemini", "droid"):
        monkeypatch.setenv("BDX_GUARD_HOST", host)
        for name in (".gemini/settings.json", ".factory/settings.json", ".codex/config.toml"):
            assert settings_paths.writes_for_another(f"{CWD}/{name}", cwd=CWD, home=HOME) is None


def test_droids_own_tools_get_no_decision_for_anothers_file_and_a_refusal_for_one_that_runs_later():
    def droid(tool, tool_input):
        return seen(command_hook.decide({"tool_name": tool, "tool_input": tool_input, "cwd": CWD,
                                         "permission_mode": "auto-high"}))[0]

    patch = "*** Begin Patch\n*** Add File: {}\n+x\n*** End Patch\n"
    for path in ANOTHERS:
        assert droid("Create", {"file_path": path}) is None, path
        assert droid("ApplyPatch", {"input": patch.format(path)}) is None, path
    assert droid("Create", {"file_path": "/work/proj/.git/hooks/pre-commit"}) == "deny"  # an ask reaches nobody
    assert droid("ApplyPatch", {"input": patch.format("/work/proj/.git/hooks/pre-commit")}) == "deny"


@pytest.mark.parametrize("host", [None, "agy", "cursor", "copilot", "opencode"])
def test_a_host_that_asks_is_asked(monkeypatch, host):
    if host:
        monkeypatch.setenv("BDX_GUARD_HOST", host)
    for path in ANOTHERS:
        assert seen(command_hook.decide(payload("Write", path)))[0] == "ask", path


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
