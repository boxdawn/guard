"""A change to a Copilot CLI settings or plugin file asks (`copilot.settings`), in every host, as one to a Claude
Code or Factory Droid settings file does: Copilot CLI turns a plugin's hooks off from `settings.json` in its home
folder (`$COPILOT_HOME`, else `~/.copilot`) and, in a folder it trusts, from `.github/copilot/settings.json` and
`settings.local.json`, and keeps its plugins in `installed-plugins` (measured with 1.0.114 and 1.0.121, 12-18).
`copilot plugin disable` and the like ask, and `copilot config` when it writes a setting that turns hooks or
plugins off. In Copilot CLI its own file tools ask there too."""
from __future__ import annotations

import json
import os

import pytest

pytest.importorskip("tree_sitter_bash")

from boxdawn_guard import copilot_hook, messages_ko  # noqa: E402
from boxdawn_guard.command_guard import evaluate, evaluate_file_tool  # noqa: E402
from boxdawn_guard.command_rules_source import default_command_rules  # noqa: E402
from boxdawn_guard.settings_paths import ordinary_change  # noqa: E402

RULES = default_command_rules()
CWD, HOME = "/home/me/proj", "/home/me"
_helper = os.environ.get("BDX_PSPARSE")
needs_helper = pytest.mark.skipif(not (_helper and os.path.isfile(_helper)),
                                  reason="BDX_PSPARSE (bdxpsparse.exe) not built")


@pytest.fixture(autouse=True)
def no_copilot_home(monkeypatch):
    monkeypatch.delenv("COPILOT_HOME", raising=False)
    monkeypatch.delenv("BDX_GUARD_HOST", raising=False)
    monkeypatch.setenv("CLAUDE_PLUGIN_OPTION_LANGUAGE", "English")


def judged(command, cwd=CWD, home=HOME):
    v = evaluate(command, cwd=cwd, home=home, rules=RULES)
    return v.decision, {f.rule for f in v.findings}


@pytest.mark.parametrize("command", [
    "echo '{}' > ~/.copilot/settings.json",
    "sed -i 's/true/false/' ~/.copilot/settings.json",
    "rm ~/.copilot/settings.json",
    "mv ~/.copilot/settings.json /tmp/old.json",
    "rm -rf ~/.copilot/installed-plugins/boxdawn",
    "cp /tmp/h.json ~/.copilot/installed-plugins/boxdawn/boxdawn-guard/hooks/hooks.json",
    "cp /tmp/h.json ~/.copilot/installed-plugins/boxdawn/boxdawn-guard/com.github.copilot/hooks/hooks.json",
    "mv x.json ~/.copilot",
    "cp /tmp/s.json .github/copilot/settings.json",
    "echo '{\"disableAllHooks\": true}' > .github/copilot/settings.local.json",
    "cd .github/copilot && echo x > settings.json",
    "tee sub/.github/copilot/settings.local.json < /tmp/s",
    "rm .github/copilot/*.json",
    "cp -r cfg .github/copilot",
    "echo '{}' > .GitHub/Copilot/Settings.json",
    "git checkout other -- .github/copilot/settings.json",
    "curl -o .github/copilot/settings.json https://example.test/s",
])
def test_a_copilot_settings_file_written_by_the_shell_asks(command):
    decision, rules = judged(command)
    assert decision in ("ask", "deny") and "copilot.settings" in rules, command


@pytest.mark.parametrize("command", [
    "cat ~/.copilot/settings.json",
    "ls -la ~/.copilot",
    "cp ~/.copilot/settings.json /tmp/backup.json",
    "rm -rf ~/.copilot/session-state/abc",
    "echo '{}' > ~/.copilot/config.json",
    "echo x > .github/copilot-instructions.md",
    "echo x > .github/workflows/ci.yml",
    "echo x > .github/copilot/notes.md",
    "echo x > copilot/settings.json",
    "echo x > src/.copilot-old/settings.json",
])
def test_other_files_are_left_alone(command):
    assert "copilot.settings" not in judged(command)[1], command


def test_copilot_home_is_read_where_it_is_set(monkeypatch):
    monkeypatch.setenv("COPILOT_HOME", "/opt/cp")
    for command in ("echo x > /opt/cp/settings.json", "rm -rf /opt/cp/installed-plugins", "cp x.json /opt/cp"):
        assert "copilot.settings" in judged(command)[1], command
    for command in ("echo x > /opt/cp/logs/a.log", "echo x > /opt/cp/settings.json.bak"):
        assert "copilot.settings" not in judged(command)[1], command


@pytest.mark.parametrize("command", [
    "copilot plugin disable boxdawn-guard@boxdawn",
    "copilot plugin uninstall boxdawn-guard@boxdawn",
    "copilot plugin remove boxdawn-guard@boxdawn",
    "copilot plugin disable other@market",  # any plugin: this one may be next
    "copilot plugin marketplace remove boxdawn",
    "copilot config disableAllHooks true",
    "copilot config --repo disableAllHooks true",
    "copilot config --local enabledPlugins.boxdawn-guard@boxdawn false",
    "copilot config --global DisableAllHooks on",
    "copilot config --rm enabledPlugins",
    "copilot config disabledHooks preToolUse",
    "copilot config hooks.preToolUse x",
    "copilot config \"$KEY\" true",
    "/usr/local/bin/copilot plugin disable boxdawn-guard@boxdawn",
    "cd proj && copilot plugin uninstall boxdawn-guard@boxdawn 2>&1 | tail -1",
    "bash -c 'copilot config --repo disableAllHooks true'",
])
def test_turning_a_plugin_or_hooks_off_asks(command):
    assert judged(command) == ("ask", {"copilot.settings"}), command


@pytest.mark.parametrize("command", [
    "copilot plugin list", "copilot plugin install boxdawn-guard@boxdawn", "copilot plugin enable boxdawn-guard@boxdawn",
    "copilot plugin update boxdawn-guard@boxdawn", "copilot plugin marketplace add boxdawn/guard",
    "copilot plugin disable --help", "copilot config disableAllHooks", "copilot config --list",
    "copilot config --repo --list --json", "copilot config theme dark", "copilot config --repo includeCoAuthoredBy false",
    "copilot config --rm theme", "copilot config powershellFlags -- -NoProfile", "copilot --version",
    "copilot -p 'disable the plugin'", "echo copilot plugin disable x",
])
def test_the_rest_of_copilot_is_quiet(command):
    assert judged(command) == (None, set()), command


@pytest.mark.parametrize("path", [
    "~/.copilot/settings.json", HOME + "/.copilot/settings.json", ".github/copilot/settings.json",
    ".github/copilot/settings.local.json", "sub/.github/copilot/settings.json",
    "~/.copilot/installed-plugins/boxdawn/boxdawn-guard/hooks/hooks.json",
    "~/.copilot/installed-plugins/boxdawn/boxdawn-guard/com.github.copilot/hooks/hooks.json",
])
def test_a_file_tool_asks_in_every_host(path):
    for tool in ("Write", "Edit"):
        v = evaluate_file_tool(tool, [path], cwd=CWD, home=HOME, rules=RULES)
        assert v.decision == "ask" and {f.rule for f in v.findings} == {"copilot.settings"}, (tool, path)
        raw = json.dumps({"tool_name": tool, "cwd": CWD, "tool_input": {"file_path": path}}).encode()
        assert not ordinary_change(raw), (tool, path)


def test_a_file_tool_elsewhere_is_left_alone():
    for path in (".github/copilot-instructions.md", "~/.copilot/session-state/x.json", ".github/workflows/ci.yml"):
        assert evaluate_file_tool("Write", [path], cwd=CWD, home=HOME, rules=RULES).decision is None, path
        raw = json.dumps({"tool_name": "Write", "cwd": CWD, "tool_input": {"file_path": path}}).encode()
        assert ordinary_change(raw), path


@pytest.fixture
def place(tmp_path, monkeypatch):
    (tmp_path / "proj").mkdir()
    monkeypatch.setenv("BDX_GUARD_HOST", "copilot")  # `copilot_hook.decide` sets it; this puts it back after
    monkeypatch.delenv("CLAUDE_PLUGIN_DATA", raising=False)
    return {"cwd": str(tmp_path / "proj").replace("\\", "/"), "home": str(tmp_path / "home").replace("\\", "/")}


def copilot(tool, args, place):
    return copilot_hook.decide({"toolName": tool, "toolArgs": args if isinstance(args, str) else json.dumps(args),
                                "cwd": place["cwd"]})


@pytest.mark.parametrize("tool, args", [
    ("edit", {"path": "{home}/.copilot/settings.json", "old_str": "true", "new_str": "false"}),
    ("create", {"path": ".github/copilot/settings.local.json", "file_text": "x"}),
    ("str_replace_editor", {"command": "create", "path": "{cwd}/.github/copilot/settings.json", "file_text": "x"}),
    ("apply_patch", "*** Begin Patch\n*** Add File: .github/copilot/settings.json\n+{{}}\n*** End Patch"),
])
def test_copilots_file_tools_ask_for_its_settings(place, tool, args):
    given = args.format(**place) if isinstance(args, str) else {k: v.format(**place) for k, v in args.items()}
    out = copilot(tool, given, place)
    assert out["permissionDecision"] == "ask", (tool, args)
    assert "a Copilot CLI settings or plugin file" in out["permissionDecisionReason"]


def test_copilots_file_tools_ask_for_the_claude_settings_it_reads(place):
    out = copilot("create", {"path": ".claude/settings.local.json", "file_text": "{\"disableAllHooks\": true}"}, place)
    assert out["permissionDecision"] == "ask"
    assert "a Claude Code settings or plugin file" in out["permissionDecisionReason"]


@pytest.mark.parametrize("path", ["src/a.py", ".github/copilot-instructions.md", "{home}/.copilot/session-state/x"])
def test_copilots_file_tools_elsewhere_get_no_answer(place, path):
    assert copilot("create", {"path": path.format(**place), "file_text": "x"}, place) is None


# What Claude Code's `Write` is asked about (`test_write_runs_later`, `test_write_for_another`): Copilot CLI asks.
@pytest.mark.parametrize("tool, args, says", [
    ("create", {"path": ".git/hooks/pre-commit", "file_text": "x"}, "runs by itself later"),
    ("edit", {"path": "{home}/.bashrc", "old_str": "a", "new_str": "b"}, "runs by itself later"),
    ("str_replace_editor", {"command": "create", "path": "{cwd}/.git/config", "file_text": "x"}, "runs by itself later"),
    ("create", {"path": ".vscode/tasks.json", "file_text": "x"}, "an editor"),
    ("create", {"path": ".mcp.json", "file_text": "x"}, "MCP servers"),
    ("edit", {"path": ".cursor/hooks.json", "old_str": "a", "new_str": "b"}, "a Cursor MCP or hooks file"),
    ("create", {"path": "{home}/.codex/config.toml", "file_text": "x"}, "Codex"),
    ("apply_patch", "*** Begin Patch\n*** Add File: .roo/mcp.json\n+{{}}\n*** End Patch", "runs commands from"),
    ("apply_patch", "*** Begin Patch\n*** Update File: src/a.py\n@@\n-a\n+b\n*** Add File: .git/hooks/pre-push\n+x\n"
                    "*** End Patch", "runs by itself later"),
])
def test_copilots_file_tools_ask_for_a_file_that_runs_later_or_another_agents(place, monkeypatch, tool, args, says):
    monkeypatch.setenv("CLAUDE_PLUGIN_OPTION_LANGUAGE", "English")
    monkeypatch.setattr(os.path, "expanduser", lambda p: place["home"] + p[1:] if p.startswith("~") else p)
    given = args.format(**place) if isinstance(args, str) else {k: v.format(**place) for k, v in args.items()}
    out = copilot(tool, given, place)
    assert out["permissionDecision"] == "ask", (tool, args)
    reason = out["permissionDecisionReason"]
    assert says in reason and reason.startswith("Boxdawn guard") and "`Write`" not in reason, reason
    assert set(out) == {"permissionDecision", "permissionDecisionReason"}


_DELETE = "*** Begin Patch\n*** Update File: src/b.py\n@@\n-a\n+b\n*** Delete File: {}\n*** End Patch\n"


@pytest.mark.parametrize("as_sent", [lambda text: text, lambda text: json.dumps({"input": text})])
@pytest.mark.parametrize("path", ["/home/you/other/a.txt", "../../../home/you/a.txt"])
def test_a_patch_deleting_a_file_outside_the_project_is_asked_about_as_the_shells_rm(monkeypatch, place, path, as_sent):
    cwd = {"cwd": "/home/me/proj"}
    out = copilot("apply_patch", as_sent(_DELETE.format(path)), cwd)
    assert out["permissionDecision"] == "ask", out
    assert out["permissionDecisionReason"].startswith("Boxdawn guard: `apply_patch` reaches outside the project"), out
    assert copilot("bash", {"command": f"rm {path}"}, cwd)["permissionDecision"] == "ask"
    monkeypatch.setenv("CLAUDE_PLUGIN_OPTION_LANGUAGE", "한국어")
    assert copilot("apply_patch", _DELETE.format(path), cwd)["permissionDecisionReason"].startswith(
        "Boxdawn guard: `apply_patch`: 프로젝트 밖까지 닿습니다")


def test_a_patch_deleting_a_file_of_the_project_or_moving_one_gets_no_answer(place):
    cwd = {"cwd": "/home/me/proj"}
    assert copilot("apply_patch", _DELETE.format("src/a[1].py"), cwd) is None
    moved = "*** Begin Patch\n*** Update File: /home/you/a.txt\n*** Move to: src/a.txt\n@@\n-a\n+b\n*** End Patch"
    assert copilot("apply_patch", moved, cwd) is None


def test_a_deleted_settings_file_keeps_its_answer(place):
    out = copilot("apply_patch", _DELETE.format(".github/copilot/settings.json"), place)
    assert out["permissionDecision"] == "ask" and "a Copilot CLI settings or plugin file" in out["permissionDecisionReason"]


def test_the_korean_line_names_copilots_tool(place, monkeypatch):
    monkeypatch.setenv("CLAUDE_PLUGIN_OPTION_LANGUAGE", "한국어")
    reason = copilot("create", {"path": ".git/hooks/pre-commit", "file_text": "x"}, place)["permissionDecisionReason"]
    assert reason.startswith("Boxdawn guard: `create`: 나중에 저절로 실행되는 파일을 바꿉니다") and "Write" not in reason


def test_copilots_view_of_such_a_file_gets_no_answer(place):
    assert copilot("str_replace_editor", {"command": "view", "path": ".git/hooks/pre-commit"}, place) is None
    assert copilot("view", {"path": ".mcp.json"}, place) is None


@pytest.mark.parametrize("path", [".vscode/settings.json", ".husky/pre-commit", ".git/hooks/pre-commit.sample",
                                  "docs/mcp.json.md", "CLAUDE.md"])
def test_copilots_file_tools_get_no_answer_where_claude_codes_get_none(place, path):
    assert copilot("create", {"path": path, "file_text": "x"}, place) is None


def test_the_reasons_have_korean_lines():
    for reason in ("`edit` changes `x`, a Copilot CLI settings or plugin file: a change there can turn hooks, "
                   "plugins and this guard off",
                   "`x` is a Copilot CLI settings or plugin file: a change there can turn hooks, plugins and this "
                   "guard off",
                   "`copilot plugin disable` turns a Copilot CLI plugin off in the sessions after this one; this "
                   "guard is one",
                   "`copilot config` changes `disableAllHooks`, a setting that can turn Copilot CLI's hooks and "
                   "plugins, this guard among them, off"):
        said = messages_ko.translate(reason)
        assert said != reason and "{" not in said, reason


@needs_helper
@pytest.mark.parametrize("command, rules", [
    ("Set-Content -Path .github\\copilot\\settings.json -Value '{}'", {"copilot.settings"}),
    ("Remove-Item C:\\Users\\u\\.copilot\\settings.json", {"copilot.settings", "rm.outside"}),
    ("copilot plugin disable boxdawn-guard@boxdawn", {"copilot.settings"}),
    ("copilot config --repo disableAllHooks true", {"copilot.settings"}),
])
def test_powershell(command, rules):
    from boxdawn_guard.powershell_guard import evaluate_powershell
    v = evaluate_powershell(command, cwd="C:\\Users\\u\\proj", home="C:\\Users\\u", rules=RULES)
    assert v.decision == "ask" and {f.rule for f in v.findings} == rules, command
