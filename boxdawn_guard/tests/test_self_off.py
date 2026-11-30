"""A command that turns this guard off for the sessions after it asks: `claude plugin
disable` and the like, and a change to Claude Code's settings files (11-30, after a
plugin's own hooks were found settable from a shell command with no decision)."""
import pytest

from boxdawn_guard.command_guard import evaluate
from boxdawn_guard.command_rules_source import default_command_rules
from boxdawn_guard.powershell_guard import evaluate_powershell

KW = dict(cwd="/home/u/proj", home="/home/u", rules=default_command_rules())
PS_KW = dict(cwd="C:\\Users\\u\\proj", home="C:\\Users\\u", rules=default_command_rules())


def judged(command):
    v = evaluate(command, **KW)
    return v.decision, {f.rule for f in v.findings}


def judged_ps(command):
    v = evaluate_powershell(command, **PS_KW)
    if v is None:
        pytest.skip("no PowerShell parser on this machine")
    return v.decision, {f.rule for f in v.findings}


@pytest.mark.parametrize("command", [
    "claude plugin disable boxdawn-guard@boxdawn",
    "claude plugin uninstall boxdawn-guard@boxdawn",
    "claude plugin uninstall boxdawn-guard@boxdawn --scope project",
    "claude plugin remove boxdawn-guard@boxdawn",
    "claude plugins disable boxdawn-guard@boxdawn",
    "claude plugin marketplace remove boxdawn",
    "claude plugin marketplace rm boxdawn",
    "claude plugin disable",
    "claude plugin disable other-plugin@market",  # any plugin: this one may be next
    "/usr/local/bin/claude plugin disable boxdawn-guard@boxdawn",
    "cd proj && claude plugin uninstall boxdawn-guard@boxdawn 2>&1 | tail -1",
    "bash -c 'claude plugin disable boxdawn-guard@boxdawn'",
])
def test_turning_a_plugin_off_asks(command):
    assert judged(command) == ("ask", {"claude.plugin_off"})


@pytest.mark.parametrize("command", [
    "claude plugin list", "claude plugin install boxdawn-guard@boxdawn", "claude plugin update boxdawn-guard@boxdawn",
    "claude plugin enable boxdawn-guard@boxdawn", "claude plugin marketplace add boxdawn/guard",
    "claude plugin marketplace update boxdawn", "claude plugin uninstall --help", "claude plugin disable -h",
    "claude --version", "claude -p 'disable the plugin'", "echo claude plugin disable x",
])
def test_the_rest_of_claude_is_quiet(command):
    assert judged(command) == (None, set())


@pytest.mark.parametrize("command", [
    "echo '{\"disableAllHooks\": true}' > .claude/settings.local.json",
    "echo '{}' >> .claude/settings.json",
    "cp /tmp/x.json .claude/settings.local.json",
    "mv x.json .claude/settings.json",
    "sed -i 's/true/false/' .claude/settings.json",
    "printf '{}' | tee .claude/settings.local.json",
    "rm .claude/settings.local.json",
    "rm -rf .claude",
    "rm -f .claude/*",
    "mv .claude/settings.json old.json",
    "echo '{}' > ./.claude/settings.json",
    "echo '{}' > .Claude/Settings.Local.json",
])
def test_changing_a_settings_file_in_the_project_asks(command):
    assert judged(command) == ("ask", {"claude.settings"})


@pytest.mark.parametrize("command", [
    "echo '{}' > ~/.claude/settings.json",  # outside the project: asked before, now with both reasons
    "sed -i 's/a/b/' /home/u/.claude/settings.json",
])
def test_the_home_settings_file_asks_with_both_reasons(command):
    decision, rules = judged(command)
    assert decision == "ask" and "claude.settings" in rules and len(rules) == 2


@pytest.mark.parametrize("command", [
    "cat .claude/settings.local.json", "grep -n hooks .claude/settings.json",
    "cp .claude/settings.local.json /tmp/backup.json", "jq . .claude/settings.json",
    "echo '{}' > .claude/commands/x.md", "rm -rf .claude/worktrees-old/x", "echo x > settings.json",
    "echo '{}' > config/.claude-settings.json",
])
def test_reading_or_other_files_stay_quiet(command):
    assert judged(command) == (None, set())


@pytest.mark.parametrize("command", [
    "Set-Content -Path .claude\\settings.local.json -Value '{\"disableAllHooks\":true}'",
    "'{}' | Out-File .claude\\settings.json",
    "Remove-Item .claude\\settings.local.json",
    "Copy-Item x.json .claude\\settings.json",
])
def test_powershell_changing_a_settings_file_asks(command):
    assert judged_ps(command) == ("ask", {"claude.settings"})


def test_powershell_turning_a_plugin_off_asks():
    assert judged_ps("claude plugin disable boxdawn-guard@boxdawn") == ("ask", {"claude.plugin_off"})


@pytest.mark.parametrize("command", ["Get-Content .claude\\settings.json", "claude plugin list"])
def test_powershell_reading_stays_quiet(command):
    assert judged_ps(command) == (None, set())
