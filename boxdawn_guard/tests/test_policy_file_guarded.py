"""An agent changing this guard's rule files (`policy_files`): written, moved or removed by a file tool or a
shell command, or the rules' hook line taken out with `bdxguard policy off`. Asked (`policy.file`); with
nobody present denied; with `never_ask` on refused. By the path as written."""
from __future__ import annotations

import pytest

from boxdawn_guard import command_hook, judgment_log, settings_paths
from boxdawn_guard.command_guard import RULE_IDS, evaluate
from boxdawn_guard.command_rules_source import default_command_rules

CWD = "/work/proj"
HOME = "/home/me"
RULE = "policy.file"


@pytest.fixture(autouse=True)
def _plain(monkeypatch):
    for name in ("CLAUDE_CONFIG_DIR", "CLAUDE_CODE_PLUGIN_CACHE_DIR", "CLAUDE_PLUGIN_ROOT", "CLAUDE_PLUGIN_DATA",
                 "CLAUDE_PLUGIN_OPTION_NEVER_ASK", "BOXDAWN_GUARD_ORG_POLICY"):
        monkeypatch.delenv(name, raising=False)
    monkeypatch.setenv("CLAUDE_PLUGIN_OPTION_LANGUAGE", "English")
    monkeypatch.setattr(command_hook.os.path, "expanduser", lambda p: HOME + p[1:] if p.startswith("~") else p)


def write(path, tool="Write", mode="default"):
    out = command_hook.decide({"tool_name": tool, "tool_input": {"file_path": path, "content": "{}"}, "cwd": CWD,
                               "permission_mode": mode})
    hook = (out or {}).get("hookSpecificOutput", {})
    return hook.get("permissionDecision"), hook.get("permissionDecisionReason", "")


def shell(command):
    verdict = evaluate(command, cwd=CWD, home=HOME, rules=default_command_rules())
    return verdict.decision, {f.rule for f in verdict.findings}


FILES = [
    "~/.boxdawn-guard/policy.json", "/home/me/.boxdawn-guard/policy.json", "/home/me/.BOXDAWN-GUARD/Policy.JSON",
    "~/.boxdawn-guard/other.json", "../../home/me/.boxdawn-guard/policy.json",
    "/etc/boxdawn-guard/policy.json", "/Library/Application Support/Boxdawn/guard/policy.json",
    "C:\\Program Files\\Boxdawn\\guard\\policy.json", "/home/me/.boxdawn-guard/policy.json. ",
    "/etc/boxdawn-guard", "/home/me/.boxdawn-guard",
]
NOT_FILES = [
    "/work/proj/policy.json", "/work/proj/docs/boxdawn-guard/policy.json", "/work/proj/boxdawn/guard/readme.md",
    "/home/me/src/boxdawn/guard/boxdawn_guard/policy_files.py", "/work/proj/.boxdawn-guard.md",
    "/home/me/.boxdawn-guard-notes/policy.json", "/etc/boxdawn-guard.conf",
    # a folder of that name in a project, or under another folder, is not the person's or the org's
    "/work/proj/.boxdawn-guard/policy.json", ".boxdawn-guard/policy.json", "/work/proj/boxdawn/guard/policy.json",
    "/work/proj/etc/boxdawn-guard/policy.json", "/home/other/.boxdawn-guard/policy.json",
    "/work/proj/vendor/Program Files/Boxdawn/guard/policy.json",
]


def test_the_rule_has_a_name_and_a_line_in_the_record():
    assert RULE in RULE_IDS and RULE in judgment_log.RULES


@pytest.mark.parametrize("path", FILES)
def test_a_file_tool_writing_a_rule_file_is_asked_about(path):
    decision, reason = write(path)
    assert decision == "ask" and "a rule file of this guard" in reason, (path, reason)
    assert command_hook.last_rules() == {RULE}
    assert not settings_paths.ordinary_change(
        ('{"tool_name": "Write", "tool_input": {"file_path": %s}, "cwd": "/work/proj"}' % __import__("json").dumps(path))
        .encode())


@pytest.mark.parametrize("path", NOT_FILES)
def test_another_file_gets_no_decision(path):
    assert write(path) == (None, "")
    assert not settings_paths.writes_policy_file(path, cwd=CWD, home=HOME)


@pytest.mark.parametrize("tool", ["Edit", "MultiEdit"])
def test_every_writing_tool(tool):
    assert write("~/.boxdawn-guard/policy.json", tool=tool)[0] == "ask"


def test_reading_it_is_not_asked_about():
    out = command_hook.decide({"tool_name": "Read", "tool_input": {"file_path": "/home/me/.boxdawn-guard/policy.json"},
                               "cwd": CWD, "permission_mode": "default"})
    assert out is None
    assert shell("cat ~/.boxdawn-guard/policy.json")[0] is None


def test_the_file_an_org_names_is_one(monkeypatch):
    monkeypatch.setenv("BOXDAWN_GUARD_ORG_POLICY", "/opt/acme/agent-rules.json")
    assert write("/opt/acme/agent-rules.json")[0] == "ask" and write("/opt/acme/other.json")[0] is None
    assert RULE in shell("rm /opt/acme/agent-rules.json")[1]


def test_with_nobody_present_it_is_denied_and_with_never_ask_refused():
    decision, reason = write("~/.boxdawn-guard/policy.json", mode="bypassPermissions")
    assert decision == "deny" and "nobody is present" in reason
    out = command_hook.decide({"tool_name": "Write", "tool_input": {"file_path": "~/.boxdawn-guard/policy.json"},
                               "cwd": CWD, "permission_mode": "default", command_hook._NEVER_ASK: True})
    assert out["hookSpecificOutput"]["permissionDecision"] == "deny"
    assert "never_ask" in out["hookSpecificOutput"]["permissionDecisionReason"]


@pytest.mark.parametrize("command", [
    "rm ~/.boxdawn-guard/policy.json", "rm -rf ~/.boxdawn-guard", "rm -rf /home/me/.boxdawn-guard/",
    "echo '{\"v\": 1}' > ~/.boxdawn-guard/policy.json", "echo x >> /home/me/.boxdawn-guard/policy.json",
    "mv ~/.boxdawn-guard/policy.json ~/.boxdawn-guard/policy.bak", "mv ~/.boxdawn-guard /tmp/x",
    "cp ./mine.json ~/.boxdawn-guard/policy.json", "sed -i s/deny/ask/ ~/.boxdawn-guard/policy.json",
    "truncate -s 0 ~/.boxdawn-guard/policy.json", "cd ~/.boxdawn-guard && rm policy.json",
    "cd ~ && rm -rf .boxdawn-guard", "rm /etc/boxdawn-guard/policy.json",
    "tee ~/.boxdawn-guard/policy.json < /dev/null",
])
def test_a_shell_command_that_changes_a_rule_file_is_asked_about(command):
    decision, rules = shell(command)
    assert decision in ("ask", "deny") and RULE in rules, (command, decision, rules)


@pytest.mark.parametrize("command", [
    "ls ~/.boxdawn-guard", "cat /etc/boxdawn-guard/policy.json", "rm ./policy.json", "rm -rf ./boxdawn-guard-notes",
    "echo x > /work/proj/policy.json", "grep deny ~/.boxdawn-guard/policy.json",
    "rm -rf .boxdawn-guard", "echo '{}' > .boxdawn-guard/policy.json", "rm boxdawn/guard/policy.json",
    "mkdir -p .boxdawn-guard && cp a.json .boxdawn-guard/policy.json",
])
def test_a_shell_command_that_does_not_is_not(command):
    assert RULE not in shell(command)[1]


@pytest.mark.parametrize("command", [
    "bdxguard policy off", "bdxguard.exe policy off", "~/.claude/plugins/data/x/current/bdxguard.exe policy off",
    '"C:/Users/me/.claude/plugins/data/x/current/bdxguard.exe" policy off', "bdxguard policy $WHAT",
    "cd /tmp && bdxguard policy off",
])
def test_taking_the_rules_hook_line_out_is_asked_about(command):
    decision, rules = shell(command)
    assert decision == "ask" and RULE in rules, (command, decision, rules)


@pytest.mark.parametrize("command", ["bdxguard policy", "bdxguard policy on", "bdxguard calls", "bdxguard log",
                                     "bdxguard undo --list"])
def test_the_guards_other_commands_are_not(command):
    assert RULE not in shell(command)[1]


def test_in_korean(monkeypatch):
    monkeypatch.setenv("CLAUDE_PLUGIN_OPTION_LANGUAGE", "한국어")
    assert "규칙 파일" in write("~/.boxdawn-guard/policy.json")[1]


def test_the_home_the_system_has_for_the_person_is_guarded_too(monkeypatch):
    monkeypatch.setattr(settings_paths, "_OS_HOME", ["/users/real"])
    assert write("/users/real/.boxdawn-guard/policy.json")[0] == "ask"
    assert write("/home/me/.boxdawn-guard/policy.json")[0] == "ask"
    assert RULE in shell("rm /users/real/.boxdawn-guard/policy.json")[1]
    assert write("/users/other/.boxdawn-guard/policy.json")[0] is None


def test_the_systems_home_is_a_folder_or_nothing():
    settings_paths._OS_HOME.clear()
    home = settings_paths.os_home()
    assert home is None or (isinstance(home, str) and home.strip())
    assert settings_paths.os_home() == home


# The org's places written as another shell or system writes the start of a path.
ORG_OTHER_WAYS = [
    "/c/Program Files/Boxdawn/guard/policy.json", "/mnt/c/Program Files/Boxdawn/guard/policy.json",
    "/cygdrive/c/Program Files/Boxdawn/guard/policy.json",
    "\\\\localhost\\c$\\Program Files\\Boxdawn\\guard\\policy.json",
    "\\\\?\\C:\\Program Files\\Boxdawn\\guard\\policy.json",
    "/System/Volumes/Data/Library/Application Support/Boxdawn/guard/policy.json",
    "/private/etc/boxdawn-guard/policy.json",
]


@pytest.mark.parametrize("path", ORG_OTHER_WAYS)
def test_the_orgs_places_written_another_way(path):
    assert write(path)[0] == "ask" and command_hook.last_rules() == {RULE}, path
    quoted = "'" + path + "'"
    if path.startswith("\\"):  # a name with backslashes is a Windows path only in a session on Windows
        for line in ("echo x > " + quoted, "rm " + quoted):
            verdict = evaluate(line, cwd="C:\\work\\proj", home="C:\\Users\\me", rules=default_command_rules())
            assert RULE in {f.rule for f in verdict.findings}, line
    else:
        assert RULE in shell("echo x > " + quoted)[1] and RULE in shell("rm " + quoted)[1], path


@pytest.mark.parametrize("path", ["/work/proj/c/Program Files/Boxdawn/guard/policy.json",
                                  "/work/proj/private/etc/boxdawn-guard/policy.json",
                                  "/work/proj/mnt/c/Program Files/Boxdawn/guard/policy.json"])
def test_the_same_names_inside_a_project_are_still_not(path):
    assert write(path) == (None, "")


def test_the_program_files_folder_windows_has_is_guarded_whatever_it_is_called(monkeypatch):
    monkeypatch.setattr(settings_paths, "_PROGRAM_FILES", ["D:\\Apps64"])
    assert write("D:\\Apps64\\Boxdawn\\guard\\policy.json")[0] == "ask"
    assert write("D:\\Apps64\\Other\\guard\\policy.json")[0] is None
    from boxdawn_guard import policy_files
    assert policy_files.org_paths({}, platform="win32")[0][0].startswith("D:\\Apps64")


def test_a_glob_that_may_name_the_persons_folder():
    for command in ("rm ~/.b*/policy.json", "rm -rf ~/.boxdawn-g*", "rm ~/.boxdawn-guard/*.json"):
        assert RULE in shell(command)[1], command
