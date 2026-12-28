"""`bdxguard policy` on an organization's hook line in Claude Code's managed settings, and `bdxguard policy
managed` (policy_managed.py). Real files in a folder of the test's own, never the machine's."""
from __future__ import annotations

import io
import json
import os

import pytest

from boxdawn_guard import policy_files, policy_hook, policy_managed

REAL_FOLDER = policy_managed.folder  # before conftest puts a test's folder in its place
CURRENT = "plugins/data/boxdawn-guard-boxdawn/current"
LINE = policy_managed._COMMAND


@pytest.fixture
def machine(tmp_path, monkeypatch):
    """A home with the guard's program in it, a managed folder and an organization's fixed rule file place."""
    home, at, org = tmp_path / "home", tmp_path / "ClaudeCode", tmp_path / "org" / "policy.json"
    put(home / ".claude" / CURRENT / "bdxguard.exe", "x")
    at.mkdir()
    monkeypatch.setattr(policy_managed, "folder", lambda platform: str(at))
    monkeypatch.setattr(policy_files, "org_paths", lambda env, *, platform: [(str(org), False)] + (
        [(env[policy_files.ORG_ENV].strip(), True)] if env.get(policy_files.ORG_ENV, "").strip() else []))
    return home, at, org


def put(path, value):
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(value if isinstance(value, str) else json.dumps(value), "utf-8")


def said(machine, env=None, platform="linux"):
    out = io.StringIO()
    assert policy_hook.cli(["policy"], env=env or {}, home=str(machine[0]), platform=platform, exe="X", out=out) == 0
    return out.getvalue()


def managed(line=LINE, *, matcher="mcp__.*|WebFetch", env=None, hook=None, **more):
    return {"env": env or {}, "hooks": {"PreToolUse": [{"matcher": matcher, "hooks": [
        {"type": "command", "command": line, "timeout": 10, "onFailure": "block", **(hook or {})}]}]}, **more}


GOES_ON = "nothing says so"


def test_no_managed_file_is_said_with_its_place_and_not_as_no_settings(machine):
    text = said(machine)
    assert f"no file at {machine[1] / 'managed-settings.json'}" in text
    assert "admin console, MDM, the Windows registry) are not looked at here" in text and "`/status`" in text


def test_a_line_as_it_should_be_has_nothing_against_it(machine):
    _, at, org = machine
    put(org, {"v": 1})
    put(at / "managed-settings.json", managed(env={policy_files.ORG_ENV: str(org)}))
    text = said(machine)
    assert f"{at / 'managed-settings.json'}: there" in text and "its program is there: " in text
    assert text.count(f"file {org}: read (named in the managed settings)") == 1 and text.count(str(org)) == 1
    for against in ("NOT there", GOES_ON, "goes on", "matcher", "turned off there", "cannot be told", "no line found"):
        assert against not in text, against
    assert "not looked at here" in text  # another source may stand in its place


@pytest.mark.parametrize("line", [LINE.replace(".exe", ""), LINE.replace("/current", ""),
                                  '"$HOME/.claud/' + CURRENT + '/bdxguard.exe" policy-hook'])
def test_a_program_that_is_not_where_the_line_says(machine, line):
    _, at, _ = machine
    put(at / "managed-settings.json", managed(line, hook={"onFailure": "continue"}))
    text = said(machine)
    assert "its program is NOT there" in text and "go on, and nothing says so" in text
    put(at / "managed-settings.json", managed(line))
    text = said(machine)
    assert "its program is NOT there" in text and "blocked until it is" in text and "go on, and" not in text


def test_what_keeps_a_line_from_asking_is_said(machine):
    _, at, _ = machine
    value = managed(matcher="mcp__.*", disableAllHooks=True)
    del value["hooks"]["PreToolUse"][0]["hooks"][0]["onFailure"]
    put(at / "managed-settings.json", value)
    text = said(machine)
    assert 'it has no `"onFailure": "block"`' in text and "its matcher is `mcp__.*`" in text
    assert "`disableAllHooks`): the line does nothing" in text
    assert f"`{policy_files.ORG_ENV}` is not set there" in text
    for every in ("*", "", ".*"):
        put(at / "managed-settings.json", managed(matcher=every))
        assert "its matcher is" not in said(machine)


def test_a_file_that_cannot_be_read_is_not_said_to_have_no_line(machine):
    _, at, _ = machine
    for text in ("{not json", "[1]", '{"hooks": []}'):
        put(at / "managed-settings.json", text)
        assert "managed-settings.json: cannot be told (" in said(machine) and "no hook line" not in said(machine)


def test_no_line_and_an_organizations_file(machine):
    home, at, org = machine
    put(at / "managed-settings.json", {"model": "x"})
    text = said(machine)
    assert "managed-settings.json: no hook line that asks the rule files\n" in text and "no line found here" not in text
    put(org, {"v": 1})
    assert "no line found here has Claude Code ask it.\n" in said(machine)
    policy_hook.cli(["policy", "on"], env={}, home=str(home), platform="linux", exe="X", out=io.StringIO())
    assert "no line found here has Claude Code ask it: your own line does" not in said(machine)  # `X` is no bdxguard
    policy_hook.cli(["policy", "on"], env={}, home=str(home), platform="linux", exe="C:/d/bdxguard.exe", out=io.StringIO())
    assert "no line found here has Claude Code ask it: your own line does, while it is on.\n" in said(machine)


@pytest.mark.parametrize("line", [LINE.replace("policy-hook", "policy"), LINE.replace("bdxguard", "bdxgaurd"),
                                  LINE.replace("policy-hook", "policy-hok")])
def test_a_line_meant_for_the_rules_that_does_not_ask_them(machine, line):
    put(machine[1] / "managed-settings.json", managed(line))
    assert "no hook line that asks the rule files (a line there names this guard" in said(machine)


def test_the_folder_beside_the_file_is_read_in_the_order_of_names(machine):
    _, at, org = machine
    beside = at / "managed-settings.d"
    put(at / "managed-settings.json", {"disableAllHooks": True, "env": {policy_files.ORG_ENV: "/nowhere/a.json"}})
    put(beside / "20-guard.json", managed(env={policy_files.ORG_ENV: str(org)}, disableAllHooks=False))
    put(beside / "10-guard.json", {"env": {policy_files.ORG_ENV: "/nowhere/b.json"}, "disableAllHooks": True})
    put(beside / ".30-hidden.json", {"disableAllHooks": True})
    put(beside / "40-note.txt", "{not json")
    text = said(machine)
    assert "20-guard.json: there" in text and "turned off there" not in text and "/nowhere/" not in text
    assert "hidden" not in text and "note.txt" not in text and "cannot be told" not in text
    # The file it names is not there: said, as the hook will ask about every call.
    assert f"file {org}: cannot be used: the rule file that is named is not there (named in the managed settings)" in text


def test_where_the_program_is_follows_the_environment_the_hook_gets(machine, tmp_path):
    home, at, _ = machine
    put(at / "managed-settings.json", managed())
    assert "NOT there" not in said(machine)
    moved = {"CLAUDE_CONFIG_DIR": str(tmp_path / "cfg")}
    assert "NOT there" in said(machine, moved)
    put(tmp_path / "cfg" / CURRENT / "bdxguard.exe", "x")
    assert "NOT there" not in said(machine, moved)
    put(home / ".claude" / "settings.json", {"env": {"HOME": str(tmp_path / "elsewhere")}})  # reaches the hook
    assert "NOT there" in said(machine)
    put(at / "managed-settings.json", managed(env={"HOME": str(home)}))                      # and this over it
    assert "NOT there" not in said(machine)


@pytest.mark.parametrize("key", ["allowManagedHooksOnly", "disableAllHooks"])
def test_managed_settings_that_keep_the_persons_own_line_from_running(machine, key):
    # Measured with real sessions (Claude Code 2.1.337): with either, a call the person's own rule denies went
    # through; with `allowManagedHooksOnly` and the organization's line, that line held the person's rule.
    home, at, org = machine

    def on():
        out = io.StringIO()
        assert policy_hook.cli(["policy", "on"], env={}, home=str(home), platform="linux", exe="C:/d/bdxguard.exe", out=out) == 0
        return out.getvalue()

    stopped, by_org = f"keep hooks of your own from running (`{key}`)", "the organization's line there asks your rule file too"
    put(org, {"v": 1})
    put(at / "managed-settings.json", {key: True})
    assert stopped not in said(machine)  # no line of their own: nothing to say of it
    for text in (on(), said(machine)):
        assert stopped in text and by_org not in text
    assert "no line found here has Claude Code ask it.\n" in said(machine)  # and not that their own line does
    put(at / "managed-settings.json", managed(**{key: True}))
    for text in (on(), said(machine)):
        assert stopped in text and (by_org in text) == (key == "allowManagedHooksOnly")
    put(at / "managed-settings.d" / "10.json", {key: False})  # a later file's value stands
    assert stopped not in said(machine) and stopped not in on()


def test_a_shell_line_on_windows_is_said_to_need_git_bash(machine):
    put(machine[1] / "managed-settings.json", managed())
    assert "a line for Git Bash" in said(machine, platform="win32") and "Git Bash" not in said(machine)
    put(machine[1] / "managed-settings.json", managed("C:/d/bdxguard.exe", hook={"args": ["policy-hook"]}))
    assert "Git Bash" not in said(machine, platform="win32")


HOME = "/home/u"
PROGRAMS = [
    ({"command": LINE}, "linux", f"{HOME}/.claude/{CURRENT}/bdxguard.exe"),
    ({"command": '"${CLAUDE_CONFIG_DIR:-${HOME}/.claude}/x/bdxguard.exe" policy-hook'}, "linux", f"{HOME}/.claude/x/bdxguard.exe"),
    ({"command": "$HOME/x/bdxguard.exe policy-hook"}, "linux", f"{HOME}/x/bdxguard.exe"),
    ({"command": "~/x/bdxguard.exe policy-hook"}, "linux", f"{HOME}/x/bdxguard.exe"),
    ({"command": '"~/x/bdxguard.exe" policy-hook'}, "linux", "~/x/bdxguard.exe"),          # a shell does not fill it in
    ({"command": "'$HOME/x/bdxguard.exe' policy-hook"}, "linux", "$HOME/x/bdxguard.exe"),  # nor this
    ({"command": "$HOME/x/bdxguard.exe", "args": ["policy-hook"]}, "linux", "$HOME/x/bdxguard.exe"),
    ({"command": "/opt/bdxguard.exe", "args": ["policy-hook"]}, "linux", "/opt/bdxguard.exe"),
    ({"command": '"/c/Users/u/bdxguard.exe" policy-hook'}, "win32", "C:/Users/u/bdxguard.exe"),
    ({"command": '"C:\\x\\bdxguard.exe" policy-hook'}, "win32", "C:\\x\\bdxguard.exe"),
    ({"command": '"$HOMES/x/bdxguard.exe" policy-hook'}, "linux", None),
    ({"command": '"$(pwd)/bdxguard.exe" policy-hook'}, "linux", None),
    ({"command": "true; $HOME/x/bdxguard.exe policy-hook"}, "linux", None),
    ({"command": "bdxguard.exe policy-hook"}, "linux", None),
    ({"command": "bdxguard.exe", "args": ["policy-hook"]}, "linux", None),
    ({"command": "${CLAUDE_PLUGIN_DATA}/bdxguard.exe", "args": ["policy-hook"]}, "linux", None),
    ({"command": LINE, "shell": "powershell"}, "win32", None),
    ({"command": '"/opt/bdxguard.exe" policy-hook'}, "win32", None),
]


@pytest.mark.parametrize("hook, platform, where", PROGRAMS)
def test_the_program_a_line_starts(hook, platform, where):
    assert policy_hook._ours(hook) and policy_managed.program(hook, {}, HOME, platform) == where


def test_a_line_whose_program_cannot_be_told_is_not_said_to_have_none(machine):
    put(machine[1] / "managed-settings.json", managed('"$SOMEWHERE/bdxguard.exe" policy-hook'))
    assert "where its program is cannot be told from here" in said(machine) and "NOT there" not in said(machine)


@pytest.mark.parametrize("platform, rule_file", [
    ("linux", "/etc/boxdawn-guard/policy.json"), ("darwin", "/Library/Application Support/Boxdawn/guard/policy.json")])
def test_managed_prints_settings_that_policy_finds_nothing_against(tmp_path, monkeypatch, capsys, platform, rule_file):
    assert policy_hook.cli(["policy", "managed"], env={}, home=str(tmp_path), platform=platform) == 0
    out, err = capsys.readouterr()
    value = json.loads(out)  # the settings and nothing else
    assert value["env"] == {"CLAUDE_CODE_SYNC_PLUGIN_INSTALL": "1", policy_files.ORG_ENV: rule_file}
    assert value["enabledPlugins"] == {"boxdawn-guard@boxdawn": True} and "nothing was written" in err and rule_file in err
    (group,), hook = value["hooks"]["PreToolUse"], value["hooks"]["PreToolUse"][0]["hooks"][0]
    assert policy_hook._ours(hook) and group["matcher"] == policy_hook.MATCHER and hook["timeout"] == policy_hook.TIMEOUT
    put(tmp_path / ".claude" / CURRENT / "bdxguard.exe", "x")
    assert [s.split(":")[0] for s in policy_managed._line_says(group, hook, {}, str(tmp_path), platform)] == ["its program is there"]
    assert not any(p.name.startswith("managed") for p in tmp_path.rglob("*"))


def test_managed_names_the_windows_places(tmp_path, capsys):
    if policy_files._program_files() is None:
        pytest.skip("the Program Files folder is read from Windows itself")
    assert policy_hook.cli(["policy", "managed"], env={}, home=str(tmp_path), platform="win32") == 0
    out, err = capsys.readouterr()
    assert json.loads(out)["env"][policy_files.ORG_ENV].endswith(os.path.join("Boxdawn", "guard", "policy.json"))
    assert "Git Bash" in err


def test_the_places_claude_code_documents():
    assert REAL_FOLDER("linux") == "/etc/claude-code"
    assert REAL_FOLDER("darwin") == "/Library/Application Support/ClaudeCode"
    assert REAL_FOLDER("win32") == r"C:\Program Files\ClaudeCode"
