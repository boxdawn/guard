"""`bdxguard policy` on an organization's hook line in Claude Code's managed settings, and `bdxguard policy
managed` (policy_managed.py). Real files in a folder of the test's own, never the machine's."""
from __future__ import annotations

import io
import json
import os

import pytest

from boxdawn_guard import judgment_log, policy_files, policy_hook, policy_managed

REAL_FOLDER = policy_managed.folder  # before conftest puts a test's folder in its place
CURRENT = "plugins/data/boxdawn-guard-boxdawn/current"
LINE = policy_managed._COMMAND
SYSTEM = "win32" if os.name == "nt" else "linux"


@pytest.fixture
def machine(tmp_path, monkeypatch):
    """A home with the guard's program in it, a managed folder and an organization's fixed rule file place."""
    home, at, org = tmp_path / "home", tmp_path / "ClaudeCode", tmp_path / "org" / "policy.json"
    put(home / ".claude" / CURRENT / "bdxguard.exe", "x")
    (home / ".claude" / CURRENT / "bdxguard.exe").chmod(0o755)
    at.mkdir()
    monkeypatch.setattr(policy_managed, "folder", lambda platform: str(at))
    monkeypatch.setattr(policy_files, "org_paths", lambda env, *, platform: [(str(org), False)] + (
        [(env[policy_files.ORG_ENV].strip(), True)] if env.get(policy_files.ORG_ENV, "").strip() else []))
    return home, at, org


def put(path, value):
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(value if isinstance(value, str) else json.dumps(value), "utf-8")


def said(machine, env=None, platform=SYSTEM):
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
    for against in ("NOT", GOES_ON, "goes on", "matcher", "turned off there", "cannot be told", "no line found"):
        assert against not in text, against
    assert "not looked at here" in text and "`claude doctor`" in text  # what is not seen from here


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
    for text in ("{not json", "[1]", ""):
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
    assert "no line found here has Claude Code ask it: your own line does, where Claude Code runs it.\n" in said(machine)


@pytest.mark.parametrize("line", [LINE.replace("policy-hook", "policy"), LINE.replace("bdxguard", "bdxgaurd"),
                                  LINE.replace("policy-hook", "policy-hok"), LINE.replace("policy-hook", "Policy-Hook"),
                                  LINE.replace(" policy-hook", "\npolicy-hook")])
def test_a_line_meant_for_the_rules_that_does_not_ask_them(machine, line):
    put(machine[1] / "managed-settings.json", managed(line))
    assert "no hook line that asks the rule files (this guard is named there" in said(machine)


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

    stopped, by_org = f"keep hooks of your own from running (`{key}`)", "asks your rule file too"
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
    assert "a line for Git Bash" in said(machine, platform="win32") and "Git Bash" not in said(machine, platform="linux")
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
    ({"command": '"/opt/\\$HOME/bdxguard.exe" policy-hook'}, "linux", None),
    ({"command": '"${CLAUDE_CONFIG_DIR-$HOME/.claude}/bdxguard.exe" policy-hook'}, "linux", None),
    ({"command": "${CLAUDE_CONFIG_DIR:-~/.claude}/bdxguard.exe policy-hook"}, "linux", None),
    ({"command": "/opt/{a,}bdxguard.exe policy-hook"}, "linux", None),
    ({"command": "./bdxguard.exe policy-hook"}, "linux", "./bdxguard.exe"),
]


@pytest.mark.parametrize("hook, platform, where", PROGRAMS)
def test_the_program_a_line_starts(hook, platform, where):
    assert policy_hook._ours(hook) and policy_managed.program(hook, {}, HOME, platform) == where


def test_a_value_is_put_in_as_it_stands():
    # As sh and bash do: what a variable holds is not read again.
    at = lambda line, value: policy_managed.program({"command": line}, {"CLAUDE_CONFIG_DIR": value}, HOME, "linux")  # noqa: E731
    assert at(LINE, "$HOME/.claude") == f"$HOME/.claude/{CURRENT}/bdxguard.exe"
    assert at(LINE, "/a b") == f"/a b/{CURRENT}/bdxguard.exe" and at(LINE, "") == f"{HOME}/.claude/{CURRENT}/bdxguard.exe"
    assert at("$CLAUDE_CONFIG_DIR/bdxguard.exe policy-hook", "/a b") is None  # two words there


@pytest.mark.parametrize("hook", [{"command": '"$SOMEWHERE/bdxguard.exe" policy-hook'}, {"command": '"../x/bdxguard.exe" policy-hook'},
                                  {"command": "$HOME/x/bdxguard.exe", "args": ["policy-hook"]}, {"command": '"~/bdxguard.exe" policy-hook'}])
def test_a_line_whose_program_cannot_be_told_is_not_said_to_have_one_or_none(machine, hook):
    put(machine[1] / "managed-settings.json", managed(hook=hook))
    text = said(machine)
    assert "where its program is cannot be told from here" in text and "NOT there" not in text and "program is there" not in text


@pytest.mark.skipif(os.name == "nt", reason="Windows has no such mark")
def test_a_program_that_may_not_be_run(machine):
    os.chmod(machine[0] / ".claude" / CURRENT / "bdxguard.exe", 0o644)
    put(machine[1] / "managed-settings.json", managed())
    assert "may NOT be run" in said(machine) and "blocked until it is" in said(machine)


# ── what keeps a file's hooks from being loaded ────────────────────────────────
# Each was put beside the line in a managed settings file and a real session (Claude Code 2.1.337, Linux) asked for a
# call the organization's rule denies: under NOT_LOADED the call went through, under LOADED it was refused.

OK = {"type": "command", "command": "true"}
NOT_LOADED = [
    {"type": "command"}, {"command": "true"}, {**OK, "type": "script"}, {**OK, "type": "Command"}, {**OK, "timeout": 0}, {**OK, "timeout": -1},
    {**OK, "timeout": "10"}, {**OK, "timeout": True}, {**OK, "timeout": None}, {**OK, "onFailure": "Block"}, {**OK, "args": [5]},
    {**OK, "args": None}, {**OK, "shell": "zsh"}, {**OK, "async": "yes"}, {**OK, "asyncRewake": "yes"}, {**OK, "if": 5},
    {**OK, "statusMessage": 5}, {**OK, "once": "yes"}, {"type": "http"}, {"type": "http", "url": "example.invalid/x"},
    {"type": "http", "url": "https://example.invalid/x", "headers": ["a"]}, {"type": "mcp_tool", "server": "x"},
    {**OK, "type": "prompt"}, {"type": "prompt", "prompt": "x", "model": 5}]
LOADED = [{"type": "http", "url": "mailto:a@b.c"}, {"type": "http", "url": "http:example.invalid"}, OK, {**OK, "command": ""}, {**OK, "acme": 1}, {**OK, "timeout": 10 ** 9}, {**OK, "if": "Bash("}, {**OK, "asyncRewake": True},
          {**OK, "args": []}, {**OK, "async": False}, {**OK, "shell": "bash"}, {**OK, "statusMessage": "x"}, {**OK, "once": True}]
NOTHING = "it does NOTHING: Claude Code loads no hook of this file"


@pytest.mark.parametrize("event", ["PreToolUse", "PermissionRequest"])
@pytest.mark.parametrize("theirs, loaded", [(h, False) for h in NOT_LOADED] + [(h, True) for h in LOADED])
def test_one_hook_that_is_not_valid_keeps_the_whole_file_from_loading(machine, theirs, loaded, event):
    _, at, _ = machine
    value = managed()
    value["hooks"].setdefault(event, []).append({"matcher": "Bash", "hooks": [theirs]})
    put(at / "managed-settings.json", value)
    assert (NOTHING not in said(machine)) == loaded
    # In a file of its own it keeps nobody else's from loading (measured).
    put(at / "managed-settings.json", {"hooks": {event: [{"matcher": "Bash", "hooks": [theirs]}]}})
    put(at / "managed-settings.d" / "50-boxdawn-rules.json", managed())
    assert NOTHING not in said(machine) and "50-boxdawn-rules.json: there" in said(machine)


@pytest.mark.parametrize("hooks, loaded", [
    ({"PreToolUse": ["x"]}, False), ({"PreToolUse": [{"matcher": "Bash"}]}, False), ({"PreToolUse": [{"matcher": "Bash", "hooks": None}]}, False),
    ({"PreToolUse": [{"matcher": None, "hooks": [OK]}]}, False), ({"PreToolUse": [{"matcher": ["Bash"], "hooks": [OK]}]}, False),
    ({"PermissionRequest": {"hooks": [OK]}}, False), ({"hooks": {"PreToolUse": [{"hooks": [OK]}]}}, False),
    ({"hooks": {"PreToolUse": []}}, True),
    ({"PreToolUse": [{"matcher": "Bash", "hooks": []}]}, True), ({"PreToolUse": [{"matcher": "Bash", "hooks": [OK], "acme": 1}]}, True),
    ({"PermissionRequest": None}, True), ({"PostToolUse": {"matcher": "Bash"}}, True), ({"PreTool": [{"hooks": [OK]}]}, True),
    ({"PostToolUse": [{"matcher": "Bash", "hooks": [{"type": "command"}]}]}, True)])
def test_groups_and_events_that_are_not_valid(machine, hooks, loaded):
    value = managed()
    for event, groups in hooks.items():
        value["hooks"][event] = value["hooks"].get(event, []) + groups if isinstance(groups, list) else groups
    put(machine[1] / "managed-settings.json", value)
    assert (NOTHING not in said(machine)) == loaded


def test_hooks_that_are_no_list_or_stand_elsewhere_are_said_to_load_nothing(machine):
    _, at, _ = machine
    for hooks in ({"PreToolUse": managed()["hooks"]["PreToolUse"][0]}, {"hooks": managed()["hooks"]}, []):
        put(at / "managed-settings.json", {"hooks": hooks})
        assert "no hook line that asks" in said(machine) and "Claude Code loads no hook of this file, because" in said(machine)


def test_what_else_keeps_the_line_from_asking(machine):
    _, at, _ = machine
    for hook, words in (({"async": True}, "run in the background (`async`)"), ({"if": "Bash(git *)"}, "it has an `if` (`Bash(git *)`)"),
                        ({"timeout": 0.01}, "its time limit is 0.01 seconds, not 10: when that is too short, the call is blocked"),
                        ({"timeout": 1, "onFailure": "continue"}, "its time limit is 1 seconds, not 10: when that is too short, the call goes on")):
        put(at / "managed-settings.json", managed(hook=hook))
        assert words in said(machine)


@pytest.mark.parametrize("line, args", [
    # each held the rule in a real session
    (LINE + " 2>/dev/null", None), (LINE + " || exit 2", None), (LINE + " || true", None), (f"bash -c '{LINE}'", None), ("exec " + LINE, None),
    ("ACME=1 " + LINE, None), ("cd / && " + LINE, None), (LINE.replace(" policy-hook", ' "policy-hook"'), None),
    (LINE.replace(" policy-hook", " \\\n  policy-hook"), None), ("/usr/bin/env", ["/d/bdxguard.exe", "policy-hook"]),
    ("/bin/sh", ["-c", LINE]), ("/d/bdxguard.exe", ["policy-hook", "--quiet"]),
    # and in each of these the call went through
    ("# " + LINE, None), ("echo " + LINE, None), ("true || " + LINE, None), (LINE + " >/dev/null", None)])
def test_a_line_with_more_around_it_is_said_neither_to_be_there_nor_to_be_missing(machine, line, args):
    put(machine[2], {"v": 1})
    hook = {"args": args} if args else {}
    put(machine[1] / "managed-settings.json", managed(line, hook=hook))
    text = said(machine)
    assert "written another way; what comes of it cannot be told from here" in text
    assert "no hook line" not in text and "no line found" not in text and "managed-settings.json: there" not in text
    assert "matcher" not in text and "background" not in text
    put(machine[1] / "managed-settings.json", managed(line, hook={**hook, "async": True}, matcher="Bash"))
    text = said(machine)  # what is known all the same
    assert "run in the background (`async`)" in text and "its matcher is `Bash`" in text


@pytest.mark.parametrize("values, stops", [
    ([True], True), (["true"], True), ([5], True), ([["hooks"]], True), ([["hooks", "x"]], True), ([False], False), ([[]], False),
    ([["skills"]], False), ([True, False], False), ([["hooks"], ["skills"]], True)])
def test_customization_from_plugins_only_keeps_the_persons_own_line_from_running(machine, values, stops):
    home, at, _ = machine
    policy_hook.cli(["policy", "on"], env={}, home=str(home), platform="linux", exe="C:/d/bdxguard.exe", out=io.StringIO())
    for i, value in enumerate(values):
        put(at / "managed-settings.d" / f"{i}.json", {"strictPluginOnlyCustomization": value})
    assert ("own from running (`strictPluginOnlyCustomization`)" in said(machine)) == stops
    put(at / "managed-settings.d" / "9.json", managed())  # the organization's own line runs all the same
    assert "NOTHING" not in said(machine)


@pytest.mark.parametrize("later, off", [(None, True), (0, True), ("false", True), (False, False)])
def test_only_true_and_false_turn_hooks_off_and_on(machine, later, off):
    _, at, _ = machine
    put(at / "managed-settings.json", managed(disableAllHooks=True))
    put(at / "managed-settings.d" / "20.json", {"disableAllHooks": later})
    assert ("the line does nothing" in said(machine)) == off
    put(at / "managed-settings.d" / "20.json", {})
    put(at / "managed-settings.json", managed(disableAllHooks="true"))  # left out
    assert "the line does nothing" not in said(machine)


@pytest.mark.parametrize("value, stops", [(True, True), ("true", True), (0, True), ([], True), (False, False), ("false", False), (None, False)])
def test_what_is_read_as_only_the_organizations_hooks(machine, value, stops):
    home, at, _ = machine
    policy_hook.cli(["policy", "on"], env={}, home=str(home), platform="linux", exe="C:/d/bdxguard.exe", out=io.StringIO())
    put(at / "managed-settings.json", {"allowManagedHooksOnly": value})
    assert ("keep hooks of your own from running" in said(machine)) == stops


@pytest.mark.parametrize("more, read", [
    ({"hooks": {"PreToolUse": [{"matcher": "Bash", "hooks": [{"type": "command"}]}]}}, False), ({"disableAllHooks": "false"}, False),
    ({"disableAllHooks": 0}, False), ({"hooks": {"PostToolUse": [{"matcher": "Bash", "hooks": [{"type": "command"}]}]}}, True),
    ({"hooks": {"PreTool": [{"hooks": [OK]}]}}, True)])
def test_the_persons_own_file_that_claude_code_leaves_out(machine, more, read):
    # Measured the same way, with the line and the rest in ~/.claude/settings.json: where `read` is False the call went
    # through and a headless session said nothing.
    home = machine[0]
    put(home / ".claude" / "settings.json", more)
    out = io.StringIO()
    assert policy_hook.cli(["policy", "on"], env={}, home=str(home), platform="linux", exe="C:/d/bdxguard.exe", out=out) == 0
    for text in (out.getvalue(), said(machine)):
        assert ("Claude Code may leave this whole file out, because" in text) == (not read)
    # Said each time, and after what is known: what is not seen from here (measured: `model` 5) is not said to be right.
    text = said(machine)
    assert text.index("Whether Claude Code runs the line cannot all be told from here") > text.find("may leave this whole file out")


ON = {"enabledPlugins": {"boxdawn-guard@boxdawn": True}}
NO_COMMAND = [{"hooks": [{"type": "command"}]}]


@pytest.mark.parametrize("settings, may_not_run", [  # measured with real sessions (2.1.337): was the plugin loaded?
    ({**ON, "hooks": {"PreToolUse": NO_COMMAND}}, True), ({**ON, "hooks": {"PermissionRequest": NO_COMMAND}}, True),
    ({**ON, "disableAllHooks": "false"}, True), ({"enabledPlugins": {"boxdawn-guard@boxdawn": "true"}}, True),
    (json.dumps(ON)[:-1] + ",}", True), ("// mine\n" + json.dumps(ON), True), (json.dumps(ON)[:-1], True),
    ({**ON, "hooks": [{"x": 1}]}, True), ({**ON, "hooks": {"PreToolUse": {}}}, True), ({**ON, "hooks": {"PreToolUse": "x"}}, True),
    ({**ON, "hooks": {"PreToolUse": ["x"]}}, True), ({**ON, "hooks": {"PreToolUse": [{"matcher": "Bash"}]}}, True),
    ({**ON, "hooks": {"PreToolUse": [{"matcher": 5, "hooks": []}]}}, True), ({**ON, "disableAllHooks": None}, True),
    ({**ON, "disableAllHooks": 0}, True), ({"enabledPlugins": {"boxdawn-guard@boxdawn": ["0.4.54"]}}, True),
    (ON, False), ({**ON, "hooks": []}, False), ({**ON, "hooks": "x"}, False), ({**ON, "hooks": None}, False),
    ({**ON, "hooks": {"hooks": {"PreToolUse": []}}}, False), ('{"model": "opus", "model": "opus", ' + json.dumps(ON)[1:], False),
    ({**ON, "hooks": {"Stop": NO_COMMAND}}, False), ({**ON, "nosuchkey": 5}, False),
    # the guard is not turned on there, so nothing is said of it
    ({}, False), ("", False), ({"disableAllHooks": "false"}, False), (None, False),
    ({"enabledPlugins": {"boxdawn-guard@boxdawn": False}, "disableAllHooks": "false"}, False)])
def test_policy_and_log_say_when_claude_code_may_leave_out_the_file_that_turns_the_guard_on(
        machine, monkeypatch, capsys, settings, may_not_run):
    file = machine[0] / ".claude" / "settings.json"
    if settings is not None:
        put(file, settings)
    monkeypatch.setenv("CLAUDE_CONFIG_DIR", str(file.parent))
    monkeypatch.setenv("CLAUDE_PLUGIN_DATA", str(machine[0] / "data"))
    assert judgment_log._cli(["log"]) == 0
    for text in (said(machine), capsys.readouterr().out):
        first = text.split("\n")[0]
        assert ("runs without the guard, unless" in first and "`claude doctor`" in first) == may_not_run
        assert ("runs without the guard" in text) == may_not_run


def test_a_settings_file_in_another_code_page_is_not_called_wrong(machine):
    # Measured: Claude Code reads it, the guard with it (Notepad's ANSI on a Korean Windows).
    file = machine[0] / ".claude" / "settings.json"
    file.write_bytes(json.dumps({**ON, "env": {"A": "\ud55c\uae00"}}, ensure_ascii=False).encode("cp949"))
    assert policy_hook.guard_may_not_run(str(file)) is None


def test_a_name_from_the_settings_file_is_said_as_plain_text(machine):
    file = machine[0] / ".claude" / "settings.json"
    put(file, {**ON, "hooks": {"a\nb\x1b[31m\u202e" + "x" * 5000: {"PreToolUse": NO_COMMAND}}})
    text = policy_hook.guard_may_not_run(str(file))
    assert text.count("\n") == 1 and "\x1b" not in text and "\u202e" not in text and len(text) < 900


@pytest.mark.parametrize("platform, rule_file", [
    ("linux", "/etc/boxdawn-guard/policy.json"), ("darwin", "/Library/Application Support/Boxdawn/guard/policy.json")])
def test_managed_prints_the_rules_file_alone_and_says_where_both_go(machine, monkeypatch, capsys, platform, rule_file):
    home, at, _ = machine
    monkeypatch.setattr(policy_files, "org_paths", lambda env, *, platform: [(rule_file, False)])
    assert policy_hook.cli(["policy", "managed"], env={}, home=str(home), platform=platform) == 0
    out, err = capsys.readouterr()
    value = json.loads(out)  # the rules' file and nothing else
    assert value["env"] == {policy_files.ORG_ENV: rule_file} and set(value) == {"env", "hooks"}
    (group,), (hook,) = value["hooks"]["PreToolUse"], value["hooks"]["PreToolUse"][0]["hooks"]
    assert policy_hook._ours(hook) and group["matcher"] == policy_hook.MATCHER and hook["timeout"] == policy_hook.TIMEOUT
    assert hook["onFailure"] == "block"
    first = json.loads(err[err.index("{"):err.index("\n}\n") + 2])
    assert first == policy_managed.plugin_settings() and first["env"] == {"CLAUDE_CODE_SYNC_PLUGIN_INSTALL": "1"}
    assert "nothing was written" in err and rule_file in err and os.path.join("managed-settings.d", "50-boxdawn-rules.json") in err
    assert not list(at.iterdir())


def test_policy_finds_nothing_against_what_managed_prints(machine):
    _, at, org = machine
    put(org, {"v": 1})
    put(at / "managed-settings.json", policy_managed.plugin_settings())
    put(at / "managed-settings.d" / "50-boxdawn-rules.json", policy_managed.rule_settings(SYSTEM))
    text = said(machine)
    assert "50-boxdawn-rules.json: there" in text and "its program is there: " in text and "(named in the managed settings)" in text
    for against in ("NOT", "goes on", "matcher", "cannot be told", "no line found", "no hook line"):
        assert against not in text, against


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
