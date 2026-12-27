"""`bdxguard policy on|off --host <agent>`: the rule files' hook line in a person's Antigravity or Gemini
CLI settings. What is promised of a person's file: what was there stays, the line is there once, `off`
takes out this guard's line alone, and a file the agent would not read is not touched."""
import copy
import io
import json
import os

import pytest

from boxdawn_guard import policy_hook, policy_hosts

HOSTS = policy_hosts.HOSTS
ROOT = "/h/plugin"

# What a person may already have in the file, by agent: (name, value).
THEIRS = {
    "antigravity": [
        ("empty", {}),
        ("another plugin's hooks", {"other": {"PreToolUse": [{"matcher": "run_command", "hooks": [
            {"type": "command", "command": "their-hook", "timeout": 5}]}]}}),
        ("this plugin's own key", {"boxdawn-guard": {"PreToolUse": [{"matcher": "run_command", "hooks": [
            {"type": "command", "command": "sh scripts/agy-hook", "timeout": 30}]}]}}),
    ],
    "gemini": [
        ("empty", {}),
        ("other settings", {"theme": "dark", "mcpServers": {"s": {"command": "x"}}}),
        ("another hook", {"hooks": {"BeforeTool": [{"matcher": "^mcp_", "hooks": [
            {"name": "theirs", "type": "command", "command": "their-hook"}]}], "AfterTool": []}}),
        ("a hook with no name", {"hooks": {"BeforeTool": [{"hooks": [{"type": "command", "command": "x"}]}]}}),
    ],
}
CASES = [(host, name, value) for host in HOSTS for name, value in THEIRS[host]]
IDS = [f"{host}: {name}" for host, name, _ in CASES]


@pytest.mark.parametrize("host,name,theirs", CASES, ids=IDS)
def test_on_adds_the_line_and_keeps_what_was_there(host, name, theirs):
    value = copy.deepcopy(theirs)
    assert policy_hosts.turn_on(host, value, ROOT) is True
    assert policy_hosts.found(host, value) == [policy_hosts.line(host, ROOT)]
    assert not policy_hosts.differs(host, value, ROOT)
    if host == "antigravity":
        assert {k: v for k, v in value.items() if k != policy_hosts.NAME} == theirs
    else:
        assert {k: v for k, v in value.items() if k != "hooks"} == {k: v for k, v in theirs.items() if k != "hooks"}
        before = theirs.get("hooks", {}).get("BeforeTool", [])
        assert value["hooks"]["BeforeTool"][:len(before)] == before
        assert {k: v for k, v in value["hooks"].items() if k != "BeforeTool"} == {
            k: v for k, v in theirs.get("hooks", {}).items() if k != "BeforeTool"}


@pytest.mark.parametrize("host,name,theirs", CASES, ids=IDS)
def test_on_twice_is_one_line(host, name, theirs):
    value = copy.deepcopy(theirs)
    policy_hosts.turn_on(host, value, ROOT)
    once = copy.deepcopy(value)
    assert policy_hosts.turn_on(host, value, ROOT) is False
    assert value == once and len(policy_hosts.found(host, value)) == 1


@pytest.mark.parametrize("host,name,theirs", CASES, ids=IDS)
def test_on_then_off_is_the_file_as_it_was(host, name, theirs):
    value = copy.deepcopy(theirs)
    policy_hosts.turn_on(host, value, ROOT)
    assert policy_hosts.turn_off(host, value) is True
    assert value == theirs
    assert policy_hosts.turn_off(host, value) is False and value == theirs


@pytest.mark.parametrize("host", HOSTS)
def test_a_line_that_is_not_as_written_is_written_again_once(host):
    value = {}
    policy_hosts.turn_on(host, value, "/h/an-old-place")
    assert policy_hosts.differs(host, value, ROOT)
    assert policy_hosts.turn_on(host, value, ROOT) is True
    assert policy_hosts.found(host, value) == [policy_hosts.line(host, ROOT)]


def test_gemini_line_in_a_group_with_another_hook_leaves_the_other():
    ours = policy_hosts.line("gemini", ROOT)["hooks"][0]
    theirs = {"name": "theirs", "type": "command", "command": "x"}
    value = {"hooks": {"BeforeTool": [{"matcher": "^mcp_", "hooks": [theirs, ours]}]}}
    assert policy_hosts.turn_off("gemini", value) is True
    assert value == {"hooks": {"BeforeTool": [{"matcher": "^mcp_", "hooks": [theirs]}]}}


def test_gemini_line_there_twice_becomes_one():
    value = {"hooks": {"BeforeTool": [policy_hosts.line("gemini", ROOT), policy_hosts.line("gemini", ROOT)]}}
    assert policy_hosts.differs("gemini", value, ROOT)
    assert policy_hosts.turn_on("gemini", value, ROOT) is True
    assert value["hooks"]["BeforeTool"] == [policy_hosts.line("gemini", ROOT)]


@pytest.mark.parametrize("host,value", [
    ("antigravity", []), ("antigravity", {"other": []}), ("antigravity", {"other": "x"}),
    ("gemini", []), ("gemini", {"hooks": []}), ("gemini", {"hooks": {"BeforeTool": {}}}),
    ("gemini", {"hooks": {"BeforeTool": ["x"]}}), ("gemini", {"hooks": {"BeforeTool": [{"hooks": {}}]}}),
])
def test_a_file_the_agent_would_not_read_is_said_to_be_wrong(host, value):
    assert policy_hosts.wrong_form(host, value)


@pytest.mark.parametrize("host,name,theirs", CASES, ids=IDS)
def test_what_a_person_has_is_in_the_form_the_agent_reads(host, name, theirs):
    assert policy_hosts.wrong_form(host, theirs) is None


# The line itself.

def test_antigravity_line_names_the_launcher_both_ways_and_the_three_calls():
    group, = policy_hosts.line("antigravity", "C:\\Users\\u\\.gemini\\config\\plugins\\boxdawn-guard")["PreToolUse"]
    assert group["matcher"].split("|") == ["call_mcp_tool", "list_resources", "read_resource", "mcp_.*"]
    hook, = group["hooks"]
    assert hook == {"type": "command", "timeout": 30,
                    "command": 'sh "C:/Users/u/.gemini/config/plugins/boxdawn-guard/scripts/agy-hook" || '
                               '"C:\\Users\\u\\.gemini\\config\\plugins\\boxdawn-guard\\scripts\\agy-hook.cmd"'}


def test_gemini_line_is_the_extensions_own_line_with_the_place_written_out():
    """The command and its environment are those of the line the extension ships, so that what holds for
    that line (a refusal when the program gives no answer, nothing taken from the environment) holds here."""
    here = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
    with open(os.path.join(here, "plugin-gemini", "hooks", "hooks.json"), encoding="utf-8") as f:
        shipped, = json.load(f)["hooks"]["BeforeTool"][0]["hooks"]
    group = policy_hosts.line("gemini", "/h/.gemini/extensions/boxdawn-guard")
    hook, = group["hooks"]
    assert group["matcher"] == "^mcp_"
    assert hook["command"] == shipped["command"] and hook["timeout"] == shipped["timeout"] == 30000
    assert hook["type"] == shipped["type"] and hook["name"] == policy_hosts.NAME != shipped["name"]
    assert hook["env"] == {**shipped["env"], "BDX_GEMINI_EXT": "/h/.gemini/extensions/boxdawn-guard"}
    assert "${" not in json.dumps(hook)


def test_places(tmp_path):
    home = str(tmp_path)
    path, root, launcher = policy_hosts.places("antigravity", {}, home)
    assert path == os.path.join(home, ".gemini", "config", "hooks.json")
    assert launcher == os.path.join(home, ".gemini", "config", "plugins", "boxdawn-guard", "scripts", "agy-hook")
    path, root, launcher = policy_hosts.places("gemini", {}, home)
    assert path == os.path.join(home, ".gemini", "settings.json")
    assert launcher == os.path.join(home, ".gemini", "extensions", "boxdawn-guard", "scripts", "gemini-hook.js")
    path, root, _ = policy_hosts.places("gemini", {"GEMINI_CLI_HOME": "/elsewhere"}, home)
    assert path == os.path.join("/elsewhere", ".gemini", "settings.json")
    assert root == os.path.join("/elsewhere", ".gemini", "extensions", "boxdawn-guard")


@pytest.mark.parametrize("root", ['/h/a"b', "/h/$HOME", "/h/${x}", "/h/a`id`", "C:/Users/%USERNAME%/p", "/h/a\nb",
                                  "/h/a\rb", "/h/a\tb", "/h/a\x00b", "/h/a\x7fb"])
def test_a_place_a_shell_would_read_as_something_else_is_not_written(root):
    assert policy_hosts.not_written(root)


# A place with a drive's letter is given from the root on Windows alone; elsewhere it is a name in the
# folder the agent is started in.
DRIVE_PLACES = ["C:/Users/First Last/.gemini/config/plugins/boxdawn-guard",
                "C:\\Users\\세원\\.gemini\\extensions\\boxdawn-guard"]
WRITTEN_PLACES = ["/h/plugin", "/home/First Last/.gemini/config/plugins/boxdawn-guard",
                  "/home/세원/.gemini/extensions/boxdawn-guard", "/h/it's (a) & b; c #d!/p", "/h/a^b~c"] + (
                      DRIVE_PLACES if os.name == "nt" else [])


@pytest.mark.parametrize("root", DRIVE_PLACES)
def test_a_place_with_a_drives_letter_is_given_from_the_root_on_windows_alone(root):
    said = policy_hosts.not_written(root)
    if os.name == "nt":
        assert said is None
    else:
        assert "not given from the root" in said


@pytest.mark.parametrize("root", WRITTEN_PLACES)
def test_a_blank_or_another_writing_in_the_place_is_written(root):
    assert policy_hosts.not_written(root) is None
    command = policy_hosts.line("antigravity", root)["PreToolUse"][0]["hooks"][0]["command"]
    assert command.count('"') == 4 and root.replace("\\", "/") + "/scripts/agy-hook" in command
    assert policy_hosts.line("gemini", root)["hooks"][0]["env"]["BDX_GEMINI_EXT"] == root.replace("\\", "/")


@pytest.mark.parametrize("host", HOSTS)
@pytest.mark.parametrize("name", ["a$b", "a`b", "a%b%"])
def test_cli_on_writes_nothing_for_a_home_a_shell_would_read_as_something_else(host, name, tmp_path):
    home = tmp_path / name
    home.mkdir()
    path, _ = _install(host, home)
    code, said = _run(["policy", "on", "--host", host], home)
    assert code == 1 and "was not changed" in said and "a shell reads as its own" in said
    assert not os.path.exists(path) and not os.path.exists(os.path.join(str(home), ".boxdawn-guard"))
    assert _run(["policy", "off", "--host", host], home)[0] == 0   # taking a line out is still done


OWN_LINES = {
    "antigravity": [
        {policy_hosts.NAME: {"PreToolUse": [{"matcher": "run_command", "hooks": [
            {"type": "command", "command": "echo PERSONS-OWN-LINE"}]}], "Stop": [{"type": "command", "command": "x"}]}},
        {policy_hosts.NAME: {"PreToolUse": [{"matcher": "call_mcp_tool", "hooks": [
            {"type": "command", "command": "echo PERSONS-OWN-LINE"}]}]}},
        {policy_hosts.NAME: {"PreToolUse": [
            policy_hosts.line("antigravity", ROOT)["PreToolUse"][0],
            {"matcher": "run_command", "hooks": [{"type": "command", "command": "echo PERSONS-OWN-LINE"}]}]}},
        {policy_hosts.NAME: {**policy_hosts.line("antigravity", ROOT), "Stop": [{"type": "command", "command": "x"}]}},
        {policy_hosts.NAME: {}},
    ],
    "gemini": [
        {"hooks": {"BeforeTool": [{"matcher": "^mcp_", "hooks": [
            {"name": policy_hosts.NAME, "type": "command", "command": "echo PERSONS-OWN-LINE"}]}]}},
        {"hooks": {"BeforeTool": [policy_hosts.line("gemini", ROOT), {"hooks": [
            {"name": policy_hosts.NAME, "type": "command", "command": "echo PERSONS-OWN-LINE"}]}]}},
        {"hooks": {"BeforeTool": [{"hooks": [{"name": policy_hosts.NAME}]}]}},
    ],
}
OWN = [(host, value) for host in HOSTS for value in OWN_LINES[host]]


@pytest.mark.parametrize("host,value", OWN)
def test_a_line_of_this_guards_name_that_is_somebodys_own_is_not_this_guards(host, value):
    assert policy_hosts.taken(host, value)
    assert policy_hosts.wrong_form(host, value) is None


@pytest.mark.parametrize("host,name,theirs", CASES, ids=IDS)
def test_this_guards_own_line_is_not_taken_for_somebodys(host, name, theirs):
    value = copy.deepcopy(theirs)
    assert not policy_hosts.taken(host, value)
    policy_hosts.turn_on(host, value, "C:\\Users\\First Last\\p")
    assert not policy_hosts.taken(host, value) and len(policy_hosts.found(host, value)) == 1


@pytest.mark.parametrize("root", ["rel/home/.gemini/extensions/boxdawn-guard", "~/.gemini/extensions/boxdawn-guard",
                                  ".gemini/x", "home", ""])
def test_a_place_that_is_not_given_from_the_root_is_not_written(root):
    assert "not given from the root" in policy_hosts.not_written(root)


# The command, on files.

def _run(argv, home, env=None):
    out = io.StringIO()
    code = policy_hook.cli(argv, env=env or {}, home=str(home), platform="linux", out=out, other_home=str(home))
    return code, out.getvalue()


def _install(host, home):
    path, root, launcher = policy_hosts.places(host, {}, str(home))
    os.makedirs(os.path.dirname(launcher), exist_ok=True)
    with open(launcher, "w", encoding="utf-8") as f:
        f.write("")
    return path, root


def _read(path):
    with open(path, encoding="utf-8-sig") as f:
        return json.load(f)


@pytest.mark.parametrize("host", HOSTS)
def test_cli_on_writes_the_line_and_off_takes_it_out(host, tmp_path):
    path, root = _install(host, tmp_path)
    theirs = THEIRS[host][1][1]
    with open(path, "w", encoding="utf-8") as f:
        json.dump(theirs, f)
    code, said = _run(["policy", "on", "--host", host], tmp_path)
    assert code == 0 and "was added to" in said and f"policy off --host {host}" in said
    assert policy_hosts.found(host, _read(path)) == [policy_hosts.line(host, root)]
    assert os.path.isfile(os.path.join(str(tmp_path), ".boxdawn-guard", "policy.json"))
    code, said = _run(["policy", "on", "--host", host], tmp_path)
    assert code == 0 and "is already in" in said
    assert len(policy_hosts.found(host, _read(path))) == 1
    code, said = _run(["policy", "off", "--host", host], tmp_path)
    assert code == 0 and "taken out" in said and _read(path) == theirs
    code, said = _run(["policy", "off", "--host", host], tmp_path)
    assert code == 0 and "there was no" in said and _read(path) == theirs
    assert os.path.isfile(os.path.join(str(tmp_path), ".boxdawn-guard", "policy.json"))


@pytest.mark.parametrize("host,value", OWN)
@pytest.mark.parametrize("turn", ["on", "off"])
def test_cli_does_not_touch_a_file_where_the_name_is_somebodys(host, value, turn, tmp_path):
    path, _ = _install(host, tmp_path)
    text = json.dumps(value)
    with open(path, "w", encoding="utf-8") as f:
        f.write(text)
    code, said = _run(["policy", turn, "--host", host], tmp_path)
    assert code == 1 and "was not changed" in said and "give that line another name" in said
    with open(path, encoding="utf-8") as f:
        assert f.read() == text
    assert not os.path.exists(os.path.join(str(tmp_path), ".boxdawn-guard"))
    line, = _state_lines(tmp_path)
    assert "cannot be told" in line and "another name" in line


@pytest.mark.parametrize("home", ["rel/home", "~"])
def test_cli_on_writes_nothing_for_a_gemini_home_that_is_not_given_from_the_root(home, tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    env = {"GEMINI_CLI_HOME": home}
    path, _, launcher = policy_hosts.places("gemini", env, str(tmp_path))
    os.makedirs(os.path.dirname(launcher))
    open(launcher, "w").close()
    code, said = _run(["policy", "on", "--host", "gemini"], tmp_path, env=env)
    assert code == 1 and "was not changed" in said and "not given from the root" in said
    assert not os.path.exists(path)


@pytest.mark.parametrize("host", HOSTS)
def test_cli_on_makes_the_file_where_there_is_none(host, tmp_path):
    path, root = _install(host, tmp_path)
    assert _run(["policy", "on", "--host", host], tmp_path)[0] == 0
    assert policy_hosts.found(host, _read(path)) == [policy_hosts.line(host, root)]


@pytest.mark.parametrize("host", HOSTS)
def test_cli_off_takes_away_the_file_on_made_where_there_was_none(host, tmp_path):
    path, _ = _install(host, tmp_path)
    assert _run(["policy", "on", "--host", host], tmp_path)[0] == 0 and os.path.isfile(path)
    code, said = _run(["policy", "off", "--host", host], tmp_path)
    assert code == 0 and "the file was removed" in said and "The rule file stays" in said and "is a link" not in said
    assert not os.path.exists(path)                     # as it was before `on`: no `{}` is left
    assert not [n for n in os.listdir(os.path.dirname(path)) if n.endswith(".tmp")]
    assert os.path.isfile(os.path.join(str(tmp_path), ".boxdawn-guard", "policy.json"))
    code, said = _run(["policy", "off", "--host", host], tmp_path)
    assert code == 0 and "there was no" in said and not os.path.exists(path)
    assert _run(["policy", "on", "--host", host], tmp_path)[0] == 0 and os.path.isfile(path)   # and on again


@pytest.mark.parametrize("host", HOSTS)
@pytest.mark.parametrize("raw", [b"\xef\xbb\xbf{}\n", b"{\r\n}\r\n"])
def test_cli_off_leaves_a_file_that_is_not_written_as_on_makes_one(host, raw, tmp_path):
    # A mark or other line ends: somebody else's writing. The file stays, holding nothing.
    path, _ = _install(host, tmp_path)
    with open(path, "wb") as f:
        f.write(raw)
    assert _run(["policy", "on", "--host", host], tmp_path)[0] == 0
    code, said = _run(["policy", "off", "--host", host], tmp_path)
    assert code == 0 and "taken out" in said and "removed" not in said
    assert _read(path) == {}


@pytest.mark.parametrize("host", HOSTS)
def test_cli_off_leaves_a_file_somebody_wrote_in_since(host, tmp_path):
    path, _ = _install(host, tmp_path)
    assert _run(["policy", "on", "--host", host], tmp_path)[0] == 0
    with open(path, encoding="utf-8") as f:
        text = f.read()
    with open(path, "w", encoding="utf-8", newline="\n") as f:
        f.write(text + "\n")                            # one more line end: not byte for byte what `on` wrote
    code, said = _run(["policy", "off", "--host", host], tmp_path)
    assert code == 0 and "taken out" in said and _read(path) == {}


@pytest.mark.parametrize("host", HOSTS)
def test_cli_off_that_cannot_remove_the_file_says_so_and_leaves_it(host, tmp_path, monkeypatch):
    path, root = _install(host, tmp_path)
    assert _run(["policy", "on", "--host", host], tmp_path)[0] == 0
    with open(path, "rb") as f:
        before = f.read()

    def refuse(_):
        raise PermissionError("in use")
    monkeypatch.setattr(policy_hook.os, "remove", refuse)
    code, said = _run(["policy", "off", "--host", host], tmp_path)
    assert code == 1 and "was not changed: it could not be removed (PermissionError)" in said
    with open(path, "rb") as f:
        assert f.read() == before


@pytest.mark.parametrize("host", HOSTS)
def test_cli_off_leaves_a_link_a_link_where_on_made_the_file_it_names(host, tmp_path):
    path, _ = _install(host, tmp_path)
    kept = tmp_path / "dotfiles" / "agent-settings.json"
    kept.parent.mkdir()
    try:
        os.symlink(kept, path)                          # names a file that is not there yet
    except OSError:
        pytest.skip("no links may be made here")
    code, said = _run(["policy", "on", "--host", host], tmp_path)
    assert code == 0 and os.path.islink(path) and kept.is_file()
    code, said = _run(["policy", "off", "--host", host], tmp_path)
    assert code == 0 and "is a link and stays" in said and str(os.path.realpath(kept)) in said
    assert os.path.islink(path) and not kept.exists() and list(kept.parent.iterdir()) == []


@pytest.mark.skipif(os.name == "nt", reason="who may read a file is not a mode there")
@pytest.mark.parametrize("host", HOSTS)
def test_cli_off_keeps_who_may_read_a_file_that_holds_more(host, tmp_path):
    path, _ = _install(host, tmp_path)
    with open(path, "w", encoding="utf-8") as f:
        json.dump(THEIRS[host][1][1], f)
    os.chmod(path, 0o600)
    for turn in ("on", "off"):
        assert _run(["policy", turn, "--host", host], tmp_path)[0] == 0
        assert os.stat(path).st_mode & 0o777 == 0o600
    assert _read(path) == THEIRS[host][1][1]


@pytest.mark.parametrize("host", HOSTS)
@pytest.mark.parametrize("text", ["{not json", "[]", '{"hooks": []}', '{"other": 3}'])
@pytest.mark.parametrize("turn", ["on", "off"])
def test_cli_does_not_touch_a_file_the_agent_would_not_read(host, text, turn, tmp_path):
    path, _ = _install(host, tmp_path)
    try:
        wrong = policy_hosts.wrong_form(host, json.loads(text))
    except ValueError:
        wrong = "it is not JSON"
    if not wrong:
        pytest.skip("this agent reads that")
    with open(path, "w", encoding="utf-8") as f:
        f.write(text)
    code, said = _run(["policy", turn, "--host", host], tmp_path)
    assert code == 1 and "was not changed" in said and wrong in said
    with open(path, encoding="utf-8") as f:
        assert f.read() == text
    assert not [n for n in os.listdir(os.path.dirname(path)) if n.endswith(".tmp")]


@pytest.mark.parametrize("host", HOSTS)
def test_cli_on_without_the_plugin_writes_nothing(host, tmp_path):
    path, _, _ = policy_hosts.places(host, {}, str(tmp_path))
    code, said = _run(["policy", "on", "--host", host], tmp_path)
    assert code == 1 and "not installed" in said and not os.path.exists(path)
    assert not os.path.exists(os.path.join(str(tmp_path), ".boxdawn-guard"))


@pytest.mark.parametrize("host", HOSTS)
def test_cli_keeps_the_mark_and_the_line_ends(host, tmp_path):
    path, _ = _install(host, tmp_path)
    with open(path, "wb") as f:
        f.write(b"\xef\xbb\xbf{\r\n}\r\n")
    assert _run(["policy", "on", "--host", host], tmp_path)[0] == 0
    with open(path, "rb") as f:
        raw = f.read()
    assert raw.startswith(b"\xef\xbb\xbf") and b"\r\n" in raw and b"\n" not in raw.replace(b"\r\n", b"")


@pytest.mark.parametrize("argv", [
    ["policy", "on", "--host"], ["policy", "on", "--host", "codex"], ["policy", "--host", "gemini"],
    ["policy", "on", "gemini"], ["policy", "on", "--host", "gemini", "x"], ["policy", "--host", "gemini", "on"],
])
def test_cli_another_way_of_writing_it_changes_nothing(argv, tmp_path, capsys):
    for host in HOSTS:
        _install(host, tmp_path)
    assert _run(argv, tmp_path)[0] == 2
    assert "usage" in capsys.readouterr().err
    for host in HOSTS:
        assert not os.path.exists(policy_hosts.places(host, {}, str(tmp_path))[0])


HOOKS_OFF = [({"hooksConfig": {"enabled": False}}, "hooksConfig.enabled"),
             ({"hooksConfig": {"disabled": ["another", policy_hosts.NAME]}}, "hooksConfig.disabled"),
             ({"hooksConfig": {"enabled": "false"}}, "hooksConfig.enabled"),
             ({"hooksConfig": {"enabled": 0}}, "hooksConfig.enabled"),
             ({"hooksConfig": {"enabled": "False"}}, "hooksConfig.enabled"),
             ({"hooksConfig": {"disabled": policy_hosts.NAME}}, "hooksConfig.disabled")]
# Both lists are as Gemini CLI 0.73.0 was seen to take these settings (measured with the real program).
# The line has a name, and Gemini CLI turns a named hook off by its name: its command in the list does nothing.
HOOKS_ON = [{}, {"hooksConfig": {}}, {"hooksConfig": {"enabled": True}}, {"hooksConfig": {"disabled": ["another"]}},
            {"hooksConfig": {"disabled": [policy_hosts._GEMINI_COMMAND]}}, {"hooksConfig": "enabled"},
            {"hooksConfig": None}, {"hooksConfig": {"enabled": None, "disabled": None}},
            {"hooksConfig": {"disabled": [policy_hosts.NAME.upper(), " " + policy_hosts.NAME]}},
            {"hooksConfig": {"disabled": "another"}}, {"hooksConfig": {"disabled": ["ALL"]}}, {"hooksConfig": []},
            {"hooksConfig": {"enabled": 1}}, {"hooksConfig": {"enabled": "true"}}, {"hooksConfig": {"enabled": []}},
            {"hooksConfig": {"disabled": "xx-" + policy_hosts.NAME + "-yy"}},
            {"hooks": {"enabled": False, "disabled": [policy_hosts.NAME]}},
            {"tools": {"enableHooks": False}}]


@pytest.mark.parametrize("theirs,setting", HOOKS_OFF)
def test_cli_on_says_so_where_gemini_runs_no_hook_or_not_this_line(theirs, setting, tmp_path):
    path, root = _install("gemini", tmp_path)
    with open(path, "w", encoding="utf-8") as f:
        json.dump(theirs, f)
    for added in ("was added to", "is already in"):
        code, said = _run(["policy", "on", "--host", "gemini"], tmp_path)
        assert code == 0 and added in said
        assert f"But hooks are turned off there (`{setting}`): the line does nothing until they are on again." in said
    assert policy_hosts.found("gemini", _read(path)) == [policy_hosts.line("gemini", root)]
    assert {k: v for k, v in _read(path).items() if k != "hooks"} == theirs  # the setting is the person's: it stays
    first, second = _state_lines(tmp_path)[0], _run(["policy"], tmp_path)[1].splitlines()
    assert first == f"  In Gemini CLI: on in {path}"
    assert f"    hooks are turned off there (`{setting}`): the line does nothing until they are on again" in second
    code, said = _run(["policy", "off", "--host", "gemini"], tmp_path)
    assert code == 0 and "turned off there" not in said and _read(path) == theirs


@pytest.mark.parametrize("theirs", HOOKS_ON)
def test_cli_on_says_nothing_of_hooks_where_they_are_not_turned_off(theirs, tmp_path):
    path, _ = _install("gemini", tmp_path)
    with open(path, "w", encoding="utf-8") as f:
        json.dump(theirs, f)
    code, said = _run(["policy", "on", "--host", "gemini"], tmp_path)
    assert code == 0 and "was added to" in said and "turned off there" not in said
    assert "turned off there" not in _run(["policy"], tmp_path)[1]


def test_nothing_is_said_of_hooks_turned_off_where_the_line_is_not_there_or_for_antigravity(tmp_path):
    path, _ = _install("gemini", tmp_path)
    with open(path, "w", encoding="utf-8") as f:
        json.dump({"hooksConfig": {"enabled": False}}, f)
    assert "turned off there" not in _run(["policy"], tmp_path)[1]
    assert policy_hosts.hooks_off("antigravity", {"hooksConfig": {"enabled": False}}) is None


# What `policy` says of the other agents.

def _state_lines(home):
    code, said = _run(["policy"], home)
    assert code == 0
    return [line for line in said.splitlines() if line.startswith("  In ")]


def test_state_says_nothing_of_an_agent_that_is_not_there(tmp_path):
    assert _state_lines(tmp_path) == []


@pytest.mark.parametrize("host,called", [("antigravity", "Antigravity"), ("gemini", "Gemini CLI")])
def test_state_of_an_agent(host, called, tmp_path):
    path, root = _install(host, tmp_path)
    line, = _state_lines(tmp_path)
    assert line.startswith(f"  In {called}: off (") and f"policy on --host {host}" in line and path in line
    _run(["policy", "on", "--host", host], tmp_path)
    assert _state_lines(tmp_path) == [f"  In {called}: on in {path}"]
    value = _read(path)
    policy_hosts.turn_on(host, value, "/h/an-old-place")
    with open(path, "w", encoding="utf-8") as f:
        json.dump(value, f)
    line, = _state_lines(tmp_path)
    assert "not as `policy on --host" in line
    os.remove(policy_hosts.places(host, {}, str(tmp_path))[2])
    line, = _state_lines(tmp_path)
    assert "the plugin is not installed there" in line and "the calls go on" in line
    with open(path, "w", encoding="utf-8") as f:
        f.write("{nope")
    line, = _state_lines(tmp_path)
    assert "cannot be told (it is not JSON)" in line
