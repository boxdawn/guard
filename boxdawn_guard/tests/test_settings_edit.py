"""Claude Code's writing tools (`Write`, `Edit`, `MultiEdit`) changing what turns this guard
off: a Claude Code settings file, or anything in a Claude Code plugins folder. Asked, or denied
when nobody is present; any other file gets no decision. Judged on the path as written:
nothing is looked up on disk or on the network."""
from __future__ import annotations

import io
import json
import os

import pytest

from boxdawn_guard import command_guard, command_hook

CWD = "/work/proj"
HOOKS = os.path.join(os.path.dirname(command_hook.__file__), os.pardir, "plugin", "hooks", "hooks.json")
DIRS = ("CLAUDE_CONFIG_DIR", "CLAUDE_CODE_PLUGIN_CACHE_DIR", "CLAUDE_PLUGIN_ROOT", "CLAUDE_PLUGIN_DATA")


@pytest.fixture(autouse=True)
def _no_claude_dirs(monkeypatch):
    for name in DIRS:
        monkeypatch.delenv(name, raising=False)


def payload(tool, file_path, mode="default", cwd=CWD):
    return {"tool_name": tool, "tool_input": {"file_path": file_path, "content": "{}"}, "cwd": cwd,
            "permission_mode": mode}


def seen(out):
    if out is None:
        return None
    hook = out["hookSpecificOutput"]
    return hook.get("permissionDecision"), hook.get("permissionDecisionReason", "")


def decision(out):
    return None if out is None else seen(out)[0]


@pytest.mark.parametrize("tool", ["Write", "Edit", "MultiEdit"])
@pytest.mark.parametrize("path", [
    "/work/proj/.claude/settings.json",
    "/work/proj/.claude/settings.local.json",
    ".claude/settings.local.json",
    "/home/me/.claude/settings.json",
    "~/.claude/settings.json",
    "C:\\Users\\me\\.claude\\settings.json",
    "C:\\proj\\.CLAUDE\\Settings.JSON",
    "C:\\proj\\.claude\\settings.json::$DATA",
    "C:\\proj\\.claude\\settings.json:$DATA",
    "C:\\proj\\.claude\\settings.json. ",
    "C:\\proj\\.claude. \\settings.json",
    "\\\\?\\C:\\proj\\.claude\\settings.json",
    "\\??\\C:\\proj\\.claude\\settings.json",
    "\\\\server\\share\\proj\\.claude\\settings.json",
    "/work/proj/.claude/hooks/../settings.json",
    "/work/proj/src/../.claude/./settings.json",
    "/home/me/.claude/plugins/installed_plugins.json",
    "/home/me/.claude/plugins/known_marketplaces.json",
    "/home/me/.claude/plugins/cache/boxdawn/boxdawn-guard/0.4.27/hooks/hooks.json",
    "/home/me/.claude/plugins/data/boxdawn-guard-boxdawn/current/bdxguard.exe",
    "/home/me/.claude/cowork_plugins/installed_plugins.json",
])
def test_a_change_that_can_turn_the_guard_off_asks(tool, path):
    decided, reason = seen(command_hook.decide(payload(tool, path)))
    assert decided == "ask"
    assert "Claude Code settings or plugin file" in reason


@pytest.mark.parametrize("path, cwd, windows, expected", [
    # `C:x`: x in that drive's current folder, which is the session's when it is on that drive.
    ("C:.claude\\settings.json", "C:\\src\\proj", True, "c:/src/proj/.claude/settings.json"),
    ("c:..\\proj\\.claude\\settings.json", "C:\\src\\proj", True, "c:/src/proj/.claude/settings.json"),
    ("D:.claude\\settings.json", "C:\\src\\proj", True, "d:/.claude/settings.json"),
    # Slashes doubled after a drive are one.
    ("C:\\\\Users\\\\me\\\\.claude-work\\\\settings.json", "C:\\proj", True, "c:/users/me/.claude-work/settings.json"),
    ("C://Users/me//x", "C:\\proj", True, "c:/users/me/x"),
    # `\x` on Windows: the root of the session folder's drive.
    ("\\Users\\me\\.claude-work\\settings.json", "C:\\proj", True, "c:/users/me/.claude-work/settings.json"),
    # A share keeps its two slashes on Windows; off Windows `//x` is `/x`.
    ("\\\\host\\share\\x", "C:\\proj", True, "//host/share/x"),
    ("//home/me/.claude-work/settings.json", "/work/proj", False, "/home/me/.claude-work/settings.json"),
    ("/home//me/x", "/work/proj", False, "/home/me/x"),
    # Device prefixes in front of a drive, `GLOBALROOT` ones too.
    ("\\\\?\\GLOBALROOT\\??\\C:\\cfg\\settings.json", "C:\\proj", True, "c:/cfg/settings.json"),
    ("\\\\.\\GLOBALROOT\\GLOBAL??\\C:\\cfg\\settings.json", "C:\\proj", True, "c:/cfg/settings.json"),
    ("\\\\?\\globalroot\\DosDevices\\C:\\cfg\\settings.json", "C:\\proj", True, "c:/cfg/settings.json"),
])
def test_path_forms(path, cwd, windows, expected):
    assert command_guard._path_text(path, cwd, "/home/me", windows=windows) == expected


@pytest.mark.parametrize("path, dirs", [
    # macOS and Linux (and Node's `path.posix`) read a backslash or a colon as a letter: `a\..`
    # is one folder, which the `..` after it takes back.
    ("/home/me/.claude/a\\../../settings.json", {}),
    ("/home/me/.claude/..:x/../settings.json", {}),
    ("/home/me/.claude/a\\../../plugins/installed_plugins.json", {}),
    ("x:/../.claude-work/settings.json", {"CLAUDE_CONFIG_DIR": "/home/me/p/.claude-work"}),
    ("/g/data/a\\../../current/bdxguard.exe", {"CLAUDE_PLUGIN_DATA": "/g/data"}),
])
def test_off_windows_the_systems_own_reading_counts_too(path, dirs):
    assert command_guard.writes_guard_off(path, cwd="/home/me/p", home="/home/me", claude_dirs=dirs, windows=False)
    assert not command_guard.writes_guard_off("/home/me/p/a\\b:c.txt", cwd="/home/me/p", home="/home/me",
                                              claude_dirs=dirs, windows=False)


@pytest.mark.parametrize("folder, path, cwd", [
    ("C:\\Users\\me\\.claude-work", "C:\\\\Users\\\\me\\\\.claude-work\\\\settings.json", "C:\\proj"),
    ("C:\\Users\\me\\.claude-work", "C:..\\..\\Users\\me\\.claude-work\\plugins\\a.json", "C:\\src\\proj"),
    ("/home/me/.claude-work", "//home/me/.claude-work/settings.json", "/work/proj"),
    ("//home/me/.claude-work", "/home/me/.claude-work/settings.json", "/work/proj"),
])
def test_a_named_folder_written_another_way(monkeypatch, folder, path, cwd):
    if folder.startswith("//") or path.startswith("//"):
        if os.name == "nt":
            pytest.skip("`//x` is a share on Windows")
    monkeypatch.setenv("CLAUDE_CONFIG_DIR", folder)
    assert decision(command_hook.decide(payload("Edit", path, cwd=cwd))) == "ask"


def test_a_rooted_path_on_windows(monkeypatch):
    if os.name != "nt":
        pytest.skip("`\\x` is the session drive's root only on Windows")
    monkeypatch.setenv("CLAUDE_CONFIG_DIR", "C:\\Users\\me\\.claude-work")
    assert decision(command_hook.decide(payload("Edit", "\\Users\\me\\.claude-work\\settings.json",
                                                cwd="C:\\proj"))) == "ask"


def test_a_drive_relative_project_settings_file():
    assert decision(command_hook.decide(payload("Edit", "C:.claude\\settings.json", mode="bypassPermissions",
                                                cwd="C:\\src\\proj"))) == "deny"


def test_a_relative_path_is_read_from_the_session_folder():
    assert decision(command_hook.decide(payload("Write", "../.claude/settings.json", cwd="/work/proj/sub"))) == "ask"
    assert decision(command_hook.decide(payload("Write", "../.claude/notes.md", cwd="/work/proj/sub"))) is None


def test_nobody_present_means_deny():
    out = command_hook.decide(payload("Write", "/work/proj/.claude/settings.json", mode="bypassPermissions"))
    assert decision(out) == "deny"


@pytest.mark.parametrize("tool", ["Write", "Edit", "MultiEdit"])
@pytest.mark.parametrize("path", [
    "/work/proj/src/app.py",
    "/work/proj/settings.json",
    "/work/proj/.claude/commands/review.md",
    "/work/proj/.claude/agents/helper.md",
    "/work/proj/.claude/settings.json.bak",
    "/work/proj/.claude/plugins",
    "/home/me/.claude/CLAUDE.md",
    "/work/proj/.env",
    "/work/proj/plugins/settings.json",
    "/work/proj/.claude/settings.json/../notes.md",
])
def test_other_files_get_no_decision(tool, path):
    assert command_hook.decide(payload(tool, path)) is None


@pytest.mark.parametrize("name, folder, path, expected", [
    # CLAUDE_CONFIG_DIR: its settings files and its plugins, under any folder name.
    ("CLAUDE_CONFIG_DIR", "/home/me/cfg", "/home/me/cfg/settings.json", "ask"),
    ("CLAUDE_CONFIG_DIR", "/home/me/cfg", "/home/me/cfg/settings.local.json", "ask"),
    ("CLAUDE_CONFIG_DIR", "/home/me/cfg", "/home/me/cfg/plugins/installed_plugins.json", "ask"),
    ("CLAUDE_CONFIG_DIR", "/home/me/cfg", "/home/me/cfg/cowork_plugins/x/hooks/hooks.json", "ask"),
    ("CLAUDE_CONFIG_DIR", "C:\\cfg", "\\\\?\\C:\\cfg\\settings.json", "ask"),
    ("CLAUDE_CONFIG_DIR", "C:\\cfg", "C:\\..\\cfg\\Settings.json", "ask"),
    ("CLAUDE_CONFIG_DIR", "C:\\cfg", "c:/CFG/plugins/a/b.json", "ask"),
    ("CLAUDE_CONFIG_DIR", "/home/me/cfg", "/home/me/cfg/CLAUDE.md", None),
    ("CLAUDE_CONFIG_DIR", "/home/me/cfg", "/home/me/cfg/projects/x/settings.json", None),
    ("CLAUDE_CONFIG_DIR", "/home/me/cfg", "/home/me/cfgx/settings.json", None),
    # The plugin cache, this guard's own program and data: anything in them.
    ("CLAUDE_CODE_PLUGIN_CACHE_DIR", "/opt/cc-plugins", "/opt/cc-plugins/a/b/hooks/hooks.json", "ask"),
    ("CLAUDE_PLUGIN_ROOT", "/srv/guard/plugin", "/srv/guard/plugin/hooks/hooks.json", "ask"),
    ("CLAUDE_PLUGIN_DATA", "/home/me/.grok/plugin-data/user/9d/boxdawn-guard",
     "/home/me/.grok/plugin-data/user/9d/boxdawn-guard/current/bdxguard.exe", "ask"),
    ("CLAUDE_PLUGIN_DATA", "/home/me/.grok/plugin-data/user/9d/boxdawn-guard",
     "/home/me/.grok/plugin-data/user/9d/other/x.json", None),
])
def test_the_folders_the_session_names(monkeypatch, name, folder, path, expected):
    monkeypatch.setenv(name, folder)
    assert decision(command_hook.decide(payload("Edit", path))) == expected


def test_an_ordinary_change_reads_and_writes_nothing(monkeypatch, tmp_path):
    """With the plugin's data folder set, as Claude Code always sets it: an ordinary change ends
    before the guard's own records are pruned or its rules read, and old day files stay."""
    for sub, name in (("judged", "20200101.jsonl"), ("log", "blocks-20200101.jsonl")):
        (tmp_path / sub).mkdir()
        (tmp_path / sub / name).write_text("")
    monkeypatch.setenv("CLAUDE_PLUGIN_DATA", str(tmp_path))

    def no(*args, **kwargs):
        raise AssertionError("read the guard's records or rules for an ordinary change")

    for name in ("load_stored",):
        monkeypatch.setattr(command_hook, name, no)
    monkeypatch.setattr(command_hook.block_log, "prune", no)
    monkeypatch.setattr(command_hook.judgment_log, "prune", no)
    for tool in ("Write", "Edit", "MultiEdit"):
        assert command_hook.decide(payload(tool, str(tmp_path.parent / "proj" / "src" / "app.py"))) is None
    assert (tmp_path / "judged" / "20200101.jsonl").exists() and (tmp_path / "log" / "blocks-20200101.jsonl").exists()


def test_nothing_is_looked_up(monkeypatch, tmp_path):
    """The path is never looked up: no `stat`, `realpath` or listing, so a network path makes no
    connection before the person is asked. (So a link, a short name or another spelling of a
    settings file is not seen; that is the limit of this check.)"""
    monkeypatch.setenv("CLAUDE_PLUGIN_DATA", "\\\\example.invalid\\share\\data")
    looked = []

    def no(name):
        def call(*args, **kwargs):
            looked.append((name, args))
            raise AssertionError(f"looked up: {name}{args}")
        return call

    for name in ("stat", "lstat", "scandir", "listdir", "readlink"):
        monkeypatch.setattr(os, name, no(name))
    for name in ("realpath", "exists", "isdir", "isfile", "islink", "samefile"):
        monkeypatch.setattr(os.path, name, no(name))
    for path in ("\\\\example.invalid\\share\\a.txt", "/work/proj/src/app.py", "C:x\\y.txt", "\\x\\y.txt"):
        assert command_hook.decide(payload("Write", path)) is None
    assert looked == []


def test_a_link_is_not_followed(tmp_path):
    settings = tmp_path / "home" / ".claude" / "settings.json"
    settings.parent.mkdir(parents=True)
    settings.write_text("{}")
    project = tmp_path / "proj"
    project.mkdir()
    try:
        os.symlink(settings, project / "notes.json")
    except (OSError, NotImplementedError):
        pytest.skip("no symlinks here")
    assert command_hook.decide(payload("Write", "notes.json", cwd=str(project))) is None


def test_no_path_gets_no_decision():
    assert command_hook.decide({"tool_name": "Write", "tool_input": {}, "cwd": CWD}) is None
    assert command_hook.decide(payload("Write", "   ")) is None


def grok(tool, cut=False, **tool_input):
    return {"tool_name": tool, "tool_input": tool_input, "cwd": CWD, "workspaceRoot": CWD,
            "permission_mode": "default", **({"toolInputTruncated": True} if cut else {})}


def test_grok_writing_tools_are_judged_by_their_path():
    assert decision(command_hook.decide(grok("write", file_path="/work/proj/.claude/settings.json"))) == "ask"
    assert decision(command_hook.decide(grok("search_replace", file_path="/home/me/.claude/plugins/a.json"))) == "ask"
    assert command_hook.decide(grok("write", file_path="/work/proj/src/app.py")) is None


def test_a_cut_content_does_not_ask_for_a_writing_tool():
    # Grok cuts a string over 128 KiB (`toolInputTruncated`): a large file's content, not its path.
    assert command_hook.decide(grok("write", cut=True, file_path="/work/proj/big.txt", content="x")) is None
    assert decision(command_hook.decide(grok("write", cut=True, file_path="/work/proj/.claude/settings.json"))) == "ask"
    assert decision(command_hook.decide(grok("run_terminal_command", cut=True, command="ls"))) == "ask"


def test_a_cut_writing_tool_without_a_path_asks_as_before():
    assert decision(command_hook.decide(grok("write", cut=True, content="x"))) == "ask"
    out = command_hook.decide({**grok("write", cut=True, content="x"), "permission_mode": "bypassPermissions"})
    assert decision(out) == "deny"


def test_a_cut_path_asks_as_before():
    # A path longer than any system takes may be the string Grok cut at 128 KiB.
    cut = ("/work/proj/" + "a/../" * 30000 + ".claude/settings.json")[:128 * 1024]
    assert decision(command_hook.decide(grok("write", cut=True, file_path=cut, content="x"))) == "ask"


@pytest.mark.parametrize("p", [
    {"tool_name": "Write", "tool_input": {"file_path": "a.txt"}, "cwd": 5},
    {"tool_name": "Write", "tool_input": "x", "cwd": CWD},
    {"tool_name": "Edit", "tool_input": None, "cwd": CWD},
])
def test_odd_input_gets_no_decision(p):
    assert command_hook.decide(p) is None


@pytest.mark.parametrize("tool", ["Write", "Edit", "MultiEdit"])
def test_a_broken_guard_does_not_stop_a_change(monkeypatch, capsys, tool):
    monkeypatch.setattr(command_hook, "decide", lambda payload: 1 / 0)
    monkeypatch.setattr("sys.stdin", io.StringIO(json.dumps({"tool_name": tool})))
    assert command_hook.main() == 0
    assert capsys.readouterr().out == ""


def test_the_writing_tools_are_hooked_without_blocking_on_failure():
    with open(HOOKS, encoding="utf-8") as f:
        entries = json.load(f)["hooks"]["PreToolUse"]
    files = [e for e in entries if "Write" in e["matcher"].split("|")]
    assert len(files) == 1 and set(files[0]["matcher"].split("|")) >= {"Write", "Edit", "MultiEdit"}
    assert all("onFailure" not in h for h in files[0]["hooks"])
