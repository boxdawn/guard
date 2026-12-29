"""Grok Build runs this plugin's hooks with its own tool names and input keys
(`run_terminal_command` with `command` and `working_directory`, `read_file` with `target_file`,
`grep`, `search_replace`, `write`). They are judged as the Claude Code tools they stand for."""
from __future__ import annotations

import io
import json
import os
import re
import shutil

import pytest

pytest.importorskip("tree_sitter_bash")

from boxdawn_guard import command_hook  # noqa: E402

CWD = "/home/me/proj"


def grok(tool, mode="default", **tool_input):
    return {"hook_event_name": "PreToolUse", "hookEventName": "PreToolUse", "tool_name": tool, "toolName": tool,
            "tool_input": tool_input, "toolInput": tool_input, "cwd": CWD, "permission_mode": mode}


def decision(out):
    return None if out is None else out["hookSpecificOutput"].get("permissionDecision")


@pytest.fixture(autouse=True)
def _shell_read(monkeypatch):
    monkeypatch.setattr(command_hook, "_GROK_SHELL_READ", True)
    monkeypatch.setenv("HOME", "/home/me")
    monkeypatch.setenv("USERPROFILE", "/home/me")
    monkeypatch.setattr(command_hook.os.path, "expanduser",
                        lambda p: "/home/me" + p[1:] if p.startswith("~") else p)


@pytest.mark.parametrize("command, mode, expected", [
    ("dd if=/dev/zero of=/dev/sda count=1", "default", "deny"),
    ("rm -rf ~", "default", "deny"),
    ("git reset --hard", "default", "ask"),
    ("git reset --hard", "bypassPermissions", "deny"),
    ("ls -la", "default", None),
])
def test_a_grok_shell_call_is_judged_as_bash(command, mode, expected):
    assert decision(command_hook.decide(grok("run_terminal_command", mode, command=command,
                                             description="x"))) == expected


def test_the_same_line_gets_the_same_decision_as_from_claude_code():
    line = "cd .. && rm -rf proj"
    claude = {"tool_name": "Bash", "tool_input": {"command": line}, "cwd": CWD, "permission_mode": "default"}
    assert decision(command_hook.decide(grok("run_terminal_command", command=line))) == \
        decision(command_hook.decide(claude)) is not None


def test_the_shell_runs_in_its_working_directory():
    inside = grok("run_terminal_command", command="rm -rf build")
    elsewhere = grok("run_terminal_command", command="rm -rf build", working_directory="/home/me")
    relative = grok("run_terminal_command", command="rm -rf build", working_directory="../other")
    assert decision(command_hook.decide(inside)) is None
    assert decision(command_hook.decide(elsewhere)) == "deny"
    assert decision(command_hook.decide(relative)) == "deny"


@pytest.mark.parametrize("cwd, expected", [
    ("/", "deny"),                       # run in another folder: `build` there is outside the project
    ("/home/me", "deny"),
    ("/home/me/proj/sub", None),         # a folder of the project
    ("/home/me/proj", None),
])
def test_grok_gives_the_folder_as_cwd_and_the_project_as_workspace_root(cwd, expected):
    p = {**grok("run_terminal_command", command="rm -rf build"), "cwd": cwd, "workspaceRoot": CWD}
    assert decision(command_hook.decide(p)) == expected


def test_a_rewritten_grep_goes_back_without_the_folder_put_in_front(tmp_path):
    (tmp_path / "sub").mkdir()
    p = {**grok("run_terminal_command", command="grep -rn KEY ."), "cwd": str(tmp_path / "sub").replace("\\", "/"),
         "workspaceRoot": str(tmp_path).replace("\\", "/")}
    out = command_hook.decide(p)
    command = out["hookSpecificOutput"]["updatedInput"]["command"]
    assert command.startswith("grep ") and "--exclude" in command and not command.startswith("cd ")


def test_a_grok_read_of_a_secret_file_asks():
    assert decision(command_hook.decide(grok("read_file", target_file="/home/me/proj/.env"))) == "ask"
    assert command_hook.decide(grok("read_file", target_file="/home/me/proj/README.md")) is None


# Windows: Grok runs a shell call in PowerShell or in Git Bash, and the input does not say which.
WIN = "C:\\work\\proj"


def win(command, mode="default", cwd=WIN, **more):
    return {**grok("run_terminal_command", mode, command=command, description="x"), "cwd": cwd,
            "workspaceRoot": WIN, **more}


def _shells(monkeypatch, by_shell, rules_by_shell=None, seen=None):
    """Each shell's judging as given: its decision for the mode it is judged in, and its rules."""
    def judged(payload, alone=True):
        assert alone is False
        shell, mode = payload["tool_name"], payload.get("permission_mode")
        if seen is not None:
            seen.append((shell, mode, payload["tool_input"]["command"], payload["cwd"]))
        said = by_shell[shell]
        if isinstance(said, dict):
            said = said.get(mode, said.get("default"))
        rules = frozenset((rules_by_shell or {}).get(shell, ()))
        command_hook._last_verdict = None if said is None else type(
            "V", (), {"decision": said, "findings": [type("F", (), {"rule": r})() for r in rules]})()
        return None if said is None else {"hookSpecificOutput": {
            "permissionDecision": said, "permissionDecisionReason": f"Boxdawn guard: {shell} {mode}"}}
    monkeypatch.setattr(command_hook, "_GROK_SHELL_READ", False)
    monkeypatch.setattr(command_hook, "_decide", judged)


def test_on_windows_one_deny_among_the_shells_is_enough(monkeypatch):
    _shells(monkeypatch, {"PowerShell": None, "Bash": "deny"})
    out = command_hook.decide(win("anything"))
    assert out["hookSpecificOutput"] == {"hookEventName": "PreToolUse", "permissionDecision": "deny",
                                         "permissionDecisionReason": "Boxdawn guard: Bash default"}


def test_on_windows_an_ask_from_both_shells_asks(monkeypatch):
    _shells(monkeypatch, {"PowerShell": "ask", "Bash": "ask"})
    assert decision(command_hook.decide(win("anything"))) == "ask"


@pytest.mark.parametrize("by_shell, rules, expected", [
    ({"PowerShell": "ask", "Bash": None}, {"PowerShell": {"secret.read"}}, "ask"),      # a line it read whole
    ({"PowerShell": "ask", "Bash": None}, {"PowerShell": {"guard.crashed"}}, "ask"),    # its reader failed
    ({"PowerShell": "ask", "Bash": None}, {"PowerShell": {"parse.unreadable"}}, None),  # bash syntax
    ({"PowerShell": None, "Bash": "ask"}, {"Bash": {"name.runtime"}}, None),            # PowerShell syntax
    ({"PowerShell": None, "Bash": None}, {}, None),
])
def test_on_windows_a_lone_ask_counts_as_in_grok_desktop(monkeypatch, by_shell, rules, expected):
    _shells(monkeypatch, by_shell, rules)
    assert decision(command_hook.decide(win("anything"))) == expected


def test_on_windows_an_ask_with_nobody_there_is_denied_as_that_mode_judges_it(monkeypatch):
    seen = []
    _shells(monkeypatch, {"PowerShell": {"default": "ask", "bypassPermissions": "deny"}, "Bash": "ask"},
            seen=seen)
    out = command_hook.decide(win("anything", "bypassPermissions"))
    assert out["hookSpecificOutput"]["permissionDecision"] == "deny"
    assert out["hookSpecificOutput"]["permissionDecisionReason"] == "Boxdawn guard: PowerShell bypassPermissions"
    # Both judged with someone there first: a lone ask is not taken for a deny before it is counted.
    assert [(s, m) for s, m, _, _ in seen] == [("PowerShell", "default"), ("Bash", "default"),
                                               ("PowerShell", "bypassPermissions")]


def test_on_windows_a_lone_ask_that_does_not_count_is_not_denied_with_nobody_there(monkeypatch):
    _shells(monkeypatch, {"PowerShell": {"default": "ask", "bypassPermissions": "deny"}, "Bash": None},
            {"PowerShell": {"parse.unreadable"}})
    assert command_hook.decide(win("anything", "bypassPermissions")) is None


def test_on_windows_each_shell_gets_the_folder_in_its_own_words(monkeypatch):
    seen = []
    _shells(monkeypatch, {"PowerShell": None, "Bash": None}, seen=seen)
    command_hook.decide(win("rm -rf build", cwd="C:\\work\\o'ther"))
    assert seen == [("PowerShell", "default", "Set-Location -LiteralPath 'C:\\work\\o''ther'; rm -rf build", WIN),
                    ("Bash", "default", "OLDPWD= && cd -- 'C:/work/o'\"'\"'ther' && rm -rf build", WIN)]
    seen.clear()
    command_hook.decide(win("rm -rf build", cwd="c:/WORK/proj/"))  # the project itself, as Windows reads it
    assert [c for _, _, c, _ in seen] == ["rm -rf build", "rm -rf build"]


def test_on_windows_the_verdict_given_is_the_one_recorded(monkeypatch):
    recorded = []
    monkeypatch.setattr(command_hook.judgment_log, "record",
                        lambda data_dir, verdict, *, tool: recorded.append((tool, verdict.decision)))
    _shells(monkeypatch, {"PowerShell": "ask", "Bash": "deny"})
    assert decision(command_hook.decide(win("anything"))) == "deny"
    assert recorded == [("Bash", "deny")]
    recorded.clear()
    _shells(monkeypatch, {"PowerShell": "ask", "Bash": None}, {"PowerShell": {"parse.unreadable"}})
    assert command_hook.decide(win("anything")) is None
    assert recorded == []


def test_on_windows_a_grep_is_not_rewritten(monkeypatch, tmp_path):
    # Keeping secret files out of a grep is bash's rewrite: PowerShell may be what runs it.
    monkeypatch.setattr(command_hook, "_GROK_SHELL_READ", False)
    monkeypatch.setattr(command_hook, "evaluate_powershell", lambda *a, **k: None)
    root = str(tmp_path)
    p = {**grok("run_terminal_command", command="grep -rn KEY ."), "cwd": root, "workspaceRoot": root}
    assert command_hook.decide(p) is None


@pytest.mark.skipif(not (os.environ.get("BDX_PSPARSE") and os.path.isfile(os.environ["BDX_PSPARSE"])),
                    reason="BDX_PSPARSE (bdxpsparse.exe) not built")
@pytest.mark.parametrize("command, mode, expected", [
    ("Remove-Item -Recurse -Force C:\\Users\\someone\\Documents", "default", "deny"),  # PowerShell's rules
    ("rm -rf ~", "default", "deny"),                                                     # bash's
    ("git reset --hard", "default", "ask"),
    ("git reset --hard", "bypassPermissions", "deny"),
    ("echo hello", "default", None),
])
def test_on_windows_a_grok_shell_call_is_judged_under_both_sets_of_rules(monkeypatch, tmp_path, command, mode,
                                                                         expected):
    monkeypatch.setattr(command_hook, "_GROK_SHELL_READ", False)
    root = str(tmp_path)
    p = {**grok("run_terminal_command", mode, command=command), "cwd": root, "workspaceRoot": root}
    assert decision(command_hook.decide(p)) == expected


def test_claude_code_input_is_left_as_it_is():
    p = {"tool_name": "Bash", "tool_input": {"command": "rm -rf ~"}, "cwd": CWD}
    assert command_hook._as_claude(p) is p
    assert command_hook._as_claude([]) == []


def test_a_broken_guard_lets_a_grok_read_through_and_stops_a_grok_shell_call(monkeypatch, capsys):
    monkeypatch.setattr(command_hook, "decide", lambda payload: 1 / 0)
    monkeypatch.setattr("sys.stdin", io.StringIO(json.dumps(grok("read_file", target_file="a.txt"))))
    assert command_hook.main() == 0
    assert capsys.readouterr().out == ""
    monkeypatch.setattr("sys.stdin", io.StringIO(json.dumps(grok("run_terminal_command", command="ls"))))
    assert command_hook.main() == 0
    assert '"deny"' in capsys.readouterr().out


@pytest.mark.parametrize("command", [
    "cd - && rm -rf build",
    "cd ~-; rm -rf build",
    "cd - && rm -rf *",
])
def test_cd_back_from_a_subfolder_is_not_the_project(command):
    # The `cd` put in front for judging was never run by Grok's shell: the folder before is unknown.
    p = {**grok("run_terminal_command", command=command), "cwd": CWD + "/sub", "workspaceRoot": CWD}
    assert decision(command_hook.decide(p)) == "deny"


@pytest.mark.parametrize("command, mode, expected", [
    ("echo " + "A" * 64 + " #cut", "default", "ask"),
    ("echo " + "A" * 64 + " #cut", "bypassPermissions", "deny"),
    ("rm -rf ~", "default", "deny"),  # a deny stays a deny
])
def test_an_input_grok_cut_short_is_not_waved_through(command, mode, expected):
    p = {**grok("run_terminal_command", mode, command=command), "toolInputTruncated": True}
    assert decision(command_hook.decide(p)) == expected


@pytest.mark.parametrize("tool, tool_input, expected", [
    ("hashline_read", {"path": CWD + "/.env"}, "ask"),
    ("Read", {"path": CWD + "/.env"}, "ask"),
    ("Shell", {"command": "rm -rf ~"}, "deny"),
])
def test_other_grok_tool_names(tool, tool_input, expected):
    assert decision(command_hook.decide(grok(tool, **tool_input))) == expected


DELETES = [
    (CWD + "/notes.txt", None), ("notes.txt", None), ("no/such/file.txt", None), (CWD + "/a b[1]*?.txt", None),
    (CWD + "/.env", None), (CWD + "/sub", None),  # inside the project: as `rm` of it, and a copy is taken first
    ("file://" + CWD + "/a%20b.txt", None), ("file://localhost" + CWD + "/a.txt", None),
    ("/home/me/other/notes.txt", "deny"), ("../other/notes.txt", "deny"), ("~/notes.txt", "deny"),
    ("file:///home/me/other/notes.txt", "deny"), ("file://" + CWD + "/../other/a.txt", "deny"),
    ("file://" + CWD + "/%2e%2e/other/a.txt", "deny"),
    ("", None), ("  ", None),
]


@pytest.mark.parametrize("path, expected", DELETES)
@pytest.mark.parametrize("mode", ["default", "bypassPermissions"])
def test_a_file_grok_deletes_is_judged_as_one_rm_removes(monkeypatch, path, expected, mode):
    monkeypatch.setenv("HOME", "/home/me")
    out = command_hook.decide(grok("Delete", mode, file_path=path))
    assert decision(out) == expected
    if expected:
        assert out["hookSpecificOutput"]["permissionDecisionReason"].startswith("Boxdawn guard: `Delete` ")
    if path.strip().startswith("/"):
        as_rm = command_hook.decide({"hook_event_name": "PreToolUse", "tool_name": "Bash", "cwd": CWD, "permission_mode": mode,
                                     "tool_input": {"command": "rm -f -- '" + re.sub(r"[*?\[]", "_", path) + "'"}})
        assert decision(as_rm) == expected


def test_a_settings_file_grok_deletes_asks_and_is_refused_with_nobody_there():
    for mode, expected in (("default", "ask"), ("bypassPermissions", "deny")):
        assert decision(command_hook.decide(grok("Delete", mode, file_path=CWD + "/.claude/settings.json"))) == expected


def test_a_delete_is_judged_against_the_project_from_the_sessions_folder():
    moved = {**grok("Delete", file_path="../notes.txt"), "cwd": CWD + "/sub", "workspaceRoot": CWD}
    assert command_hook.decide(moved) is None
    assert decision(command_hook.decide({**moved, "tool_input": {"file_path": "../../notes.txt"}})) == "deny"


@pytest.mark.parametrize("path, expected", [
    ("C:/work/proj/notes.txt", None), ("C:\\work\\proj\\notes.txt", None), ("c:\\WORK\\proj\\a b.txt", None), ("notes.txt", None),
    ("file:///C:/work/proj/a%20b.txt", None), ("file:///C:/work/other/a.txt", "deny"), ("C:\\work\\other\\a.txt", "deny"),
    ("..\\other\\a.txt", "deny"), ("D:/a.txt", "deny"), ("//server/share/a.txt", "deny"), ("file://server/share/a.txt", "deny"),
])
def test_a_delete_with_windows_paths(monkeypatch, path, expected):
    monkeypatch.setattr(command_hook, "_GROK_SHELL_READ", False)
    assert decision(command_hook.decide({**grok("Delete", file_path=path), "cwd": "C:\\work\\proj"})) == expected


@pytest.mark.skipif(shutil.which("git") is None, reason="snapshots need git")
def test_a_snapshot_is_taken_before_a_delete_and_brings_the_file_back(monkeypatch, tmp_path):
    from boxdawn_guard import undo
    project, data = tmp_path / "proj", tmp_path / "data"
    project.mkdir()
    data.mkdir()
    for name in ("notes.txt", ".env"):
        (project / name).write_text("kept\n")
    monkeypatch.setattr(command_hook, "_GROK_SHELL_READ", os.name != "nt")
    monkeypatch.setenv("CLAUDE_PLUGIN_DATA", str(data))
    monkeypatch.setenv("CLAUDE_PLUGIN_OPTION_UNDO", "true")
    monkeypatch.setenv("CLAUDE_PROJECT_DIR", str(project))

    def hook(path):
        payload = {**grok("Delete", "bypassPermissions", file_path=str(path)), "cwd": str(project)}
        monkeypatch.setattr("sys.stdin", io.StringIO(json.dumps(payload)))
        assert command_hook.main() == 0

    store = undo.Store(os.path.realpath(project), str(data))
    hook(os.path.expanduser("~/no-such-folder/a.txt"))  # outside, denied (under the temp folder it is not): no copy
    assert not store.snapshots()
    for name in ("notes.txt", ".env"):
        hook(project / name)
        (project / name).unlink()
    taken = store.snapshots()
    assert [os.path.basename(r["before"]) for r in taken] == ["notes.txt", ".env"] and taken[0]["before"].startswith("Delete ")
    store.restore(taken[0]["n"])
    assert (project / "notes.txt").read_text() == "kept\n" == (project / ".env").read_text()


def test_a_broken_guard_gives_no_answer_to_a_delete_as_to_a_write(monkeypatch, capsys):
    monkeypatch.setattr(command_hook, "decide", lambda payload: 1 / 0)
    monkeypatch.setattr("sys.stdin", io.StringIO(json.dumps(grok("Delete", file_path="/home/me/other/a.txt"))))
    assert command_hook.main() == 0 and capsys.readouterr().out.strip() == ""


def test_the_plugins_file_line_names_the_delete_tool():
    with open(os.path.join(os.path.dirname(command_hook.__file__), os.pardir, "plugin", "hooks", "hooks.json"), encoding="utf-8") as f:
        lines = json.load(f)["hooks"]["PreToolUse"]
    line, = [g for g in lines if "Delete" in g["matcher"].split("|")]
    assert "Write" in line["matcher"].split("|") and all("onFailure" not in h for h in line["hooks"])
