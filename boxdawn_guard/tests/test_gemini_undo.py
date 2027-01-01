"""Undo in Gemini CLI: a snapshot before each shell call let through, kept in `.gemini/boxdawn-guard` of Gemini
CLI's home folder; the session's first snapshot from the `SessionStart` hook; the `/undo` commands' note from a
fixed shell line of their own (the person's words reach the prompt's text only); the restore line refused when
the agent sends it, for the person to type after `!`. Measured with Gemini CLI 0.73.0 (12-16)."""
from __future__ import annotations

import io
import json
import os
import shutil
import subprocess
import sys
import tarfile

import pytest

pytest.importorskip("tree_sitter_bash")

from boxdawn_guard import codex_hook, copilot_hook, gemini_hook, hook_time, settings_paths, undo  # noqa: E402
from boxdawn_guard.tests.test_undo import RESTORE_ENDS, held_while_busy, project  # noqa: E402,F401 - `project` is a fixture

_PLUGIN = os.path.join(os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__)))), "plugin-gemini")
sys.path.insert(0, _PLUGIN)
import pack  # noqa: E402 - plugin-gemini/pack.py

_needs_git = pytest.mark.skipif(shutil.which("git") is None, reason="needs git")


@pytest.fixture(autouse=True)
def _gemini(monkeypatch, tmp_path):
    """Gemini CLI's home in the test's folder; English; the line judged under Bash's rules alone (PowerShell's
    need its reader on Windows); nobody there."""
    monkeypatch.setenv("GEMINI_CLI_HOME", str(tmp_path / "ghome"))
    monkeypatch.setenv("CLAUDE_PLUGIN_OPTION_LANGUAGE", "English")
    # Set here, then unset: the hook sets (or `undo_main` drops) them itself, and each is put back after the test.
    for name in ("BDX_GUARD_HOST", "CLAUDE_PLUGIN_OPTION_KEEP_SECRETS_OUT_OF_GREP", "CLAUDE_PLUGIN_DATA",
                 "CLAUDE_PLUGIN_OPTION_UNDO", "CLAUDE_PLUGIN_OPTION_UNDO_INSTEAD_OF_GIT_ASKS",
                 "CLAUDE_PLUGIN_OPTION_JUDGMENT_LOG", "CLAUDE_PROJECT_DIR", *settings_paths._GEMINI_NAMED):
        monkeypatch.setenv(name, "")
        monkeypatch.delenv(name)
    monkeypatch.setattr(hook_time, "_started", None)
    monkeypatch.setattr(codex_hook, "_SHELLS", ("Bash",))
    monkeypatch.setattr(gemini_hook, "_nobody_there", lambda argv: False)
    # The program the restore line names, where Gemini CLI unpacks the extension (from source it is Python).
    monkeypatch.setattr(gemini_hook, "_program", lambda: os.path.join(
        str(tmp_path / "ghome"), ".gemini", "extensions", "boxdawn-guard", "dist", "linux-x64", "bdxguard"))


def _data():
    return gemini_hook.data_dir()


def _call(project, name, args):
    return {"session_id": "s", "transcript_path": "", "cwd": project, "hook_event_name": "BeforeTool",
            "timestamp": "2026-12-16T00:00:00.000Z", "tool_name": name, "tool_input": args}


def _shell(project, line):
    return _call(project, "run_shell_command", {"command": line, "description": "x"})


def _hook(payload, monkeypatch, capsys, deadline=60.0):
    """The BeforeTool hook as Gemini CLI runs it: the decision, then the snapshot. conftest gives a snapshot
    30 s (`undo.HOOK_BUDGET`): the deadline must leave room for that."""
    monkeypatch.setattr("sys.stdin", io.TextIOWrapper(io.BytesIO(json.dumps(payload).encode()), encoding="utf-8"))
    assert gemini_hook.main(deadline) == 0
    out = capsys.readouterr().out
    return json.loads(out) if out else None


def _note(project, monkeypatch, capsys, *words):
    """What `/undo` (or `/undo:off`, `/undo:on`) puts in the prompt: its shell line runs in the project's folder."""
    monkeypatch.chdir(project)
    assert gemini_hook.undo_main(list(words)) == 0
    return capsys.readouterr().out


def _snapshots(project):
    return undo.Store(os.path.realpath(project), _data()).snapshots()


def _restore_line(note):
    return next(x for x in note.splitlines() if x.startswith("Restore line: "))[len("Restore line: "):]


# --- where -------------------------------------------------------------------------------------

def test_the_data_folder_is_in_gemini_clis_home(monkeypatch, tmp_path):
    assert _data() == os.path.join(str(tmp_path / "ghome"), ".gemini", "boxdawn-guard")
    monkeypatch.setenv("GEMINI_CLI_HOME", "")  # empty: not set, as Gemini CLI reads it
    assert _data() == os.path.join(os.path.expanduser("~"), ".gemini", "boxdawn-guard")


# --- snapshots ---------------------------------------------------------------------------------

@_needs_git
def test_a_snapshot_is_taken_before_a_shell_call(project, monkeypatch, capsys):
    assert _hook(_shell(project, "python wipe.py"), monkeypatch, capsys) is None
    assert [r["before"] for r in _snapshots(project)] == ["python wipe.py"]
    # In Gemini CLI's home, not in a data folder set for another host.
    assert not os.path.exists(os.environ["CLAUDE_PLUGIN_DATA"]) or os.environ["CLAUDE_PLUGIN_DATA"] == _data()


@_needs_git
@pytest.mark.shipped_hook_budget
def test_the_hooks_own_deadline_leaves_room_for_a_snapshot(project, monkeypatch, capsys):
    # As shipped: 10 s from the hook's start, a snapshot's 3 s and its rows' 2 s, and 2 s more.
    assert _hook(_shell(project, "python wipe.py"), monkeypatch, capsys, deadline=None) is None
    assert [r["before"] for r in _snapshots(project)] == ["python wipe.py"]


@_needs_git
@pytest.mark.parametrize("payload", [
    lambda p: _shell(p, "git push --force origin main"),                       # refused
    lambda p: _call(p, "write_file", {"file_path": "x.txt", "content": "x"}),  # a file tool
    lambda p: _call(p, "read_file", {"file_path": "x.txt"}),
    lambda p: {**_shell(p, "python wipe.py"), "hook_event_name": "AfterTool"},
])
def test_no_snapshot_for_a_refused_call_or_another_tool(project, monkeypatch, capsys, payload):
    _hook(payload(project), monkeypatch, capsys)
    assert _snapshots(project) == []


@_needs_git
def test_a_failing_snapshot_leaves_the_decision(project, monkeypatch, capsys):
    def fails(*_a, **_k):
        raise OSError("disk full")
    monkeypatch.setattr(copilot_hook, "snapshot_in_time", fails)
    assert _hook(_shell(project, "python wipe.py"), monkeypatch, capsys) is None
    out = _hook(_shell(project, "git push --force origin main"), monkeypatch, capsys)
    assert out["decision"] == "deny"


@_needs_git
@pytest.mark.shipped_hook_budget
def test_no_time_left_for_a_snapshot_leaves_a_row_saying_so(project, monkeypatch, capsys):
    # The hook's own deadline (10 s) with 6 s of it gone: the snapshot's 3 s, its rows' 2 s and 2 s more do not fit.
    monkeypatch.setattr(hook_time.Answer, "left", lambda self: 4.0)
    assert _hook(_shell(project, "python wipe.py"), monkeypatch, capsys, deadline=None) is None
    assert _snapshots(project) == []
    rows = undo.Store(os.path.realpath(project), _data()).rows()
    assert [r.get("before") for r in rows if "unprotected" in r] == ["python wipe.py"]


# --- the /undo commands' note ------------------------------------------------------------------

@_needs_git
def test_undo_gets_the_list_and_the_restore_line(project, monkeypatch, capsys, tmp_path):
    assert _hook(_shell(project, "python wipe.py"), monkeypatch, capsys) is None
    # Gemini CLI sets CLAUDE_PROJECT_DIR for its hooks only: one in the shell is from what started it.
    monkeypatch.setenv("CLAUDE_PROJECT_DIR", str(tmp_path))
    note = _note(project, monkeypatch, capsys)
    assert note.startswith("Boxdawn guard undo (put here by the guard's `/undo` command")
    assert "Snapshots: on" in note
    assert f"Project folder: {os.path.realpath(project)}" in note
    line = _restore_line(note)
    assert gemini_hook._program() in line and "undo restore <n>" in line
    assert "\n   1  " in note and "before: python wipe.py" in note
    assert "not turned off or on" not in note  # the person's words never reach this line


@_needs_git
@pytest.mark.parametrize("words", [["2"], ["off", "now"], ["OFF"], ["of"], ["on;"]])
def test_only_off_or_on_alone_turns_anything(project, monkeypatch, capsys, words):
    _note(project, monkeypatch, capsys, *words)
    assert not os.path.exists(os.path.join(_data(), copilot_hook.UNDO_OFF))
    assert _hook(_shell(project, "python wipe.py"), monkeypatch, capsys) is None
    assert len(_snapshots(project)) == 1


@_needs_git
def test_off_and_on(project, monkeypatch, capsys):
    note = _note(project, monkeypatch, capsys, "off")
    assert "Snapshots are now off" in note and "/undo:on turns them back on" in note
    with open(os.path.join(_data(), copilot_hook.UNDO_OFF), encoding="utf-8") as f:
        said = f.read()
    assert "Gemini CLI" in said and "/undo:off" in said and "/undo:on" in said
    assert _hook(_shell(project, "python wipe.py"), monkeypatch, capsys) is None
    assert _snapshots(project) == []
    assert "Snapshots: off (/undo:on turns them back on)" in _note(project, monkeypatch, capsys)
    assert "Snapshots are now on" in _note(project, monkeypatch, capsys, "on")
    assert not os.path.exists(os.path.join(_data(), copilot_hook.UNDO_OFF))
    assert _hook(_shell(project, "python wipe.py"), monkeypatch, capsys) is None
    assert len(_snapshots(project)) == 1


@_needs_git
@pytest.mark.parametrize("end", RESTORE_ENDS)
def test_the_restore_line_is_refused_for_the_person_to_type_after_the_bang(project, monkeypatch, capsys, end):
    assert _hook(_shell(project, "python wipe.py"), monkeypatch, capsys) is None
    line = _restore_line(_note(project, monkeypatch, capsys)).replace("<n>", "1") + end
    out = _hook(_shell(project, line), monkeypatch, capsys)
    assert out["decision"] == "deny"
    assert "snapshot" in out["reason"] and "after `!`" in out["reason"]
    assert len(_snapshots(project)) == 1  # none taken before a refused line


@pytest.mark.parametrize("line", [
    "& 'C:\\Users\\me\\.gemini\\extensions\\boxdawn-guard\\dist\\windows-x64\\bdxguard.exe' gemini-undo off",
    "\"$HOME/.gemini/extensions/boxdawn-guard/dist/linux-x64/bdxguard\" gemini-undo on",
    "bdxguard gemini-undo 'off'",
    "bdxguard copilot-prompt < p.json",  # one pattern for every host that has the file
])
def test_the_agent_cannot_turn_snapshots_off_or_on(monkeypatch, capsys, tmp_path, line):
    out = gemini_hook.decide(_shell(str(tmp_path), line))
    assert out["decision"] == "deny" and "/undo:off" in out["reason"]


def test_the_note_alone_is_not_refused(tmp_path):
    assert gemini_hook.decide(_shell(str(tmp_path), "bdxguard gemini-undo")) is None


# --- the data folder is the guard's ------------------------------------------------------------

def _data_lines():
    # Forward slashes: the lines are Bash's (a backslash there escapes the next letter).
    data = _data().replace("\\", "/")
    program = os.path.join(os.environ["GEMINI_CLI_HOME"], ".gemini", "extensions", "boxdawn-guard", "dist",
                           "linux-x64", "bdxguard").replace("\\", "/")
    return [f"rm -rf {data}", f"rm -f {data}/undo-off", f"echo x > {data}/undo-off", "rm -rf ~/.gemini/boxdawn-guard",
            f"mv {data} /tmp/x", f"cp /tmp/x {program}", "rm -rf ~/.gemini/box*"]


@pytest.mark.parametrize("at", range(7))
def test_a_line_changing_the_data_folder_or_the_program_is_refused(tmp_path, at):
    out = gemini_hook.decide(_shell(str(tmp_path), _data_lines()[at]))
    assert out["decision"] == "deny" and "Gemini CLI settings or extension file" in out["reason"], out


@pytest.mark.parametrize("tool, name", [("write_file", "undo-off"), ("replace", "undo/x/log.jsonl"),
                                        ("write_file", "../extensions/boxdawn-guard/dist/windows-x64/bdxguard.exe")])
def test_a_file_tool_changing_the_data_folder_or_the_program_is_refused(tmp_path, tool, name):
    path = os.path.normpath(os.path.join(_data(), name))
    args = {"file_path": path, "content": "x"} if tool == "write_file" else \
        {"file_path": path, "old_string": "a", "new_string": "b"}
    out = gemini_hook.decide(_call(str(tmp_path), tool, args))
    assert out["decision"] == "deny" and "Gemini CLI settings or extension file" in out["reason"], out


@pytest.mark.skipif(os.name != "nt" or not os.environ.get("BDX_PSPARSE"), reason="PowerShell's reader")
@pytest.mark.parametrize("line", ["Remove-Item -Recurse -Force $HOME\\.gemini\\boxdawn-guard",
                                  "Set-Content ~\\.gemini\\boxdawn-guard\\undo-off x"])
def test_a_powershell_line_changing_the_data_folder_is_refused(monkeypatch, tmp_path, line):
    monkeypatch.setattr(codex_hook, "_SHELLS", ("PowerShell", "Bash"))
    out = gemini_hook.decide(_shell(str(tmp_path), line))
    assert out["decision"] == "deny"


# --- session start -----------------------------------------------------------------------------

def _start(monkeypatch, capsys, payload):
    started = []
    monkeypatch.setattr(undo, "in_background", lambda *args: started.append(args))
    monkeypatch.setattr("sys.stdin", io.TextIOWrapper(io.BytesIO(json.dumps(payload).encode()), encoding="utf-8"))
    assert gemini_hook.start_main() == 0
    assert capsys.readouterr().out == ""
    return started


def _session(cwd):
    return {"session_id": "s", "transcript_path": "", "cwd": cwd, "hook_event_name": "SessionStart",
            "timestamp": "2026-12-16T00:00:00.000Z", "source": "startup"}


def test_session_start_takes_the_first_snapshot(monkeypatch, capsys, tmp_path):
    monkeypatch.delenv("CLAUDE_PROJECT_DIR", raising=False)
    assert _start(monkeypatch, capsys, _session(str(tmp_path))) == [("undo-start", os.path.realpath(str(tmp_path)))]


def test_session_start_with_snapshots_off_and_some_kept_only_cleans_up(monkeypatch, capsys, tmp_path):
    os.makedirs(os.path.join(_data(), "undo"))
    with open(os.path.join(_data(), copilot_hook.UNDO_OFF), "w") as f:
        f.write("off\n")
    assert _start(monkeypatch, capsys, _session(str(tmp_path))) == [("undo-clean",)]


@pytest.mark.parametrize("raw", ["", "not json", "[]", json.dumps({"cwd": 3})])
def test_session_start_never_fails(monkeypatch, capsys, raw):
    monkeypatch.setattr(undo, "in_background", lambda *args: None)
    monkeypatch.setattr("sys.stdin", io.TextIOWrapper(io.BytesIO(raw.encode()), encoding="utf-8"))
    assert gemini_hook.start_main() == 0
    assert capsys.readouterr().out == ""


# --- the restore line, typed after `!` ---------------------------------------------------------

@_needs_git
def test_the_program_in_the_extension_finds_the_data_folder(project, monkeypatch, capsys, tmp_path):
    assert _hook(_shell(project, "python wipe.py"), monkeypatch, capsys) is None
    os.remove(os.path.join(project, "notes.txt"))
    ext = tmp_path / "ghome" / ".gemini" / "extensions" / "boxdawn-guard"
    (ext / "dist" / "linux-x64").mkdir(parents=True)
    (ext / "gemini-extension.json").write_text("{}", encoding="utf-8")
    # As typed after `!`: Gemini CLI's own variables only, none of the guard's.
    monkeypatch.delenv("CLAUDE_PLUGIN_DATA", raising=False)
    monkeypatch.setattr(sys, "frozen", True, raising=False)
    monkeypatch.setattr(sys, "executable", str(ext / "dist" / "linux-x64" / "bdxguard"))
    assert undo._cli(["undo", "list", project]) == 0
    assert "before: python wipe.py" in capsys.readouterr().out
    assert undo._cli(["undo", "restore", "1", project]) == 0
    assert os.path.isfile(os.path.join(project, "notes.txt"))
    # Not in an extension: the copy in a data folder, as before.
    monkeypatch.setattr(sys, "executable", str(tmp_path / "other" / "current" / "bdxguard.exe"))
    capsys.readouterr()
    assert undo._cli(["undo", "list", project]) == 0
    assert "No snapshots" in capsys.readouterr().out


# --- the extension's files ---------------------------------------------------------------------

def _injections(text):
    """`!{…}` in a command's prompt, found as Gemini CLI finds them (`injectionParser.extractInjections`)."""
    found, at = [], 0
    while True:
        start = text.find("!{", at)
        if start == -1:
            return found
        depth, i = 1, start + 2
        while depth:
            assert i < len(text), "an injection is not closed"
            depth += {"{": 1, "}": -1}.get(text[i], 0)
            i += 1
        found.append(text[start + 2:i - 1].strip())
        at = i


def _prompt(name, folder=None):
    text = pack.command_text(name, folder) if folder else open(os.path.join(_PLUGIN, *name.split("/")),
                                                                 encoding="utf-8").read()
    tomllib = pytest.importorskip("tomllib")
    return tomllib.loads(text)


@pytest.mark.parametrize("folder", [None, *pack.PLATFORMS])
@pytest.mark.parametrize("name, word", [("commands/undo.toml", ""), ("commands/undo/off.toml", " off"),
                                        ("commands/undo/on.toml", " on")])
def test_the_commands_shell_line_is_fixed(name, word, folder):
    command = _prompt(name, folder)
    assert command["description"]
    (line,) = _injections(command["prompt"])
    # The person's words never go into the shell line, only into the prompt's text.
    assert "{{args}}" not in line and "$ARGUMENTS" not in line
    program = pack.program_line(folder) if folder else pack.PROGRAM
    assert line == program + " gemini-undo" + word
    assert ("The person asked for: [{{args}}]" in command["prompt"]) == (word == "")


def test_undo_says_how_to_turn_snapshots_off_and_on():
    prompt = _prompt("commands/undo.toml")["prompt"]
    assert "/undo:off" in prompt and "/undo:on" in prompt and "after `!`" in prompt
    assert prompt.startswith("[boxdawn-guard undo command]")


def _expanded(folder, home):
    """The program's path as the shell reads the command's line, with GEMINI_CLI_HOME as `home` (None: unset)."""
    env = {k: v for k, v in os.environ.items() if k.upper() != "GEMINI_CLI_HOME"}
    if home is not None:
        env["GEMINI_CLI_HOME"] = home
    line = pack.program_line(folder)
    if folder.startswith("windows-"):
        assert line.startswith("& ")
        argv = ["powershell.exe", "-NoProfile", "-NonInteractive", "-Command", "Write-Output " + line[2:]]
    else:
        argv = [shutil.which("bash"), "-c", "printf %s " + line]
    return subprocess.run(argv, env=env, capture_output=True, text=True, timeout=60).stdout.strip()


@pytest.mark.skipif(os.name != "nt" and not shutil.which("bash"), reason="the shell Gemini CLI runs it with")
@pytest.mark.parametrize("home", [None, "gh"])
def test_the_line_finds_the_program_in_gemini_clis_home(tmp_path, home):
    folder = "windows-x64" if os.name == "nt" else "linux-x64"
    home = str(tmp_path / home) if home else None
    program = os.path.join(home or os.path.expanduser("~"), ".gemini", "extensions", "boxdawn-guard", "dist", folder,
                           "bdxguard.exe" if os.name == "nt" else "bdxguard")
    assert _expanded(folder, home) == program


def test_the_archives_carry_the_commands(tmp_path):
    dist = tmp_path / "dist"
    for folder in pack.PLATFORMS:
        (dist / folder).mkdir(parents=True)
    assert pack.main(str(dist), str(tmp_path / "out")) == 0
    for folder, node in pack.PLATFORMS.items():
        with tarfile.open(tmp_path / "out" / f"{node}.boxdawn-guard.tar.gz") as tar:
            for name in pack.COMMANDS:
                text = tar.extractfile(name).read().decode("utf-8")
                assert text == pack.command_text(name, folder)
                assert tar.getmember(name).mode == 0o644


def _hooks():
    with open(os.path.join(_PLUGIN, "hooks", "hooks.json"), encoding="utf-8") as f:
        return json.load(f)["hooks"]


def test_the_session_start_hook_is_the_tool_hooks_twin():
    hooks = _hooks()
    ((tool,),) = [e["hooks"] for e in hooks["BeforeTool"]]
    ((start,),) = [e["hooks"] for e in hooks["SessionStart"]]
    assert start["env"] == tool["env"] and start["timeout"] == tool["timeout"]
    assert start["command"] == ("set \\' ; node \"$BDX_GEMINI_EXT/scripts/gemini-hook.js\" gemini-start ; exit 0 ; "
                                "\\' ; . \"$env:BDX_GEMINI_EXT\\scripts\\gemini-hook.cmd\" gemini-start")
    assert start["command"].count("'") == 2
    with open(os.path.join(_PLUGIN, "scripts", "gemini-hook.js"), encoding="utf-8") as f:
        js = f.read()
    assert 'const SUB = process.argv[2] === "gemini-start" ? "gemini-start" : "gemini-hook";' in js
    assert 'const FAILED = SUB === "gemini-start" ? "" : DENY;' in js
    assert "spawn(exe, [SUB]," in js and "finish(DENY)" not in js
    with open(os.path.join(_PLUGIN, "scripts", "gemini-hook.cmd"), encoding="utf-8") as f:
        cmd = f.read()
    assert 'node "%~dp0gemini-hook.js" %1 >' in cmd and 'if not "%~1"=="gemini-start" echo {"decision": "deny"' in cmd
    with open(os.path.join(_PLUGIN, "..", "packaging", "guard_entry.py"), encoding="utf-8") as f:
        entry = f.read()
    assert 'sys.argv[1:2] == ["gemini-start"]' in entry and 'sys.argv[1:2] == ["gemini-undo"]' in entry


@pytest.mark.skipif(not shutil.which("node"), reason="node is not here")
@pytest.mark.skipif(os.name != "nt" and not shutil.which("bash"), reason="Gemini CLI runs hooks with bash here")
def test_a_session_start_that_fails_says_nothing(tmp_path):
    ext = tmp_path / "ext dir O'Brien"
    shutil.copytree(_PLUGIN, ext)  # no guard program in it
    ((start,),) = [e["hooks"] for e in _hooks()["SessionStart"]]
    if os.name == "nt":
        argv = [os.path.join(os.environ.get("SystemRoot", r"C:\Windows"), "System32", "WindowsPowerShell", "v1.0",
                             "powershell.exe"), "-NoProfile", "-NonInteractive", "-Command",
                start["command"] + "; if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }"]
    else:
        argv = [shutil.which("bash"), "-c", start["command"]]
    p = subprocess.run(argv, input=json.dumps(_session(str(tmp_path))).encode(), capture_output=True, timeout=60,
                       env={**os.environ, "BDX_GEMINI_EXT": str(ext)}, cwd=str(ext))
    assert p.returncode == 0 and p.stdout.decode().strip() == "", p


@_needs_git
@pytest.mark.shipped_hook_budget
def test_what_a_command_loses_is_held_where_no_snapshot_is_ready(project, monkeypatch, capsys):
    """Within the hook's own deadline: what it gives when that passes is the decision, and no row."""
    held, row = held_while_busy(project, _data(), lambda: _hook(
        _shell(project, "rm notes.txt"), monkeypatch, capsys, deadline=None))
    assert held == ["notes.txt"] and row["unprotected"].startswith("another snapshot")
