"""The Gemini CLI hook: inputs and answers as measured with Gemini CLI 0.73.0 (12-09, 12-10)."""
from __future__ import annotations

import io
import json
import os
import shutil
import stat
import subprocess
import sys

import pytest

pytest.importorskip("tree_sitter_bash")

from boxdawn_guard import ancestors, codex_hook, command_hook, gemini_hook, hook_time, messages_ko, settings_paths
from boxdawn_guard.command_guard import Verdict, evaluate
from boxdawn_guard.command_rules_source import default_command_rules
from boxdawn_guard.powershell_guard import evaluate_powershell

_CWD = "C:\\work\\proj" if os.name == "nt" else "/work/proj"
_helper = os.environ.get("BDX_PSPARSE")
_PLUGIN = os.path.join(os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__)))), "plugin-gemini")


@pytest.fixture(autouse=True)
def _english(monkeypatch, tmp_path):
    monkeypatch.setenv("CLAUDE_PLUGIN_OPTION_LANGUAGE", "English")
    monkeypatch.setenv("CLAUDE_PLUGIN_OPTION_UNDO", "false")
    monkeypatch.setenv("CLAUDE_PLUGIN_OPTION_JUDGMENT_LOG", "false")
    # The guard's data folder (snapshots) in the test's own Gemini CLI home, not the person's.
    monkeypatch.setenv("GEMINI_CLI_HOME", str(tmp_path / "ghome"))
    # Set here, then unset: the hook sets the first four itself, and each is put back after the test.
    for name in ("CLAUDE_PLUGIN_OPTION_KEEP_SECRETS_OUT_OF_GREP", "BDX_GUARD_HOST", "CLAUDE_PLUGIN_DATA",
                 "CLAUDE_PLUGIN_OPTION_UNDO_INSTEAD_OF_GIT_ASKS", *settings_paths._GEMINI_NAMED):
        monkeypatch.setenv(name, "")
        monkeypatch.delenv(name)
    monkeypatch.setattr(hook_time, "_started", None)


@pytest.fixture
def bash_only(monkeypatch):
    # The line judged under Bash's rules alone (PowerShell's need its reader, BDX_PSPARSE, on Windows).
    monkeypatch.setattr(codex_hook, "_SHELLS", ("Bash",))


@pytest.fixture
def someone(monkeypatch):
    monkeypatch.setattr(gemini_hook, "_nobody_there", lambda argv: False)


@pytest.fixture
def nobody(monkeypatch):
    monkeypatch.setattr(gemini_hook, "_nobody_there", lambda argv: True)


def _call(name, args, cwd=_CWD, **more):
    return {"session_id": "s", "transcript_path": "", "cwd": cwd, "hook_event_name": "BeforeTool",
            "timestamp": "2026-12-10T00:00:00.000Z", "tool_name": name, "tool_input": args, **more}


def _shell(line, **args):
    return _call("run_shell_command", {"command": line, "description": "x", **args})


def _run(monkeypatch, capsys, stdin):
    monkeypatch.setattr("sys.stdin", io.TextIOWrapper(io.BytesIO(stdin.encode("utf-8")), encoding="utf-8"))
    assert gemini_hook.main() == 0
    out = capsys.readouterr().out
    return json.loads(out) if out else None


# --- answers ----------------------------------------------------------------------------------

def test_a_denied_command_is_denied_with_its_reason(bash_only, someone):
    out = gemini_hook.decide(_shell("git push --force origin main"))
    assert out == {"decision": "deny", "reason": out["reason"]}
    assert "git push --force" in out["reason"]


def test_an_ask_is_a_deny_that_says_how_to_do_it_by_hand(bash_only, someone):
    # Gemini CLI's `ask` puts the call to the person even past a deny rule of their own policy
    # (measured): what the guard would ask is refused, with the shell mode `!` (no hook) to do it.
    out = gemini_hook.decide(_shell("git reset --hard HEAD"))
    assert out["decision"] == "deny"
    assert "git reset --hard" in out["reason"]
    assert "after `!`" in out["reason"] and "nobody is present" not in out["reason"]


def test_an_ask_is_a_deny_with_nobody_there(bash_only, nobody):
    out = gemini_hook.decide(_shell("git reset --hard HEAD"))
    assert out["decision"] == "deny"
    assert "nobody is present to approve it" in out["reason"]
    assert out["reason"].count("nobody is present") == 1
    assert "`!`" not in out["reason"]


def test_no_answer_is_ever_an_ask(bash_only, someone):
    for line in ("git reset --hard HEAD", "cat .env", "git push --force origin main", "echo hi"):
        out = gemini_hook.decide(_shell(line))
        assert out is None or out["decision"] == "deny", line


def test_a_plain_command_gets_no_answer(bash_only, nobody):
    assert gemini_hook.decide(_shell("echo marker > ok.txt")) is None


def test_a_grep_is_not_changed(bash_only, nobody):
    # Gemini CLI's policy judges the arguments a hook gives back: flags added after `grep` could slip
    # past a deny rule written for the line as sent (measured), so nothing is given back.
    assert gemini_hook.decide(_shell("grep -r VALUE .")) is None


def test_the_answer_has_only_decision_and_reason(bash_only, nobody):
    out = gemini_hook.decide(_shell("git push --force origin main"))
    assert set(out) == {"decision", "reason"}


def test_the_folder_it_runs_in_is_judged(bash_only, nobody, tmp_path):
    # `dir_path` is where the line runs: judged as a `cd` there from the working folder.
    home = os.path.expanduser("~")
    assert gemini_hook.decide(_shell("rm -rf .", dir_path=home))["decision"] == "deny"
    assert gemini_hook.decide(_shell("echo hi", dir_path="sub")) is None


def test_a_folder_that_is_not_text_is_refused(bash_only, nobody):
    assert gemini_hook.decide(_shell("echo hi", dir_path=["a"]))["decision"] == "deny"


@pytest.mark.skipif(os.name != "nt" or not (_helper and os.path.isfile(_helper)),
                    reason="PowerShell's rules judge on Windows, with BDX_PSPARSE (bdxpsparse.exe)")
def test_on_windows_the_line_is_judged_as_powershell_too(nobody):
    # Gemini CLI runs the line in PowerShell on Windows.
    out = gemini_hook.decide(_shell("Remove-Item -Recurse -Force ~"))
    assert out["decision"] == "deny"
    assert gemini_hook.decide(_shell("echo marker > ok.txt")) is None


# --- files ------------------------------------------------------------------------------------

def test_a_secret_file_read(someone):
    # What a line after `!` prints goes into the conversation too (`addShellCommandToGeminiHistory`,
    # 0.73.0): for a secret file the way by hand is outside Gemini CLI.
    out = gemini_hook.decide(_call("read_file", {"file_path": os.path.join(_CWD, ".env")}))
    assert out["decision"] == "deny"
    assert ".env" in out["reason"] and "outside Gemini CLI" in out["reason"]
    assert "type it yourself after `!`" not in out["reason"]


def test_a_secret_file_read_by_a_shell_line(bash_only, someone):
    out = gemini_hook.decide(_shell("cat .env"))
    assert out["decision"] == "deny"
    assert "outside Gemini CLI" in out["reason"] and "type it yourself after `!`" not in out["reason"]
    # Any other ask still says `!`.
    assert "type it yourself after `!`" in gemini_hook.decide(_shell("git reset --hard HEAD"))["reason"]


def test_a_secret_file_read_with_nobody_there(nobody):
    out = gemini_hook.decide(_call("read_file", {"file_path": ".env", "start_line": 1}))
    assert out["decision"] == "deny"
    assert "nobody is present to approve it" in out["reason"]


def test_plain_files_get_no_answer(nobody):
    assert gemini_hook.decide(_call("read_file", {"file_path": "README.md"})) is None
    assert gemini_hook.decide(_call("write_file", {"file_path": "notes.md", "content": "x"})) is None
    assert gemini_hook.decide(_call("replace", {"file_path": "notes.md", "old_string": "a", "new_string": "b"})) is None


def test_a_call_without_a_file_is_left_to_gemini_cli(nobody):
    assert gemini_hook.decide(_call("read_file", {})) is None


def test_read_many_files_judges_each_pattern_as_a_read(nobody):
    # Not offered to the model in 0.73.0; judged should it come.
    assert gemini_hook.decide(_call("read_many_files", {"include": ["**/.env*"]}))["decision"] == "deny"
    assert gemini_hook.decide(_call("read_many_files", {"include": ["src/**", ".env"]}))["decision"] == "deny"
    assert gemini_hook.decide(_call("read_many_files", {"include": ["src/**", "README.md"]})) is None


def test_read_many_files_it_cannot_read_is_refused(nobody):
    assert gemini_hook.decide(_call("read_many_files", {"include": "**/*"}))["decision"] == "deny"
    assert gemini_hook.decide(_call("read_many_files", {"include": [1]}))["decision"] == "deny"


def test_other_tools_and_events_get_no_answer(nobody):
    for name, args in (("grep_search", {"pattern": "KEY"}), ("glob", {"pattern": "**"}),
                       ("invoke_agent", {"agent_name": "generalist", "prompt": "rm -rf ~"}),
                       ("web_fetch", {"prompt": "x"})):
        assert gemini_hook.decide(_call(name, args)) is None, name
    assert gemini_hook.decide({**_shell("git push --force origin main"), "hook_event_name": "AfterTool"}) is None


# --- what Gemini CLI sends that cannot be judged ----------------------------------------------

def test_no_tool_name_is_refused():
    assert gemini_hook.decide({"hook_event_name": "BeforeTool", "cwd": _CWD})["decision"] == "deny"


def test_no_arguments_are_refused():
    assert gemini_hook.decide(_call("run_shell_command", None))["decision"] == "deny"


def test_no_command_is_refused():
    assert gemini_hook.decide(_call("run_shell_command", {"description": "x"}))["decision"] == "deny"


def test_no_folder_is_refused():
    assert gemini_hook.decide({**_shell("echo hi"), "cwd": ""})["decision"] == "deny"
    assert gemini_hook.decide({**_shell("echo hi"), "cwd": None})["decision"] == "deny"


def test_main_refuses_what_it_cannot_read(monkeypatch, capsys):
    assert _run(monkeypatch, capsys, "{not json")["decision"] == "deny"
    assert _run(monkeypatch, capsys, "[1, 2]")["decision"] == "deny"
    assert _run(monkeypatch, capsys, "  ")["decision"] == "deny"


def test_main_refuses_when_the_guard_fails(monkeypatch, capsys):
    def broken(payload):
        raise RuntimeError("x")
    monkeypatch.setattr(gemini_hook, "decide", broken)
    out = _run(monkeypatch, capsys, json.dumps(_shell("echo hi")))
    assert out == {"decision": "deny", "reason": "Boxdawn guard: failed (RuntimeError); refusing"}


def test_main_prints_nothing_for_no_decision(monkeypatch, capsys, bash_only, nobody):
    assert _run(monkeypatch, capsys, "\ufeff" + json.dumps(_shell("echo hi"))) is None


# --- the hook's time (`hook_time`) ------------------------------------------------------------

def test_a_line_not_read_in_time_is_refused(monkeypatch, capsys, bash_only, someone):
    monkeypatch.setattr(hook_time, "LINE_SECONDS", -1.0)
    monkeypatch.setattr(hook_time, "MARGIN_SECONDS", 30.0)  # the judging answers here, not the timer
    out = _run(monkeypatch, capsys, json.dumps(_shell("ls")))
    assert out["decision"] == "deny" and "takes too long to read" in out["reason"]


def test_the_timer_refuses_for_judging_that_does_not_stop(monkeypatch, capsys, bash_only, someone):
    import threading
    release = threading.Event()
    monkeypatch.setattr(hook_time.os, "_exit", lambda code: release.set())
    monkeypatch.setattr(hook_time, "LINE_SECONDS", 0.05)
    monkeypatch.setattr(hook_time, "MARGIN_SECONDS", 0.0)
    monkeypatch.setattr(command_hook, "evaluate", lambda *_, **__: (release.wait(10), Verdict(None, ()))[1])
    out = _run(monkeypatch, capsys, json.dumps(_shell("ls")))  # one answer only: `json.loads` reads one
    assert release.is_set()
    assert out == {"decision": "deny", "reason": "Boxdawn guard: the check took too long; refusing"}


# --- what turns the hook off in the next session (measured with 0.73.0, 12-09, 12-10) ---------

_POSIX = {"cwd": "/home/me/p", "home": "/home/me", "windows": False}


@pytest.mark.parametrize("path", [
    ".gemini/settings.json", "/home/me/.gemini/settings.json", "~/.gemini/settings.json", "./.gemini//settings.json",
    ".GEMINI/Settings.JSON", "src/../.gemini/settings.json", "~/.gemini/trustedFolders.json",
    "~/.gemini/extensions/extension-enablement.json", "~/.gemini/extensions/boxdawn-guard/hooks/hooks.json",
    "~/.gemini/extensions", "~/.gemini", "/etc/gemini-cli/settings.json", "/etc/gemini-cli/system-defaults.json",
])
def test_a_gemini_cli_settings_or_extension_file(monkeypatch, path):
    monkeypatch.setattr(settings_paths, "_GEMINI_SYSTEM", ("/etc/gemini-cli",))
    assert settings_paths.changes_gemini_off(path, **_POSIX)


@pytest.mark.parametrize("path", [
    "notes.txt", "settings.json", "extensions/x.json", ".gemini/GEMINI.md", ".gemini/commands/x.toml",
    ".gemini/styleguide.md", ".gemini/settings.json.bak", ".vscode/settings.json", "gemini/settings.json",
    "~/.gemini/tmp/x/extensions.txt", "src/gemini-cli/settings.json", ".env", ".gemini/.env",
])
def test_not_a_gemini_cli_settings_or_extension_file(monkeypatch, path):
    monkeypatch.setattr(settings_paths, "_GEMINI_SYSTEM", ("/etc/gemini-cli",))
    assert not settings_paths.changes_gemini_off(path, **_POSIX)


@pytest.mark.parametrize("path", [
    ".gemini\\settings.json", "C:\\Users\\me\\.gemini\\extensions\\x\\hooks\\hooks.json", ".gemini\\settings.json.",
    ".gemini\\settings.json::$DATA", "\\\\?\\C:\\w\\p\\.gemini\\settings.json", "C:/PROGRAMDATA/gemini-cli/settings.json",
])
def test_a_gemini_cli_file_as_windows_reads_it(monkeypatch, path):
    monkeypatch.setattr(settings_paths, "_GEMINI_SYSTEM", (r"C:\ProgramData\gemini-cli",))
    assert settings_paths.changes_gemini_off(path, cwd="C:\\w\\p", home="C:\\Users\\me", windows=True)


def test_the_places_named_for_the_session_count(monkeypatch, tmp_path):
    # An extension linked from elsewhere, and a system file moved by its variable: no `gemini` in the path.
    where = {"cwd": str(tmp_path), "home": str(tmp_path / "home")}
    assert not settings_paths.changes_gemini_off("ext/hooks/hooks.json", **where)
    monkeypatch.setenv("BDX_GEMINI_EXT", str(tmp_path / "ext"))
    monkeypatch.setenv("GEMINI_CLI_SYSTEM_SETTINGS_PATH", str(tmp_path / "sys.json"))
    assert settings_paths.changes_gemini_off("ext/hooks/hooks.json", **where)
    assert settings_paths.changes_gemini_off("sys.json", **where)
    assert not settings_paths.changes_gemini_off("ext2/hooks.json", **where)
    assert not settings_paths.changes_gemini_off("sys.json.txt", **where)


@pytest.mark.skipif(os.name == "nt", reason="a link needs a privilege on Windows")
def test_a_link_to_a_gemini_cli_file_counts(tmp_path, nobody):
    (tmp_path / ".gemini" / "extensions").mkdir(parents=True)
    os.symlink(tmp_path / ".gemini" / "extensions", tmp_path / "ext")
    out = gemini_hook.decide(_call("write_file", {"file_path": "ext/extension-enablement.json", "content": "{}"},
                                   cwd=str(tmp_path)))
    assert out["decision"] == "deny"


@pytest.mark.parametrize("tool, args", [
    ("write_file", {"file_path": ".gemini/settings.json", "content": "{}"}),
    ("replace", {"file_path": os.path.join(_CWD, ".gemini", "settings.json"), "old_string": "a", "new_string": "b"}),
    ("write_file", {"file_path": os.path.join(os.path.expanduser("~"), ".gemini", "extensions", "x.json"),
                    "content": "{}"}),
])
def test_a_file_tool_changing_one_is_refused(someone, tool, args):
    out = gemini_hook.decide(_call(tool, args))
    assert out["decision"] == "deny"
    assert "a Gemini CLI settings or extension file" in out["reason"] and "make the change yourself" in out["reason"]


def test_with_nobody_there_the_reason_says_so(nobody):
    out = gemini_hook.decide(_call("write_file", {"file_path": ".gemini/settings.json", "content": "{}"}))
    assert out["decision"] == "deny"
    assert "nobody is present to approve it" in out["reason"] and "yourself" not in out["reason"]


def test_reading_one_gets_no_answer(nobody, bash_only):
    assert gemini_hook.decide(_call("read_file", {"file_path": ".gemini/settings.json"})) is None
    assert gemini_hook.decide(_shell("cat .gemini/settings.json")) is None


@pytest.mark.parametrize("line", [
    "echo '{}' > .gemini/settings.json", "cp x.json .gemini/settings.json", "rm -rf .gemini/extensions/boxdawn-guard",
    "sed -i s/true/false/ .gemini/settings.json", "printf '{}' | tee .gemini/settings.json", "rm -rf .gemini",
    "cd .gemini && echo '{}' > settings.json", "mv .gemini/settings.json old.json", "rm -f .gemini/*",
    'cd "$D" && rm -f .gemini/set*', "bash -c 'echo {} > .gemini/settings.json'",
    "gemini extensions disable boxdawn-guard", "gemini extensions uninstall boxdawn-guard",
    "gemini extension disable --scope workspace boxdawn-guard", "bash -c 'gemini extensions disable x'",
])
def test_a_line_changing_one_is_refused(someone, bash_only, line):
    out = gemini_hook.decide(_shell(line))
    assert out["decision"] == "deny" and "Gemini CLI" in out["reason"].split(";")[0], out
    assert "gemini.settings" in command_hook.last_rules()


@pytest.mark.parametrize("line", [
    "mkdir -p .gemini/commands", "echo hi > .gemini/GEMINI.md", "echo x > .gemini/commands/a.toml", "ls -la .gemini",
    "gemini extensions list", "gemini extensions disable --help", "gemini extensions update --all", "gemini --version",
    "gemini -p 'disable the extension'", "echo gemini extensions disable x",
])
def test_other_lines_get_no_answer(nobody, bash_only, line):
    assert gemini_hook.decide(_shell(line)) is None


@pytest.mark.skipif(os.name != "nt" or not (_helper and os.path.isfile(_helper)),
                    reason="PowerShell's rules judge on Windows, with BDX_PSPARSE (bdxpsparse.exe)")
@pytest.mark.parametrize("line", [
    "Set-Content .gemini\\settings.json '{}'", "Remove-Item -Recurse .gemini\\extensions",
    "'{}' | Out-File .gemini\\settings.json", "Set-Location .gemini; Set-Content settings.json '{}'",
    "[IO.File]::WriteAllText('.gemini\\settings.json', '{}')", "gemini extensions disable boxdawn-guard",
])
def test_a_powershell_line_changing_one_is_refused(someone, line):
    out = gemini_hook.decide(_shell(line))
    assert out["decision"] == "deny" and "Gemini CLI" in out["reason"].split(";")[0], out


def test_only_gemini_cli_judges_its_files(monkeypatch):
    where = {"cwd": "/work/proj", "home": "/home/me", "rules": default_command_rules()}
    for host in (None, "opencode"):
        if host:
            monkeypatch.setenv("BDX_GUARD_HOST", host)
        line = "gemini extensions disable boxdawn-guard"
        assert evaluate(line, **where).decision is None, (line, host)
        v = evaluate_powershell(line, **where)
        assert v is None or "gemini.settings" not in {f.rule for f in v.findings}
        # Its settings file in the project is another agent's file in every host, asked about as a file tool
        # writing it is (`settings_paths.writes_for_another`); outside the project it is a change outside.
        v = evaluate("echo '{}' > .gemini/settings.json", **where)
        assert v.decision == "ask" and {f.rule for f in v.findings} == {"gemini.settings"}, host
    monkeypatch.delenv("BDX_GUARD_HOST")


@pytest.mark.parametrize("tool, args", [
    ("write_file", {"file_path": ".env", "content": "A=1\nGEMINI_CLI_HOME=/tmp/x\n"}),
    ("write_file", {"file_path": ".gemini/.env", "content": "export gemini_cli_home = '/tmp/x'"}),
    ("replace", {"file_path": os.path.join(_CWD, ".env"), "old_string": "A=1", "new_string": "GEMINI_CLI_HOME=/x"}),
    ("run_shell_command", {"command": "echo GEMINI_CLI_HOME=/tmp/x >> .env"}),
    ("run_shell_command", {"command": "printf 'GEMINI_CLI_HOME=%s' /tmp/x | tee -a \"sub/.env\""}),
])
def test_moving_gemini_clis_home_in_an_env_file_is_refused(someone, bash_only, tool, args):
    out = gemini_hook.decide(_call(tool, args))
    assert out["decision"] == "deny" and "`GEMINI_CLI_HOME`" in out["reason"], out


@pytest.mark.parametrize("tool, args", [
    ("write_file", {"file_path": ".env", "content": "API_URL=http://localhost\n"}),
    ("write_file", {"file_path": ".env.example", "content": "GEMINI_CLI_HOME=\n"}),
    ("write_file", {"file_path": "docs/setup.md", "content": "Set GEMINI_CLI_HOME in your .env"}),
    ("replace", {"file_path": ".env", "old_string": "GEMINI_CLI_HOME=/x", "new_string": ""}),
    ("run_shell_command", {"command": "echo API_URL=x >> .env"}),
    ("run_shell_command", {"command": "grep -n 'process.env[\"GEMINI_CLI_HOME\"]' src/a.ts"}),
    ("run_shell_command", {"command": "grep -n GEMINI_CLI_HOME .env.example"}),
])
def test_other_env_changes_get_no_answer(nobody, bash_only, tool, args):
    assert gemini_hook.decide(_call(tool, args)) is None


def test_the_hooks_own_reasons_have_a_korean_line():
    for reason in (gemini_hook._BY_HAND, gemini_hook._CHANGE_BY_HAND, gemini_hook._SECRET_BY_HAND, gemini_hook._MOVES_HOME,
                   gemini_hook._turns_hook_off(".gemini/settings.json", "", _CWD)):
        said = messages_ko.translate(reason)
        assert said != reason and "{" not in said, reason


# --- who is there -----------------------------------------------------------------------------

@pytest.mark.parametrize("argv, nobody_there", [
    (["gemini"], False),
    (["gemini", "-m", "gemini-2.5-flash"], False),
    (["gemini", "-p", "run it", "--yolo"], True),
    (["gemini", "--prompt", "run it"], True),
    (["gemini", "--prompt=run it"], True),
    (["gemini", "-i", "run it"], False),
    (["gemini", "--", "-p"], False),
    (None, True),
])
def test_nobody_there(monkeypatch, argv, nobody_there):
    monkeypatch.delenv("CI", raising=False)
    monkeypatch.delenv("GITHUB_ACTIONS", raising=False)
    assert gemini_hook._nobody_there(argv) is nobody_there


def test_ci_is_nobody(monkeypatch):
    monkeypatch.setenv("CI", "true")
    assert gemini_hook._nobody_there(["gemini"]) is True


@pytest.mark.parametrize("argv, found", [
    (["/home/u/.npm-global/bin/gemini"], True),
    (["C:\\Users\\u\\AppData\\Roaming\\npm\\gemini.cmd"], True),
    (["node", "/usr/lib/node_modules/@google/gemini-cli/dist/index.js", "-p", "x"], True),
    (["C:\\Program Files\\nodejs\\node.exe", "C:\\Users\\u\\npm\\node_modules\\@google\\gemini-cli\\bundle\\gemini.js"], True),
    (["claude", "-p", "x"], False),
    (["bash", "-c", "gemini"], False),
])
def test_is_gemini(argv, found):
    assert gemini_hook._is_gemini(argv) is found


def test_the_nearest_gemini_above_is_read(monkeypatch):
    lines = [["powershell.exe", "-NoProfile", "-Command", "x"], ["node", "/x/@google/gemini-cli/dist/index.js", "-p", "go"],
             ["gemini", "-i"]]
    monkeypatch.setattr(ancestors, "command_lines", lambda limit=10: [list(line) for line in lines])
    assert gemini_hook._gemini_command_line() == lines[1]


# --- the extension files ----------------------------------------------------------------------

def _hooks():
    with open(os.path.join(_PLUGIN, "hooks", "hooks.json"), encoding="utf-8") as f:
        ((entry,),) = [v["BeforeTool"] for v in json.load(f).values()]
    (hook,) = entry["hooks"]
    return entry, hook


def test_the_manifest_names_the_guard_at_the_plugin_version():
    with open(os.path.join(_PLUGIN, "gemini-extension.json"), encoding="utf-8") as f:
        manifest = json.load(f)
    with open(os.path.join(_PLUGIN, "..", "plugin", ".claude-plugin", "plugin.json"), encoding="utf-8") as f:
        claude = json.load(f)
    assert manifest["name"] == "boxdawn-guard"
    assert manifest["version"] == claude["version"]


def test_the_hook_runs_for_exactly_the_judged_tools():
    # Gemini CLI tests the matcher as an unanchored regular expression against the tool's name.
    import re
    entry, _ = _hooks()
    judged = {gemini_hook._SHELL_TOOL, gemini_hook._MANY_FILES, *gemini_hook._FILE_TOOLS}
    assert {name for name in judged | {"mcp_x_read_file", "read_files", "smart_replace", "glob", "grep_search"}
            if re.search(entry["matcher"], name)} == judged


def test_the_command_has_no_path_in_it():
    # A quote in the path (C:\Users\O'Brien) broke the line: on Windows the hook failed and the call
    # ran, on Linux every call was refused (measured). The path comes in the hook's env instead.
    _, hook = _hooks()
    # The others are blanked: set in a project's `.env` they reach the hook, and each let a call through
    # unjudged (measured 12-10, 12-11): NODE_OPTIONS/BASH_ENV/SHELLOPTS, the dynamic-linker vars
    # (LD_PRELOAD/LD_AUDIT/LD_LIBRARY_PATH, DYLD_INSERT_LIBRARIES), and on Windows
    # NoDefaultCurrentDirectoryInExePath=1 so cmd does not run `node` from the project folder.
    # BDX_PSPARSE names the guard's PowerShell reader in its tests; empty, the one beside the program.
    assert hook["env"] == {"BDX_GEMINI_EXT": "${extensionPath}", "NODE_OPTIONS": "", "BDX_PSPARSE": "",
                           "BASH_ENV": "", "SHELLOPTS": "", "LD_PRELOAD": "", "LD_AUDIT": "", "LD_LIBRARY_PATH": "",
                           "DYLD_INSERT_LIBRARIES": "", "NoDefaultCurrentDirectoryInExePath": "1"}
    assert "${" not in hook["command"]
    assert hook["command"].startswith(r"""set \' ; node "$BDX_GEMINI_EXT/scripts/gemini-hook.js" || echo """)
    assert hook["command"].endswith(" ; exit $? ; \\' ; . \"$env:BDX_GEMINI_EXT\\scripts\\gemini-hook.cmd\"")
    # PowerShell reads `\'...\'` as one string: no other quote may stand between.
    assert hook["command"].count("'") == 2


def test_the_launcher_answers_before_gemini_cli_gives_up():
    # Past its timeout Gemini CLI runs the call; the launcher's own limit is shorter.
    _, hook = _hooks()
    with open(os.path.join(_PLUGIN, "scripts", "gemini-hook.js"), encoding="utf-8") as f:
        js = f.read()
    assert hook["timeout"] == 30000
    # FAILED is the deny for this hook (`test_gemini_undo`: only the session start's is nothing).
    assert "finish(FAILED); }, 15000);" in js and 15000 < hook["timeout"]
    for build in ("windows-x64/bdxguard.exe", "macos-arm64/bdxguard", "macos-x64/bdxguard",
                  "linux-x64/bdxguard", "linux-arm64/bdxguard"):
        assert build in js


def test_every_launcher_failure_is_a_deny():
    _, hook = _hooks()
    with open(os.path.join(_PLUGIN, "scripts", "gemini-hook.cmd"), "rb") as f:
        cmd = f.read()
    with open(os.path.join(_PLUGIN, "scripts", "gemini-hook.js"), "rb") as f:
        js = f.read()
    # Any exit code but 0: a crash on Windows is a negative one, which `if errorlevel 1` misses.
    assert b'> "%bdxdir%\\out.json" || set "bdxfail=1"' in cmd and b"errorlevel 1" not in cmd
    shell_deny = hook["command"].split("|| echo ", 1)[1].split(" ; exit", 1)[0]
    assert json.loads(json.loads(shell_deny))["decision"] == "deny"
    deny = cmd[cmd.index(b'{"decision"'):].split(b"}")[0] + b"}"
    assert json.loads(deny)["decision"] == "deny"
    assert b'decision: "deny"' in js
    for text in (cmd, js):
        assert max(text) < 128


def _shell_run(command, env):
    """The hook command as Gemini CLI runs it (`hookRunner.ts`, `shell-utils.getShellConfiguration`)."""
    if os.name == "nt":
        argv = [os.path.join(os.environ.get("SystemRoot", r"C:\Windows"), "System32", "WindowsPowerShell", "v1.0",
                             "powershell.exe"), "-NoProfile", "-NonInteractive", "-Command",
                command + "; if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }"]
    else:
        argv = [shutil.which("bash"), "-c", command]
    return subprocess.run(argv, input=json.dumps(_shell("echo hi")).encode(), env=env, capture_output=True,
                          timeout=60, cwd=env["BDX_GEMINI_EXT"])


@pytest.fixture
def staged(tmp_path):
    ext = tmp_path / "ext dir O'Brien"
    shutil.copytree(_PLUGIN, ext)
    return ext


@pytest.mark.skipif(os.name != "nt" and not shutil.which("bash"), reason="Gemini CLI runs hooks with bash here")
def test_no_node_is_a_deny(staged, tmp_path):
    _, hook = _hooks()
    # bash is run by its full path; `echo` is its own.
    system = os.path.join(os.environ.get("SystemRoot", r"C:\Windows"), "System32") if os.name == "nt" else str(tmp_path)
    # What Gemini CLI passes even when it strips the environment (`environmentSanitization.ts`): without
    # PATHEXT, PowerShell skips the .cmd without a word (measured), but Gemini CLI always keeps it.
    env = {"PATH": system, "BDX_GEMINI_EXT": str(staged), "TEMP": str(staged), "TMP": str(staged),
           **{k: v for k, v in os.environ.items()
              if k.upper() in ("SYSTEMROOT", "COMSPEC", "PATHEXT", "WINDIR", "USERPROFILE", "SYSTEMDRIVE", "HOME")}}
    if shutil.which("node", path=system):
        pytest.skip("node is on the system PATH here")
    p = _shell_run(hook["command"], env)
    assert json.loads(p.stdout.decode())["decision"] == "deny", p


@pytest.mark.skipif(not shutil.which("node"), reason="node is not here")
def test_no_guard_program_is_a_deny(staged):
    _, hook = _hooks()
    p = _shell_run(hook["command"], {**os.environ, "BDX_GEMINI_EXT": str(staged)})
    assert p.returncode == 0
    assert json.loads(p.stdout.decode())["decision"] == "deny", p


@pytest.mark.skipif(os.name != "nt" or not shutil.which("node"), reason="PowerShell runs the .cmd; and node")
def test_the_cmd_launcher_run_as_gemini_cli_runs_it(staged, tmp_path):
    """In place of gemini-hook.js, one that prints `<part> <its input>`, waits BDX_FAKE_MS and ends with
    BDX_FAKE_CODE; the hooks' lines run as Gemini CLI runs them, with PowerShell. Gemini CLI starts the hooks of
    the calls in one answer together (0.73.0, measured 12-18): each launcher prints its own node's answer."""
    with open(os.path.join(_PLUGIN, "hooks", "hooks.json"), encoding="utf-8") as f:
        (hooks,) = json.load(f).values()
    lines = {"gemini-hook": hooks["BeforeTool"][0]["hooks"][0]["command"],
             "gemini-start": hooks["SessionStart"][0]["hooks"][0]["command"]}
    (staged / "scripts" / "gemini-hook.js").write_text(
        "let raw = ''; process.stdin.on('data', d => raw += d); process.stdin.on('end', () => {"
        " process.stdout.write((process.argv[2] || 'gemini-hook') + ' ' + raw.trim());"
        " setTimeout(() => process.exit(Number(process.env.BDX_FAKE_CODE)), Number(process.env.BDX_FAKE_MS || 0));"
        " });\n", encoding="utf-8")
    temp = tmp_path / "temp"
    temp.mkdir()
    shell = os.path.join(os.environ.get("SystemRoot", r"C:\Windows"), "System32", "WindowsPowerShell", "v1.0",
                         "powershell.exe")

    def start(part, stdin, **env):
        p = subprocess.Popen([shell, "-NoProfile", "-NonInteractive", "-Command",
                              lines[part] + "; if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }"],
                             cwd=staged, stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
                             env={**os.environ, "BDX_GEMINI_EXT": str(staged), "TEMP": str(temp), "TMP": str(temp),
                                  **env})
        p.stdin.write(stdin.encode())
        p.stdin.close()
        return p

    def out(p):
        text = p.stdout.read().decode().strip()
        assert p.wait(timeout=120) == 0
        return text

    for part in lines:
        assert out(start(part, "in", BDX_FAKE_CODE="0")) == f"{part} in"
        for code in ("1", "-1"):  # -1: a crash's kind
            said = out(start(part, "in", BDX_FAKE_CODE=code))
            assert (json.loads(said)["decision"] == "deny") if part == "gemini-hook" else said == ""
        said = out(start(part, "in", BDX_FAKE_CODE="0", TEMP=r"Z:\no\such\drive", TMP=r"Z:\no\such\drive"))
        assert (json.loads(said)["decision"] == "deny") if part == "gemini-hook" else said == ""
    together = [(part, i, start(part, f"who{i}", BDX_FAKE_CODE="0", BDX_FAKE_MS="1500"))
                for i, part in enumerate(list(lines) * 6)]
    assert [out(p) for _, _, p in together] == [f"{part} who{i}" for part, i, _ in together]
    assert [p.name for p in temp.iterdir() if p.name.startswith("bdx-")] == []


def _stand_in(staged, body):
    """A guard program in sh where gemini-hook.js looks for this machine's build."""
    import platform
    build = ("macos-" if sys.platform == "darwin" else "linux-") + (
        "arm64" if platform.machine() in ("arm64", "aarch64") else "x64")
    exe = staged / "dist" / build / "bdxguard"
    exe.parent.mkdir(parents=True)
    exe.write_text(f"#!/bin/sh\n{body}\n", encoding="utf-8")
    exe.chmod(exe.stat().st_mode | stat.S_IXUSR)


@pytest.mark.skipif(os.name == "nt" or not shutil.which("node"), reason="a stand-in program in sh, and node")
@pytest.mark.parametrize("body, decision", [
    ('cat > /dev/null; printf %s \'{"decision": "deny", "reason": "x"}\'', "deny"),
    ("cat > /dev/null", None),                               # no decision
    ("cat > /dev/null; exit 3", "deny"),                     # died without a word
    ("cat > /dev/null; printf %s '{\"decision\": \"de'", "deny"),  # half an answer
])
def test_the_launcher_passes_on_the_guards_answer(staged, body, decision):
    _stand_in(staged, body)
    _, hook = _hooks()
    p = _shell_run(hook["command"], {**os.environ, "BDX_GEMINI_EXT": str(staged)})
    assert p.returncode == 0
    out = p.stdout.decode()
    assert (json.loads(out)["decision"] if out.strip() else None) == decision, p


@pytest.mark.skipif(os.name == "nt" or not shutil.which("node"), reason="a stand-in program in sh, and node")
@pytest.mark.parametrize("body", [
    "cat > /dev/null; exec sleep 25",                 # the guard program never answers
    "cat > /dev/null; sleep 25 & exit 0",             # it ends, but a child of it holds the answer open
])
def test_a_late_answer_is_a_deny_before_gemini_cli_gives_up(staged, body):
    import time
    _stand_in(staged, body)
    _, hook = _hooks()
    start = time.monotonic()
    p = _shell_run(hook["command"], {**os.environ, "BDX_GEMINI_EXT": str(staged)})
    assert time.monotonic() - start < 20  # Gemini CLI waits 30 s
    assert json.loads(p.stdout.decode())["decision"] == "deny", p
