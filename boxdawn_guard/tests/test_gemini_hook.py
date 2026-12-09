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

from boxdawn_guard import ancestors, codex_hook, gemini_hook

_CWD = "C:\\work\\proj" if os.name == "nt" else "/work/proj"
_helper = os.environ.get("BDX_PSPARSE")
_PLUGIN = os.path.join(os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__)))), "plugin-gemini")


@pytest.fixture(autouse=True)
def _english(monkeypatch):
    monkeypatch.setenv("CLAUDE_PLUGIN_OPTION_LANGUAGE", "English")
    monkeypatch.setenv("CLAUDE_PLUGIN_OPTION_UNDO", "false")
    monkeypatch.setenv("CLAUDE_PLUGIN_OPTION_JUDGMENT_LOG", "false")
    monkeypatch.delenv("CLAUDE_PLUGIN_OPTION_KEEP_SECRETS_OUT_OF_GREP", raising=False)
    monkeypatch.delenv("CLAUDE_PLUGIN_DATA", raising=False)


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
    out = gemini_hook.decide(_call("read_file", {"file_path": os.path.join(_CWD, ".env")}))
    assert out["decision"] == "deny"
    assert ".env" in out["reason"] and "after `!`" in out["reason"]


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
    assert hook["env"] == {"BDX_GEMINI_EXT": "${extensionPath}"}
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
    assert "finish(DENY); }, 15000);" in js and 15000 < hook["timeout"]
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
    assert b'if not "%errorlevel%"=="0"' in cmd and b"errorlevel 1" not in cmd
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
