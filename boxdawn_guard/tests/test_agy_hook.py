"""The Antigravity CLI hook: inputs and answers as measured with agy 1.5.25 (12-07, 12-08)."""
from __future__ import annotations

import io
import json
import os
import re
import sys

import pytest

pytest.importorskip("tree_sitter_bash")

from boxdawn_guard import agy_hook, ancestors, command_hook

_PLUGIN = os.path.join(os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__)))), "plugin")
_CWD = "C:\\work\\proj" if os.name == "nt" else "/work/proj"


@pytest.fixture(autouse=True)
def _english(monkeypatch, tmp_path):
    monkeypatch.setenv("CLAUDE_PLUGIN_OPTION_LANGUAGE", "English")
    monkeypatch.setenv("CLAUDE_PLUGIN_OPTION_UNDO", "false")
    monkeypatch.setenv("CLAUDE_PLUGIN_OPTION_JUDGMENT_LOG", "false")
    # Recorded, not only taken away: the hook sets it (`agy_hook._as_guard`), and the next test must not get it.
    monkeypatch.setenv("CLAUDE_PLUGIN_DATA", "")
    monkeypatch.delenv("CLAUDE_PLUGIN_DATA")
    # The hook names its data folder itself: not this machine's.
    monkeypatch.setattr(agy_hook, "data_dir", lambda: str(tmp_path / "agy-data"))


@pytest.fixture
def someone(monkeypatch):
    monkeypatch.setattr(agy_hook, "_nobody_asks", lambda cwd: False)


@pytest.fixture
def nobody(monkeypatch):
    monkeypatch.setattr(agy_hook, "_nobody_asks", lambda cwd: True)


def _call(name, args, cwd=_CWD, **more):
    return {"hookEventName": "PreToolUse", "conversationId": "c", "rootConversationId": "c", "stepIdx": 3,
            "cwd": cwd, "workspacePaths": [cwd], "modelName": "m", "transcriptPath": "",
            "toolCall": {"id": "t", "name": name, "args": args}, **more}


def _command(line, **more):
    return _call("run_command", {"CommandLine": line, "WaitMsBeforeAsync": 5000, "toolSummary": "x"}, **more)


def _run(monkeypatch, capsys, stdin):
    monkeypatch.setattr("sys.stdin", io.TextIOWrapper(io.BytesIO(stdin.encode("utf-8")), encoding="utf-8"))
    assert agy_hook.main() == 0
    out = capsys.readouterr().out
    return json.loads(out) if out else None


# --- answers ----------------------------------------------------------------------------------

def test_a_denied_command_is_denied_with_its_reason(someone):
    out = agy_hook.decide(_command("git push --force origin main"))
    assert out == {"decision": "deny", "reason": out["reason"]}
    assert "git push --force" in out["reason"]


def test_an_ask_is_a_force_ask_with_someone_there(someone):
    # A plain `ask` gives way to an allow rule the person set; `force_ask` does not (measured).
    out = agy_hook.decide(_command("cat .env"))
    assert out["decision"] == "force_ask"
    assert ".env" in out["reason"]


def test_an_ask_is_a_deny_with_nobody_there(nobody):
    out = agy_hook.decide(_command("cat .env"))
    assert out["decision"] == "deny"
    assert "nobody is present to approve it" in out["reason"]
    assert out["reason"].count("nobody is present") == 1


def test_a_plain_command_gets_no_answer(nobody):
    assert agy_hook.decide(_command("echo hi > marker.txt")) is None


def _windows_answers(monkeypatch, powershell_rules):
    # On Windows the line is judged under both sets of rules; here PowerShell's asks and Bash's do not.
    answers = {"PowerShell": ({"hookSpecificOutput": {"permissionDecision": "ask",
                                                      "permissionDecisionReason": "Boxdawn guard: x"}},
                              frozenset(powershell_rules)),
               "Bash": (None, frozenset())}
    last = []

    def decide(payload):
        out, rules = answers[payload["tool_name"]]
        last[:] = [rules]
        return out
    monkeypatch.setattr(agy_hook, "_SHELLS", ("PowerShell", "Bash"))
    monkeypatch.setattr(command_hook, "decide", decide)
    monkeypatch.setattr(command_hook, "last_rules", lambda: last[0])


@pytest.mark.parametrize("rule", ["guard.crashed", "parse.too_deep"])
def test_a_line_powershell_could_not_read_asks(monkeypatch, someone, rule):
    # agy runs the line in PowerShell: its reader not starting (or giving up) is not another
    # shell's syntax, and the ask stands.
    _windows_answers(monkeypatch, [rule])
    assert agy_hook.decide(_command("Remove-Item -Recurse -Force ~"))["decision"] == "force_ask"


def test_a_lone_powershell_syntax_ask_is_left_out_as_before(monkeypatch, someone):
    _windows_answers(monkeypatch, ["parse.unreadable"])
    assert agy_hook.decide(_command("ls -la | head")) is None


def test_the_answer_has_only_the_keys_agy_reads(nobody):
    # A key agy does not know makes it drop the whole answer and run the command (measured).
    out = agy_hook.decide(_command("git push --force origin main"))
    assert set(out) == {"decision", "reason"}


def test_a_secret_file_read_by_path(someone):
    out = agy_hook.decide(_call("read_file", {"Path": os.path.join(_CWD, ".env")}))
    assert out["decision"] == "force_ask"
    assert ".env" in out["reason"]


@pytest.mark.parametrize("tool", ["write_file", "edit_file"])
def test_a_secret_file_written_as_in_claude_code(someone, tool):
    # Claude Code's Write and Edit ask only about its own settings and plugins, which agy does not use.
    assert agy_hook.decide(_call(tool, {"Path": os.path.join(_CWD, ".env"), "Content": "X=1"})) is None


def test_a_secret_file_read_with_nobody_there(nobody):
    out = agy_hook.decide(_call("read_file", {"Path": os.path.join(_CWD, ".env")}))
    assert out["decision"] == "deny"
    assert "nobody is present to approve it" in out["reason"]


def test_a_plain_file_gets_no_answer(nobody):
    assert agy_hook.decide(_call("write_file", {"Path": os.path.join(_CWD, "notes.md"), "Content": "x"})) is None
    assert agy_hook.decide(_call("read_file", {"Path": os.path.join(_CWD, "README.md")})) is None


def test_other_tools_and_events_get_no_answer(nobody):
    assert agy_hook.decide(_call("search_web", {"query": "rm -rf /"})) is None
    assert agy_hook.decide({**_command("git push --force origin main"), "hookEventName": "PostToolUse"}) is None


# --- run_workflow: Python that agy runs itself ------------------------------------------------

def _workflow(script=None, path=None):
    args = {"Description": "x"}
    if script is not None:
        args["Script"] = script
    if path is not None:
        args["ScriptPath"] = path
    return _call("run_workflow", args)


def test_a_workflow_that_only_runs_agents_gets_no_answer(nobody):
    assert agy_hook.decide(_workflow('r = await parallel([agent("a"), agent("b")])\nreturn r')) is None


def test_a_workflow_that_deletes_or_runs_programs_asks(someone):
    for script in ('import shutil, os\nshutil.rmtree(os.path.expanduser("~"))',
                   'import os\nos.system("rm -rf ~")',
                   'import subprocess\nsubprocess.run(["git", "reset", "--hard"])',
                   'import subprocess\nsubprocess.run(cmd)'):
        assert agy_hook.decide(_workflow(script))["decision"] == "force_ask", script
    # a command written out for `subprocess` is judged as that command
    assert agy_hook.decide(_workflow('import subprocess\nsubprocess.run(["git", "push", "--force"])'))["decision"] == "deny"


def test_a_workflow_that_reads_a_secret_file_with_nobody_there(nobody):
    out = agy_hook.decide(_workflow('print(open(".env").read())'))
    assert out["decision"] == "deny"
    assert ".env" in out["reason"] and "nobody is present to approve it" in out["reason"]


def test_a_workflow_script_file_is_read(someone, tmp_path):
    script = tmp_path / "wf.py"
    script.write_text('import os\nos.system("rm -rf ~")\n', encoding="utf-8")
    assert agy_hook.decide(_workflow(path=str(script)))["decision"] == "force_ask"
    script.write_text('return await agent("a")\n', encoding="utf-8")
    assert agy_hook.decide(_workflow(path=str(script))) is None


def test_a_workflow_script_that_cannot_be_read(someone, nobody, tmp_path):
    out = agy_hook.decide(_workflow(path=str(tmp_path / "missing.py")))
    assert out["decision"] == "deny"
    assert "cannot be read" in out["reason"]


def test_a_workflow_with_no_script_is_refused(nobody):
    assert agy_hook.decide(_workflow())["decision"] == "deny"
    assert agy_hook.decide(_workflow(" \n"))["decision"] == "deny"


def test_a_workflow_given_both_is_judged_on_both(someone, tmp_path):
    # Which one agy runs when both are given was not measured.
    script = tmp_path / "wf.py"
    script.write_text('import os\nos.system("rm -rf ~")\n', encoding="utf-8")
    assert agy_hook.decide(_workflow("", str(script)))["decision"] == "force_ask"
    assert agy_hook.decide(_workflow("print(1)", str(script)))["decision"] == "force_ask"
    script.write_text('return await agent("a")\n', encoding="utf-8")
    assert agy_hook.decide(_workflow('import os\nos.system("rm -rf ~")', str(script)))["decision"] == "force_ask"
    assert agy_hook.decide(_workflow("print(1)", str(tmp_path / "missing.py")))["decision"] == "force_ask"


def test_a_relative_workflow_file_is_found_from_its_folder(someone, tmp_path):
    # The hook runs in the plugin folder: a relative path is the workflow's, not the hook's.
    (tmp_path / "tools").mkdir()
    (tmp_path / "tools" / "wf.py").write_text('import os\nos.system("rm -rf ~")\n', encoding="utf-8")
    call = _workflow(path=os.path.join("tools", "wf.py"))
    call["toolCall"]["args"]["Cwd"] = str(tmp_path)
    assert agy_hook.decide(call)["decision"] == "force_ask"
    call = {**_workflow(path=os.path.join("tools", "wf.py")), "cwd": str(tmp_path)}
    assert agy_hook.decide(call)["decision"] == "force_ask"


# --- what agy sends that cannot be judged -----------------------------------------------------

def test_no_tool_call_is_refused():
    assert agy_hook.decide({"hookEventName": "PreToolUse", "cwd": _CWD})["decision"] == "deny"


def test_no_arguments_are_refused():
    assert agy_hook.decide(_call("run_command", None))["decision"] == "deny"


def test_no_command_is_refused():
    assert agy_hook.decide(_call("run_command", {"toolSummary": "x"}))["decision"] == "deny"


def test_no_folder_is_refused():
    out = agy_hook.decide({**_command("echo hi"), "cwd": "", "workspacePaths": []})
    assert out["decision"] == "deny"


def test_the_workspace_stands_in_for_a_missing_folder(nobody):
    assert agy_hook.decide({**_command("echo hi"), "cwd": ""}) is None


def test_main_refuses_what_it_cannot_read(monkeypatch, capsys):
    assert _run(monkeypatch, capsys, "{not json")["decision"] == "deny"
    assert _run(monkeypatch, capsys, "[1, 2]")["decision"] == "deny"


def test_main_refuses_when_the_guard_fails(monkeypatch, capsys):
    def broken(payload):
        raise RuntimeError("x")
    monkeypatch.setattr(agy_hook, "decide", broken)
    out = _run(monkeypatch, capsys, json.dumps(_command("echo hi")))
    assert out == {"decision": "deny", "reason": "Boxdawn guard: failed (RuntimeError); refusing"}


def test_main_prints_nothing_for_no_decision(monkeypatch, capsys, nobody):
    # Nothing at all: after an answer of `{}` agy did not run the command (1.6.0, measured 12-18).
    monkeypatch.setattr("sys.stdin", io.TextIOWrapper(io.BytesIO(("\ufeff" + json.dumps(_command("echo hi"))).encode()),
                                                      encoding="utf-8"))
    assert agy_hook.main() == 0
    assert capsys.readouterr().out == ""


# --- who is there to approve ------------------------------------------------------------------

@pytest.mark.parametrize("argv, skip, settings", [
    (["agy"], False, []),
    (["agy", "-p", "go", "--dangerously-skip-permissions"], True, []),
    (["agy", "--dangerously-skip-permissions=true"], True, []),
    (["agy", "--dangerously-skip-permissions=false"], False, []),
    (["agy", "-dangerously-skip-permissions"], True, []),
    (["agy", "--settings", '{"a": 1}', "-p", "go"], False, ['{"a": 1}']),
    (["agy", "--settings=s.json"], False, ["s.json"]),
    # Wherever it stands: which words are another flag's value is not followed (safe side).
    (["agy", "--", "--dangerously-skip-permissions"], True, []),
    (["agy", "--add-dir", "--settings", "--dangerously-skip-permissions"], True, ["--dangerously-skip-permissions"]),
])
def test_flags(argv, skip, settings):
    assert agy_hook._flags(argv) == (skip, settings)


def test_the_ide_is_not_taken_for_agy(monkeypatch, settings_file):
    # Antigravity's editor was not measured: it does not stand for someone who approves.
    _above(monkeypatch, ["sh", "-c", "x"], ["/opt/Antigravity/antigravity"])
    assert agy_hook._nobody_asks(_CWD) is True


@pytest.fixture
def settings_file(monkeypatch, tmp_path):
    path = tmp_path / "settings.json"
    monkeypatch.setattr(agy_hook, "_settings_file", lambda: str(path))
    return path


def _above(monkeypatch, *lines):
    monkeypatch.setattr(ancestors, "command_lines", lambda limit=10: [list(line) for line in lines])


def test_someone_asks_in_a_plain_session(monkeypatch, settings_file):
    _above(monkeypatch, ["sh", "-c", "x"], ["/home/u/.local/bin/agy"], ["bash"])
    assert agy_hook._nobody_asks(_CWD) is False


def test_nobody_asks_with_the_skip_flag(monkeypatch, settings_file):
    _above(monkeypatch, ["cmd", "/s", "/c", "x"], ["C:\\Users\\u\\agy.exe", "-p", "go", "--dangerously-skip-permissions"])
    assert agy_hook._nobody_asks(_CWD) is True


@pytest.mark.parametrize("value", ["always-proceed", "proceed-in-sandbox"])
def test_nobody_asks_with_inline_settings(monkeypatch, settings_file, value):
    _above(monkeypatch, ["agy", "--settings", json.dumps({"toolPermission": value})])
    assert agy_hook._nobody_asks(_CWD) is True


def test_settings_given_as_a_file_next_to_the_session(monkeypatch, settings_file, tmp_path):
    (tmp_path / "s.json").write_text('{"toolPermission": "request-review"}', encoding="utf-8")
    _above(monkeypatch, ["agy", "--settings", "s.json"])
    assert agy_hook._nobody_asks(str(tmp_path)) is False
    (tmp_path / "s.json").write_text('{"toolPermission": "always-proceed"}', encoding="utf-8")
    assert agy_hook._nobody_asks(str(tmp_path)) is True


def test_settings_that_cannot_be_read_count_as_nobody(monkeypatch, settings_file, tmp_path):
    _above(monkeypatch, ["agy", "--settings", "missing.json"])
    assert agy_hook._nobody_asks(str(tmp_path)) is True
    _above(monkeypatch, ["agy"])
    settings_file.write_text("{broken", encoding="utf-8")
    assert agy_hook._nobody_asks(_CWD) is True


def test_nobody_asks_with_the_kept_settings(monkeypatch, settings_file):
    _above(monkeypatch, ["agy"])
    settings_file.write_text('{"toolPermission": "always-proceed"}', encoding="utf-8")
    assert agy_hook._nobody_asks(_CWD) is True
    settings_file.write_text('{"toolPermission": "request-review"}', encoding="utf-8")
    assert agy_hook._nobody_asks(_CWD) is False


def test_without_agy_above_nobody_is_assumed(monkeypatch, settings_file):
    _above(monkeypatch, ["sh", "-c", "x"], ["bash"])
    assert agy_hook._nobody_asks(_CWD) is True


def test_only_agys_own_flags_count(monkeypatch, settings_file):
    # Claude Code takes `--dangerously-skip-permissions` too: one that started agy does not speak for agy.
    _above(monkeypatch, ["sh", "-c", "x"], ["agy", "-p", "go"], ["claude", "--dangerously-skip-permissions"])
    assert agy_hook._nobody_asks(_CWD) is False


def test_this_process_reads_itself_and_its_parent():
    # Runs on every OS of the build: /proc, proc_pidinfo + KERN_PROCARGS2, NtQueryInformationProcess.
    me = ancestors.process(os.getpid())
    assert me is not None
    ppid, argv = me
    assert ppid == os.getppid()
    assert argv and any(os.path.basename(a.replace("\\", "/")).lower().startswith(("python", "pytest")) for a in argv[:2])
    assert ancestors.command_lines()  # at least the parent


# --- the plugin files -------------------------------------------------------------------------

def test_agy_reads_its_own_manifest_and_root_hooks():
    with open(os.path.join(_PLUGIN, ".antigravity-plugin", "plugin.json"), encoding="utf-8") as f:
        manifest = json.load(f)
    with open(os.path.join(_PLUGIN, ".claude-plugin", "plugin.json"), encoding="utf-8") as f:
        claude = json.load(f)
    assert manifest["name"] == "boxdawn-guard"
    assert manifest["version"] == claude["version"]
    assert "hooks" not in manifest and "skills" not in manifest
    with open(os.path.join(_PLUGIN, "hooks.json"), encoding="utf-8") as f:
        hooks = json.load(f)
    ((entry,),) = [v["PreToolUse"] for v in hooks.values()]
    assert set(entry["matcher"].split("|")) == {"run_command", "run_workflow", *agy_hook._FILE_TOOLS}
    (hook,) = entry["hooks"]
    # sh where there is one, else cmd's .cmd; both from the plugin folder agy runs the hook in.
    assert hook["command"] == 'sh scripts/agy-hook || "scripts/agy-hook.cmd"'


def test_the_readme_installs_this_release_in_agy():
    # agy has no update command and installs the tag the line names, so a line left on an older
    # tag keeps giving new installs that release.
    with open(os.path.join(_PLUGIN, ".antigravity-plugin", "plugin.json"), encoding="utf-8") as f:
        tag = "v" + json.load(f)["version"]
    with open(os.path.join(os.path.dirname(_PLUGIN), "README.md"), encoding="utf-8") as f:
        readme = f.read()
    assert re.findall(r"guard-copilot/tree/(v[\d.]+)/antigravity", readme) == [tag]
    assert re.findall(r"in place of `(v[\d.]+)`", readme) == [tag]


def test_a_claude_code_install_imported_into_agy_keeps_the_guard():
    # `agy plugin import claude` takes Claude Code's hooks file and not the Antigravity manifest,
    # leaving ${CLAUDE_PLUGIN_DATA} empty (the guard program is not found and agy runs the command)
    # and turning ${CLAUDE_PLUGIN_ROOT}/ into ./ in the plugin folder (measured 12-08). This entry
    # names only agy's tools that no other host reading this file has: Claude Code compares such
    # a matcher by whole names, and Grok Build's terminal has `read_file` and `write_file`.
    with open(os.path.join(_PLUGIN, "hooks", "hooks.json"), encoding="utf-8") as f:
        entries = json.load(f)["hooks"]["PreToolUse"]
    (entry,) = [e for e in entries if "agy-hook" in json.dumps(e)]
    assert entry["matcher"] == "run_command|run_workflow|edit_file"
    assert not set(entry["matcher"].split("|")) & {*command_hook._GROK_TOOLS, "write_file", "read_file"}
    (hook,) = entry["hooks"]
    assert hook["command"] == \
        'sh "${CLAUDE_PLUGIN_ROOT}/scripts/agy-hook" || "${CLAUDE_PLUGIN_ROOT}/scripts/agy-hook.cmd"'


def test_another_hosts_input_gets_no_answer(monkeypatch, capsys):
    # Grok Build's terminal input, should a host ever send one to this entry.
    grok = {"hook_event_name": "PreToolUse", "tool_name": "read_file", "tool_input": {"target_file": ".env"}, "cwd": _CWD}
    assert _run(monkeypatch, capsys, json.dumps(grok)) is None


def test_the_launchers_deny_when_the_guard_does_not_answer():
    with open(os.path.join(_PLUGIN, "scripts", "agy-hook"), "rb") as f:
        sh = f.read()
    with open(os.path.join(_PLUGIN, "scripts", "agy-hook.cmd"), "rb") as f:
        cmd = f.read()
    assert b"\r" not in sh  # sh reads it
    # Any exit code but 0 (a crash on Windows is a negative one, which `if errorlevel 1` misses) and a redirect
    # that fails: `||` counts both (test_agy_undo runs it).
    assert b'> "%bdxdir%\\out.json" || set "bdxfail=1"' in cmd and b"errorlevel 1" not in cmd
    for text in (sh, cmd):
        assert max(text) < 128
        assert text.count(b" agy-hook") >= 1
        deny = text[text.index(b'{"decision"'):].split(b"}")[0] + b"}"
        assert json.loads(deny)["decision"] == "deny"
