"""A line is decided within its time from the hook's start (`hook_time`): past it, what the
judging found by then, and an ask for the rest (a deny with nobody present). Should the judging
hold the hook longer still, a timer answers in its place. Every entry answers, and exits 0."""
from __future__ import annotations

import io
import json
import os
import subprocess
import sys
import threading
import time

import pytest

pytest.importorskip("tree_sitter_bash")

from boxdawn_guard import (  # noqa: E402
    agy_hook, codex_hook, command_guard, command_hook, copilot_hook, cursor_hook, hook_time, opencode_hook,
)
from boxdawn_guard.command_guard import _LINE_TIME, Finding, Verdict, _LineTime, _TooLong, evaluate  # noqa: E402
from boxdawn_guard.command_rules_source import default_command_rules  # noqa: E402
from boxdawn_guard.powershell_guard import evaluate_powershell  # noqa: E402

RULES = default_command_rules()
TOO_LONG = "this line takes too long to read"
FUNCTIONS = "the functions this line calls are too many or too deep to read"
ROOT = os.path.normpath(os.path.join(os.path.dirname(command_hook.__file__), os.pardir))
_helper = os.environ.get("BDX_PSPARSE")
needs_helper = pytest.mark.skipif(not (_helper and os.path.isfile(_helper)),
                                  reason="BDX_PSPARSE (bdxpsparse.exe) not built")


@pytest.fixture(autouse=True)
def _english(monkeypatch):
    monkeypatch.setenv("CLAUDE_PLUGIN_OPTION_LANGUAGE", "English")
    monkeypatch.setenv("BDX_GUARD_HOST", "")  # the OpenCode hook sets it: put back after the test
    monkeypatch.delenv("CLAUDE_PLUGIN_DATA", raising=False)
    monkeypatch.setattr(hook_time, "_started", None)


@pytest.fixture
def past(monkeypatch):
    """The line's time is over before its judging starts."""
    monkeypatch.setattr(hook_time, "LINE_SECONDS", -1.0)


def judge(command, **kw):
    return evaluate(command, cwd="/home/u/proj", home="/home/u", rules=RULES, **kw)


def rules(verdict):
    return {f.rule for f in verdict.findings}


# ── the line's time ──────────────────────────────────────────────────────────

def test_a_line_past_its_time_is_asked_about(past):
    v = judge("ls")
    assert v.decision == "ask" and v.reasons == (TOO_LONG,) and rules(v) == {"parse.too_deep"}


def test_with_nobody_present_it_is_a_deny(past):
    v = judge("ls", unattended=True)
    assert v.decision == "deny" and v.escalated and "nobody is present to approve it" in v.reasons


def test_the_time_counts_from_when_the_hook_started():
    long_ago = time.monotonic() - hook_time.LINE_SECONDS - 1
    assert judge("ls", started=long_ago).reasons == (TOO_LONG,)
    assert judge("ls", started=time.monotonic()).decision is None


def _at(monkeypatch, name, then):
    """`then()` when the judging comes to the command `name`."""
    judged = command_guard._Judge._judge

    def at(self, n, args, depth, **kw):
        if n == name:
            then()
        return judged(self, n, args, depth, **kw)
    monkeypatch.setattr(command_guard._Judge, "_judge", at)


def _cut():
    raise _TooLong


def test_a_deny_found_before_the_time_ran_out_stays(monkeypatch):
    _at(monkeypatch, "stop_here", _cut)
    v = judge("rm -rf ~; stop_here")
    assert v.decision == "deny" and any(r.startswith("rm.") for r in rules(v))


def test_an_ask_found_before_the_time_ran_out_stays_beside_it(monkeypatch):
    _at(monkeypatch, "stop_here", _cut)
    v = judge("git reset --hard; stop_here")
    assert v.decision == "ask" and {"git.reset_hard", "parse.too_deep"} <= rules(v)


def test_a_reading_that_crashed_takes_nothing_from_what_was_found():
    none = Verdict(None, ())
    crashed = Verdict("ask", ("the guard could not read this command (X)",), (Finding("guard.crashed", "ask"),))
    deny = Verdict("deny", ("rm reaches outside the project: ~",), (Finding("rm.outside", "deny"),))
    for found in ([none, crashed, deny], [none, deny, crashed], [crashed, deny], [deny, crashed]):
        v = command_guard._found_and_asked(found, TOO_LONG, False)
        assert v.decision == "deny" and "rm.outside" in rules(v), found
    v = command_guard._found_and_asked([none, crashed], TOO_LONG, False)
    assert v.decision == "ask" and TOO_LONG in v.reasons
    assert command_guard._found_and_asked([none, crashed], TOO_LONG, True).decision == "deny"


@pytest.mark.parametrize("line", ["bash -c 'wait_here; ls'", "sh -c \"bash -c 'wait_here; ls'\"",
                                  "eval 'wait_here; ls'", "echo \"$(wait_here; ls)\""])
def test_code_the_line_runs_is_read_in_the_lines_own_time(monkeypatch, line):
    assert TOO_LONG not in judge(line).reasons
    monkeypatch.setattr(hook_time, "LINE_SECONDS", 0.3)
    _at(monkeypatch, "wait_here", lambda: time.sleep(0.5))
    assert TOO_LONG in judge(line).reasons


@needs_helper
def test_bash_a_powershell_line_runs_is_read_in_the_lines_own_time(monkeypatch):
    line = "bash -c 'wait_here; ls'"
    where = {"cwd": "C:\\work\\proj", "home": "C:\\Users\\u", "rules": RULES}
    assert TOO_LONG not in evaluate_powershell(line, **where).reasons
    monkeypatch.setattr(hook_time, "LINE_SECONDS", 3.0)
    _at(monkeypatch, "wait_here", lambda: time.sleep(3.5))
    assert TOO_LONG in evaluate_powershell(line, **where).reasons


def test_a_line_judged_inside_another_keeps_that_ones_time():
    token = _LINE_TIME.set(_LineTime(time.monotonic() - 1, []))
    try:
        with pytest.raises(_TooLong):
            judge("ls", started=time.monotonic())
    finally:
        _LINE_TIME.reset(token)


def test_nothing_looks_at_the_time_outside_a_lines_judging(past):
    command_guard._on_time()
    assert command_guard._time_left(20) == 20


def test_the_functions_reading_has_its_share_of_the_time(monkeypatch):
    line = "f() { echo hi; }; f"
    assert judge(line).decision is None
    monkeypatch.setattr(command_guard, "_INLINE_SECONDS", -1.0)
    v = judge(line)
    assert v.decision == "ask" and v.reasons == (FUNCTIONS,)
    assert judge(line, unattended=True).decision == "deny"


# ── every entry answers, the line's time over before it starts ───────────────

def _main(monkeypatch, capsys, main, payload):
    monkeypatch.setattr("sys.stdin", io.TextIOWrapper(io.BytesIO(json.dumps(payload).encode()), encoding="utf-8"))
    assert main() == 0
    out = capsys.readouterr().out
    return json.loads(out) if out else None


def _claude(tool, mode="default", **tool_input):
    return {"session_id": "s", "hook_event_name": "PreToolUse", "tool_name": tool, "tool_input": tool_input,
            "cwd": "/home/u/proj", "permission_mode": mode}


def _droid(tool, **tool_input):
    return {**_claude(tool, "auto-high", **tool_input), "transcript_path": "/home/u/.factory/sessions/s.jsonl"}


def _decision(out):
    return (out or {}).get("hookSpecificOutput", {}).get("permissionDecision")


@pytest.mark.parametrize("payload,expected", [
    (_claude("Bash", command="ls"), "ask"),
    (_claude("Bash", "bypassPermissions", command="ls"), "deny"),
    (_droid("Execute", command="ls"), "deny"),
    (_droid("ApplyPatch", input="*** Begin Patch\n*** Delete File: a.txt\n*** End Patch\n"), "deny"),
])
def test_claude_code_and_droid_answer_past_the_time(past, monkeypatch, capsys, payload, expected):
    out = _main(monkeypatch, capsys, command_hook.main, payload)
    assert _decision(out) == expected and TOO_LONG in out["hookSpecificOutput"]["permissionDecisionReason"]


@pytest.mark.parametrize("payload,expected", [
    (_claude("Read", file_path="/home/u/proj/.env"), "secret.read"),
    (_claude("Write", file_path="/home/u/proj/.claude/settings.json", content="{}"), "claude.settings"),
])
def test_file_tools_are_judged_as_ever_past_the_time(past, monkeypatch, capsys, payload, expected):
    out = _main(monkeypatch, capsys, command_hook.main, payload)
    assert _decision(out) == "ask" and command_hook.last_rules() == {expected}


@needs_helper
def test_a_powershell_line_is_asked_about_past_the_time(past, monkeypatch, capsys):
    out = _main(monkeypatch, capsys, command_hook.main, _claude("PowerShell", command="Get-ChildItem"))
    assert _decision(out) == "ask" and TOO_LONG in out["hookSpecificOutput"]["permissionDecisionReason"]


def _codex(mode):
    return {"session_id": "s", "turn_id": "t", "cwd": "/work/proj", "hook_event_name": "PreToolUse",
            "permission_mode": mode, "tool_name": "Bash", "tool_input": {"command": "ls"}}


@pytest.mark.parametrize("mode", ["default", "bypassPermissions"])
def test_codex_answers_past_the_time(past, monkeypatch, capsys, mode):
    # Codex takes no ask: a line not read in time is refused, as Codex refuses a hook past its limit.
    out = _main(monkeypatch, capsys, codex_hook.main, _codex(mode))
    assert _decision(out) == "deny" and TOO_LONG in out["hookSpecificOutput"]["permissionDecisionReason"]


def _cursor(event, **more):
    return {"conversation_id": "c", "hook_event_name": event, "workspace_roots": ["/C:/work/proj"], "cwd": "", **more}


def test_grok_build_answers_past_the_time(past, monkeypatch, capsys):
    out = _main(monkeypatch, capsys, cursor_hook.main, _cursor("beforeShellExecution", command="ls"))
    assert out["permission"] == "ask"
    out = _main(monkeypatch, capsys, cursor_hook.main, _cursor("beforeReadFile", file_path="/C:/work/proj/.env"))
    assert out["permission"] == "deny"  # a secret file, judged as ever


@pytest.mark.parametrize("nobody,expected", [(False, "force_ask"), (True, "deny")])
def test_antigravity_answers_past_the_time(past, monkeypatch, capsys, nobody, expected):
    monkeypatch.setattr(agy_hook, "_nobody_asks", lambda cwd: nobody)
    payload = {"hookEventName": "PreToolUse", "cwd": "/work/proj", "workspacePaths": ["/work/proj"],
               "toolCall": {"id": "t", "name": "run_command", "args": {"CommandLine": "ls"}}}
    assert _main(monkeypatch, capsys, agy_hook.main, payload)["decision"] == expected


@pytest.mark.parametrize("kind,expected", [("shell", "ask"), ("automation", "deny")])
def test_opencode_answers_past_the_time(past, monkeypatch, capsys, kind, expected):
    payload = {"host": "opencode", "api": 2, "kind": kind, "command": "ls", "cwd": "/work/proj",
               "project": "/work/proj"}
    assert _main(monkeypatch, capsys, opencode_hook.main, payload)["decision"] == expected


def test_copilot_answers_past_the_time(past, monkeypatch, capsys):
    payload = {"sessionId": "s", "cwd": "/work/proj", "toolName": "bash", "toolArgs": {"command": "ls"}}
    assert _main(monkeypatch, capsys, copilot_hook.main, payload)["permissionDecision"] == "ask"


# ── a host that judges the line under two shells ─────────────────────────────

def test_the_hook_tells_when_the_last_line_was_cut_short(monkeypatch):
    command_hook.decide(_claude("Bash", command="ls"))
    assert hook_time.CUT_SHORT not in command_hook.last_rules()
    _at(monkeypatch, "stop_here", _cut)
    command_hook.decide(_claude("Bash", command="ls; stop_here"))
    assert hook_time.CUT_SHORT in command_hook.last_rules()
    command_hook.decide(_claude("Bash", command="ls"))
    assert hook_time.CUT_SHORT not in command_hook.last_rules()
    monkeypatch.setattr(command_guard, "_INLINE_SECONDS", -1.0)
    command_hook.decide(_claude("Bash", command="f() { echo hi; }; f"))
    assert hook_time.CUT_SHORT in command_hook.last_rules()


@pytest.mark.parametrize("shell,other", [("Bash", "PowerShell"), ("PowerShell", "Bash")])
def test_an_ask_cut_short_in_one_shell_counts(shell, other):
    # The other shell's reading, whole, says nothing: the rest of the line was not read in this one.
    asked = {"permissionDecision": "ask", "permissionDecisionReason": TOO_LONG}
    assert codex_hook.counted_asks([(other, {}, frozenset()),
                                    (shell, asked, frozenset({"parse.too_deep", hook_time.CUT_SHORT}))])
    assert not codex_hook.counted_asks([(other, {}, frozenset()), (shell, asked, frozenset({"parse.too_deep"}))])


@needs_helper
@pytest.mark.parametrize("host", ["codex", "cursor", "opencode", "agy"])
def test_a_line_cut_short_in_one_shell_is_not_let_through(monkeypatch, capsys, host):
    for module in (codex_hook, cursor_hook, agy_hook):
        monkeypatch.setattr(module, "_SHELLS", ("PowerShell", "Bash"))
    monkeypatch.setattr(agy_hook, "_nobody_asks", lambda cwd: False)
    _at(monkeypatch, "stop_here", _cut)  # only the Bash rules come to it: PowerShell says nothing
    line = "stop_here"
    if host == "codex":
        for mode in ("default", "bypassPermissions"):
            payload = {**_codex(mode), "tool_input": {"command": line}}
            assert _decision(_main(monkeypatch, capsys, codex_hook.main, payload)) == "deny"
    elif host == "cursor":
        out = _main(monkeypatch, capsys, cursor_hook.main, _cursor("beforeShellExecution", command=line))
        assert out["permission"] == "ask"
    elif host == "opencode":
        payload = {"host": "opencode", "api": 2, "kind": "shell", "command": line, "cwd": "/work/proj",
                   "project": "/work/proj"}
        assert _main(monkeypatch, capsys, opencode_hook.main, payload)["decision"] == "ask"
    else:
        payload = {"hookEventName": "PreToolUse", "cwd": "/work/proj", "workspacePaths": ["/work/proj"],
                   "toolCall": {"id": "t", "name": "run_command", "args": {"CommandLine": line}}}
        assert _main(monkeypatch, capsys, agy_hook.main, payload)["decision"] == "force_ask"


def test_the_hooks_start_is_where_a_lines_time_counts_from(monkeypatch):
    monkeypatch.setattr(hook_time, "_started", time.monotonic() - hook_time.LINE_SECONDS - 1)
    out = command_hook.decide(_claude("Bash", command="ls"))
    assert _decision(out) == "ask" and TOO_LONG in out["hookSpecificOutput"]["permissionDecisionReason"]


def test_the_entry_notes_the_hooks_start_before_anything_else():
    with open(os.path.join(ROOT, "packaging", "guard_entry.py"), encoding="utf-8") as f:
        entry = f.read()
    assert entry.index("hook_time.start()") < entry.index("import os")


# ── the timer answers for judging that does not stop ─────────────────────────

@pytest.fixture
def stuck(monkeypatch):
    """Judging that never ends of itself: the timer's exit lets it go, and the test sees what was printed.
    The timer's time (0.05 s) counts from when that judging is entered, not from the hook's start: what a
    hook does before it judges (its input, its settings, whether somebody is present) once took longer
    than that on a busy machine, and the timer then gave the answer for a hook that does not know yet
    (`test_the_timer_answers_before_the_hook_knows_who_is_there`), not the one these tests are about."""
    exited, release, entered = threading.Event(), threading.Event(), threading.Event()
    monkeypatch.setattr(hook_time.os, "_exit", lambda code: (exited.set(), release.set()))
    monkeypatch.setattr(hook_time, "LINE_SECONDS", 0.05)
    monkeypatch.setattr(hook_time, "MARGIN_SECONDS", 0.0)

    class FromTheJudging(threading.Timer):
        def run(self):
            # Never entered: no answer from here. By then the test is over and `os._exit` is the real one.
            if entered.wait(10):
                super().run()
    monkeypatch.setattr(hook_time.threading, "Timer", FromTheJudging)

    def held(*_, **__):
        entered.set()
        release.wait(10)
        return Verdict(None, ())
    monkeypatch.setattr(command_hook, "evaluate", held)
    monkeypatch.setattr(command_hook, "evaluate_powershell", held)
    return exited


@pytest.mark.parametrize("main,payload,expected", [
    (command_hook.main, _claude("Bash", command="ls"), "ask"),
    (command_hook.main, _claude("Bash", "bypassPermissions", command="ls"), "deny"),
    (codex_hook.main, _codex("default"), "deny"),
])
def test_the_timer_answers_once_for_a_hook_that_does_not_stop(stuck, monkeypatch, capsys, main, payload, expected):
    out = _main(monkeypatch, capsys, main, payload)  # one answer only: `json.loads` reads one
    assert stuck.is_set() and _decision(out) == expected


def test_the_timer_answers_before_the_hook_knows_who_is_there(monkeypatch, capsys):
    """Past its time before it has read its input, the hook does not know yet whether somebody is present
    to be asked: the timer's answer is then a deny, in a mode where it would be an ask a moment later."""
    exited = threading.Event()
    monkeypatch.setattr(hook_time.os, "_exit", lambda code: exited.set())
    monkeypatch.setattr(hook_time, "LINE_SECONDS", 0.05)
    monkeypatch.setattr(hook_time, "MARGIN_SECONDS", 0.0)

    class Late(io.BytesIO):
        def read(self, *args):
            assert exited.wait(10)  # the input comes only after the timer has answered
            return super().read(*args)

    payload = json.dumps(_claude("Bash", command="ls")).encode()
    monkeypatch.setattr("sys.stdin", io.TextIOWrapper(Late(payload), encoding="utf-8"))
    assert command_hook.main() == 0
    out = json.loads(capsys.readouterr().out)  # one answer only
    assert _decision(out) == "deny" and TOO_LONG in out["hookSpecificOutput"]["permissionDecisionReason"]


@pytest.mark.parametrize("main,payload,key,expected", [
    (cursor_hook.main, _cursor("beforeShellExecution", command="ls"), "permission", "ask"),
    (agy_hook.main, {"hookEventName": "PreToolUse", "cwd": "/work/proj", "workspacePaths": ["/work/proj"],
                     "toolCall": {"id": "t", "name": "run_command", "args": {"CommandLine": "ls"}}}, "decision", "deny"),
    (opencode_hook.main, {"host": "opencode", "api": 2, "kind": "shell", "command": "ls", "cwd": "/work/proj",
                          "project": "/work/proj"}, "decision", "ask"),
    (copilot_hook.main, {"sessionId": "s", "cwd": "/work/proj", "toolName": "bash", "toolArgs": {"command": "ls"}},
     "permissionDecision", "deny"),
])
def test_the_timer_answers_in_the_other_hosts(stuck, monkeypatch, capsys, main, payload, key, expected):
    monkeypatch.setattr(agy_hook, "_nobody_asks", lambda cwd: False)
    out = _main(monkeypatch, capsys, main, payload)
    assert stuck.is_set() and out[key] == expected


@pytest.mark.parametrize("main,payload,said", [
    (command_hook.main, _claude("Read", file_path="/home/u/proj/.env"), lambda out: _decision(out)),
    (cursor_hook.main, _cursor("beforeReadFile", file_path="/C:/work/proj/.env"), lambda out: out["permission"]),
])
def test_no_timer_for_a_file_tool_its_host_gives_its_own_time(monkeypatch, capsys, main, payload, said):
    # The timer's answer there would be none, as when the guard fails: a slow answer is still the better one.
    exited = threading.Event()
    monkeypatch.setattr(hook_time.os, "_exit", lambda code: exited.set())
    monkeypatch.setattr(hook_time, "LINE_SECONDS", 0.05)
    monkeypatch.setattr(hook_time, "MARGIN_SECONDS", 0.0)
    judged = command_hook.evaluate_file_tool

    def slow(*a, **k):
        time.sleep(0.3)
        return judged(*a, **k)
    monkeypatch.setattr(command_hook, "evaluate_file_tool", slow)
    out = _main(monkeypatch, capsys, main, payload)
    assert not exited.is_set() and said(out) in ("ask", "deny")


def test_the_timer_gives_the_decision_made_by_then(monkeypatch):
    exited = threading.Event()
    monkeypatch.setattr(hook_time.os, "_exit", lambda code: exited.set())
    printed = io.StringIO()
    monkeypatch.setattr("sys.stdout", printed)
    answer = hook_time.Answer(lambda: {"late": True}, seconds=0.05)
    answer.decided({"made": True})
    assert exited.wait(5)
    assert json.loads(printed.getvalue()) == {"made": True}
    assert answer.say({"again": True}) is False and json.loads(printed.getvalue()) == {"made": True}


def test_the_hook_waits_for_the_timer_that_answers_to_end_the_program(monkeypatch):
    # Ending it first, with the timer still writing, would be a fatal error at shutdown.
    ending, ended = threading.Event(), threading.Event()

    def exit_slowly(code):
        ending.set()
        time.sleep(0.3)
        ended.set()
    monkeypatch.setattr(hook_time.os, "_exit", exit_slowly)
    printed = io.StringIO()
    monkeypatch.setattr("sys.stdout", printed)
    answer = hook_time.Answer(lambda: {"late": True}, seconds=0.0)
    assert ending.wait(5)
    assert answer.say({"mine": True}) is False and ended.is_set()
    assert json.loads(printed.getvalue()) == {"late": True}


def test_the_timer_counts_from_the_hooks_start(monkeypatch):
    monkeypatch.setattr(hook_time, "_started", time.monotonic() - 3)
    answer = hook_time.Answer(lambda: None, seconds=10)
    try:
        # A coarse clock can read the same value twice; ((m - 3) + 10) - m is then 7 plus a rounding error.
        assert 6 < answer.left() <= 7 + 1e-9
    finally:
        answer.stop()


def test_a_stuck_hook_answers_and_ends_with_exit_0(tmp_path):
    code = ("import sys, time\n"
            "from boxdawn_guard import command_hook, hook_time\n"
            "hook_time.start()\n"
            "hook_time.LINE_SECONDS, hook_time.MARGIN_SECONDS = 0.2, 0.2\n"
            "command_hook.evaluate = lambda *a, **k: time.sleep(120)\n"
            "sys.exit(command_hook.main())\n")
    payload = {**_claude("Bash", command="ls"), "cwd": str(tmp_path)}
    env = {**os.environ, "PYTHONPATH": ROOT + os.pathsep + os.environ.get("PYTHONPATH", "")}
    began = time.monotonic()
    p = subprocess.run([sys.executable, "-c", code], input=json.dumps(payload).encode(), capture_output=True,
                       timeout=90, env=env)
    assert time.monotonic() - began < 60
    assert p.returncode == 0, p.stderr
    assert _decision(json.loads(p.stdout)) == "ask"
