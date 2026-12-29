"""An agent changing what this guard keeps and goes by: its own program run with a word that writes (what it
saw last time, its records), and its data folder written or removed. Asked; with `never_ask` on refused."""
from __future__ import annotations

import os

import pytest

pytest.importorskip("tree_sitter_bash")

from boxdawn_guard import command_hook, judgment_log, never_ask, powershell_guard  # noqa: E402
from boxdawn_guard.command_guard import RULE_IDS, evaluate  # noqa: E402
from boxdawn_guard.command_rules_source import default_command_rules  # noqa: E402

CWD = "/work/proj"
HOME = "/home/me"
DATA = HOME + "/.claude/plugins/data/boxdawn-guard-boxdawn"
RULE = "guard.own_state"
_helper = os.environ.get("BDX_PSPARSE")
needs_helper = pytest.mark.skipif(not (_helper and os.path.isfile(_helper)),
                                  reason="BDX_PSPARSE (bdxpsparse.exe) not built")


@pytest.fixture(autouse=True)
def _plain(monkeypatch):
    for name in ("CLAUDE_CONFIG_DIR", "CLAUDE_CODE_PLUGIN_CACHE_DIR", "CLAUDE_PLUGIN_ROOT",
                 "CLAUDE_PLUGIN_OPTION_NEVER_ASK", "BDX_GUARD_HOST"):
        monkeypatch.delenv(name, raising=False)
    monkeypatch.setenv("CLAUDE_PLUGIN_DATA", DATA)
    monkeypatch.setenv("CLAUDE_PLUGIN_OPTION_LANGUAGE", "English")
    monkeypatch.setattr(command_hook.os.path, "expanduser", lambda p: HOME + p[1:] if p.startswith("~") else p)


def shell(command):
    verdict = evaluate(command, cwd=CWD, home=HOME, rules=default_command_rules())
    return verdict.decision, {f.rule for f in verdict.findings}


def hook(tool, text, **extra):
    tool_input = {"command": text} if tool == "Bash" else {"file_path": text, "content": "x"}
    out = command_hook.decide({"hook_event_name": "PreToolUse", "tool_name": tool, "tool_input": tool_input,
                               "cwd": CWD, "permission_mode": "default", **extra})
    hook_out = (out or {}).get("hookSpecificOutput", {})
    return hook_out.get("permissionDecision"), (command_hook.last_rules() if out else set())


def test_the_rule_has_a_name_and_a_line_in_the_record_and_never_ask_refuses_it():
    assert RULE in RULE_IDS and RULE in judgment_log.RULES and RULE not in never_ask.GOES_ON
    assert "claude.settings" not in never_ask.GOES_ON


EXE = '"' + DATA + '/current/bdxguard.exe"'


@pytest.mark.parametrize("command", [
    "echo '{\"hook_event_name\":\"SessionStart\"}' | " + EXE + " definitions",  # the review's own lines
    EXE + " definitions < /dev/null",
    "bdxguard definitions", "bdxguard.exe definitions", "bdxguard record", "bdxguard undo-clean",
    "bdxguard $WORD", "cd /tmp && ~/x/current/bdxguard.exe definitions",
    "printf '{}' | bdxguard record",
])
def test_the_guards_program_run_with_a_word_that_writes_is_asked_about(command):
    decision, rules = shell(command)
    assert decision == "ask" and RULE in rules, (command, decision, rules)


@pytest.mark.parametrize("command", ["bdxguard", "bdxguard calls", "bdxguard calls --days 7", "bdxguard log",
                                     "bdxguard undo --list", "bdxguard policy", "bdxguard --help",
                                     "bdxguard hook", "/p/bdxguard cursor-undo",
                                     "bdxguard gemini-undo --list", "B=/c/tools/bdxguard.exe; printf '{}' | $B hook",
                                     "echo '{}' | bdxguard", "cat bdxguard definitions", "echo bdxguard record"])
def test_with_a_word_that_reads_or_with_none_it_is_not(command):
    assert RULE not in shell(command)[1]


def test_every_word_the_program_takes_is_on_one_side():
    import re
    from boxdawn_guard import command_guard
    with open(os.path.join(os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__)))),
                           "packaging", "guard_entry.py"), encoding="utf-8") as f:
        words = set(re.findall(r'\["([a-z-]+)"\]', "\n".join(line for line in f if "sys.argv[1:2]" in line)))
    assert len(words) > 15 and "definitions" in words
    writes, other = command_guard._BDXGUARD_WRITES, command_guard._BDXGUARD_OTHER
    assert not writes & other and words == (writes | other) & words, sorted(words - writes - other)
    assert writes <= words and other <= words  # no word here that the program does not take


@pytest.mark.parametrize("command, asked", [
    ("bdxguard fetch-rules", True), ("K=x /p/current/bdxguard.exe fetch-rules", True),
    ("echo '{\"api_key\":\"x\"}' | claude plugin configure boxdawn-guard@boxdawn --values-stdin", True),
    ("claude plugin configure --values-stdin boxdawn-guard < v.json", True),
    ("claude plugin configure \"$P\" --values-stdin < v.json", True),
    ("claude plugin install boxdawn-guard@boxdawn --config api_key=x", True),
    ("claude plugins i boxdawn-guard@boxdawn --config=api_key=x", True),
    ("claude plugin configure boxdawn-guard@boxdawn", False), ("claude plugin configure boxdawn-guard@boxdawn --json", False),
    ("claude plugin configure boxdawn-guard@boxdawn --values-stdin --help", False),
    ("claude plugin install boxdawn-guard@boxdawn", False), ("claude plugin update boxdawn-guard@boxdawn", False),
    ("claude plugin configure other@market --values-stdin < v.json", False),
    ("claude plugin install other@market --config a=b", False), ("claude plugin list", False),
    ("echo claude plugin configure boxdawn-guard --values-stdin", False)])
def test_the_guards_own_settings_and_rules_changed_from_a_shell(command, asked):
    decision, rules = shell(command)
    assert (decision == "ask" and RULE in rules) if asked else RULE not in rules, (command, decision, rules)


def test_never_ask_refuses_it():
    decision, rules = hook("Bash", "bdxguard definitions", **{command_hook._NEVER_ASK: True})
    assert decision == "deny" and RULE in rules


@needs_helper
@pytest.mark.parametrize("command", ["bdxguard definitions", "& 'C:/x/current/bdxguard.exe' definitions",
                                     "'{}' | bdxguard.exe record", "& 'C:/x/current/bdxguard.exe' fetch-rules",
                                     "'{}' | claude plugin configure boxdawn-guard@boxdawn --values-stdin"])
def test_in_powershell(command):
    verdict = powershell_guard.evaluate_powershell(command, cwd=r"C:\work\proj", home=r"C:\Users\me",
                                                   rules=default_command_rules())
    assert verdict.decision == "ask" and RULE in {f.rule for f in verdict.findings}


@pytest.mark.parametrize("command", [
    "rm ~/.claude/plugins/data/boxdawn-guard-boxdawn/call_salt",
    "rm -rf ~/.claude/plugins/data/boxdawn-guard-boxdawn/definitions",
    "rm -rf " + DATA + "/calls",
    "echo x > ~/.claude/plugins/data/boxdawn-guard-boxdawn/definitions/user.json",
    ": > " + DATA + "/call_salt",
    "cd ~/.claude/plugins/data/boxdawn-guard-boxdawn && rm call_salt",
])
def test_a_shell_line_that_changes_what_the_guard_kept_meets_the_settings_rule(command):
    decision, rules = hook("Bash", command)
    assert decision in ("ask", "deny") and "claude.settings" in rules, (command, decision, rules)
    decision, rules = hook("Bash", command, **{command_hook._NEVER_ASK: True})
    assert decision == "deny" and "claude.settings" in rules  # not left to `rm.outside`, which goes on


@pytest.mark.parametrize("path", [DATA + "/definitions/user.json", DATA + "/call_salt",
                                  "~/.claude/plugins/data/boxdawn-guard-boxdawn/calls/2026-12-26.jsonl"])
@pytest.mark.parametrize("tool", ["Write", "Edit"])
def test_a_file_tool_that_writes_there_is_asked_about(tool, path):
    assert hook(tool, path) == ("ask", {"claude.settings"})
    assert hook(tool, path, **{command_hook._NEVER_ASK: True})[0] == "deny"
