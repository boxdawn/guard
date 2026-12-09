"""An assignment run in the background (`X=… &`) runs in a subshell: the line's X keeps the value it had.
The line is also still read with the value as set, so nothing either reading finds is lost."""
from __future__ import annotations

import pytest

pytest.importorskip("tree_sitter_bash")

from boxdawn_guard import command_guard  # noqa: E402
from boxdawn_guard.command_guard import evaluate  # noqa: E402
from boxdawn_guard.command_rules_source import default_command_rules  # noqa: E402

KW = {"cwd": "/home/u/proj", "home": "/home/u", "rules": default_command_rules()}


def judged(command: str, **kw) -> tuple:
    v = evaluate(command, **{**KW, **kw})
    return v.decision, {f.rule for f in v.findings}


@pytest.mark.parametrize("command,decision,rule", [
    ('D=/home/u/.bashrc; D=/dev/null & echo hi > "$D"', "ask", "redirect.outside"),
    ('D=/home/u/.bashrc; D=/home/u/proj/y & cp x "$D"', "ask", "cp.outside"),
    ('HOME=/home/u/proj/y & cp .bashrc "$HOME"', "ask", "cp.outside"),
    ('D=/home/u/.bashrc; export D=/dev/null & echo hi > "$D"', "ask", "redirect.outside"),
    ('D=/home/u/.bashrc; A=1 D=/dev/null & echo hi > "$D"', "ask", "redirect.outside"),
])
def test_the_value_from_before_the_background_assignment_is_judged(command, decision, rule):
    got, rules = judged(command)
    assert got == decision and rule in rules, (command, got, rules)


@pytest.mark.parametrize("command,decision,rule", [
    ("X=-rf & rm $X ~", "deny", "rm.outside"),
    ("X=-rf; X=-r & rm $X ~", "deny", "rm.outside"),
    ("P=--force & git push $P origin main", "deny", "git.push_force"),
    ("F=.env & cat $F", "ask", "secret.read"),
    ('export D=/dev/null & rm -rf "$D"', "deny", "rm.outside"),
    ('D=/home/u; true && D=build & rm -rf "$D"', "deny", "rm.runtime"),
])
def test_the_value_as_set_is_still_judged(command, decision, rule):
    got, rules = judged(command)
    assert got == decision and rule in rules, (command, got, rules)


@pytest.mark.parametrize("command", [
    'D=build; rm -rf "$D"',
    'D=build; sleep 5 & rm -rf "$D"',
    'D=build && rm -rf "$D" &',
    'npm run dev & D=build; rm -rf "$D"',
    'D=build; X=1 & rm -rf "$D"',
    'D=build; D=dist & rm -rf "$D"',
])
def test_quiet_lines_stay_quiet(command):
    assert judged(command) == (None, set())


def test_nobody_present_makes_the_ask_a_deny():
    assert judged('D=/home/u/.bashrc; D=/dev/null & echo hi > "$D"', unattended=True)[0] == "deny"


def test_the_reason_points_at_the_line_it_is_on():
    v = evaluate('D=/home/u/.bashrc; D="a\nb\nc" &\nls\necho hi > "$D"', **KW)
    assert (v.decision, [f.rule for f in v.findings]) == ("ask", ["redirect.outside"])
    assert v.places == ((5, 'echo hi > "$D"'),)
    v = evaluate('D=/home/u/.bashrc\nD=/dev/null &\nls\necho hi > "$D"', **KW)
    assert v.decision == "ask" and v.places == ((4, 'echo hi > "$D"'),)


def test_a_reason_both_readings_give_is_said_once():
    v = evaluate("X=1 & rm -rf ~", **KW)
    assert v.decision == "deny" and len(v.reasons) == 1


@pytest.mark.parametrize("command", [
    "X=1 & grep -rn TODO src",
    "X=abcdefghijklmnopq & cd tmp && rm -rf src; grep -r foo .",
])
def test_where_a_grep_ends_is_counted_in_the_line_typed(command):
    v = evaluate(command, **KW)
    assert v.grep_ends == (command.rindex("grep") + len("grep"),)


@pytest.mark.parametrize("command", [
    """bash -c 'D=/home/u/.bashrc; D=/dev/null & echo hi > "$D"'""",
    """sudo sh -c 'D=/home/u/.bashrc; D=/dev/null & echo hi > "$D"'""",
])
def test_code_handed_to_a_shell_is_read_the_same_way(command):
    got, rules = judged(command)
    assert got == "ask" and "redirect.outside" in rules, (command, got, rules)


@pytest.mark.parametrize("command", [
    'D=/home/u/.bashrc; D=/dev/null & echo hi > "$D"',
    "X=1 & rm -rf ~",
    """bash -c 'X=1 & echo hi'; cp x /home/u/y""",
])
def test_the_line_is_first_judged_with_no_background_reading(command, monkeypatch):
    seen: list = []
    token = command_guard._BACKGROUND_SEEN.set(seen)
    try:
        first = command_guard._judged_once(command, **KW)
    finally:
        command_guard._BACKGROUND_SEEN.reset(token)
    assert seen, command  # it met the assignment, and only noted it
    monkeypatch.setattr(command_guard, "_without_background_sets", lambda text: None)
    assert evaluate(command, **KW) == first


def test_a_download_only_the_background_reading_saw_is_kept():
    command = """bash -c 'D=/tmp/b; D=/tmp/a & curl -o "$D" https://example.com/x.sh'; bash /tmp/b"""
    got, rules = judged(command)
    assert got == "ask" and "fetch.then_run" in rules, (got, rules)


def test_a_rule_only_the_background_reading_finds_is_kept_at_the_same_strength():
    v = evaluate("F=.env; F=README.md & cat $F; cp x /home/u/y", **KW)
    assert v.decision == "ask" and {f.rule for f in v.findings} >= {"secret.read", "cp.outside"}, v.reasons
