"""A comment inside a backtick substitution ends where the substitution does, as bash reads it; where the
grammar cannot read the line, it is also judged with such comments taken out."""
from __future__ import annotations

import pytest

pytest.importorskip("tree_sitter_bash")

from boxdawn_guard import command_guard  # noqa: E402
from boxdawn_guard.command_guard import _backtick_comments_out, evaluate  # noqa: E402
from boxdawn_guard.command_rules_source import default_command_rules  # noqa: E402

KW = {"cwd": "/home/u/proj", "home": "/home/u", "rules": default_command_rules()}


def judged(command: str) -> tuple:
    v = evaluate(command, **KW)
    return v.decision, {f.rule for f in v.findings}


@pytest.mark.parametrize("command,decision,rule", [
    ("echo ok `# ok`; rm -rf ~/", "deny", "rm.outside"),
    ("echo `#`; rm -rf ~/", "deny", "rm.outside"),
    ("git status `# check`; git push --force origin main", "deny", "git.push_force"),
    ('echo "a `# x` b"; rm -rf ~/', "deny", "rm.outside"),
    ("echo ok `echo hi # x`; rm -rf ~/", "deny", "rm.outside"),
    ("echo ok `# x`; cat ~/.ssh/id_rsa", "ask", "secret.read"),
    ("bash -c 'echo `# x`; rm -rf ~/'", "deny", "rm.outside"),
    ("echo $(echo `# x`); rm -rf ~/", "deny", "rm.outside"),
    # the reading without the comment has the first reading's own second readings: values split here
    ("echo ok `# x`; C='rm -rf /home/u'; $C", "deny", "rm.outside"),
    ("`# x`rm -rf ~", "deny", "rm.outside"),
    ("`# x` rm -rf ~", "deny", "rm.outside"),
    ("`# x`; rm -rf ~", "deny", "rm.outside"),
    ("echo $'\\'' `# x`; rm -rf ~", "deny", "rm.outside"),
    ("true # it's\necho `# x`; rm -rf ~", "deny", "rm.outside"),
    ("echo `(true)#x`; rm -rf ~", "deny", "rm.outside"),
    ("echo `true>#x`; rm -rf ~", "deny", "rm.outside"),
    ("echo `# x`; git reset --hard", "ask", "git.reset_hard"),
])
def test_what_follows_a_comment_in_backticks_is_judged(command, decision, rule):
    got, rules = judged(command)
    assert got == decision and rule in rules, (command, got, rules)


@pytest.mark.parametrize("command,expected", [
    ("echo ok `# ok`; ls", ("ask", {"parse.unreadable"})),
    ("echo ok `# ok`; rm -rf build", ("ask", {"parse.unreadable"})),
    ("echo '`# x`'; rm -rf build", (None, set())),
])
def test_a_comment_in_backticks_with_nothing_risky_after_it_is_judged_as_before(command, expected):
    assert judged(command) == expected, command


@pytest.mark.parametrize("command", [
    "echo ok `# ok`; rm -rf ~/",
    "git status `# check`; git push --force origin main",
    "echo ok `# ok`; ls",
    "echo '`# x`'; rm -rf ~/",
])
def test_reading_without_the_comments_never_takes_away(monkeypatch, command):
    with_it = evaluate(command, **KW)
    monkeypatch.setattr(command_guard, "_backtick_comments_out", lambda text: None)
    without = evaluate(command, **KW)
    assert command_guard._strength(without) <= command_guard._strength(with_it), command
    assert {f.rule for f in without.findings} <= {f.rule for f in with_it.findings}, command


@pytest.mark.parametrize("command,later", [
    ("echo ok `# x`; rm -rf ~/", True),
    ("C='rm -rf /home/u'; $C", True),
    ("echo ok `# x`; C='rm -rf /home/u'; $C", True),
    ("A='-rf /home/u'; rm $A", False),  # the reading with values split as before: no judgement after it
    ("rm -rf build", False),
])
def test_these_readings_come_in_a_judgement_after_the_others(monkeypatch, command, later):
    # what the judgements before find, and when, is as before: a line cut short for time keeps it
    offs = []
    real = command_guard._judged_without

    def spy(judged, off):
        offs.append(frozenset(off))
        return real(judged, off)

    monkeypatch.setattr(command_guard, "_judged_without", spy)
    evaluate(command, **KW)
    assert all(off >= command_guard._LATER_READINGS for off in offs[:-1]), offs
    # the last does them; only the reading with wider values, which these lines never ask for, would come after it
    last_does_them = offs[-1] <= {command_guard._WIDE_READING}
    assert last_does_them == later and (later or offs[-1] >= command_guard._LATER_READINGS), offs


@pytest.mark.parametrize("text,expected", [
    ("echo ok `# ok`; ls", "echo ok ; ls"),            # an empty word: taken out
    ("`# x`rm -rf x", "rm -rf x"),
    ("r`# x`m x", "rm x"),
    ("`# x`; ls", ":; ls"),                            # a command of its own
    ("if `# x`; then ls; fi", "if :; then ls; fi"),
    ("echo `a # b`; ls", "echo `a `; ls"),
    ('echo "x `# y` z"', 'echo "x  z"'),
    ("echo `echo '#' # c`", "echo `echo '#' `"),
    ("echo `(true)#x`; ls", "echo `(true)`; ls"),      # after a subshell
    ("echo `true>#x`; ls", "echo `true>`; ls"),
    ("echo $'\\'' `# x`; ls", "echo $'\\'' ; ls"),     # `$'…'` with an escaped quote
    ("true # it's\necho `# x`; ls", "true # it's\necho ; ls"),  # a quote in a comment
    ("echo `echo $(echo a)#b`", None),                # the word goes on after `$( )`
    ("echo `echo $# a#b`", None),
    ("echo `:`; ls", None),
    ("echo '`# x`'", None),
    ("echo \\`# x\\`", None),
    ("echo ok", None),
])
def test_the_comments_taken_out_of_backticks(text, expected):
    assert _backtick_comments_out(text) == expected, text
