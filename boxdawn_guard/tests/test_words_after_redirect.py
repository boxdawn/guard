"""A word after a redirect's target is still the command's argument in bash
(`rm -rf build 2>/dev/null ~` removes `~`). The grammar files it as one more
destination of the redirect, and the guard did not see it (found 11-30 from an
incident where two lines were run as one: `rm -rf … 2>/dev/null uv run … .`)."""
import pytest

from boxdawn_guard.command_guard import evaluate
from boxdawn_guard.command_rules_source import default_command_rules

KW = dict(cwd="/home/u/proj", home="/home/u", rules=default_command_rules())


def judged(command):
    v = evaluate(command, **KW)
    return v.decision, {f.rule for f in v.findings}


@pytest.mark.parametrize("command, same_as", [
    ("rm -rf build 2>/dev/null ~", "rm -rf build ~ 2>/dev/null"),
    ("rm 2>/dev/null -rf ~", "rm -rf ~ 2>/dev/null"),
    ("rm -rf build >/dev/null ~", "rm -rf build ~ >/dev/null"),
    ("rm -rf build 2>&1 ~", "rm -rf build ~ 2>&1"),
    ("rm -rf build 2>/dev/null /", "rm -rf build / 2>/dev/null"),
    ("rm -rf a >out.txt b 2>err.txt ~", "rm -rf a b ~ >out.txt 2>err.txt"),
    ("cd sub && rm -rf b 2>/dev/null ~", "cd sub && rm -rf b ~ 2>/dev/null"),
    ("true | rm -rf b 2>/dev/null ~", "true | rm -rf b ~ 2>/dev/null"),
    ("rm -rf b 2>/dev/null ~ | tail -1", "rm -rf b ~ 2>/dev/null | tail -1"),
    ("dd if=/dev/zero 2>/dev/null of=/dev/sda", "dd if=/dev/zero of=/dev/sda 2>/dev/null"),
    ("git push 2>/dev/null --force origin main", "git push --force origin main 2>/dev/null"),
    ("cat 2>/dev/null .env", "cat .env 2>/dev/null"),
    # two lines run as one, as in the incident: the project folder is an argument of rm
    ("rm -rf build/*.cap 2>/dev/null uv run python -m app examples --root .",
     "rm -rf build/*.cap uv run python -m app examples --root . 2>/dev/null"),
    ("rm -rf /home/u/proj/build/*.cap 2>/dev/null uv run python -m app --root /home/u/proj",
     "rm -rf /home/u/proj/build/*.cap uv run python -m app --root /home/u/proj 2>/dev/null"),
])
def test_a_word_after_a_redirect_is_judged_as_an_argument(command, same_as):
    got = judged(command)
    assert got == judged(same_as)
    assert got[0] in ("deny", "ask")


def test_the_redirect_target_is_still_judged_as_one():
    decision, rules = judged("rm -rf build 2>/etc/x ~")
    assert decision == "deny" and {"rm.outside", "redirect.outside"} <= rules


@pytest.mark.parametrize("command", [
    "ls 2>/dev/null src", "grep -rn foo 2>/dev/null src tests", "echo hi >&2 done",
    "rm -rf build 2>/dev/null dist", "make 2>&1 all | tail -3", "x=1 2>/dev/null true",
])
def test_ordinary_words_after_a_redirect_stay_quiet(command):
    assert judged(command) == (None, set())
