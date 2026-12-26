"""A name the shell gives a value of its own, with no assignment, is unknown from there on (`_collect_env`):
a number by a redirect (`{T}>f`), an array by `coproc T { …; }`, a process id by `wait -p T`."""
import pytest

from boxdawn_guard.command_guard import evaluate
from boxdawn_guard.command_rules_source import default_command_rules

RULES = default_command_rules()


def judged(command):
    return evaluate(command, cwd="/home/me/proj", home="/home/me", rules=RULES)


@pytest.mark.parametrize("command", [
    "T=ls; exec {T}>f; $T -rf ~",
    "T=ls; : {T}>>f; $T -rf ~",
    "T=ls; cat {T}<f; $T -rf ~",
    "T=ls; exec {T}<&0; $T -rf ~",
    "T=ls; : {T}<<<x; $T -rf ~",
    "T=ls; : {T}>f {U}>g; U=x; $T -rf ~",
    "T=ls; coproc T { :; }; $T -rf ~",
    "T=ls; coproc\tT { :; }; $T -rf ~",
    "T=ls; coproc T while :; do :; done; $T -rf ~",
    "T=ls; wait -p T; $T -rf ~",
    "T=ls; wait -n -p T; $T -rf ~",
    "T=ls; wait -fp T; $T -rf ~",
    "T=ls; wait -p T -n; $T -rf ~",
    "T=ls; wait -p \"T\"; $T -rf ~",
    "T=ls; wait '-p' T; $T -rf ~",
    "T=ls; command wait -p T; $T -rf ~",
])
def test_a_name_the_shell_sets_is_not_read_as_a_command(command):
    verdict = judged(command)
    assert verdict.decision == "ask"
    assert "name.runtime" in {f.rule for f in verdict.findings}


def test_a_name_the_shell_sets_is_not_read_as_a_path():
    verdict = judged("T=sub; coproc T { :; } ; rm -rf $T")
    assert verdict.decision == "deny"
    assert "rm.runtime" in {f.rule for f in verdict.findings}


@pytest.mark.parametrize("command", [
    "wait $pid; T=ls; $T x",
    "T=ls; wait -n; $T x",
    "T=ls; mkdir -p T; $T x",
    "T=ls; echo coproc; $T x",
    "T=ls; echo '{T}'; $T x",
    "T=ls; coproc T=x true; $T x",
    "T=ls; coproc T+=x true; $T x",
    "T=ls; coproc TT=x true; $T x",
    "T=ls; coproc T[0]=x true; $T x",
])
def test_a_name_the_shell_does_not_set_is_read(command):
    assert judged(command).decision is None
