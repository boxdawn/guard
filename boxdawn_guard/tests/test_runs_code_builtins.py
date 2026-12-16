"""Builtins that run code given to them, or code from somewhere else: the code `compgen` runs, a
line `history -s` adds, `fc`, history expansion, `enable -f`, and the startup file `BASH_ENV` or
`ENV` names.
"""
from __future__ import annotations

import pytest

pytest.importorskip("tree_sitter_bash")

from boxdawn_guard.command_guard import evaluate  # noqa: E402
from boxdawn_guard.command_rules_source import default_command_rules  # noqa: E402

RULES = default_command_rules()


def bash(command, **kw):
    return evaluate(command, cwd="/work/proj", home="/home/me", rules=RULES, **kw)


def seen(verdict):
    return verdict.decision, sorted({f.rule for f in verdict.findings})


@pytest.mark.parametrize("command, alone", [
    ("compgen -W '$(rm -rf ~)' x", "rm -rf ~"),
    ("compgen -C 'rm -rf ~' x", "rm -rf ~"),
    ("compgen -C'git reset --hard' x", "git reset --hard"),
    ("history -s 'rm -rf ~'", "rm -rf ~"),
    ("history -s -- rm -rf ~", "rm -rf ~"),
])
def test_code_a_builtin_is_given_is_judged(command, alone):
    assert seen(bash(command)) == seen(bash(alone))


@pytest.mark.parametrize("command, rule", [
    ("c='rm -rf ~'; compgen -C \"$c\" x", "eval.runtime"),
    ("x='$(rm -rf ~)'; compgen -W \"$x\" x", "eval.runtime"),
    ("fc -s", "eval.runtime"),
    ("fc -e : rm", "eval.runtime"),
    ("set -H", "eval.runtime"),
    ("set -o histexpand", "eval.runtime"),
    ("enable -f ./x.so ls", "source.script"),
    ("BASH_ENV=./x.sh bash -c 'echo hi'", "source.script"),
    ("export BASH_ENV=./x.sh; bash -c 'echo hi'", "source.script"),
    ("declare -x BASH_ENV=./x.sh", "source.script"),
    ("env BASH_ENV=./x.sh bash script.sh", "source.script"),
    ("env 'BASH_ENV=./x.sh' bash script.sh", "source.script"),
    ("env BASH_ENV=\"$f\" bash script.sh", "source.script"),
    ("export 'BASH_ENV=./x.sh'; bash script.sh", "source.script"),
    ("ENV=./x.sh sh -i -c 'echo hi'", "source.script"),
])
def test_code_from_elsewhere_is_asked_about(command, rule):
    verdict = bash(command)
    assert verdict.decision in ("ask", "deny") and rule in seen(verdict)[1]
    assert bash(command, unattended=True).decision == "deny"


@pytest.mark.parametrize("command", [
    "compgen -W 'start stop restart' -- st",
    "compgen -W \"$words\" -- \"$cur\"",
    "compgen -c git",
    "history",
    "history 20",
    "fc -l",
    "fc -l -5",
    "set +H",
    "set +o histexpand",
    "set -euo pipefail",
    "enable",
    "enable -n echo",
    "ENV=production npm start",
    "BASH_ENV= bash -c 'echo hi'",
    "echo BASH_ENV=./x.sh",
    "cat > .env <<'EOF'\nENV=test\nEOF",
])
def test_ordinary_lines_are_not_asked_about(command):
    assert bash(command).decision is None


def _looks(command, monkeypatch) -> int:
    """How often reading the code `command` runs looks at the line's time: once a step."""
    from boxdawn_guard import command_guard
    looks = []
    monkeypatch.setattr(command_guard, "_on_time", lambda: looks.append(1))
    root = command_guard._parse(command).root_node
    command_guard._value_as_code(root)
    command_guard._startup_files(root)
    return len(looks)


@pytest.mark.parametrize("shape", [
    lambda n: " && ".join(f"compgen -W 'a{i} $x' -C 'echo {i}' x" for i in range(n)),
    lambda n: " && ".join(f"history -s 'echo {i}' > f{i}" for i in range(n)),
    lambda n: " && ".join(f"env BASH_ENV=f{i} ENV=e{i} sh -i -c 'echo {i}'" for i in range(n)),
])
def test_reading_these_takes_steps_in_line_with_the_line_length(shape, monkeypatch):
    assert _looks(shape(200), monkeypatch) < 6 * _looks(shape(50), monkeypatch)
