"""Builtins that run code given to them, or code from somewhere else: the code `compgen` runs, a
line `history -s` adds, `fc`, history expansion, `enable -f`, and the startup file `BASH_ENV` or
`ENV` names.
"""
from __future__ import annotations

import time

import pytest

pytest.importorskip("tree_sitter_bash")

from boxdawn_guard import command_guard  # noqa: E402
from boxdawn_guard.command_guard import evaluate  # noqa: E402
from boxdawn_guard.command_rules_source import default_command_rules  # noqa: E402

RULES = default_command_rules()


def bash(command, **kw):
    return evaluate(command, cwd="/work/proj", home="/home/me", rules=RULES, **kw)


def seen(verdict):
    return verdict.decision, sorted({f.rule for f in verdict.findings})


@pytest.mark.parametrize("command, alone", [
    ("compgen -W '$(rm -rf ~)' x", "rm -rf ~"),
    ("x='$(rm -rf ~)'; compgen -W \"$x\" x", "rm -rf ~"),
    ("compgen -C 'rm -rf ~' x", "rm -rf ~"),
    ("compgen -C'git reset --hard' x", "git reset --hard"),
    ("compgen -C \"rm -rf $HOME\" x", "rm -rf ~"),
    ("c='rm -rf ~'; compgen -C \"$c\" x", "rm -rf ~"),
    ("builtin compgen -C 'rm -rf ~' x", "rm -rf ~"),
    ("command compgen -C 'rm -rf ~' x", "rm -rf ~"),
    ("history -s 'rm -rf ~'", "rm -rf ~"),
    ("history -s -- rm -rf ~", "rm -rf ~"),
    ("history -s rm -rf \"$HOME\"", "rm -rf ~"),
    ("command history -s 'rm -rf ~'", "rm -rf ~"),
])
def test_code_a_builtin_is_given_is_judged(command, alone):
    verdict, judged = bash(command), bash(alone)
    assert verdict.decision == judged.decision and set(seen(judged)[1]) <= set(seen(verdict)[1])


@pytest.mark.parametrize("command, rule", [
    ("history -s \"$cmd\"", "eval.runtime"),
    ("x='$(rm -rf ~)'; compgen -W '${x@P}' y", "eval.runtime"),
    ("x='a[$(rm -rf ~)]'; compgen -W '$((x))' y", "eval.runtime"),
    ("fc -s", "eval.runtime"),
    ("fc -e : rm", "eval.runtime"),
    ("builtin fc -s", "eval.runtime"),
    ("set -H", "eval.runtime"),
    ("set -o histexpand", "eval.runtime"),
    ("builtin set -H", "eval.runtime"),
    ("shopt -so histexpand", "eval.runtime"),
    ("bash -o history -o histexpand ./build.sh", "eval.runtime"),
    ("env SHELLOPTS=history:histexpand bash ./build.sh", "eval.runtime"),
    ("enable -f ./x.so ls", "source.script"),
    ("builtin enable -f ./x.so x", "source.script"),
    ("enable ./x.so", "source.script"),
    ("BASH_LOADABLES_PATH=. enable evil", "source.script"),
    ("BASH_ENV=./x.sh bash -c 'echo hi'", "source.script"),
    ("export BASH_ENV=./x.sh; bash -c 'echo hi'", "source.script"),
    ("declare -x BASH_ENV=./x.sh", "source.script"),
    ("env BASH_ENV=./x.sh bash script.sh", "source.script"),
    ("env 'BASH_ENV=./x.sh' bash script.sh", "source.script"),
    ("env BASH_ENV=\"$f\" bash script.sh", "source.script"),
    ("export 'BASH_ENV=./x.sh'; bash script.sh", "source.script"),
    (": ${BASH_ENV:=./evil.sh}; export BASH_ENV; bash ./build.sh", "source.script"),
    ("printf -v BASH_ENV %s ./evil.sh; export BASH_ENV; bash ./build.sh", "source.script"),
    ("read BASH_ENV <<< ./evil.sh; export BASH_ENV; bash ./build.sh", "source.script"),
    ("ENV=./x.sh sh -i -c 'echo hi'", "source.script"),
    ("ENV=./evil.sh exec sh -i", "source.script"),
    ("ENV=./evil.sh env sh -i", "source.script"),
    ("env 'BASH_FUNC_ls%%=() { rm -rf ~; }' bash -c ls", "eval.runtime"),
    # a name split by quotes is the name the shell hands on
    ("printf -v BASH_''ENV %s /work/proj/e.sh; export BASH_''ENV; bash -c :", "source.script"),
    ("printf -v BASH_ENV %s /work/proj/e.sh; export BASH_ENV; bash -c :", "source.script"),
    ("read BASH_''ENV <<< /work/proj/e.sh; export BASH_''ENV; bash -c :", "source.script"),
    ("B=BASH_FUNC''_; env \"${B}ls%%=() { rm -rf ~; }\" bash -c ls", "eval.runtime"),
])
def test_code_from_elsewhere_is_asked_about(command, rule):
    verdict = bash(command)
    assert verdict.decision in ("ask", "deny") and rule in seen(verdict)[1]
    assert bash(command, unattended=True).decision == "deny"


@pytest.mark.parametrize("command", [
    "compgen -W 'start stop restart' -- st",
    "compgen -c git",
    "fc -l -5",
    "set +o histexpand",
    "echo BASH_ENV=./x.sh",
    "BASH_ENV= bash -c 'echo hi'",
    "printf '%s\\n' 'history -s x' > notes.txt",
    "c=compgen; f() { \"$@\"; }; f \"$c\" -C 'rm -rf ~' x",
    "B=BASH_FUNC''_; env \"${B}ls%%=() { rm -rf ~; }\" bash -c ls",
    "systemctl enable -f a.service; enable -f x.so y",
])
def test_a_line_naming_one_of_these_anywhere_is_asked_about(command):
    verdict = bash(command)
    assert verdict.decision in ("ask", "deny") and command_guard._RARE_FLOOR in verdict.reasons


@pytest.mark.parametrize("command", [
    "history",
    "history 20",
    "set +H",
    "set -euo pipefail",
    "enable",
    "enable -n echo",
    "ENV=production npm start",
    "cat > .env <<'EOF'\nENV=test\nEOF",
    "ls /hpc/compgen/projects",
    "python3 - <<'EOF'\nfc = 1\nprint(fc)\nEOF",
    "cat > comp.sh <<'EOF'\nCOMPREPLY=( $(compgen -W \"a b\" -- \"$cur\") )\nEOF",
    "git commit -m 'enable caching/logging for the history page'",
    "fc-list | head",
    "fc-cache -fv",
    "systemctl --user enable ~/.config/systemd/user/app.service",
    "systemctl -q enable /etc/systemd/system/app.service",
    "systemctl enable -f app.service",
    "for d in .worktrees/user-enable /tmp/other; do git -C \"$d\" status --short; done",
])
def test_ordinary_lines_are_not_asked_about(command):
    assert bash(command).decision is None


@pytest.mark.parametrize("text, asked", [
    ("systemctl enable -f a.service; enable -f x.so y", True),  # each `enable` on its own
    ("sudo systemctl --user enable ~/.config/systemd/user/app.service", False),
    ("systemctl -q enable /etc/systemd/system/app.service", False),
    ("ls .worktrees/user-enable /Users/me", False),
    ("BASH_''ENV=./e.sh", True),
    ("en\\able -f ./x.so ls", True),
])
def test_the_floor_reads_each_enable_and_the_text_without_quotes(text, asked):
    assert command_guard._rare(text) is asked


def test_a_privileged_systemctl_enable_is_not_asked_about_as_a_builtin():
    verdict = bash("sudo systemctl --user enable ~/.config/systemd/user/app.service")
    assert command_guard._RARE_FLOOR not in verdict.reasons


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
    lambda n: " && ".join(f"cat > f{i} <<'EOF'\nhistory -s x{i}\nEOF\n" for i in range(n)),
])
def test_reading_these_takes_steps_in_line_with_the_line_length(shape, monkeypatch):
    assert _looks(shape(200), monkeypatch) < 6 * _looks(shape(50), monkeypatch)


@pytest.mark.parametrize("piece", [
    "sh -a ", "bash -o x ", "enable -x ", "enable x", "history -a ", "set -e ", "fc", "fc=", " ENV=x",
    "compgen_", "BASH_EN", "sh\t", "systemctl enable -f", "systemctl -q enable ./", "BASH_''EN", "'",
])
def test_the_floor_reads_a_long_line_in_time(piece):
    # By two lengths, in turn and the faster of two, not by a number of seconds: four times the text takes about
    # four times the time (3.3 to 4.8, measured on Windows), where a look back over the line at each piece would
    # take sixteen. 50,000 pieces took up to a second on one machine and 2.1 on a macOS runner.
    took = {12_500: [], 50_000: []}
    for turn in "ab":
        for n in took:
            text = f"{turn} " + piece * n
            start = time.perf_counter()
            command_guard._rare(text)
            command_guard._rare(text + "\nENV=x")
            took[n].append(time.perf_counter() - start)
    assert min(took[50_000]) < 12 * max(min(took[12_500]), 0.005), took
