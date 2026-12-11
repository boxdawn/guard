"""Three things the shell does that the guard read otherwise: `time` before nothing but assignments
keeps them (`time D=x` is `D=x`); a here-document whose mark is not quoted gives `\\$` as `$`; and
`trap 'TEXT' SIGNAL` runs TEXT later. Each reading only adds."""
import pytest

from boxdawn_guard import command_guard
from boxdawn_guard.command_guard import _timed_assignments, evaluate
from boxdawn_guard.command_rules_source import default_command_rules

KW = dict(cwd="/home/u/proj", home="/home/u", rules=default_command_rules())


def judged(command, **kw):
    v = evaluate(command, **{**KW, **kw})
    return v.decision, {f.rule for f in v.findings}


@pytest.mark.parametrize("command, decision, rule", [
    ('D=/home/u/proj/x; time D=/home/u/.bashrc; echo hi > "$D"', "ask", "redirect.outside"),
    ('D=/home/u/proj/x; time -p D=/home/u/.bashrc; echo hi > "$D"', "ask", "redirect.outside"),
    ('D=/home/u/proj/x\ntime D=/home/u\nrm -rf "$D"', "deny", "rm.outside"),
    ('sh <<EOF\nT=/home/u\nrm -rf "\\$T"\nEOF', "deny", "rm.outside"),
    ('bash <<EOF\nT=/home/u\nrm -rf \\\n  "\\$T"\nEOF', "deny", "rm.outside"),
    ("trap 'rm -rf /home/u' EXIT", "deny", "rm.outside"),
    ('trap "rm -rf ~" EXIT; echo done', "deny", "rm.outside"),
    ("trap -- 'rm -rf ~' EXIT", "deny", "rm.outside"),
    ("trap 'git reset --hard' EXIT", "ask", "git.reset_hard"),
    # a trap's text known only at run time is asked about, as `eval`'s is
    ("c='rm -rf ~'; trap \"$c\" EXIT", "ask", "eval.runtime"),
    # a trap is still read as the command it is too
    ("trap 'echo hi' .env", "ask", "secret.read"),
    # in a shell fed a here-document that is itself in one: the text as the shell gives it
    ('bash <<E1\nbash <<E2\nT=/home/u\nrm -rf "\\$T"\nE2\nE1', "deny", "rm.outside"),
])
def test_what_the_shell_runs_is_judged(command, decision, rule):
    got, rules = judged(command)
    assert got == decision and rule in rules, (command, got, rules)


@pytest.mark.parametrize("command", [
    # `time` before a command: the assignment is that command's alone
    'D=/home/u/proj/x; time D=/home/u/.bashrc true; echo hi > "$D"',
    'D=/home/u/proj/x; X=1 time D=/home/u/.bashrc; echo hi > "$D"',
    "time FOO=1 make",
    # a quoted mark: the text is given as written
    "sh <<'EOF'\nrm -rf \"\\$T\"\nEOF",
    'sh <<"EOF"\nrm -rf "\\$T"\nEOF',
    "sh <<\\EOF\nrm -rf \"\\$T\"\nEOF",
    # a trap that runs nothing risky, or resets, or lists
    "trap 'rm -rf build' EXIT",
    "trap 'echo interrupted; exit 1' INT",
    "trap - EXIT",
    "trap -p",
    "trap EXIT",
    "trap '' INT",
    "trap cleanup EXIT",
])
def test_what_runs_nothing_risky_adds_nothing(command):
    assert judged(command) == (None, set()), command


def test_only_a_time_of_nothing_but_assignments_is_taken_out():
    assert _timed_assignments("time D=x E=y; echo") == "     D=x E=y; echo"
    assert _timed_assignments("time -p D=x") == "        D=x"
    assert _timed_assignments("time D=x make") is None
    assert _timed_assignments("time make") is None
    assert _timed_assignments("echo time D=x") is None
    assert _timed_assignments("X=1 time D=x") is None  # after an assignment, `time` is the program


def test_a_here_document_is_read_twice_only_on_the_line_itself_and_when_short():
    root = command_guard._parse("cat <<EOF\nrm \\$T\nEOF").root_node
    mark = next(n for n in command_guard._walk(root) if n.type == "heredoc_redirect")
    texts = ["rm \\$T\n", "ls\n"]
    given = ["rm $T\n", "ls\n"]
    assert command_guard._with_unescaped(texts, [mark, mark], both=False) == given
    assert command_guard._with_unescaped(texts, [mark, mark], both=True) == texts + ["rm $T\n"]


@pytest.mark.parametrize("command", [
    'D=/home/u; time D=/home/u/proj/build; rm -rf "$D"',  # bash removes the build folder; judged as before
    'sh <<EOF\nrm -rf ~ \\$T\nEOF',
])
def test_these_readings_never_take_away(monkeypatch, command):
    with_them = evaluate(command, **KW)
    monkeypatch.setattr(command_guard, "_timed_assignments", lambda line: None)
    monkeypatch.setattr(command_guard, "_unescaped", lambda redirect, text: None)
    without = evaluate(command, **KW)
    assert command_guard._strength(without) <= command_guard._strength(with_them), command
    assert {f.rule for f in without.findings} <= {f.rule for f in with_them.findings}, command
