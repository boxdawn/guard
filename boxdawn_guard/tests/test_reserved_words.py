"""`time`, `coproc` and `!` before a command are bash's reserved words; the grammar reads them as a program and
the command as its words (`time X=1 rm -rf ~`, `! { rm -rf ~; }`, `coproc rm -rf ~`). The line is read once
more with them blanked out (`_reserved_words_out`). That reading only adds."""
import pytest

pytest.importorskip("tree_sitter_bash")

from boxdawn_guard.command_guard import _reserved_words_out, evaluate  # noqa: E402
from boxdawn_guard.command_rules_source import default_command_rules  # noqa: E402

RULES = default_command_rules()


def judged(command):
    return evaluate(command, cwd="/home/me/proj", home="/home/me", rules=RULES)


# Each of these runs its command in bash 5.2 (asked with `echo ran` in its place).
RUNS = [
    "time X=1 {}", "time -p X=1 {}", "time -- X=1 {}", "time -p -- X=1 {}", "time X=1 Y=2 {}", "time X+=1 {}",
    "time X[0]=1 {}", "time \\\nX=1 {}", "time time X=1 {}", "time ! X=1 {}", "time -p ! X=1 {}", "time ! ! X=1 {}",
    "! ! X=1 {}", "! ! {}", "! time X=1 {}", "! time -p X=1 {}", "! time ! time X=1 {}", "! ! ! ! {}",
    "time {{ X=1 {}; }}", "time {{ {}; }}", "time ( X=1 {} )", "time if true; then {}; fi",
    "time for i in 1; do {}; done", "time while {}; do break; done", "time until {}; do :; done",
    "time case a in a) {};; esac", "time function f {{ {}; }}; f", "time ! {}",
    "! {{ {}; }}", "! {{ X=1 {}; }}", "! ! {{ {}; }}", "! if true; then {}; fi", "! for i in 1; do {}; done",
    "! while {}; do break; done", "if ! {{ {}; }}; then :; fi", "true && ! {{ {}; }}",
    "coproc {}", "coproc X=1 {}", "coproc N {{ {}; }}", "coproc {{ {}; }}", "coproc N ( {} )",
    "coproc if true; then {}; fi", "coproc N for i in 1; do {}; done", "time coproc X=1 {}",
    "time 2>/dev/null X=1 {}", "time X=1 2>/dev/null {}", "time >/dev/null X=1 {}",
    "time X=1 eval {}", "time X=1 command {}", "time X=1 exec {}", "eval time X=1 {}", "eval 'time X=1 {}'",
    "bash -c 'time X=1 {}'", "bash <<'EOF'\ntime X=1 {}\nEOF", "sh -c 'time X=1 {}'", "echo $(time X=1 {})",
    "echo `time X=1 {}`", "true; time X=1 {}", "false || time X=1 {}", "time X=1 {} | cat", "time X=1 {} &",
    "( time X=1 {} )", "{{ time X=1 {}; }}", "if time X=1 {}; then :; fi", "while time X=1 {}; do break; done",
    "for i in 1; do time X=1 {}; done", "f() {{ time X=1 {}; }}; f", "f() {{ ! ! X=1 {}; }}; f",
    "case a in a) time X=1 {};; esac", "time X=$(echo 1) {}", 'time X="a b" {}', "time X= {}", "time IFS=, {}",
    "trap 'time X=1 {}' EXIT", "alias t='time '\nt X=1 {}", "time PATH=$PATH {}", "time X=1 {}; echo $X",
    "X=/; time X=~ {} $X", "time -p X=1 Y=2 {}; echo ${{Y}}", "coproc X=1 {}; echo $X",
    # after `!` and one assignment, a redirect: the grammar reads the command as places it writes to
    "! X=1 > out {}", "! X=1 2>/dev/null {}", "if ! X=1 >/dev/null 2>&1 {}; then :; fi", "! X=1 >> out {}",
    "! X=1 < in {}", "time ! X=1 > out {}", "! ! X=1 > out {}", "! \\\nX=1 > out {}", "true && ! X=1 > out {}",
    "! X[0]=1 > out {}", "! X=1 > out Y=2 {}", "bash -c '! X=1 > out {}'",
    "! X=1 {} > out", "X=1 > out {}", "! X=1 Y=2 2>/dev/null {}", "! > out {}", "time X=1 > out {}",
]


@pytest.mark.parametrize("line", RUNS)
def test_the_command_after_a_reserved_word_is_judged(line):
    verdict = judged(line.format("rm -rf ~"))
    assert verdict.decision == "deny" and "rm.outside" in {f.rule for f in verdict.findings}
    verdict = judged(line.format("git reset --hard"))
    assert verdict.decision == "ask" and "git.reset_hard" in {f.rule for f in verdict.findings}


@pytest.mark.parametrize("line", RUNS)
def test_a_harmless_command_after_one_is_not_asked_about(line):
    if "eval" in line or "trap" in line or "coproc" in line or "exec" in line or "alias" in line:
        pytest.skip("asked about with or without the reserved word")
    if "time case" in line or "$(echo 1)" in line or "$PATH" in line:
        pytest.skip("asked about as the first reading reads it, as before")
    assert judged(line.format("ls sub")).decision is None


@pytest.mark.parametrize("line", [
    'D=/home/me/proj/x; time D=/home/me/.bashrc true; echo hi > "$D"',
    'D=/home/me/proj/x; coproc D=/home/me/.bashrc true; echo hi > "$D"',
    'D=/home/me/proj/x; time -p D=/home/me/.bashrc E=1 true; echo hi > "$D"',
    "time FOO=1 make", "time -p CC=clang CFLAGS=-O2 make -j4",
])
def test_an_assignment_before_a_timed_command_is_that_commands_alone(line):
    assert judged(line).decision is None


@pytest.mark.parametrize("text, plain", [
    ("time X=1 rm -rf ~", "     X=1 rm -rf ~"),
    ("time -p -- X=1 rm -rf ~", "           X=1 rm -rf ~"),
    # the assignment is the command's alone: where the name is read after it, as given to `env`
    ("time X=1 rm -rf ~; echo $X", "env  X=1 rm -rf ~; echo $X"),
    ("time -p -- X=1 rm -rf ~; echo ${X}", "env        X=1 rm -rf ~; echo ${X}"),
    ("coproc X=1 rm -rf ~; echo $X", "env    X=1 rm -rf ~; echo $X"),
    ("time PATH=$PATH rm -rf ~", "     PATH=$PATH rm -rf ~"),
    ("alias q='rm -rf'\ntime X=1 q ~; echo $X", "alias q='rm -rf'\n     X=1 q ~; echo $X"),  # `env` runs no alias
    ("time D=x", "     D=x"),  # nothing but assignments: the shell keeps them
    ("time { rm -rf ~; }", "     { rm -rf ~; }"),
    ("time ! ! rm -rf ~", "       ! rm -rf ~"),
    ("! { rm -rf ~; }", "  { rm -rf ~; }"),
    ("coproc N { rm -rf ~; }", "         { rm -rf ~; }"),
    ("coproc N rm -rf ~", "       N rm -rf ~"),  # before a simple command N is the program
    ("X=1 time rm -rf ~", None),  # after an assignment `time` is the program
    ("! rm -rf ~", None),
    ("echo time; echo coproc; echo '!'", None),
    ("git commit -m 'time!'", None),
])
def test_what_is_blanked(text, plain):
    assert _reserved_words_out(text) == plain
