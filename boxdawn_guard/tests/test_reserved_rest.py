"""A command the shell runs where it is read as something else: after assignments and the mark of a
here-document, through `wsl` when the distro's shell reads the line its own way, after zsh's `noglob` and
`nocorrect`, and after `time` and an assignment whose value is known only at run time."""
import pytest

pytest.importorskip("tree_sitter_bash")
from boxdawn_guard.command_guard import evaluate  # noqa: E402
from boxdawn_guard.command_rules_source import default_command_rules  # noqa: E402

RULES = default_command_rules()
KW = dict(cwd="/home/me/proj", home="/home/me", rules=RULES)


def seen(command):
    v = evaluate(command, **KW)
    return v.decision, sorted({f.rule for f in v.findings})


@pytest.mark.parametrize("line", [
    "X=1 <<EOF {}\na\nEOF", "! X=1 <<EOF {}\na\nEOF", "X=1 Y=2 <<EOF {}\na\nEOF", "X=1 <<'EOF' {}\na\nEOF",
    "X=1 <<-EOF {}\n\ta\n\tEOF", "X=1 <<EOF >out {}\na\nEOF", "! ! X=1 <<EOF {}\na\nEOF", "true && X=1 <<EOF {}\na\nEOF", "true | ! X=1 <<EOF {}\na\nEOF",
    "bash -c 'X=1 <<EOF {}\na\nEOF'", "if ! X=1 <<EOF {}\na\nEOF\nthen :; fi",
    "wsl time X=1 {}", "wsl X=1 {}", "wsl -- time X=1 {}", "wsl ! X=1 {}", "wsl ! {}", "wsl.exe -d Ubuntu time X=1 {}",
    "wsl time -p X=1 {}", "wsl coproc {}",
    "noglob {}", "nocorrect X=1 {}", "nocorrect {}", "noglob X=1 {}", "nocorrect noglob {}",
    "time PATH=$PATH {}; echo $PATH", "coproc X=$Y {}; echo $X",
    # as before
    "X=1 {} <<EOF\na\nEOF", "wsl {}", "wsl time {}", "wsl bash -c 'time X=1 {}'", "time PATH=$PATH {}",
])
def test_the_command_is_judged(line):
    decision, rules = seen(line.format("rm -rf ~"))
    assert decision == "deny" and "rm.outside" in rules
    assert seen(line.format("git reset --hard"))[0] in ("ask", "deny")


def test_a_shell_fed_the_here_document_after_an_assignment_reads_it_as_code():
    assert seen("X=1 <<EOF bash\nrm -rf ~\nEOF")[0] == "deny"
    assert seen("X=1 <<EOF bash\nls sub\nEOF") == (None, [])


@pytest.mark.parametrize("line", [
    "X=1 <<EOF cat\na\nEOF", "X=1 <<EOF\na\nEOF", "! X=1 <<EOF ls sub\na\nEOF", "cat <<EOF\na\nEOF",
    "wsl X=1 ls sub", "wsl time ls sub", "wsl ls sub", "wsl -e time X=1 ls", "noglob ls sub", "nocorrect X=1 ls sub",
    "noglob", "coproc N=$N true && echo \"${N}\"", "time N=1 true && echo \"${N}\"",
    "D=/home/me/proj/x; time D=/home/me/.bashrc true; echo hi > \"$D\"",
])
def test_a_harmless_line_is_not_asked_about(line):
    assert seen(line) == (None, [])


def test_a_rule_is_said_once():
    v = evaluate("wsl time rm -rf ~", **KW)
    assert [f.rule for f in v.findings] == ["rm.outside"]
