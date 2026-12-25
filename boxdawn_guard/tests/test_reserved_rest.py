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
    # after a pipe, one assignment and a redirect
    "true | X=1 >f {}", "true | X=1 2>&1 {}", "true | X=1 </dev/null {}", "true | X=1 >f 2>g {}", "true | X=1 3>&1 {}",
    # words after a here-document's mark are the command's, or the command
    "env <<EOF {}\na\nEOF", "env X=1 <<EOF {}\na\nEOF", "command <<EOF {}\na\nEOF", "exec <<EOF {}\na\nEOF",
    "nohup <<'EOF' {}\na\nEOF", "exec <<EOF >f {}\na\nEOF", ">f <<EOF {}\na\nEOF", ">f <<EOF X=1 {}\na\nEOF",
    "time >f <<EOF {}\na\nEOF", ">f <<EOF env {}\na\nEOF",
    # `{fd}>f`: the name the descriptor goes in is no word of the command
    "X=1 {{fd}}>f {}", "env {{fd}}>f {}", "! {{fd}}>f {}", "! {{fd}}>f X=1 {}", "time X=1 {{fd}}>f {}", "exec {{fd}}>f {}",
    "bash -c 'X=1 {{fd}}>f {}'",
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


def test_words_after_the_mark_are_the_commands():
    assert seen("rm <<EOF -rf ~\na\nEOF") == ("deny", ["rm.outside"])
    assert seen("rm {fd}>f -rf ~") == ("deny", ["rm.outside"])
    assert seen("git <<EOF reset --hard\na\nEOF")[0] == "ask"


@pytest.mark.parametrize("line", [
    "cat <<EOF -n\na\nEOF", "true | X=1 >f ls sub", "env <<EOF ls sub\na\nEOF", "X=1 {fd}>f ls sub", "exec {fd}>f",
    "true | X=1 >f", ">f <<EOF\na\nEOF", "cat <<EOF >f\na\nEOF", "ls sub {fd}>f",
])
def test_a_harmless_line_with_such_redirects_is_not_asked_about(line):
    assert seen(line) == (None, [])


@pytest.mark.parametrize("line", [
    "bash <<'X'\nX=1 <<EOF bash\nrm -rf ~\nEOF\nX", "bash <<'X'\nX=1 << EOF bash\nrm -rf ~\nEOF\nX",
    "bash <<'X'\nX=1 <<EOF > out bash\nrm -rf ~\nEOF\nX", "bash <<'X'\nX+=1 << EOF bash\nrm -rf ~\nEOF\nX",
    "f() { bash <<EOF; }\nrm -rf ~\nEOF; f", "bash <<EOF arg\nrm -rf ~\nEOF",
])
def test_the_reading_with_more_words_only_adds(line):
    # 0.4.50 read these with the words the grammar gives the command, and denied them: still said
    decision, rules = seen(line)
    assert decision == "deny" and "rm.outside" in rules


@pytest.mark.parametrize("line", ["X=1 {fd}>f {fe}>g rm -rf ~", "true | X=1 2>&1 {fd}>f rm -rf ~", "env {fd}>f {fe}>g rm -rf ~"])
def test_a_second_named_descriptor_is_no_word_of_the_command(line):
    assert seen(line) == ("deny", ["rm.outside"])


@pytest.mark.parametrize("line", ["wsl -d Ubuntu --cd / -e rm -rf etc", "wsl --cd / rm -rf etc", "wsl --cd ~ -e rm -rf work"])
def test_wsl_starts_the_command_where_cd_says(line):
    assert seen(line) == ("deny", ["rm.outside"])


@pytest.mark.parametrize("line", ["wsl --cd src -e rm -rf build", "wsl -d Ubuntu --cd /tmp -- ls", "wsl -e ls --cd /"])
def test_wsl_cd_stops_no_harmless_line(line):
    assert seen(line) == (None, [])


def test_a_rule_is_said_once():
    for line in ("! X=1 > out rm -rf ~", "true | X=1 >f rm -rf ~", "X=1 <<EOF rm -rf ~\na\nEOF"):
        assert [f.rule for f in evaluate(line, **KW).findings] == ["rm.outside"], line

    v = evaluate("wsl time rm -rf ~", **KW)
    assert [f.rule for f in v.findings] == ["rm.outside"]
