"""What the shell runs inside a text the grammar reads as plain text is judged too: backticks in a here-document,
an expansion after blanks there, backticks next to others, and more (`_expansions_unread`)."""
import pytest

pytest.importorskip("tree_sitter_bash")
from boxdawn_guard import command_guard  # noqa: E402
from boxdawn_guard.command_guard import evaluate  # noqa: E402
from boxdawn_guard.command_rules_source import default_command_rules  # noqa: E402

RULES = default_command_rules()
KW = dict(cwd="/home/me/proj", home="/home/me", rules=RULES)
DENIED = ("deny", ["rm.outside"])


def seen(command):
    v = evaluate(command, **KW)
    return v.decision, sorted({f.rule for f in v.findings})


# each line runs `rm -rf ~` in bash
BODIES = ["`@`", "a `@` b", "  `@`", "  $(@)", "a\n  $(@) b", "\n  $(@)", "  \n$(@)", "\t$(@)", "  ${x:-$(@)}", "  $x $(@)",
          "${x:-`@`}", "${x:-'`@`'}", "${x:-'$(@)'}", "${x:-$'`@`'}", "`date` `@`", "`date`\n`@`", "- `date`\n- `@`",
          "\\\\`@`", "\\\\$(@)", "  \\\\$(@)", "it's `@`", "\"`@`\"", "# `@`", "$ `@`", "$`@`", "`@ # all`", "`(@)`", "$((1+`@`))",
          "`echo \\`@\\``", "\\\n  $(@)", "\\' # $(@)", "é `@`"]
OPENS = ["cat <<EOF\n{}\nEOF", "cat <<-EOF\n\t{}\n\tEOF", "cat > a.md <<EOF\n{}\nEOF", 'echo "$(cat <<EOF\n{}\nEOF\n)"',
         "cd x && cat <<EOF\n{}\nEOF", "cat <<EOF | tee a\n{}\nEOF", "bash -c 'cat <<EOF\n{}\nEOF'", "cat <<'A'\n`x`\nA\ncat <<EOF\n{}\nEOF"]


@pytest.mark.parametrize("opens", OPENS)
@pytest.mark.parametrize("body", BODIES)
def test_a_here_document_runs_it(opens, body):
    if "'" in body and opens.startswith("bash -c"):
        pytest.skip("the quote ends the code")
    assert seen(opens.format(body.replace("@", "rm -rf ~")))[0] == "deny"


@pytest.mark.parametrize("command", [
    "echo `echo a` `@`", 'echo "`echo a` `@`"', "echo `echo a``@`", "echo `echo a` `echo b` `@` c", "`echo a`\n`@`",
    'echo "`echo a`\n`@`"', "echo `echo \"a\"` `@`", "echo `ls | wc` `@`", 'echo "`echo \\"a b\\"` `@`"', "x=`echo a``@`",
    'echo "${x:-`@`}"', "echo ${x:-`@`}", "x=${x:-a `@`}", 'echo "${x:-\'`@`\'}"', 'echo "${x:-it\'s $(@) it\'s}"', "echo ${HOME/a/`@`}",
    'echo "a $\n$(@)"', 'echo "a $ $(@)"', 'echo "  $\t$(@)"', 'echo "$ $ $(@)"',
])
def test_a_line_runs_it(command):
    assert seen(command.replace("@", "rm -rf ~"))[0] == "deny"


@pytest.mark.parametrize("command", [
    "bash <<'EOF'\n\\rm -rf ~\nEOF", "bash <<EOF\n\\rm -rf ~\nEOF", "bash <<'EOF'\n\n\\rm -rf ~\nEOF", "bash -s <<'EOF'\n\\\nrm -rf ~\nEOF",
    "bash <<'EOF' 2>&1 | tail -5\n\\rm -rf ~\nEOF", '"r"\\m -rf ~', "'r'\\m -rf ~", 'bash -c "echo hi"\\;" rm -rf ~"',
])
def test_a_backslash_after_a_mark_or_a_quote(command):
    assert seen(command) == DENIED


def test_the_values_of_the_line_are_known_there():
    assert seen("D=~; cat <<EOF\n `rm -rf $D`\nEOF") == DENIED
    assert seen("D=build; cat <<EOF\n `rm -rf $D`\nEOF") == (None, [])


@pytest.mark.parametrize("body", ["`rm -rf ~`", "  $(rm -rf ~)", "${x:-`rm -rf ~`}", "`date` `rm -rf ~`"])
@pytest.mark.parametrize("mark", ["'EOF'", '"EOF"', "\\EOF"])
def test_a_quoted_mark_runs_nothing(mark, body):
    assert seen(f"cat <<{mark}\n{body}\nEOF") == (None, [])


@pytest.mark.parametrize("command", [
    "cat <<EOF\n\\`rm -rf ~\\`\nEOF", "cat <<EOF\nit`s\nEOF", 'echo "\\`rm -rf ~\\` \\$(rm -rf ~)"', "echo '`date` `rm -rf ~`'",
    "cat > notes.md <<EOF\n- `date` and `ls`\n  $(git log -1)\n  costs $5 or $ 6\nEOF", "cat <<EOF\n  $HOME $x\n  ${y}\nEOF",
    "echo `date +%F`",
    'echo "a"\\$x "b"\\\' "c"\\" "d"\\\\ "e"\\é', "cat <<'EOF'\n\\é\nEOF", "cat > a.tex <<'EOF'\n\\section{a}\nsee `b' $x$\nEOF",
])
def test_ordinary_text_stays_unasked(command):
    assert seen(command) == (None, [])


@pytest.mark.parametrize("text, written", [
    ("cat <<EOF\n`ls`\nEOF", "cat <<EOF\n$(ls)\nEOF"), ("cat <<EOF\n  $(ls)\nEOF", "cat <<EOF\n$(ls)\nEOF"),
    ("cat <<EOF\n`ls # a`\nEOF", "cat <<EOF\n$(ls # a\n)\nEOF"), ("cat <<EOF\n`(ls)`\nEOF", "cat <<EOF\n$( (ls))\nEOF"),
    ("cat <<EOF\n`echo \\$x \\`ls\\``\nEOF", "cat <<EOF\n$(echo $x `ls`)\nEOF"), ("echo `a` `b`", "echo $(a) $(b)"),
    ('echo "`a \\"b\\"` `c`"', 'echo "$(a "b") $(c)"'), ('echo "$ $(a)"', 'echo "\\$ $(a)"'), ("echo ${x:-`a`}", "echo ${x:-$(a)}"),
    ("echo `a`", "echo `a`"), ("cat <<EOF\na $(b)\nEOF", "cat <<EOF\na $(b)\nEOF"), ('"r"\\m x', '"r"\'m\' x'),
])
def test_how_it_is_written(text, written):
    assert command_guard._expansions_written(text) == written


def test_too_deep_is_asked_about(monkeypatch):
    monkeypatch.setattr(command_guard, "_EXPANSION_FIXES_MOST", 1)
    assert seen("cat <<EOF\n`ls`\nEOF") == ("ask", ["parse.too_deep"])


def test_many_in_one_document():
    body = "- use `date` here\n  $(date)\n" * 150
    assert seen(f"cat <<EOF\n{body}EOF") == (None, [])
    assert seen(f"cat <<EOF\n{body}`rm -rf ~`\nEOF") == DENIED


@pytest.mark.parametrize("between", ["  \\\n ", " \\\n", "\\\n ", "\t\\\n\\\n\n", " \\\n \\\n "])
@pytest.mark.parametrize("command", [
    'echo "${}$(rm -rf ~)"', 'echo "a ${}$(rm -rf ~) b"', 'echo "${}`rm -rf ~`"', "cat <<EOF\n${}$(rm -rf ~)\nEOF",
    "bash -c 'echo \"${}$(rm -rf ~)\"'"])
def test_a_line_continued_between_the_dollar_and_what_runs(command, between):
    assert seen(command.replace("{}", between)) == DENIED


@pytest.mark.parametrize("between", ["\\\n", "\\\n\\\n"])
def test_lines_continued_with_nothing_else_between_make_two_dollars(between):
    assert seen('echo "$' + between + '$(rm -rf ~)"') == (None, [])  # `$$(rm -rf ~)`: the shell's number, and text


@pytest.mark.parametrize("between", ["\\\n", "\\\n ", "\\\n\t", "\\\n\\\n", "\\\r\n"])
@pytest.mark.parametrize("shape", [
    "cat <<EOF\n${}`rm -rf ~`\nEOF", "cat <<EOF > out.txt\n${}`rm -rf ~`\nEOF\n", "cat <<EOF\nfirst\n$x${}`rm -rf ~` tail\nEOF",
    "bash -c 'cat <<EOF\n${}`rm -rf ~`\nEOF'", "f() {{ cat <<EOF\n${}`rm -rf ~`\nEOF\n}}; f"])
def test_backticks_after_a_dollar_and_a_line_continued_in_a_here_document(shape, between):
    assert seen(shape.format(between)) == DENIED  # bash: a plain `$`, then what the backticks print


@pytest.mark.parametrize("command", [
    'echo "${a:-x \\$$(rm -rf ~)}"', "cat <<EOF\n${a:-x \\$$(rm -rf ~)}\nEOF", "cat <<EOF\n${a:-x $`rm -rf ~`}\nEOF",
    "cat <<EOF\n${a:-x $\\\n$`rm -rf ~`}\nEOF", "cat <<EOF\n${a:-${x}$`rm -rf ~`}\nEOF",
    "cat <<EOF\n${a:-$(true)$`rm -rf ~`}\nEOF", 'echo "${a:-x \\\\\\$$(rm -rf ~)}"'])
def test_what_runs_after_a_plain_dollar_in_the_word_of_a_default(command):
    assert seen(command) == DENIED


@pytest.mark.parametrize("command", [
    "cat <<EOF\n$\\\n`date`\nEOF", "cat <<'EOF'\n$\\\n`rm -rf ~`\nEOF", 'echo "${a:-x \\$$(date)}"', "cat <<EOF\n${a:-${x}$`date`}\nEOF", 'echo "${a:-x \\\\$$}"',
    "cat <<EOF\ncost: $\\\n5\nEOF"])
def test_what_runs_nothing_risky_there_is_not_asked_about(command):
    assert seen(command) == (None, [])
