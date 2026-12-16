"""Text the grammar reads otherwise than bash and zsh. In `$'…'` they read a backslash with the
character after it and end the quote at the first `'` left; the grammar can end it at a later `'`.
Between backticks they take a backslash off before a backslash, `$` or a backtick (and `"` inside
"…") before reading the text; the grammar reads it as written. Either way what the grammar takes for
text may be commands. Such a line is now one the guard could not read.
"""
from __future__ import annotations

import pytest

pytest.importorskip("tree_sitter_bash")

from boxdawn_guard.command_guard import evaluate  # noqa: E402
from boxdawn_guard.command_rules_source import default_command_rules  # noqa: E402

RULES = default_command_rules()


def bash(command, **kw):
    return evaluate(command, cwd="/work/proj", home="/home/me", rules=RULES, **kw)


def rules(verdict):
    return sorted({f.rule for f in verdict.findings})


@pytest.mark.parametrize("command", [
    r"echo $'\\'; rm -rf ~ #'",
    r"echo $'\\'; git reset --hard #'",
    "echo $'a\\\\'\nrm -rf ~ #'",
    r"echo $'\\\\\\'; rm -rf ~ #'",
    r"x=$'\\'; rm -rf ~ #'",
    r'''echo "$(echo $'\\'; rm -rf ~ #')"''',
    "bash <<'EOF'\necho $'\\\\'; rm -rf ~ #'\nEOF\n",
    r"echo $'\\' 'x'",  # nothing hidden, but the grammar still reads it otherwise
    # between backticks
    r"echo `echo $'\\\'; rm -rf ~ #'`",
    r"x=`echo $'\\\'; git reset --hard #'`",
    r'''echo "`echo $'\\\'; rm -rf ~ #'`"''',
    r"echo `echo $'\\'; rm -rf ~ #'`",
    r"echo `echo \$HOME`",
    r'''echo "`echo \"a\"`"''',
])
def test_a_line_the_grammar_reads_otherwise_is_not_passed(command):
    verdict = bash(command)
    assert verdict.decision in ("ask", "deny")
    assert "parse.unreadable" in rules(verdict)
    assert bash(command, unattended=True).decision == "deny"


def test_a_name_set_behind_such_a_quote_is_not_read_as_known():
    command = "echo $'\\\\'; export TMPDI\\R=/home/me #'\nrm -rf $TMPDIR/x"
    assert bash(command, known_env={"TMPDIR": "/tmp"}).decision in ("ask", "deny")


@pytest.mark.parametrize("command", [
    r"echo $'a\nb'",
    r"printf $'\\n'",
    r"echo $'it\'s'",
    r"grep $'\t' a.txt",
    r"echo $'a\\b'",
    r'IFS=$' + "'\\n'; for f in $(ls); do echo \"$f\"; done",
    r"echo $'C:\\'",
    r"echo $'\''",
    "echo `date`",
    "x=`git rev-parse HEAD`; echo $x",
    'echo "`date +%s`"',
    r"echo `echo \'a\'`",
    r'''echo `echo "\"a\""`''',
    r'''echo "$(echo \"a\")"''',
])
def test_lines_both_read_alike_are_read_as_before(command):
    assert "parse.unreadable" not in rules(bash(command))
