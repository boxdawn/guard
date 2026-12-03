"""After a pipeline of three or more stages, when a later line has a redirect, a here-document,
`&&` or `||`, the bash grammar read the line break as a blank (tree-sitter-bash #366, #347): the
lines in between became words of the pipeline's last command, with no ERROR, and got no decision
(`ls | grep x | head` ⏎ `rm -rf ~ 2>/dev/null`). Such a line break is now read as the `;` it
stands for.
"""
from __future__ import annotations

import pytest

pytest.importorskip("tree_sitter_bash")

from boxdawn_guard.command_guard import evaluate  # noqa: E402
from boxdawn_guard.command_rules_source import default_command_rules  # noqa: E402

RULES = default_command_rules()


def bash(command):
    return evaluate(command, cwd="/home/me/proj", home="/home/me", rules=RULES)


def seen(verdict):
    return (verdict.decision, sorted({f.rule for f in verdict.findings})) if verdict else (None, [])


@pytest.mark.parametrize("command", [
    "ls | grep x | head\nrm -rf ~ 2>/dev/null",
    "ls | grep x | head\nrm -rf ~ > /dev/null",
    "ls | grep x | head\nrm -rf ~\necho done 2>&1",
    "ls | grep x | head\nrm -rf ~\ncat > notes.txt <<EOF\nhi\nEOF",
    "ls | grep x | head\nrm -rf ~ <<EOF\nEOF",
    "ls | grep x | head\nrm -rf ~ && echo ok",
    "ls | grep x | head\nrm -rf ~ || echo failed",
    "ls | grep x | head\necho a\nrm -rf ~\nls 2>&1 | head -1",
    "a | b | c | d\nrm -rf ~ 2>/dev/null",
    "a && b | c | d\nrm -rf ~ 2>/dev/null",
    "ls | grep x | head\n\nrm -rf ~ 2>/dev/null",
    "ls | grep x | head\r\nrm -rf ~ 2>/dev/null\r\n",
])
def test_the_lines_after_the_pipeline_are_judged(command):
    assert seen(bash(command)) == ("deny", ["rm.outside"])


def test_it_is_judged_as_the_line_written_with_a_semicolon():
    folded = "git log | grep x | head\ngit reset --hard HEAD~3\ncat > notes.txt <<'EOF'\nhi\nEOF"
    written = "git log | grep x | head; git reset --hard HEAD~3\ncat > notes.txt <<'EOF'\nhi\nEOF"
    assert seen(bash(folded)) == seen(bash(written)) == ("ask", ["git.reset_hard"])


@pytest.mark.parametrize("command", [
    "ls | grep x | head # the first ones\nrm -rf ~ 2>/dev/null",
    "ls | grep x | head # a ; b && c\nrm -rf ~ 2>/dev/null",
    "ls | grep x | head  # é ü 한\nrm -rf ~ 2>/dev/null",
])
def test_a_comment_before_the_line_break_does_not_take_the_next_line(command):
    assert seen(bash(command)) == ("deny", ["rm.outside"])


@pytest.mark.parametrize("command", [
    "ls | grep x | head\n# clean up\nrm -rf ~ 2>/dev/null",
    "ls | grep x | head\n\n# clean up\nrm -rf ~ 2>/dev/null",
    "ls | grep x | head\n# one\n# two\nrm -rf ~ 2>/dev/null",
    "A=1 B=2\n\n# then\nrm -rf ~ 2>/dev/null &",
])
def test_comment_lines_between_are_read(command):
    assert seen(bash(command)) == ("deny", ["rm.outside"])


@pytest.mark.parametrize("command", [
    "ls | grep x | head\n\n# then\necho ok 2>/dev/null",
    "ls | grep x | head\n# one\n# two\necho ok 2>/dev/null",
    "A=1 B=2\n\n# then\necho ok &",
])
def test_comment_lines_between_ask_nothing_when_harmless(command):
    # the line break before the comment and the comment itself are not both read as `;`: `;` ⏎ `;`
    # does not read, and asked as unreadable
    assert seen(bash(command)) == (None, [])


@pytest.mark.parametrize("command", [
    "if true; then\n  ls | grep x | head\nelse\n  rm -rf ~ 2>/dev/null\nfi",
    "if ls | grep x | head\nthen\n  rm -rf ~ 2>/dev/null\nfi",
    "if a; then\n  ls | grep x | head\nelif b\nthen\n  rm -rf ~ 2>/dev/null\nfi",
])
def test_keywords_folded_in_are_read(command):
    assert seen(bash(command)) == ("deny", ["rm.outside"])


@pytest.mark.parametrize("command", [
    "if true; then\n  ls | grep x | head\nelse\n  echo none 2>/dev/null\nfi",
    "if ls | grep x | head\nthen\n  echo ok 2>/dev/null\nfi",
])
def test_keywords_folded_in_ask_nothing_when_harmless(command):
    # `;` is not put after `then`, `else`, `do`, … : bash does not read `else;`
    assert seen(bash(command)) == (None, [])


def test_a_python_here_document_after_the_pipeline_is_read():
    body = "import shutil\nshutil.rmtree('/home/me/other')\nPY"
    assert seen(bash("cargo test 2>&1 | grep -v x | tail -3\npython3 - <<'PY'\n" + body)) == \
        seen(bash("python3 - <<'PY'\n" + body)) == ("ask", ["code.inline_risky"])


def test_a_shell_here_document_after_the_pipeline_is_read():
    assert seen(bash("a | b | c\nbash <<EOF\nrm -rf ~\nEOF")) == seen(bash("bash <<EOF\nrm -rf ~\nEOF"))


@pytest.mark.parametrize("command", [
    "ls | grep x | head\necho ok 2>/dev/null",
    "ls | grep x | head\nrm -rf build 2>/dev/null",
    "a | b\nrm -rf build 2>/dev/null",
    "ls | grep x | head \\\n  -3 2>/dev/null",
    "printf '%s\\n' a b | sort | uniq -c\ngit status 2>&1 | tail -1",
])
def test_lines_that_are_harmless_stay_without_a_decision(command):
    assert seen(bash(command)) == (None, [])


def test_a_line_break_ending_a_line_with_a_here_document_mark_is_left_and_asks():
    # Read as `;` there, it would move where the here-document starts.
    verdict = bash("a | b | c '<<'\nrm -rf ~ 2>/dev/null")
    assert verdict.decision in ("ask", "deny")
    assert "parse.unreadable" in seen(verdict)[1] or verdict.decision == "deny"


def test_a_long_line_with_a_fold_asks_and_stays_quick():
    import time
    line = "ls | grep x | head\nrm -rf ~ 2>/dev/null\n" + "echo " + "x" * 40000
    started = time.monotonic()
    verdict = bash(line)
    assert time.monotonic() - started < 3
    assert verdict.decision in ("ask", "deny")


def test_a_text_with_an_error_is_not_unfolded():
    # bash runs the first lines before the open `"`; a `;` put in changes what the grammar recovers
    verdict = bash("ls | grep x | head\nrm -rf ~\necho ==\necho then\nb\"\ncat <<EOF")
    assert "rm.outside" in seen(verdict)[1] and "parse.unreadable" in seen(verdict)[1]


@pytest.mark.parametrize("command, rule", [
    # read with the `;`, the grammar cannot place `~` before `]]` and leaves out what follows
    ("ls | grep a | head\n[[ -d ~ ]] && rm -rf ~", "rm.outside"),
    ("ls | grep a | head\n[ -d ~ ] && rm -rf ~", "rm.outside"),
    ("ls | grep a | head\n[[ -d ~ ]] && git push --force", "git.push_force"),
])
def test_an_unfolding_that_does_not_parse_is_not_kept(command, rule):
    assert seen(bash(command))[0] == "deny" and rule in seen(bash(command))[1]


def test_two_stage_pipelines_and_plain_lines_read_as_before():
    assert seen(bash("a | b\nrm -rf ~ 2>/dev/null")) == ("deny", ["rm.outside"])
    assert seen(bash("ls | grep x | head\nrm -rf ~")) == ("deny", ["rm.outside"])
