"""bash ends a here-document only at a line that is exactly its mark (for `<<-`, once leading tabs are taken
off). Where the grammar would end it elsewhere, the line is one the guard could not read, and is asked about.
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


@pytest.mark.parametrize("end", ["A;", "A # x", "  A", "A ", "A\t", "A\r"])
@pytest.mark.parametrize("opening", ["cat <<'A' | tail", "cat <<A", "cat <<'A' 2>&1 | tail", "x && cat <<\"A\""])
def test_a_here_document_the_grammar_ends_where_bash_does_not_is_asked_about(opening, end):
    command = f"{opening}\n{end}\ncat <<'Z'\nA\nrm -rf ~\nZ"
    decision, rules = seen(bash(command))
    assert decision is not None and "parse.unreadable" in rules


@pytest.mark.parametrize("command", [
    "cat <<-'A' | tail\n\thi\n\tA ;\ncat <<'Z'\n\tA\nrm -rf ~\nZ",
    "ssh host \"cat <<'A'\nA;\ncat <<'Z'\nA\nrm -rf ~\nZ\"",
])
def test_other_forms_of_it_are_asked_about(command):
    decision, rules = seen(bash(command))
    assert decision is not None and "parse.unreadable" in rules


@pytest.mark.parametrize("command", [
    "cat <<'EOF'\nhi\nEOF",
    "cat <<'EOF'\nhi\nEOF\n",
    "cat <<EOF > notes.txt\nhi $USER\nEOF\necho done",
    "cat <<-'A' | tail\n\thi\n\t\tA",  # `<<-` takes off the leading tabs
    "cat <<\\A | tail\nhi\nA",
    "cat <<\"A\" | tail\nhi\nA",
])
def test_a_here_document_that_ends_where_bash_ends_it_is_read(command):
    assert seen(bash(command)) == (None, [])
