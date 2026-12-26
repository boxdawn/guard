"""A line is read many times over; what its text alone decides (the tree, an expansion written so the grammar
reads it) is made once for the line, and nothing is kept from one line to the next."""
import pytest

pytest.importorskip("tree_sitter_bash")
from boxdawn_guard import command_guard  # noqa: E402
from boxdawn_guard.command_guard import evaluate  # noqa: E402
from boxdawn_guard.command_rules_source import default_command_rules  # noqa: E402

RULES = default_command_rules()
KW = dict(cwd="/home/me/proj", home="/home/me", rules=RULES)
LINE = 'python -c "\nprint(1)\n" <<EOF; time X=1 echo "$(date) `pwd`"\n\\$x\nEOF\nif then'


def test_each_text_is_parsed_once_for_a_line(monkeypatch):
    parsed = []
    anew = command_guard._parse_anew
    monkeypatch.setattr(command_guard, "_parse_anew", lambda text: parsed.append(text) or anew(text))
    evaluate(LINE, **KW)
    assert parsed and len(parsed) == len(set(parsed))


def test_nothing_is_kept_after_the_line():
    evaluate(LINE, **KW)
    assert command_guard._PARSED.get() is None


def test_outside_a_line_each_call_parses():
    assert command_guard._parse("ls") is not command_guard._parse("ls")


@pytest.mark.parametrize("line", [LINE, "rm -rf ~", "bash <<'X'\nX=1 <<EOF bash\nrm -rf ~\nEOF\nX", "echo `# x`; rm -rf ~"])
def test_a_line_judged_again_says_the_same(line):
    first, again = evaluate(line, **KW), evaluate(line, **KW)
    assert (first.decision, first.reasons, first.findings, first.places) == \
        (again.decision, again.reasons, again.findings, again.places)
