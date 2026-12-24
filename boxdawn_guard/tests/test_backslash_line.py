"""A line that starts with a backslash (`\\rm x`, which goes past an alias) is a command of its own."""
import pytest

pytest.importorskip("tree_sitter_bash")
from boxdawn_guard.command_guard import evaluate  # noqa: E402
from boxdawn_guard.command_rules_source import default_command_rules  # noqa: E402

RULES = default_command_rules()
KW = dict(cwd="/home/me/proj", home="/home/me", rules=RULES)


def seen(command):
    v = evaluate(command, **KW)
    return v.decision, sorted({f.rule for f in v.findings})


# `@`: where the line stands
AFTER = ["ls\n@", "ls\n\n@", "ls \n@", "ls\r\n@", "cd build\n@", "x=1\n@", "x=1 y=2\n@", "unset A\n@", "ls > f\n@",
         "ls 2>&1\n@", "ls > f 2>&1\n@", "> f\n@", "ls <<<x\n@", "ls # all\n@", "echo 'a'\n@", 'echo "a"\n@', "echo $x\n@",
         "echo $(date)\n@", "a | b\n@", "a | b | c\n@", "a && b\n@", "a || b\n@", "! ls\n@", "time ls\n@", "ls && x=1\n@",
         "ls\nls\n@", 'echo "$(ls\n@)"', "x=$(ls\n@)", "bash -c 'ls\n@'", "bash <<'EOF'\nls\n@\nEOF", "(ls\n@)", "{ ls\n@\n}",
         "if a; then\nls\n@\nfi", "for i in a b; do\nls\n@\ndone", "f() {\nls\n@\n}\nf"]


@pytest.mark.parametrize("line", AFTER)
@pytest.mark.parametrize("command", ["\\rm -rf ~", "\\r'm' -rf ~", "\\git reset --hard", "\\sudo ls", "\\cat .env"])
def test_it_is_judged_as_the_line_without_the_backslash(line, command):
    plain = command.replace("\\", "").replace("'", "")
    assert seen(line.replace("@", command)) == seen(line.replace("@", plain))
    assert seen(line.replace("@", "\\rm -rf ~"))[0] == "deny"


def test_each_of_several():
    assert seen("ls\n\\ls\n\\rm -rf ~") == ("deny", ["rm.outside"])
    assert seen("export A=1\n\\rm -rf ~") == ("deny", ["rm.outside"])


def test_after_a_shift_it_is_asked_about():
    # a line holding `<<` may start a here-document at its end
    assert seen("echo $((1<<2))\n\\rm -rf ~")[0] is not None


@pytest.mark.parametrize("command", [
    "ls\n\\ls -la", "cd build\n\\grep -r x .", "ls \\\n  -la \\\n  build", "ls \\\n\\\n-la", "case x in\n\\a) ls;;\nesac",
    "cat > a.tex <<'EOF'\n\\documentclass{article}\n\\begin{document}\nhi\n\\end{document}\nEOF",
    "cat <<'EOF' | psql app\n\\set x 1\nSELECT 1;\nEOF", 'git commit -m "fix\n\\rm -rf ~ was not seen"', "echo 'a\n\\rm -rf ~'",
    "printf '%s\\n' a \\\n  b", "psql app <<'EOF'\n\\d\nEOF",
])
def test_ordinary_lines_stay_unasked(command):
    assert seen(command) == (None, [])
