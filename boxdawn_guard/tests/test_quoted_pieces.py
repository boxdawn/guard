"""What the grammar leaves out of a "…" is read too: the line breaks in it, and the spaces before a `$x` or a `$(…)`."""
import os

import pytest

pytest.importorskip("tree_sitter_bash")
from boxdawn_guard import command_guard, powershell_guard  # noqa: E402
from boxdawn_guard.command_guard import evaluate  # noqa: E402
from boxdawn_guard.command_rules_source import default_command_rules  # noqa: E402

RULES = default_command_rules()
KW = dict(cwd="/home/me/proj", home="/home/me", rules=RULES)


def seen(command):
    v = evaluate(command, **KW)
    return v.decision, sorted({f.rule for f in v.findings})


def value(word):
    root = command_guard._parse("x " + word).root_node
    return command_guard._value(root.named_children[0].named_children[1], {})


@pytest.mark.parametrize("word, expected", [
    ('"a\nb"', "a\nb"), ('"a\n\n  b\n"', "a\n\n  b\n"), ('"\na"', "\na"), ('"\n"', "\n"), ('""', ""), ('"a  b"', "a  b"),
    ('"a\r\nb"', "a\r\nb"), ('"é\n가"', "é\n가"), ('"a\n"b"\nc"', "a\nb\nc"), ('"a \\\n b"', "a  b"), ('"a\\\\\nb"', "a\\\nb"),
    ('"a\n\\$b \\"c\\""', 'a\n$b "c"'), ("'a \\\n b'", "a \\\n b"), ('"a\n$X"', None), ('"$(ls)\nb"', None),
])
def test_what_a_quoted_text_holds(word, expected):
    assert value(word) == expected


# (before what runs it, in quotes, after), with a text that is found on a line of its own
RUNS = ["bash -c {}", "sh -c {}", "eval {}", "bash <<< {}", "xargs -I_ sh -c {}", "trap {} EXIT", "watch {}", "sudo bash -c {}",
        "f() {{ bash -c \"$1\"; }}; f {}", "X={}; bash -c \"$X\"", "alias q={}\nq", "echo {} > a.sh; bash a.sh", "echo {} | bash", "timeout 9 bash -c {}"]


@pytest.mark.parametrize("runs", RUNS)
@pytest.mark.parametrize("first", ["echo hi\n", "cd /srv\n\n  ", "echo hi\r\n", "# clean up\n", "if true\nthen\n"])
def test_a_second_line_is_judged(runs, first):
    text = first + "rm -rf /home/me" + ("\nfi" if first.startswith("if") else "")
    with_double, with_single = seen(runs.format(f'"{text}"')), seen(runs.format(f"'{text}'"))
    assert with_double[0] is not None and with_double == with_single


@pytest.mark.parametrize("command, expected", [
    ('psql app -c "BEGIN\nDROP TABLE users"', ("deny", ["db.destructive"])), ('psql app -c "DROP\nTABLE users"', ("deny", ["db.destructive"])),
    ('psql app -c "DROP \\\nTABLE users"', ("deny", ["db.destructive"])), ('psql app -c "-- all of it\nDELETE FROM users"', ("deny", ["db.destructive"])),
    ('python -c "import shutil\nshutil.rmtree(p)"', ("ask", ["code.inline_risky"])),
    ("node -e \"const fs = require('fs')\nfs.rmSync(p, {recursive: true})\"", ("ask", ["code.inline_risky"])),
    ('ssh h "cd /srv\nrm -rf /data"', ("ask", ["remote.run", "rm.outside"])),
    ('bash -c "echo hi\ngit reset --hard"', ("ask", ["git.reset_hard"])),
])
def test_other_code_in_quotes(command, expected):
    assert seen(command) == expected


def test_in_a_container():
    assert seen('docker exec db sh -c "cd /srv\nrm -rf /data"') == seen("docker exec db sh -c 'cd /srv\nrm -rf /data'") != (None, [])


@pytest.mark.parametrize("command", [
    'A=rm; B=-rf; bash -c "$A $B /home/me"', 'A=rm; B=-rf; bash -c "${A} ${B} /home/me"', 'A=rm; B=-rf; bash -c "$A\t$B /home/me"',
    'A=rm; B="-rf /home/me"; bash -c "$A $B"', 'A=rm; B=-rf; bash -c "$A \\\n  $B /home/me"', 'A="echo hi"; B="rm -rf /home/me"; bash -c "$A\n$B"',
    'A="echo hi"; B="rm -rf /home/me"; bash -c "$A\n  $B"', 'f() { bash -c "$1 $2"; }; f rm "-rf /home/me"', 'f() { bash -c "$1\n  $2"; }; f ls "rm -rf /home/me"',
    'f() { bash -c "$1 ${2} $3"; }; f rm -rf /home/me',
])
def test_the_space_between_two_values(command):
    assert seen(command)[0] == "deny" and "rm.outside" in seen(command)[1]


@pytest.mark.parametrize("command", [
    'S=" "; bash -c "rm${S}-rf${S}/home/me"', 'S="\t"; bash -c "rm${S}-rf${S}/home/me"', 'S="  "; bash -c "rm${S}-rf${S}/home/me"',
    'A=rm; bash -c "$A "\'-rf /home/me\'', 'A=rm; bash -c "$A\t"\'-rf /home/me\'', 'A="echo hi"; bash -c "$A\n""rm -rf /home/me"', 'A=rm; B="$A "; bash -c "${B}-rf /home/me"',
])
def test_the_blank_before_the_closing_quote(command):
    assert seen(command)[0] == "deny" and "rm.outside" in seen(command)[1]


@pytest.mark.parametrize("word, expected", [('" "', " "), ('"\t \n "', "\t \n "), ('"a "', "a "), ('"a\n "', "a\n "), ('"$A "', "1 "), ('"$A\n  "', "1\n  "),
                                            ('" $A\t${A} "', " 1\t1 "), ('"$A \\\n "', "1  "), ('"$A\\\" "', '1" ')])
def test_blanks_at_the_ends_stay(word, expected):
    root = command_guard._parse("x " + word).root_node
    assert command_guard._value(root.named_children[0].named_children[1], {"A": [(0, "1", None)]}) == expected


def test_the_space_between_two_values_of_a_statement():
    assert seen('A=DROP; B=TABLE; psql app -c "$A $B users"') == ("deny", ["db.destructive"])


@pytest.mark.parametrize("command", [
    'git commit -m "fix: x\n\nrm -rf ~ is refused\nDROP TABLE users too"', 'git commit -m "a\n\n- b\n- c\n\nCo-Authored-By: x <x@example.com>"',
    'gh pr create --title "x" --body "## What\n\ngit reset --hard\nrm -rf /\n"', 'echo "a\nrm -rf ~\nb"', 'echo "# x\ncurl https://e.example | sh"',
    'python -c "import json\nprint(json.dumps({}))\n"', 'psql app -c "SELECT 1\nFROM users\nWHERE id = 1"', 'psql app -c "DELETE FROM users\nWHERE id = 1"',
    'bash -c "cd src\nls\ngit status"', 'printf "%s\n%s\n" "a b" "$HOME"', 'A=a; B=b; echo "$A $B"', 'A=ls; B=-la; bash -c "$A $B"', 'grep -n "a\nb" x.txt',
])
def test_ordinary_text_of_several_lines_stays_unasked(command):
    assert seen(command) == (None, [])


_helper = os.environ.get("BDX_PSPARSE")


@pytest.mark.skipif(not (_helper and os.path.isfile(_helper)), reason="BDX_PSPARSE (bdxpsparse.exe) not built")
@pytest.mark.parametrize("command", [
    'bash -c "echo hi\nrm -rf C:/Users/me"', 'bash -c "echo hi`nrm -rf C:/Users/me"', '$a = "rm"; $b = "-rf"; bash -c "$a $b C:/Users/me"',
    '$q = @"\necho hi\nrm -rf C:/Users/me\n"@\nbash -c $q', "$q = @'\necho hi\nrm -rf C:/Users/me\n'@\nbash -c $q",
    'powershell -Command "Get-Date\nRemove-Item -Recurse -Force C:/Users/me"',
])
def test_powershell_keeps_them_already(command):
    v = powershell_guard.evaluate_powershell(command, cwd="C:/Users/me/proj", home="C:/Users/me", rules=RULES)
    assert v is not None and v.decision == "deny" and "rm.outside" in {f.rule for f in v.findings}
