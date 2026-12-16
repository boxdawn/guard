"""Code the shell runs that the grammar reads as text: a command in the pattern of `${x%…}` and the
like, read as code now; and values the shell reads as code (a subscript in a value read as a number,
a name given to a builtin, `${x@P}`, a prompt given a command), asked about now.
"""
from __future__ import annotations

import pytest

pytest.importorskip("tree_sitter_bash")

from boxdawn_guard.command_guard import evaluate  # noqa: E402
from boxdawn_guard.command_rules_source import default_command_rules  # noqa: E402

RULES = default_command_rules()


def bash(command, **kw):
    return evaluate(command, cwd="/work/proj", home="/home/me", rules=RULES, **kw)


def seen(verdict):
    return verdict.decision, sorted({f.rule for f in verdict.findings})


@pytest.mark.parametrize("command, alone", [
    ("echo ${x%$(rm -rf ~)}", "rm -rf ~"),
    ("echo ${x%%$(rm -rf ~)}", "rm -rf ~"),
    ("echo ${x#$(rm -rf ~)}", "rm -rf ~"),
    ("echo ${x##*`rm -rf ~`}", "rm -rf ~"),
    ("echo ${x^$(rm -rf ~)}", "rm -rf ~"),
    ("echo ${x,,`git reset --hard`}", "git reset --hard"),
    ('echo "${x%$(rm -rf ~)}"', "rm -rf ~"),
    ("echo ${x%#$(rm -rf ~)}", "rm -rf ~"),
])
def test_a_command_in_an_expansion_pattern_is_judged(command, alone):
    assert seen(bash(command)) == seen(bash(alone))


@pytest.mark.parametrize("command", [
    "x='a[$(rm -rf ~)]'; echo $((x))",
    "x='a[$(rm -rf ~)]'; ((x))",
    "x='a[`rm -rf ~`]'; echo $[x]",
    "x='a[$(rm -rf ~)]'; [[ $x -eq 1 ]]",
    "x='a[$(rm -rf ~)]'; let y=x",
    "x='a[$(rm -rf ~)]'; echo ${s:x}",
    "x=\"a[\\$(rm -rf ~)]\"; echo $((x))",
    "read x <<< 'a[$(rm -rf ~)]'; echo $((x))",
    "printf -v 'a[$(rm -rf ~)]' x",
    "declare 'a[$(rm -rf ~)]=1'",
    "x='a[$(rm -rf ~;:)]'; echo $((x))",
    "x='a[$(rm -rf ~|:)]'; echo $((x))",
    "printf -v 'a[$(rm -rf ~;:)]' v",
    "x='a[`rm -rf ~;:`]'; echo $((x))",
    "x='a[?$(rm -rf ~)]'; echo $((x))",
    "x='a[(1)+$(rm -rf ~)]'; echo $((x))",
    "x='a[b[1]+$(rm -rf ~)]'; echo $((x))",
    "printf -v 'a[?$(rm -rf ~)]' v",
    "x='a[$(rm -rf ~)]'; echo ${!x}",
    "x='a[$(rm -rf ~)]'; for ((i=0; i<x; i++)); do :; done",
    "x='a[$(rm -rf ~)]'; while ((x)); do :; done",
    "[[ -v 'a[$(rm -rf ~)]' ]]",
    "read x <<EOF\na[\\$(rm -rf ~)]\nEOF\necho $((x))",
    "read x <<'EOF'\na[$(rm -rf ~)]\nEOF\necho $((x))",
    "declare a['$(rm -rf ~)']=1",
    "a['$(rm -rf ~)']=1",
    "echo \"${a['$(rm -rf ~)']}\"",
    "printf -v'a[$(rm -rf ~)]' x",
    "echo 'a[$(rm -rf ~)]' | { read x; echo $((x)); }",
    "for x in 'a[$(rm -rf ~)]'; do echo $((x)); done",
    "x='a[$(rm -rf ~)]'; y=x; echo $((y))",
    "declare -n r='a[$(rm -rf ~)]'; echo \"$r\"",
    "f() { local 'a[$(rm -rf ~)]=1'; }; f",
    "mapfile -t L <<< 'a[$(rm -rf ~)]'; echo $((L[0]))",
    "test -v 'a[$(rm -rf ~)]'",
    "x='a[$(rm -rf ~)]'; read \"$x\" <<< 1",
    "x='a[$(rm -rf ~)]'; declare -n r=\"$x\"; echo \"$r\"",
    "x='a[$(rm -rf ~)]'; [[ -v $x ]]",
    "x='a[$(rm -rf ~)]'; printf -v \"$x\" 1",
    "while read x; do echo $((x)); done <<< 'a[$(rm -rf ~)]'",
    "read x < <(echo 'a[$(rm -rf ~)]'); echo $((x))",
    "x=$(echo 'a[$(rm -rf ~)]'); echo $((x))",
    "read 'a[$(rm -rf ~)]' <<< 1",
    "x='$(rm -rf ~)'; echo \"${x@P}\"",
    "PS4='$(rm -rf ~)'; set -x; :",
    "export PS4='+`rm -rf ~` '; set -x; ls",
])
def test_a_value_the_shell_reads_as_code_is_asked_about(command):
    verdict = bash(command)
    assert verdict.decision in ("ask", "deny")
    assert "eval.runtime" in seen(verdict)[1]
    assert bash(command, unattended=True).decision == "deny"


@pytest.mark.parametrize("command", [
    "echo ${x%.txt} ${x#*/} ${x^^} ${x,,} ${x/a/b}",
    "echo ${x%'$(rm -rf ~)'}",
    "echo $((1+2)); a[0]=1; echo ${a[0]}",
    "x=$(date); echo $((x))",
    "grep -oE '[a-z]+\\[`x`' f.txt",
    "awk '{ c[$(NF)]++ }' f.txt",
    "export R=us-east-2; aws logs describe-log-groups --query 'logGroups[?contains(logGroupName,`api`)].logGroupName'",
    "PS4='+ '; set -x; ls",
    "declare -a a=(1 2 3); echo ${a[1]}",
    "n=$((n+1)); echo \"a[$(date)]\"",
    "n=$((n+1)); python3 - <<'PY'\nd = {}\nd[k] = f'`{k}` $(x)'\nPY",
    "n=$((n+1)); cat > f.sh <<'EOF'\necho \"${a[$(date)]}\"\nEOF",
    "n=$((n+1)); gh api graphql -f query='q { a[x] `y` }'",
    "LG=$(aws logs describe-log-groups --query 'logGroups[?contains(logGroupName,`api`)].logGroupName'); echo $((n+1))",
    "n=$((n+1)); printf 'arr[$(id)]\\n' > f.txt",
])
def test_ordinary_lines_are_read_as_before(command):
    assert seen(bash(command)) == (None, [])
