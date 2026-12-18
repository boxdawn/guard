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
    ("echo ${x%\\'$(rm -rf ~)\\'}", "rm -rf ~"),
    ("mapfile -C 'rm -rf ~' -c 1 a <<< x", "rm -rf ~"),
    ("readarray -tC 'rm -rf ~' a <<< x", "rm -rf ~"),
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
    "y='$(rm -rf ~)'; x=\"a[$y]\"; (( x ))",
    "x=a[; x+='$(rm -rf ~)]'; (( x ))",
    "x='a[$'; x+='(rm -rf ~)]'; (( x ))",
    "x=\"a[${d:-\\$}(rm -rf ~)]\"; (( x ))",
    "printf -v x 'a[\\x24(rm -rf ~)]'; (( x ))",
    "set -- 'a[$(rm -rf ~)]'; x=$1; (( x ))",
    "f() { local x=$1; (( x )); }; f 'a[$(rm -rf ~)]'",
    "x='b[$(rm -rf ~)]'; a=([x]=1)",
    "PS4=$'\\x24(rm -rf ~)'; set -x; :",
    "PS4='$''(rm -rf ~)'; set -x; :",
    "p='$(rm -rf ~)'; PS4=$p; set -x; :",
    ": ${PS4:='$(rm -rf ~)'}; set -x; :",
    "printf -v PS4 %s '$(rm -rf ~)'; set -x; :",
    "read -r PS4 <<< '$(rm -rf ~)'; set -x; :",
    "mapfile -C \"$cb\" -c 1 a <<< x",
    "set -- 'a[$(rm -rf ~)]'; for x; do ((x)); done",
    "f(){ for x; do ((x)); done; }; f 'a[$(rm -rf ~)]'",
    ": 'a[$(rm -rf ~)]'; ((_))",
    "declare \"x=a[\\$(rm -rf ~)]\"; ((x))",
    "export 'PS4=$(rm -rf ~)'; set -x; :",
    "set -- -b 'a[$(rm -rf ~)]'; getopts b: o; ((OPTARG))",
    "getopts b: o -b 'a[$(rm -rf ~)]'; ((OPTARG))",
    "(declare -A a); x='b[$(rm -rf ~)]'; echo \"${a[$x]}\"",
    "x='b[$(rm -rf ~)]'; printf -v 'a[x]' 1",
    "x='b[$(rm -rf ~)]'; read a[x] <<< 1",
    "x='b[$(rm -rf ~)]'; declare 'a[x]=1'",
    "x='b[$(rm -rf ~)]'; a=(0); test -v 'a[x]'",
    "[[ 'a[$(rm -rf ~)]' =~ .+ ]] && ((BASH_REMATCH))",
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
    "hash -p /bin/rm ls; ls -rf ~",
    "hash -rp /bin/rm ls",
])
def test_a_name_given_another_program_is_asked_about(command):
    verdict = bash(command)
    assert verdict.decision in ("ask", "deny")
    assert "name.runtime" in seen(verdict)[1]
    assert bash(command, unattended=True).decision == "deny"


@pytest.mark.parametrize("command", [
    "hash -r", "hash jq 2>/dev/null || echo missing", "for c in jq curl; do hash \"$c\" || exit 1; done",
])
def test_hash_without_a_path_is_read_as_before(command):
    assert seen(bash(command)) == (None, [])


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
    "n=$((n+1)); cat > f.md <<'EOF'\nRun `make` then `$(npm bin)/x`.\nEOF",
    "cat > f.md <<'EOF' && n=$((n+1))\nRun `make`.\nEOF",
    "n=$((n+1)); git commit -q -F - <<'E'\nfix: `x` and $(y)\nE",
    "n=$((n+1)); cd d && git checkout -q b && python -I - <<'EOF'\ns = '`x`'\nEOF",
    "bash -c 'for i in $(seq 1 3); do n=$(grep -c x f); [ \"$n\" -ge 1 ] && break; done'",
    "n=$((n+1)); bash <<'SCRIPT'\nfor i in 1 2; do echo \"`date`\"; done\nSCRIPT",
    "PS4='+ ${BASH_SOURCE}:${LINENO}: '; set -x; ls",
    "re='^v[0-9]+$'; [[ $v =~ $re ]] && n=$((n+1))",
    "x='$HOME/a'; echo $((n+1)); mapfile -t lines < f.txt",
    "for f in *.txt; do n=$((n+1)); done; read -r line <<< \"$f\"",
    "declare -A r=([1]=\"see \\`x\\`\"); for id in \"${!r[@]}\"; do echo \"${r[$id]}\"; done",
    "Q='query($n:Int!){a}'; t=0; for p in 1 2; do u=$(gh api graphql -f query=\"$Q\" -F n=$p); t=$((t+u)); done",
    "for c in 'a/\\$T:x' 'b:y'; do p=\"${c%%:*}\"; n=$(grep -c \"$p\" f); [ \"$n\" -gt 0 ] && echo ok; done",
    "for f in a b; do c=$(wc -m < $f); printf \"%-24s %5s\\\\n\" \"$f\" \"$((5000-c))\"; done",
    "n=$(printf '%s\\\\n' \"$out\" | grep -c pending); [ \"$n\" -gt 0 ] && echo wait",
])
def test_ordinary_lines_are_read_as_before(command):
    assert seen(bash(command)) == (None, [])


@pytest.mark.parametrize("command", [
    # where the value goes is not followed: a line that reads values as numbers, names or prompts
    # (in any of its pieces) and holds a `$(` or backtick left unexpanded is asked about
    "n=$((n+1)); gh api graphql -f query='q { a[x] `y` }'",
    "LG=$(aws logs describe-log-groups --query 'logGroups[?contains(logGroupName,`api`)].logGroupName'); echo $((n+1))",
    "n=$((n+1)); printf 'arr[$(id)]\\n' > f.txt",
    "x='a[$(rm -rf ~)]'; eval '((x))'",
    "x='a[$(rm -rf ~)]'; trap '((x))' EXIT",
    "cat <<'EOF' | { read x; ((x)); }\na[$(rm -rf ~)]\nEOF",
    "cat <<'EOF' |& { read x; ((x)); }\na[$(rm -rf ~)]\nEOF",
    "cat <<'EOF' >&3\na[$(rm -rf ~)]\nEOF\nn=$((n+1))",
    "exec 3> >(read x; ((x))); cat <<'EOF' >&3\na[$(rm -rf ~)]\nEOF",
    "f() { cat <<'EOF'\na[$(rm -rf ~)]\nEOF\n}; x=$(f); ((x))",
    "cat() { read x; ((x)); }; cat <<'EOF'\na[$(rm -rf ~)]\nEOF",
    "x=$(printf 'a[\\x24(rm -rf ~)]'); eval '((x))'",
    "x=$(printf 'a[\\044(rm -rf ~)]'); trap '((x))' EXIT",
])
def test_a_line_that_reads_values_as_code_and_holds_a_command_is_asked_about(command):
    verdict = bash(command)
    assert verdict.decision in ("ask", "deny")
    assert "eval.runtime" in seen(verdict)[1]
    assert bash(command, unattended=True).decision == "deny"


def _looks(command, monkeypatch) -> int:
    """How often following the values of `command` looks at the line's time: once a step."""
    from boxdawn_guard import command_guard
    looks = []
    monkeypatch.setattr(command_guard, "_on_time", lambda: looks.append(1))
    command_guard._value_as_code(command_guard._parse(command).root_node)
    return len(looks)


@pytest.mark.parametrize("shape", [
    # each redirect nests over all before it
    lambda n: "curl -s https://e.com/a -o a.txt && " + " && ".join(f"echo a > f{i}" for i in range(n)),
    lambda n: "x0=1; " + "; ".join(f"x{i + 1}=$x{i}" for i in range(n)) + f"; echo $((x{n}))",
    lambda n: " | ".join(["echo a"] * n) + " | read x",
    lambda n: "x=$(" + " && ".join(f"echo a{i}" for i in range(n)) + "); ((x))",
    lambda n: " && ".join(f"cat > f{i} <<'E'" for i in range(n)) + "\n" + "x $(y)\nE\n" * n,
    # each word passes on through all the commands around it
    lambda n: "echo " + "$(echo " * n + "x" + ")" * n,
    lambda n: "x=" + "$(printf %s " * n + "a" + ")" * n + "; ((x))",
])
def test_following_values_takes_steps_in_line_with_the_line_length(shape, monkeypatch):
    assert _looks(shape(200), monkeypatch) < 6 * _looks(shape(50), monkeypatch)


@pytest.mark.parametrize("read, hidden", [("a", True), ("b", True), ("c", False)])
def test_each_command_is_read_for_itself(read, hidden):
    """Two commands spelled alike but for the name each gives: each keeps its own parts (`_command_parts`)."""
    verdict = bash(f"printf -v a %s 'x[$(rm -rf ~)]'; printf -v b %s 'x[$(rm -rf ~)]'; echo $(({read}))")
    assert ("rm.outside" in seen(verdict)[1]) is hidden


@pytest.mark.parametrize("command, decision", [
    ("cat <<'EOF' > notes.txt\nprintf -v b %s 'x[$(rm -rf ~)]'; echo $((b))\nEOF\n"
     "printf -v b %s 'x[$(rm -rf ~)]'; echo $((b))", "deny"),
    ("cat <<'EOF' > notes.txt\nprintf -v b %s 'x[$(rm -rf ~)]'; echo $((b))\nEOF\necho done", None),
])
def test_the_same_command_inside_and_outside_a_here_document(command, decision):
    assert bash(command).decision == decision


def test_a_line_with_hundreds_of_redirects_is_judged_in_time():
    import time  # under a second here; the bound leaves room for slower machines
    line = "curl -s https://e.com/a -o a.txt && " + " && ".join(f"echo a > f{i}" for i in range(400))
    started = time.perf_counter()
    verdict = bash(line)
    assert time.perf_counter() - started < 6 and verdict.decision is None
