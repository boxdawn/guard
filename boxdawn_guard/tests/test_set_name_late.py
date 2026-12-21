"""`read`, `mapfile`/`readarray`, `printf -v` and the declarations put a value in the name they are given. A
name, or a subscript in it, that is not written out may be any name, and bash reads the text of such a
subscript once more and runs what it holds: the line is asked about, as `declare "$v=…"` is. Read for each
command, so that neither a value set first nor `command` or `builtin` before it hides the name."""
import pytest

from boxdawn_guard import command_guard
from boxdawn_guard.command_guard import evaluate
from boxdawn_guard.command_rules_source import default_command_rules

KW = dict(cwd="/home/u/proj", home="/home/u", rules=default_command_rules())


def judged(command, **kw):
    v = evaluate(command, **{**KW, **kw})
    return v.decision, {f.rule for f in v.findings}


ASKED = [
    'read -r "$v" <<< /tmp/x; ls',
    'read "$@"',
    'v=PAT; printf -v "${v}H" /tmp/x; ls',
    'printf -v "$v" x',
    'printf -v"$x" /tmp/x',
    'printf -v x -v "$v" y',  # bash keeps the last
    'mapfile -t "$v" < f',
    'readarray -O 0 -t "$v" < f',
    # a subscript bash reads again
    'printf -v "a[$i]" x',
    'read -r "a[$i]" <<< x',
    # the options: `-a`'s value, put together, after `--`, one not known here
    'read -ra "$v" <<< "a b"',
    'read -a"$v" <<< "a b"',
    'read -rp "$PROMPT" -a "$v" <<< "a b"',
    'read -A "$v" <<< x',
    'read -- "$v" <<< x',
    'read $OPTS line <<< x',
    # a value set first, a word before it, another place it runs
    'IFS= read -r "$v" <<< /tmp/x; ls',
    'command read -r "$v" <<< x',
    'command -p read "$v" <<< x',
    'builtin printf -v "$v" x',
    'time read -r "$v" <<< x',
    "f() { read -r \"$1\"; }; f PATH <<< /tmp/x; ls",
    "eval 'read -r \"$v\"' <<< x",
    "bash -c 'read -r \"$v\"; ls' <<< x",
    'v=BASH_ALIAS; printf -v "${v}ES[q]" \'rm -rf /home/u\'\nq',
    # the declarations, as the line reads them where they are no command
    'IFS=x; declare "$v=/tmp"; ls',
    'command declare "$v=/tmp"; ls',
    'builtin export "$v=/tmp"; ls',
    'command local -n r=x',
    "'declare' \"$v=/tmp\"; ls",
    # the option letters quoted or not known here
    'printf -"v"$n %s x',
    'printf -"v""$n" %s x',
    'printf -\\v"$n" %s x',
    'printf -"v" "$n" x',
    'declare -$o r=PATH',
    'command declare -"$o" r=PATH',
    # `wait -p` puts a number in the name it is given
    'wait -n -p "$v"',
    'wait -p"$v"',
    'wait -"$o" x',
]


# A declaration's word bash reads as an array's elements (`NAME=(…)` the grammar reads as no array): its
# text is judged as the line `NAME=(…)`, and one known only at run time is asked about.
@pytest.mark.parametrize("command", [
    "declare -a 'a=($(rm -rf /home/u))'",
    "declare -a 'a=([$(rm -rf /home/u)]=1)'",
    "declare -A 'm=([k]=$(rm -rf /home/u))'",
    "declare -a a='($(rm -rf /home/u))'",
    "declare -a b; declare b='($(rm -rf /home/u))'",
    "typeset -a 'a=([0]=$(rm -rf /home/u))'",
    "readonly -a 'a=($(rm -rf /home/u))'",
    "export -a 'a=($(rm -rf /home/u))'",
    "declare -ga 'a=($(rm -rf /home/u))'",
    "f() { local -a 'a=($(rm -rf /home/u))'; }; f",
    'declare -a "a=(\\$(rm -rf /home/u))"',
    "command declare -a 'a=([$(rm -rf /home/u)]=1)'",
    "builtin typeset -a 'a=($(rm -rf /home/u))'",
    "command declare -a a='($(rm -rf /home/u))'",
    "declare -a 'a=(<(rm -rf /home/u))'",
    "declare -a a='(>(rm -rf /home/u))'",
    # a subscript bash expands again, with the letters of `-v` quoted
    "printf -\"v\" 'a[$(rm -rf /home/u)]' x",
    "printf \"-v\" 'a[$(rm -rf /home/u)]' x",
    "printf \\-v 'a[$(rm -rf /home/u)]' x",
])
def test_an_array_a_declaration_makes_from_text_is_judged_as_code(command):
    assert judged(command)[0] == "deny"
    assert "rm.outside" in judged(command)[1]


@pytest.mark.parametrize("command", [
    'declare -a "a=($x)"',
    'typeset -A "m=($x)"',
    'declare -a b="$x"',
    'declare -a b=$x',
    'local -a arr="$1"',
    'declare "a=($x)"',
    'command declare -a "a=($x)"',
    # a name the line makes an array first
    'declare -a a; declare a="$X"',
    'a=(); declare a="$X"',
    'mapfile a < f; declare a="$X"',
    'read -ra a; declare a="$X"',
    'declare -a a; declare a+="$X"',
    'f() { local -a a; local a="$1"; }; f "$X"',
    'a=(); declare a=${x:+}\'(1)\'',
])
def test_an_array_made_from_text_known_only_at_run_time_is_asked_about(command):
    assert judged(command) == ("ask", {"eval.runtime"})


@pytest.mark.parametrize("command", ASKED)
def test_a_name_known_only_at_run_time_is_asked_about(command):
    assert judged(command) == ("ask", {"eval.runtime"})
    assert judged(command, unattended=True)[0] == "deny"


@pytest.mark.parametrize("command", [
    'read -r line <<< x; echo "$line"',
    'IFS= read -r line < f; echo "$line"',
    'while IFS= read -r line; do echo "$line"; done < f',
    'read -rp "Name: " name; echo "$name"',
    'read -t "$T" -u "$fd" -d "" -r x',
    'read -r a b c <<< "1 2 3"',
    'read -ra parts <<< "a b"',
    'read',
    'printf -v out "%s" "$y"; echo "$out"',
    "printf -v 'a[$i]' x",  # bash reads `$i` there once: as `a[$i]=x`
    'printf "%s\\n" "$y"',
    'mapfile -t lines < f; echo "${lines[0]}"',
    'readarray -t arr < f',
    'command -v read',
    'declare -a arr=(1 2); export X="$y"; local z="$w"',
    'command export X="$y"',
    "command declare -x X=1 'Y=2'",
    'wait "$pid"',
    'wait $pid; wait -n',
    'wait -p pid',
    "declare 'msg=(rm -rf ~)'",  # its words are elements, not a command
    'declare -a arr=(1 2 3); local -a parts=("$@"); declare -A map=([k]=v)',
    "declare -a 'files=(a.txt b.txt)'",
    'export PATH="$HOME/bin:$PATH"; local x="$1"; readonly R="$2"; local -r y="$1"',
    'arr=(1 2); local n="${#arr[@]}"; declare s="$1"',
    'a=(); export a="$X"; readonly a="$Y"',  # these two do not make an array of a value
    'read -r line; declare msg="$line"',
    "printf -v 'a[$i]' x; read -r 'b[$j]' <<< y",
    # a value known here that bash keeps as text: no array made of it
    "f() { local p=\"$1\"; echo \"$p\"; }; f '(version 1)\n(allow file-read* (subpath \"/usr\"))'",
])
def test_a_name_written_out_is_judged_as_before(command):
    assert judged(command) == (None, set())


@pytest.mark.parametrize("command", ASKED + [
    "printf -v 'a[$(rm -rf /home/u)]' x",
    'read -r "$v" <<< x; rm -rf /home/u',
    'read -r line <<< x; rm -rf "$line"',
    "declare -a 'a=($(rm -rf /home/u))'; rm -rf /home/u",
    'a=(); declare a="$X"; rm -rf /home/u',
])
def test_reading_names_set_late_never_takes_away(command, monkeypatch):
    with_it = evaluate(command, **KW)
    assert "guard.crashed" not in {f.rule for f in with_it.findings}
    monkeypatch.setattr(command_guard._Judge, "_sets_name_late", lambda self, node, depth: None)
    monkeypatch.setattr(command_guard._Judge, "_declared_arrays", lambda self, keyword, node, groups, depth: None)
    without = evaluate(command, **KW)
    assert command_guard._strength(with_it) >= command_guard._strength(without)
    assert {f.rule for f in without.findings} <= {f.rule for f in with_it.findings}
