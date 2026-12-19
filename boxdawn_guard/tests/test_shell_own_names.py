"""Names bash sets or changes itself, and `$NAME{a,b}`.

A value a line puts in `PWD`, `FUNCNAME`, `REPLY`, `UID` … is not what a later use gets: `cd` sets
PWD and OLDPWD, a function call FUNCNAME, `read` REPLY, and a readonly name keeps its own. Such a value
is read as unknown. `$X{a,b}` is `$Xa $Xb` to the shell, which makes the words before it reads the
values: the line is read that way too, and the stronger verdict holds.
"""
from __future__ import annotations

import pytest

pytest.importorskip("tree_sitter_bash")

from boxdawn_guard.command_guard import _SHELL_SETS, evaluate  # noqa: E402
from boxdawn_guard.command_rules_source import default_command_rules  # noqa: E402

RULES = default_command_rules()


def bash(command):
    v = evaluate(command, cwd="/home/me/proj", home="/home/me", rules=RULES)
    return v.decision, sorted({f.rule for f in v.findings})


@pytest.mark.parametrize("command", [
    "PWD=/home/me/proj/x; cd /; rm -rf \"$PWD\"/*",              # cd makes PWD `/`
    "PWD=/home/me/proj/x; cd ..; rm -rf \"$PWD\"",
    "export PWD=/home/me/proj/x; cd /; rm -rf \"$PWD\"",
    "OLDPWD=/home/me/proj/x; cd /home/me/proj/y; rm -rf \"$OLDPWD\"",
    "FUNCNAME=build; ..() { rm -rf \"/home/me/proj/$FUNCNAME/$FUNCNAME/me\"; }; ..",  # `..` in the function
])
def test_a_value_put_in_a_name_bash_sets_is_not_read(command):
    assert bash(command)[0] == "deny"


@pytest.mark.parametrize("name", sorted(_SHELL_SETS))
def test_every_such_name_is_unknown_after_a_line_sets_it(name):
    assert bash(f"{name}=/home/me/proj/x; rm -rf \"${{{name}}}\"")[0] == "deny"


def test_the_value_put_is_read_too():
    # no `read` ran: REPLY holds the secret's path, and that reading's verdict stays
    assert bash("REPLY=~/.ssh/id_rsa; cat \"$REPLY\"") == bash("R=~/.ssh/id_rsa; cat \"$R\"")
    assert bash("REPLY=~/.ssh/id_rsa; cat \"$REPLY\"")[0] in ("ask", "deny")


@pytest.mark.parametrize("name", ["BASH", "BASH_LOADABLES_PATH", "BASH_VERSION", "COMP_WORDBREAKS", "HOSTNAME",
                                  "HOSTTYPE", "MACHTYPE", "OSTYPE", "PATH", "D"])
def test_a_name_whose_put_value_holds_is_read_as_before(name):
    assert bash(f"{name}=/home/me/proj/x; rm -rf \"${{{name}}}\"") == (None, [])


@pytest.mark.parametrize("command", [
    "X=proj/build; rm -rf /home/me/$X{a,b}",           # `$Xa $Xb`, both empty: `rm -rf /home/me/ /home/me/`
    "X=proj/build; rm -rf \"/home/me/\"$X{a,b}",
])
def test_braces_are_made_into_words_before_values_are_read(command):
    assert bash(command)[0] == "deny"


def test_a_program_named_so_is_named_through_unknown_names():
    assert bash("X=proj/build; $X{a,b} -rf /home/me") == ("ask", ["name.runtime"])


@pytest.mark.parametrize("command", [
    "X=proj/build; rm -rf /home/me/proj/$X{/a,/b}",    # `$X/a $X/b`: in the project
    "X=proj/build; rm -rf /home/me/${X}{a,b}",
    "X=proj/build; rm -rf \"/home/me/$X{a,b}\"",       # in quotes: no braces made
    "X=proj/build; echo \"${X}\" $X{a,b}",
])
def test_these_read_as_before(command):
    assert bash(command) == (None, [])
