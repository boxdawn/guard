"""An alias the line defines runs its text in place of its name: the line is read once more with
each alias read as a function (`NAME() { VALUE "$@" }`), its calls put in as a function's are.
That reading only adds, as the reading with the functions put in does."""
import pytest

from boxdawn_guard import command_guard
from boxdawn_guard.command_guard import _aliases_as_functions, evaluate
from boxdawn_guard.command_rules_source import default_command_rules

KW = dict(cwd="/home/u/proj", home="/home/u", rules=default_command_rules())


def judged(command, **kw):
    v = evaluate(command, **{**KW, **kw})
    return v.decision, {f.rule for f in v.findings}


@pytest.mark.parametrize("command, decision, rule", [
    ('shopt -s expand_aliases\nalias q="rm -rf /home/u"\nq', "deny", "rm.outside"),
    ("alias q='rm -rf'\nq ~", "deny", "rm.outside"),  # the call's words go after the text
    ("alias q='cd /home/u; rm -rf *'\nq", "deny", "rm.outside"),
    ("alias q=kubectl\nq delete namespace prod", "deny", "k8s.delete"),
    ("alias gp='git push'\ngp --force origin main", "deny", "git.push_force"),
    ("alias s='sudo '\ns rm -rf ~", "deny", "rm.outside"),
    # where it is used: a chain, a subshell, a substitution, a function called later, another alias
    ("alias q='rm -rf ~'\ntrue && q", "deny", "rm.outside"),
    ("alias q='rm -rf ~'\n(q)", "deny", "rm.outside"),
    ('alias q=\'rm -rf ~\'\necho "$(q)"', "deny", "rm.outside"),
    ("f() { q; }\nalias q='rm -rf ~'\nf", "deny", "rm.outside"),
    ("alias a='b' b='rm -rf ~'\na", "deny", "rm.outside"),
    # read more widely than bash expands: on the line that defines it, quoted, after `unalias`
    ("alias q='rm -rf ~'; q", "deny", "rm.outside"),
    ("alias q='rm -rf ~'\n'q'", "deny", "rm.outside"),
    ("alias q='rm -rf ~'\nunalias q\nq", "deny", "rm.outside"),
    # the `alias` builtin named otherwise
    ("\\alias q='rm -rf ~'\nq", "deny", "rm.outside"),
    ("builtin alias q='rm -rf ~'\nq", "deny", "rm.outside"),
    ("command alias q='rm -rf ~'\nq", "deny", "rm.outside"),
    ("command -p alias q='rm -rf ~'\nq", "deny", "rm.outside"),
    ("al''ias q='rm -rf ~'\nq", "deny", "rm.outside"),
    ("time alias q='rm -rf ~'\nq", "deny", "rm.outside"),
])
def test_an_alias_is_judged_as_what_it_runs(command, decision, rule):
    got, rules = judged(command)
    assert got == decision and rule in rules, (command, got, rules)


@pytest.mark.parametrize("command", [
    "alias ll='ls -la'\nll",
    "alias rm='rm -i'\nrm -rf build",  # its own name first: the command, not the alias again
    "alias cp='cp -i' mv='mv -i'\ncp a b && mv c d",
    "alias k=kubectl\nk get pods",
    "alias python=python3\npython -c 'print(1)'",
    "alias grep='grep --color=auto'\ngrep -rn TODO .",
    "alias gp='git push'\ngp origin main",
    "alias rm='rm -i'",  # defined, not used: an alias does nothing by itself
    "alias q='rm -rf ~'",
    "q\nalias q='rm -rf ~'",  # used before it is defined
])
def test_an_alias_that_runs_nothing_risky_adds_nothing(command):
    assert judged(command) == (None, set()), command


@pytest.mark.parametrize("command", [
    "alias q='rm -rf ~'\ncommand q",
    "alias q='rm -rf ~'\n\\q",
    "alias q='rm -rf ~'\nq\ncommand q",
    "alias rm='rm -i'\nrm -rf ~",
    "alias q='git reset --hard'\nq; git push --force",
    # what the line's functions are found to do stays, whatever an alias's value holds
    "alias q=\"echo '\"; f() { kubectl \"$@\"; }; f delete pod x #';}",
    "alias q='echo \"'; f() { git push \"$@\"; }; f --force origin main #\";}",
    # an alias named as a command a function's `\"$@\"` runs: the shell runs the command
    "alias rm='trash'\nf() { \"$@\"; }; f rm -rf ~",
    "alias git='hub'; f() { git push \"$@\"; }; f --force origin main",
])
def test_the_alias_reading_never_takes_away(monkeypatch, command):
    # bash does not expand `command q` or `\q`: what the line is judged without the alias reading stays
    with_it = evaluate(command, **KW)
    monkeypatch.setattr(command_guard, "_aliases_as_functions", lambda line: None)
    monkeypatch.setattr(command_guard, "_calls_an_unread_alias", lambda line: False)
    without = evaluate(command, **KW)
    assert command_guard._strength(without) <= command_guard._strength(with_it), command
    assert {f.rule for f in without.findings} <= {f.rule for f in with_it.findings}, command


@pytest.mark.parametrize("command, rule", [
    # a value written in pieces, each written out
    ("alias q=$'rm -rf /home/u'\nq", "rm.outside"),
    ("alias q=$'\\x72m -rf /home/u'\nq", "rm.outside"),
    ("alias q=$'rm -rf' ; q /home/u", "rm.outside"),
    ("alias q='rm -rf '$'/home/u'\nq", "rm.outside"),
    ("X=build; alias q=$'\\x58=/home/u'\nq; chmod -R 777 \"$X\"", "chmod.recursive_outside"),
])
def test_a_value_written_in_pieces_is_read(command, rule):
    got, rules = judged(command)
    assert got == "deny" and rule in rules, (command, got, rules)


@pytest.mark.parametrize("command", [
    'alias q="$Y"\nq',
    'alias q="rm -rf $Y"\nq',
    'Y=/home/u; alias q="rm -rf $Y"\nq',
    'alias q=$(cat f)\nq',
    'alias "q=rm -rf $Y"\nq',
    "alias q=$'rm -rf '\"$Y\"\nq",
    'alias q="$Y"; q',
    'alias q="$Y"\ntime q',
    "alias q=\"$Y\"\n'q' a",
    'alias q="$Y"\nf() { q; }\nf',
    'alias q="$Y"\nx && (q)',
    # the name written otherwise
    'alias q"=$Y"\nq',
    'alias \\q="$Y"\nq',
    'alias "q"="$Y"\nq',
    "alias 'q'=\"$Y\"\nq",
    'alias q\\="$Y"\nq',
    "alias $'q'=\"$Y\"\nq",
    # used where it is not the first word
    "alias s='command ' q=\"$Y\"\ns q",
    "alias s='time ' q=\"$Y\"\ns q",
    "alias q=\"$Y\"\nalias s='q'\ns",
    "alias q=\"$Y\"\nalias s='echo; q'\ns",
    'alias q="$Y"\ntrap q EXIT',
    'alias q="$Y"\neval q',
    # `alias` written otherwise
    'time alias q="$Y"\nq',
    'command -p alias q="$Y"\nq',
    'command -- alias q="$Y"\nq',
    "al''ias q=\"$Y\"\nq",
    "! alias q='rm -rf /home/u'\nq",       # its function would not read in that place
    # a name no function reads as, and one not known
    "alias 1q='rm -rf /home/u'\n1q",
    "alias ,q='rm -rf /home/u'\n,q",
    'alias "$A"\nls',
])
def test_an_alias_whose_text_is_not_read_is_asked_about_where_used(command):
    got, rules = judged(command)
    assert got == "ask" and rules == {"parse.too_deep"}, (command, got, rules)
    assert judged(command, unattended=True)[0] == "deny"


@pytest.mark.parametrize("command", [
    'alias q="$Y"',             # defined, not used
    'q\nalias q="$Y"',          # used before
    'alias q="$Y"\nr',
    'alias q="$Y"\nf() { :; }; f',
    'alias -p; alias q',
    'alias "$A"',
    'alias q="$Y"\nqq; xq; q.sh',   # another word
])
def test_an_alias_whose_text_is_not_read_and_not_used_adds_nothing(command):
    assert judged(command) == (None, set()), command


def test_the_definitions_are_read_as_functions_and_given_back():
    text, defined = _aliases_as_functions("alias q='rm -rf' r=ls\nq ~")
    assert defined == ['q() { rm -rf "$@"\n}\nr() { ls "$@"\n}']
    assert text == 'q() { rm -rf "$@"\n}\nr() { ls "$@"\n}\nq ~'
    assert _aliases_as_functions("alias rm='rm -i'")[1] == ['rm() { command rm -i "$@"\n}']
    assert _aliases_as_functions("ls -la") is None


def test_the_function_reading_is_kept_beside_the_alias_reading():
    # without the aliases, the line's own functions put in: what that finds stays
    assert judged("alias rm='trash'\nf() { \"$@\"; }; f rm -rf ~")[0] == "deny"
    assert judged("alias git='hub'; f() { git push \"$@\"; }; f --force origin main") == (
        "deny", {"git.push_force"})


def test_many_aliases_that_make_the_line_unreadable_are_not_tried_one_by_one(monkeypatch):
    tried = []
    monkeypatch.setattr(command_guard, "_readable", lambda data: tried.append(1) and False)
    line = "".join(f"alias a{i}='ls'\n" for i in range(command_guard._INLINE_RETRIES_MOST + 1))
    with pytest.raises(command_guard._TooMuchToInline):
        _aliases_as_functions(line)
    assert len(tried) == 1
