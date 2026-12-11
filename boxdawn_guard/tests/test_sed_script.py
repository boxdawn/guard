"""What a sed script writes or runs, besides the files `sed -i` edits: `w`, `W` and the `w` flag of `s` write a
file as `>` does; GNU sed's `e` runs a command; a script may come from `-e` in any form or from `-f`; `-i` may sit
in a group of flags, and macOS sed has `-I`. Read with or without `-i`."""
from __future__ import annotations

import dataclasses

import pytest

from boxdawn_guard.command_guard import _sed_effects, _sed_words, evaluate
from boxdawn_guard.command_rules_source import default_command_rules

CWD = "/work/proj"
HOME = "/home/me"
RULES = default_command_rules()


def judged(command, cwd=CWD, rules=RULES):
    v = evaluate(command, cwd=cwd, home=HOME, rules=rules)
    return v.decision, sorted({f.rule for f in v.findings})


@pytest.mark.parametrize("command", [
    "sed -i '/^/w /home/me/.zshrc' f.txt",
    "sed -i 's/^/x/w /home/me/.bashrc' f.txt",
    "sed -n '/x/w /home/me/.bashrc' f.txt",          # no -i: sed writes all the same
    "sed '/x/W /home/me/.bashrc' f.txt",
    "sed -i -e 's/a/b/' -e '1w /etc/hosts' f.txt",
    "sed --expression='1w /etc/hosts' f.txt",
    "sed -i '' '1,$w /home/me/.bashrc' f.txt",       # macOS: '' is -i's, then the script
    "sed -i .bak 's/a/b/w /home/me/.zshrc' f.txt",   # macOS: `.bak` is -i's
])
def test_a_script_that_writes_outside_asks(command):
    assert judged(command) == ("ask", ["redirect.outside"])


@pytest.mark.parametrize("command", [
    "sed -n '/x/w out.txt' f.txt",                    # in the project
    "sed -n '/x/w /dev/stdout' f.txt",
    "sed '/x/w ~/.bashrc' f.txt",                     # sed expands no `~`: a folder named `~` here
    "sed -i '' 's/foo/bar/w changes.log' f.txt",
    "sed -i 's/[/]/x/' f.txt",
    "sed -i -e 's/a/b/' -e '/x/{p;d}' f.txt",
    "sed -i '/^#/d;s/  */ /g' f.txt",
    "sed ':a;N;$!ba;s/\\n/ /g' f.txt",
    "sed -i '/start/,/end/c\\\nreplaced' f.txt",
    "sed -n '$=' f.txt",
    "sed -n '1~2p' f.txt",
    "sed -E 's#(a|b)#\\1x#g; 0,/re/d' f.txt",
    "sed 'y/abc/xyz/' f.txt",
    "sed \"s/$A/$B/\" f.txt",                         # a script known only at run time is not read
    "sed -n '1e ls -la' f.txt",
])
def test_ordinary_scripts_say_nothing(command):
    assert judged(command) == (None, [])


@pytest.mark.parametrize("command, expected", [
    ("sed '1e rm -rf /home/me' f.txt", ("deny", ["rm.outside"])),
    ("sed -n 'e rm -rf ~' f.txt", ("deny", ["rm.outside"])),
    ("sed 's/.*/rm -rf x/e' f.txt", ("ask", ["code.runtime"])),   # the line itself is run
    ("sed 'e' f.txt", ("ask", ["code.runtime"])),
])
def test_a_script_that_runs_a_command_is_judged(command, expected):
    assert judged(command) == expected


@pytest.mark.parametrize("command", [
    "sed -ni 's/a/b/p' /etc/hosts",
    "sed -Ei 's/a/b/' /etc/hosts",
    "sed -ni.bak 's/a/b/' /etc/hosts",
    "sed -I '' 's/a/b/' /etc/hosts",                  # macOS
    "sed -es/a/b/ -i /etc/hosts",
    "sed --expr=s/a/b/ -i /etc/hosts",
    "sed -i /etc/hosts --expr s/a/b/",                # GNU takes options after the files
    "sed --in-pl 's/a/b/' /etc/hosts",
])
def test_every_form_of_editing_in_place_is_read(command):
    assert judged(command) == ("ask", ["sed.outside"])


def test_a_script_file_is_read(tmp_path):
    rules = dataclasses.replace(RULES, scratch_dirs=())
    proj = tmp_path / "proj"
    proj.mkdir()
    (proj / "w.sed").write_text("s/a/b/\n/x/w /home/me/.bashrc\n")
    (proj / "e.sed").write_text("1e rm -rf /home/me\n")
    (proj / "ok.sed").write_text("s/a/b/g\n/^$/d\n")
    cwd = proj.as_posix()
    assert judged("sed -f w.sed f.txt", cwd, rules) == ("ask", ["redirect.outside"])
    assert judged("sed --file=e.sed f.txt", cwd, rules) == ("deny", ["rm.outside"])
    assert judged("sed -f ok.sed f.txt", cwd, rules) == (None, [])
    assert judged("sed -f missing.sed f.txt", cwd, rules) == (None, [])
    assert judged("sed -f - f.txt", cwd, rules) == (None, [])


@pytest.mark.parametrize("script, effects", [
    ("s/a/b/w out", [("w", "out")]),
    ("s/a/b/gpw out", [("w", "out")]),
    ("/x/w a;b", [("w", "a;b")]),                     # a file name runs to the end of the line
    ("1r in\n2R in2", [("r", "in"), ("r", "in2")]),
    ("s/a/b/e", [("e", "")]),
    ("$!{N;e echo hi\n}", [("e", "echo hi")]),
    ("\\#x#d;s|a|b|w f", [("w", "f")]),
    ("a\\\nw not a command", []),
    ("s/a/b/;p", []),
])
def test_what_a_script_does(script, effects):
    assert _sed_effects(script) == effects


@pytest.mark.parametrize("script", ["f.txt", "s/a/b", "/x/", "s/a\nb/c/", "k"])
def test_what_sed_would_not_take_runs_nothing(script):
    assert _sed_effects(script) is None


def test_the_words_as_gnu_sed_reads_them():
    assert _sed_words(["-nes/a/b/", "-i", "f"]) == (["s/a/b/"], [], ["f"], True, True)
    assert _sed_words(["--fi", "x.sed", "--expression=p", "f"]) == (["p"], ["x.sed"], ["f"], False, False)
    assert _sed_words(["-i.bak", "s/a/b/", "--", "-f"]) == ([], [], ["s/a/b/", "-f"], True, False)
    assert _sed_words(["-l", "5", "p", "f"]) == ([], [], ["p", "f"], False, False)
