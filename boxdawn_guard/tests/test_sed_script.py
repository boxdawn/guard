"""What a sed script writes or runs, besides the files `sed -i` edits: `w`, `W` and the `w` flag of `s` write a
file as `>` does; GNU sed's `e` runs a command; a script may come from `-e` in any form or from `-f`; `-i` may sit
in a group of flags, and macOS sed has `-I`. Read with or without `-i`."""
from __future__ import annotations

import dataclasses
import os
import shlex
import shutil
import subprocess

import pytest

from boxdawn_guard.command_guard import _bsd_sed_words, _sed_effects, _sed_words, evaluate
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
    ("s/a/b/ w out", [("w", "out")]),                 # GNU sed takes blanks between the flags
    ("s/a/b/g p w out", [("w", "out")]),
    ("/x/w a;b", [("w", "a;b")]),                     # a file name runs to the end of the line
    ("1r in\n2R in2", [("r", "in"), ("r", "in2")]),
    ("s/a/b/e", [("e", "")]),
    ("$!{N;e echo hi\n}", [("e", "echo hi")]),
    ("\\#x#d;s|a|b|w f", [("w", "f")]),
    ("a\\\nw not a command", []),
    ("s/a/b/;p", []),
    ("1e echo a\\\nw not a command", [("e", "echo a\nw not a command")]),  # GNU reads `e` as `a`
    ("b end w out\n:end", [("w", "out")]),             # a label ends at a blank (GNU sed 4.3 on)
    (":a w out", [("w", "out")]),
    ("!# w not a command\nw out", [("w", "out")]),
])
def test_what_a_script_does(script, effects):
    assert _sed_effects(script) == effects


@pytest.mark.parametrize("script", ["f.txt", "s/a/b", "/x/", "s/a\nb/c/", "k"])
def test_what_sed_would_not_take_runs_nothing(script):
    assert _sed_effects(script) is None


def test_the_words_as_gnu_sed_reads_them():
    assert _sed_words(["-nes/a/b/", "-i", "f"]) == (["s/a/b/"], [], ["f"], True)
    assert _sed_words(["--fi", "x.sed", "--expression=p", "f"]) == (["p"], ["x.sed"], ["f"], False)
    assert _sed_words(["-i.bak", "s/a/b/", "--", "-f"]) == ([], [], ["s/a/b/", "-f"], True)
    assert _sed_words(["-l", "5", "p", "f"]) == ([], [], ["p", "f"], False)


def test_the_words_as_macos_sed_reads_them():
    assert _bsd_sed_words(["-i", "", "s/a/b/", "f"]) == (["s/a/b/"], [], ["f"], True)
    assert _bsd_sed_words(["-ni", ".bak", "p", "f"]) == (["p"], [], ["f"], True)
    assert _bsd_sed_words(["-i", "s/a/b/", "f"]) == (["f"], [], [], True)      # `s/a/b/` is the suffix
    assert _bsd_sed_words(["-n", "p", "-e", "q", "f"]) == (["p"], [], ["-e", "q", "f"], False)
    assert _bsd_sed_words(["-Ef", "x.sed", "f"]) == ([], ["x.sed"], ["f"], False)
    assert _bsd_sed_words(["--expression=p", "f"]) is None                       # no long options


@pytest.mark.parametrize("command", [
    "sed -n 's/[/]/x/w /home/me/.zshrc' f.txt",       # macOS: `[/]` is one bracket expression
    "sed -n '/[/]/w /home/me/.zshrc' f.txt",
    "sed -n '/[[:alpha:]/]/w /home/me/.zshrc' f.txt",
    "sed -n '1w /home/me/.zshrc' -e p f.txt",         # macOS: options end at the first operand
])
def test_what_macos_sed_writes_is_read_too(command):
    assert judged(command) == ("ask", ["redirect.outside"])


def test_git_bash_has_gnu_sed_only():
    command = "sed -n '1w C:/Users/me/x.txt' -e p f.txt"
    assert judged(command, cwd="C:/work/proj") == (None, [])
    assert judged(command.replace("C:/Users/me", "/home/me")) == ("ask", ["redirect.outside"])


@pytest.mark.parametrize("script, apart, whole", [
    ("s/[/]/x/w f", None, [("w", "f")]),
    ("/[^]/]/w f", None, [("w", "f")]),
    ("\\%[%]%w f", None, [("w", "f")]),
    ("s/[[.a.]/]/x/w f", None, [("w", "f")]),
    ("s/[\\]/]/x/w f", None, None),                   # a backslash in brackets is itself
    ("s/a/[/w f", [("w", "f")], [("w", "f")]),        # no bracket expression in what `s` puts
    ("y/[/]/;w f", [("w", "f")], [("w", "f")]),       # nor in `y`
])
def test_a_bracket_expression_read_whole_or_not(script, apart, whole):
    assert _sed_effects(script) == apart
    assert _sed_effects(script, brackets=True) == whole


FORMS = [  # (words, whether every sed writes `../out` with them)
    (["sed", "-n", "s/a/b/w ../out", "f"], True),
    (["sed", "-i.bak", "-n", "s/a/b/w ../out", "f"], True),
    (["sed", "-n", "-e", "/a/{", "-e", "w ../out", "-e", "}", "f"], True),
    (["sed", "-n", "-f", "s.sed", "f"], True),
    (["sed", "-n", "s/[/]/x/w ../out", "f"], False),  # macOS sed, GNU sed 4.9
    (["sed", "-n", "/[/]/w ../out", "f"], False),
    (["sed", "-E", "-n", "/(a|[/])/w ../out", "f"], False),
    (["sed", "-n", "s/a/b/ w ../out", "f"], False),
    (["sed", "-n", "s/a/b/g p w ../out", "f"], False),
    (["sed", "-n", "1w ../out", "-e", "p", "f"], False),  # macOS sed: the first operand is the script
    (["sed", "-i", "", "1w ../out", "f"], False),
    (["sed", "-ni", "", "1w ../out", "f"], False),
]


@pytest.mark.skipif(shutil.which("sed") is None, reason="no sed here")
@pytest.mark.parametrize("argv, always", FORMS)
def test_what_the_real_sed_writes_asks(tmp_path, argv, always):
    """Whatever sed this computer has (GNU, macOS, Git Bash's): a file it writes outside the project asks."""
    rules = dataclasses.replace(RULES, scratch_dirs=())
    proj = tmp_path / "proj"
    proj.mkdir()
    (proj / "f").write_text("a\n")
    (proj / "s.sed").write_text("/a/w ../out\n")
    # Git Bash's sed called from bash gets the words as they are (not `/a/{` made a Windows path, or its `{` a glob)
    env = {**os.environ, "MSYS2_ARG_CONV_EXCL": "*", "MSYS": "noglob"}
    subprocess.run(argv, cwd=proj, capture_output=True, timeout=30, env=env)
    wrote = (tmp_path / "out").exists()
    assert wrote or not always
    if wrote:
        decision, rules_said = judged(shlex.join(argv), proj.as_posix(), rules)
        assert decision == "ask" and "redirect.outside" in rules_said
