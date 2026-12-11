"""`sed -i '' 's/a/b/' f`: macOS sed takes the empty word as `-i`'s and the next word as the script; GNU sed
takes the empty word as the script and the next word as a file. That one word asks only when something of its
name may be there or, as a script, it may write; every other file is read as before. The real `sed` here is run
too, to see it make no file."""
from __future__ import annotations

import dataclasses
import os
import shutil
import subprocess

import pytest

from boxdawn_guard.command_guard import evaluate
from boxdawn_guard.command_rules_source import default_command_rules

RULES = dataclasses.replace(default_command_rules(), scratch_dirs=())  # the test folder sits in a temp folder


@pytest.fixture
def place(tmp_path):
    (tmp_path / "proj").mkdir()
    (tmp_path / "proj" / "x.txt").write_text("a\n")
    (tmp_path / "home").mkdir()
    return tmp_path


def judge(place, command, cwd=None, home=None):
    v = evaluate(command, cwd=cwd or (place / "proj").as_posix(), home=home or (place / "home").as_posix(),
                 rules=RULES)
    return v.decision, sorted({f.rule for f in v.findings}), v.reasons


def test_the_word_read_apart_asks_only_when_it_is_there(place):
    word = "~/Default Export/d"  # in the home: the temp folder's own name may hold any letter
    assert judge(place, f"sed -i '' '{word}' x.txt")[0] is None
    assert judge(place, f"sed -E -i '' '{word}' x.txt")[0] is None
    assert judge(place, f"sed -s -i '' -z '{word}' x.txt")[0] is None
    (place / "home" / "Default Export").mkdir()
    (place / "home" / "Default Export" / "d").write_text("")
    decision, rules, reasons = judge(place, f"sed -i '' '{word}' x.txt")
    assert decision == "ask" and rules == ["sed.outside"] and any(word in r for r in reasons)


def test_a_link_of_that_name_counts(place):
    try:
        os.symlink(place / "home" / "nowhere", place / "home" / "l")
    except OSError:
        pytest.skip("no links here")
    assert judge(place, "sed -i '' '~/l' x.txt")[0] == "ask"


@pytest.mark.parametrize("word", ["~/m[0-9]", "~/*.rc", "~/**/x", "~/a/../d", "//host/share/d"])
def test_a_glob_a_dot_dot_or_another_host_counts(place, word):
    assert judge(place, f"sed -i '' '{word}' x.txt")[0] == "ask"


@pytest.mark.parametrize("script", [
    "/^/w ~/.zshrc",            # macOS sed writes the line to ~/.zshrc
    "/./s/^/x/w ~/.zshrc",      # the `w` flag of `s`
    "/^/W ~/.zshrc",
    "/^/w ~/missing",
])
def test_a_script_that_may_write_asks(place, script):
    decision, rules, _ = judge(place, f"sed -i '' '{script}' x.txt")
    assert decision == "ask" and "sed.outside" in rules


@pytest.mark.parametrize("form", [
    "sed -i '' 's/a/b/' ~/real.txt",          # the file after the script: a file both ways
    "sed -i 's/a/b/' ~/missing.txt",          # no empty word: as before, though it is not there
    "sed -i '' -e 's/a/b/' ~/missing.txt",    # with -e the empty word is no script
    "sed -es/a/b/ -i '' ~/missing.txt",       # a script given any other way: the word is a file both ways
    "sed --expression=s/a/b/ -i '' ~/missing.txt",
    "sed -i '' ~/missing.txt --expr s/a/b/",  # GNU sed takes options after the files
    "sed -i '' ~/missing.txt -f s.sed",
    "sed -i '' ~/missing.txt $OPTS",          # a word known only at run time may be one of those
    "sed -i -E '' ~/missing.txt x.txt",       # macOS takes -E as -i's: the empty word is the script
    "sed -i -- '' ~/missing.txt x.txt",
    "sed --in-place '' ~/missing.txt x.txt",
    "sed -n -i '' ~/missing.txt x.txt",       # GNU: an empty script with -n empties what it can read
])
def test_other_forms_ask_as_before(place, form):
    decision, rules, _ = judge(place, form)
    assert decision == "ask" and "sed.outside" in rules


def test_a_folder_known_only_at_run_time_counts(place):
    inside = (place / "proj" / "x.txt").as_posix()
    assert judge(place, f"cd \"$X\" && sed -i '' 'a/d' '{inside}'")[0] == "ask"
    assert judge(place, f"sed -i '' 'a/d' '{inside}'")[0] is None  # here the word is in the project


@pytest.mark.parametrize("word", ["/etc/bash.bashrc", "/proc/cygdrive/c/Users/u/.bashrc", "/usr/x"])
def test_a_git_bash_path_that_is_no_drive_counts_on_windows(place, word):
    """Git Bash mounts its own folders there; a look at the Windows disk would not find them."""
    assert judge(place, f"sed -i '' '{word}' x.txt", cwd="C:/Users/u/proj", home="C:/Users/u")[0] == "ask"


def test_a_settings_file_of_that_name_still_asks(place):
    (place / "home" / ".claude").mkdir()
    assert judge(place, "sed -i '' '~/.claude/settings.json' x.txt")[0] in ("ask", "deny")


@pytest.mark.skipif(shutil.which("sed") is None, reason="no sed here")
def test_the_real_sed_makes_no_file_of_that_name(tmp_path):
    (tmp_path / "f").write_text("a\n")
    for argv in (["sed", "-i", "", "s/a/b/", "f"], ["sed", "-i", "", "/x/d", "f"], ["sed", "-i", "s/a/b/", "gone"]):
        subprocess.run(argv, cwd=tmp_path, capture_output=True, timeout=30)
        assert sorted(os.listdir(tmp_path)) == ["f"], argv
    assert (tmp_path / "f").read_text() in ("a\n", "b\n")  # GNU: the empty script changes nothing; macOS: s/a/b/
