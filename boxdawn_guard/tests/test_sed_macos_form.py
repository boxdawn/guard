"""`sed -i '' 's/a/b/' f`: macOS sed takes the empty word as `-i`'s and the next word as the script; GNU sed
takes the empty word as the script and the next word as a file. That one word asks only when something of its
name is there; every other file is read as before. The real `sed` here is run too, to see it make no file."""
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
    (tmp_path / "out").mkdir()
    return tmp_path


def judge(place, command):
    v = evaluate(command, cwd=(place / "proj").as_posix(), home=(place / "home").as_posix(), rules=RULES)
    return v.decision, sorted({f.rule for f in v.findings}), v.reasons


def test_the_word_read_apart_asks_only_when_it_is_there(place):
    word = (place / "out" / "Default Export").as_posix() + "/d"
    assert judge(place, f"sed -i '' '{word}' x.txt")[0] is None
    assert judge(place, f"sed -E -i '' '{word}' x.txt")[0] is None
    (place / "out" / "Default Export").mkdir()
    (place / "out" / "Default Export" / "d").write_text("")
    decision, rules, reasons = judge(place, f"sed -i '' '{word}' x.txt")
    assert decision == "ask" and rules == ["sed.outside"] and any(word in r for r in reasons)


def test_a_link_of_that_name_counts(place):
    word = (place / "out" / "w").as_posix()
    try:
        os.symlink(place / "out" / "nowhere", word)
    except OSError:
        pytest.skip("no links here")
    assert judge(place, f"sed -i '' '{word}' x.txt")[0] == "ask"


def test_a_glob_that_matches_counts(place):
    (place / "out" / "m1").write_text("")
    word = (place / "out").as_posix() + "/m[0-9]"
    assert judge(place, f"sed -i '' '{word}' x.txt")[0] == "ask"
    assert judge(place, f"sed -i '' '{(place / 'out').as_posix()}/n[0-9]' x.txt")[0] is None


@pytest.mark.parametrize("form", [
    "sed -i '' 's/a/b/' {out}/real.txt",          # the file after the script: a file both ways
    "sed -i 's/a/b/' {out}/missing.txt",          # no empty word: as before, though it is not there
    "sed -i '' -e 's/a/b/' {out}/missing.txt",    # with -e the empty word is no script
    "sed -i -E '' {out}/missing.txt x.txt",       # macOS takes -E as -i's: the empty word is the script
    "sed -i -- '' {out}/missing.txt x.txt",
    "sed --in-place '' {out}/missing.txt x.txt",
])
def test_other_forms_ask_as_before(place, form):
    decision, rules, _ = judge(place, form.format(out=(place / "out").as_posix()))
    assert decision == "ask" and "sed.outside" in rules


def test_a_folder_known_only_at_run_time_counts(place):
    inside = (place / "proj" / "x.txt").as_posix()
    assert judge(place, f"cd \"$X\" && sed -i '' 'a/d' '{inside}'")[0] == "ask"
    assert judge(place, f"sed -i '' 'a/d' '{inside}'")[0] is None  # here the word is in the project


def test_a_settings_file_of_that_name_still_asks(place):
    home = place / "home"
    (home / ".claude").mkdir(parents=True)
    settings = (home / ".claude" / "settings.json").as_posix()
    assert judge(place, f"sed -i '' '{settings}' x.txt")[0] in ("ask", "deny")


@pytest.mark.skipif(shutil.which("sed") is None, reason="no sed here")
def test_the_real_sed_makes_no_file_of_that_name(tmp_path):
    (tmp_path / "f").write_text("a\n")
    for argv in (["sed", "-i", "", "s/a/b/", "f"], ["sed", "-i", "", "/x/d", "f"], ["sed", "-i", "s/a/b/", "gone"]):
        subprocess.run(argv, cwd=tmp_path, capture_output=True, timeout=30)
        assert sorted(os.listdir(tmp_path)) == ["f"], argv
    assert (tmp_path / "f").read_text() in ("a\n", "b\n")  # GNU: the empty script changes nothing; macOS: s/a/b/
