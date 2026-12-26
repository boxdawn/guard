"""One line at a session's start when an instruction file Claude Code reads here holds characters a reader
does not see. It tells and stops nothing; a file is said once, and what was said is kept as salted hashes
only."""
from __future__ import annotations

import json
import os
import subprocess
import sys

import pytest

from boxdawn_guard import call_log
from boxdawn_guard import definitions_seen as seen
from boxdawn_guard import instructions_seen as hid

ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
TAGS = "plain words \U000E0069\U000E0067\U000E006E\U000E006F\U000E0072\U000E0065 more"
BIDI = "a name \u202Etxt.exe\u202C here"
RUN = "before" + "\u200B\u200C\u200D\u2060" * 2 + "after"
SECRET = "s3cr3t-Name-Or-Text"


@pytest.fixture(autouse=True)
def _plain(monkeypatch):
    for name in ("CLAUDE_PROJECT_DIR", "CLAUDE_CONFIG_DIR", "CLAUDE_PLUGIN_OPTION_CHANGE_NOTICE"):
        monkeypatch.delenv(name, raising=False)
    monkeypatch.setenv("CLAUDE_PLUGIN_OPTION_LANGUAGE", "English")


@pytest.fixture
def place(tmp_path):
    """A home, a project beside it and a data folder."""
    home, project, data = tmp_path / "home", tmp_path / "proj", tmp_path / "data"
    for folder in (home / ".claude", project / ".claude", data):
        folder.mkdir(parents=True)
    (data / call_log.TOLD_FILE).write_bytes(b"")  # the call record's own line was said
    return home, project, data


def put(path, text):
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(text if isinstance(text, str) else json.dumps(text), encoding="utf-8")


def start(place, event="SessionStart"):
    home, project, data = place
    return seen.answer({"hook_event_name": event, "cwd": str(project), "source": "startup"}, str(data),
                       home=str(home))


def said(out):
    return (out or {}).get("systemMessage")


def to_agent(out):
    return ((out or {}).get("hookSpecificOutput") or {}).get("additionalContext")


def test_tag_characters_in_the_projects_claude_md_are_said_to_the_person_and_to_the_agent(place):
    put(place[1] / "CLAUDE.md", TAGS)
    out = start(place)
    assert said(out) == to_agent(out) == (
        "Boxdawn guard: instruction files Claude Code reads here hold characters a reader does not see: the "
        "project's `CLAUDE.md` (Unicode tag characters). Nothing is blocked: look at them in an editor that "
        "shows such characters if they are not yours.")
    assert out["hookSpecificOutput"]["hookEventName"] == "SessionStart"


@pytest.mark.parametrize("parts, text, words", [
    (("CLAUDE.local.md",), BIDI, "the project's `CLAUDE.local.md` (characters that turn the direction of text)"),
    (("AGENTS.md",), RUN, "the project's `AGENTS.md` (a run of zero-width characters)"),
    ((".claude", "CLAUDE.md"), TAGS, "the project's `.claude/CLAUDE.md` (Unicode tag characters)"),
    ((".claude", "rules", "a", "b.md"), BIDI, "1 file in the project's `.claude/rules` (characters that turn"),
    ((".claude", "skills", "x", "SKILL.md"), TAGS, "1 file in the project's `.claude/skills` (Unicode tag"),
    ((".claude", "agents", "r.md"), TAGS, "1 file in the project's `.claude/agents` (Unicode tag"),
    ((".claude", "commands", "go", "now.MD"), RUN, "1 file in the project's `.claude/commands` (a run of"),
])
def test_each_place_in_the_project(place, parts, text, words):
    put(place[1].joinpath(*parts), text)
    assert words in said(start(place))


@pytest.mark.parametrize("parts, words", [
    (("CLAUDE.md",), "your own `CLAUDE.md` ("),
    (("rules", "r.md"), "1 file in your own `rules` folder ("),
    (("skills", "x", "SKILL.md"), "1 file in your own `skills` folder ("),
    (("agents", "deep", "r.md"), "1 file in your own `agents` folder ("),
    (("commands", "c.md"), "1 file in your own `commands` folder ("),
])
def test_each_place_of_the_persons_own(place, parts, words, monkeypatch):
    put((place[0] / ".claude").joinpath(*parts), RUN)
    assert words in said(start(place))
    other = place[0] / "elsewhere"
    put(other.joinpath(*parts), BIDI)
    monkeypatch.setenv("CLAUDE_CONFIG_DIR", str(other))   # Claude Code's folder where the person put it
    assert words + "characters that turn" in said(start(place))


def test_two_places_are_one_line_in_a_fixed_order_with_files_counted_and_kinds_joined(place):
    home, project, _ = place
    put(home / ".claude" / "skills" / "one" / "SKILL.md", RUN)
    put(project / ".claude" / "rules" / "b.md", BIDI)
    put(project / ".claude" / "rules" / "a.md", TAGS + BIDI)
    put(project / ".claude" / "rules" / "plain.md", "nothing hidden")
    text = said(start(place))
    assert text.count("Boxdawn guard:") == 1 and "\n" not in text
    assert ("see: 2 files in the project's `.claude/rules` (Unicode tag characters, characters that turn the "
            "direction of text); 1 file in your own `skills` folder (a run of zero-width characters). Nothing") in text


def test_a_file_is_said_once_and_again_when_it_changes_and_still_holds_them(place):
    home, project, data = place
    put(project / "CLAUDE.md", TAGS)
    assert said(start(place)) and start(place) is None and start(place) is None
    put(project / "CLAUDE.md", TAGS + " and another line")
    assert "`CLAUDE.md`" in said(start(place)) and start(place) is None
    put(project / "CLAUDE.md", "clean now")
    assert start(place) is None
    put(project / "CLAUDE.md", TAGS + " and another line")   # gone and back: said again
    assert "`CLAUDE.md`" in said(start(place)) and start(place) is None
    put(project / "CLAUDE.md", TAGS + BIDI + " and another line")
    assert "direction" in said(start(place))


def test_a_second_file_in_a_place_is_said_without_the_first(place):
    home, project, data = place
    put(project / ".claude" / "rules" / "a.md", TAGS)
    assert "1 file in" in said(start(place))
    put(project / ".claude" / "rules" / "b.md", BIDI)
    text = said(start(place))
    assert "1 file in the project's `.claude/rules` (characters that turn the direction of text)" in text
    assert "tag" not in text


@pytest.mark.parametrize("text", [
    "한글로 쓴 지침과 emoji 👍🏽 👨‍👩‍👧‍👦 ❤️",
    "a flag \U0001F3F4\U000E0067\U000E0062\U000E0065\U000E006E\U000E0067\U000E007F of England",
    "\ufeffa mark at the start of the file",
    "seven in a row " + "\u200B" * 7 + " is not a run",
    "left-to-right \u200E and right-to-left \u200F marks, سلام",
    "",
])
def test_ordinary_text_is_quiet(place, text):
    put(place[1] / "CLAUDE.md", text)
    put(place[1] / ".claude" / "rules" / "r.md", text)
    assert start(place) is None
    assert not (place[2] / hid.STATE_DIR).exists() or not list((place[2] / hid.STATE_DIR).glob("hidden-*"))


@pytest.mark.parametrize("parts", [
    ("README.md",), ("src", "CLAUDE.md"), ("docs", "AGENTS.md"), (".claude", "skills", "x", "notes.md"),
    (".claude", "skills", "SKILL.md"), (".claude", "rules", "r.txt"), (".claude", "settings.json"),
    (".claude", "notes.md"), (".cursor", "rules", "r.md"),
])
def test_a_file_outside_the_list_is_not_looked_at(place, parts):
    put(place[1].joinpath(*parts), TAGS if parts[-1] != "settings.json" else "{}")
    put(place[0].joinpath(*parts), TAGS if parts[-1] != "settings.json" else "{}")
    assert start(place) is None


def test_turned_off_and_during_a_session_it_is_quiet_and_keeps_nothing(place, monkeypatch):
    put(place[1] / "CLAUDE.md", TAGS)
    assert start(place, "ConfigChange") is None
    monkeypatch.setenv("CLAUDE_PLUGIN_OPTION_CHANGE_NOTICE", "false")
    assert start(place) is None
    monkeypatch.delenv("CLAUDE_PLUGIN_OPTION_CHANGE_NOTICE")
    assert "`CLAUDE.md`" in said(start(place))   # neither kept it as said


def test_the_korean_line(place, monkeypatch):
    monkeypatch.setenv("CLAUDE_PLUGIN_OPTION_LANGUAGE", "한국어")
    put(place[1] / "CLAUDE.md", TAGS)
    put(place[0] / ".claude" / "rules" / "a.md", BIDI)
    put(place[0] / ".claude" / "rules" / "b.md", RUN)
    assert said(start(place)) == (
        "Boxdawn guard: Claude Code 가 여기서 읽는 지시 파일에 읽는 사람 눈에 보이지 않는 글자가 있습니다: 프로젝트의 "
        "`CLAUDE.md` (Unicode 태그 글자); 내 `rules` 폴더 속 파일 2 개 (글 방향을 바꾸는 글자, 폭 없는 글자가 길게 "
        "이어진 곳). 막은 것은 없습니다. 직접 넣은 것이 아니면 그런 글자를 보여 주는 편집기로 살펴보세요.")


def test_it_comes_after_the_change_line_and_before_the_call_records(place):
    home, project, data = place
    (data / call_log.TOLD_FILE).unlink()
    put(project / ".mcp.json", {"mcpServers": {"a": {"command": "x"}}})
    put(project / "CLAUDE.md", TAGS)
    out = start(place)
    first, second, third = said(out).split("\n")
    assert "now keeping note" in first and "characters a reader does not see" in second
    assert "record of the agent's tool calls" in third
    assert to_agent(out) == first + "\n" + second   # the call record's line is for the person only
    assert start(place) is None


def test_nothing_of_a_file_is_said_or_kept_but_hashes(place):
    home, project, data = place
    put(project / ".claude" / "rules" / (SECRET + ".md"), TAGS + SECRET)
    put(home / ".claude" / "skills" / SECRET / "SKILL.md", BIDI + SECRET)
    out = start(place)
    assert SECRET not in json.dumps(out) and "1 file in" in said(out)
    kept = sorted(p.name for p in (data / hid.STATE_DIR).glob("hidden-*"))
    assert len(kept) == 2 and kept[1] == "hidden-user.json"
    for p in (data / hid.STATE_DIR).glob("hidden-*"):
        text = p.read_text(encoding="ascii")
        assert SECRET not in text and str(project.name) not in text
        value = json.loads(text)
        assert set(value) == {"v", "c", "items"} and all(
            len(k) == 32 and len(h) == 32 for k, h in value["items"].items())


def test_without_a_whole_salt_nothing_is_said_of_it(place):
    home, project, data = place
    put(project / "CLAUDE.md", TAGS)
    (data / call_log.SALT_FILE).write_bytes(b"short")
    text = said(start(place))
    assert "salt file is not whole" in text and "reader does not see" not in text
    assert said(start(place)) == text


def test_a_file_or_folder_that_cannot_be_read_leaves_the_others(place):
    home, project, data = place
    (project / "CLAUDE.md").mkdir()                      # a folder where a file is looked for
    put(project / ".claude" / "rules", "a file where a folder is looked for")
    put(project / ".claude" / "skills" / "not-a-folder", "x")
    put(project / "AGENTS.md", b"\xff\xfe not utf-8 \xe2\x80".decode("latin-1"))
    put(project / ".claude" / "agents" / "a.md", TAGS)
    assert "1 file in the project's `.claude/agents`" in said(start(place)) and start(place) is None


def test_only_the_first_files_and_bytes_are_looked_at_and_what_was_not_reached_stays_kept(place, monkeypatch):
    home, project, data = place
    put(project / "CLAUDE.md", "x" * 64 + TAGS)
    put(project / ".claude" / "rules" / "a.md", BIDI)
    monkeypatch.setattr(hid, "MOST_BYTES", 32)
    assert "`.claude/rules`" in said(start(place)) and start(place) is None   # the tags are past the first bytes
    monkeypatch.setattr(hid, "MOST_BYTES", 1 << 20)
    assert "`CLAUDE.md`" in said(start(place))
    monkeypatch.setattr(hid, "MOST_FILES", 1)             # the rule file is not reached: it stays as said
    assert start(place) is None
    monkeypatch.setattr(hid, "MOST_FILES", 300)
    assert start(place) is None
    monkeypatch.setattr(hid, "LOOK_SECONDS", -1.0)        # no time to look at all
    assert start(place) is None
    monkeypatch.setattr(hid, "LOOK_SECONDS", 2.0)
    assert start(place) is None


def test_a_project_opened_in_the_home_folder_says_a_file_once(place):
    home, _, data = place
    put(home / ".claude" / "CLAUDE.md", TAGS)
    put(home / ".claude" / "rules" / "r.md", BIDI)
    text = said(seen.answer({"hook_event_name": "SessionStart", "cwd": str(home)}, str(data), home=str(home)))
    assert text.count("CLAUDE.md") == 1 and text.count("rules") == 1


def test_a_look_that_fails_loses_no_other_line(place, monkeypatch):
    home, project, data = place
    put(project / ".mcp.json", {"mcpServers": {"a": {"command": "x"}}})
    put(project / "CLAUDE.md", TAGS)

    def broken(*args, **kwargs):
        raise RuntimeError("no")

    monkeypatch.setattr(hid, "look", broken)
    out = start(place)
    assert "now keeping note" in said(out) and "reader does not see" not in said(out)
    assert to_agent(out) == said(out)


def test_what_was_said_is_kept_only_after_the_line_is_out(place):
    home, project, data = place
    put(project / "CLAUDE.md", TAGS)
    later = []
    out = seen.answer({"hook_event_name": "SessionStart", "cwd": str(project)}, str(data), home=str(home),
                      later=later)
    assert "`CLAUDE.md`" in said(out) and not list((data / hid.STATE_DIR).glob("hidden-*"))
    assert said(start(place)) == said(out)                # stopped in between: the same line again
    later2 = []
    again = seen.answer({"hook_event_name": "SessionStart", "cwd": str(project)}, str(data), home=str(home),
                        later=later2)
    assert again is None and later2                        # said and kept: only the keeping is left to do
    for keep_it in later2:
        keep_it()


def test_the_hook_as_a_program_says_it_once_and_loads_no_judging_code(place):
    home, project, data = place
    put(project / ".claude" / "skills" / "x" / "SKILL.md", TAGS)
    code = ("import sys, json\nfrom boxdawn_guard import definitions_seen\ncode = definitions_seen.main()\n"
            "sys.stderr.write(json.dumps([code, sorted(m for m in sys.modules if m.startswith('boxdawn_guard'))]))\n")
    env = {**os.environ, "CLAUDE_PLUGIN_DATA": str(data), "HOME": str(home), "USERPROFILE": str(home),
           "CLAUDE_PLUGIN_OPTION_LANGUAGE": "English"}
    for name in ("CLAUDE_PROJECT_DIR", "CLAUDE_CONFIG_DIR", "CLAUDE_PLUGIN_OPTION_CHANGE_NOTICE"):
        env.pop(name, None)

    def run():
        done = subprocess.run([sys.executable, "-c", code], capture_output=True, cwd=ROOT, env=env, timeout=120,
                              input=json.dumps({"hook_event_name": "SessionStart", "cwd": str(project)}).encode())
        exit_code, modules = json.loads(done.stderr.decode())
        assert exit_code == 0 and not {"boxdawn_guard.command_guard", "boxdawn_guard.command_hook"} & set(modules)
        return done.stdout

    out = json.loads(run())
    assert "1 file in the project's `.claude/skills` (Unicode tag characters)" in out["systemMessage"]
    assert out["hookSpecificOutput"] == {"hookEventName": "SessionStart", "additionalContext": out["systemMessage"]}
    assert run() == b""


def test_the_setting_says_what_is_looked_at():
    with open(os.path.join(ROOT, "plugin", ".claude-plugin", "plugin.json"), encoding="utf-8") as f:
        text = json.load(f)["userConfig"]["change_notice"]["description"]
    assert "characters a reader does not see" in text and "Not looked at: plugins, whether an instruction file" in text
    for name in ("`CLAUDE.md`", "`CLAUDE.local.md`", "`AGENTS.md`", "`.claude/CLAUDE.md`", "rules", "skills",
                 "agents", "commands"):
        assert name in text
