"""A recursive `grep` in a host whose hook cannot change it: refused when what it searches holds a
secret file (`grep_walk`), by a look on disk at that and nothing else."""
from __future__ import annotations

import os
import re
import shutil
import subprocess
import sys

import pytest

pytest.importorskip("tree_sitter_bash")

from boxdawn_guard import grep_walk  # noqa: E402
from boxdawn_guard.command_guard import evaluate  # noqa: E402
from boxdawn_guard.command_rules_source import default_command_rules  # noqa: E402

RULES = default_command_rules()
FILES = (".env", "conf/.npmrc", "src/a/x.py", "docs/.env.example", "docs/hosts.yml", "docs/config.json", "clean/y.py",
         "node_modules/x/.env", ".git/config")


@pytest.fixture
def proj(tmp_path, monkeypatch):
    monkeypatch.setenv("BDX_GUARD_HOST", "gemini")
    monkeypatch.delenv("CDPATH", raising=False)
    monkeypatch.setattr(grep_walk, "SECONDS", 30.0)  # a slow machine is not what these are about
    for name in FILES:
        path = tmp_path / "proj" / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(f"KEY={name}\n", encoding="utf-8")
    (tmp_path / "other").mkdir()
    return tmp_path / "proj"


def judged(line, proj):
    return evaluate(line, cwd=str(proj), home=str(proj.parent), rules=RULES)


def refused(line, proj):
    v = judged(line, proj)
    return any("this search" in r for r in v.reasons)


@pytest.mark.parametrize("line", [
    "grep -rn KEY .", "grep -r KEY", "grep -rn KEY src conf", "grep -d recurse KEY .", "egrep -R KEY .", "rgrep KEY .",
    "/usr/bin/grep -rn KEY .", "grep -rn KEY src/..", "grep -rn KEY *", "grep -rn KEY co*", "grep -rn KEY {src,conf}",
    "timeout 5 grep -r KEY .", "command grep -r KEY .", "bash -c 'grep -r KEY .'", "echo $(grep -r KEY .)",
    "X=conf; grep -rn KEY $X", "for d in src conf; do grep -rn KEY $d; done", 'f(){ grep -rn KEY "$1"; }; f conf',
    "grep -rn KEY . | head", "ls && grep -rn KEY . 2>/dev/null",
])
def test_a_search_reaching_a_secret_file_is_asked_about(proj, line):
    v = judged(line, proj)
    assert v.decision == "ask" and refused(line, proj)
    assert {f.rule for f in v.findings} == {"secret.read"}


@pytest.mark.parametrize("line", [
    "grep -rn KEY src", "grep -rn KEY src docs clean", "grep -rn KEY src/*", "grep -n KEY src/a/x.py", "grep -rn KEY nowhere",
    "git grep -n KEY", "cat src/a/x.py | grep KEY", "grep -rn KEY node_modules/x/y", "ssh host 'grep -rn KEY .'",
    "docker exec c grep -rn KEY .", "for d in src docs; do grep -rn KEY $d; done",
])
def test_a_search_that_reaches_none_is_not(proj, line):
    assert judged(line, proj).decision is None


@pytest.mark.parametrize("line", ["time grep -r KEY .", "env A=1 grep -r KEY .", "nohup grep -r KEY .", "nice -n 5 grep -r KEY .",
                                  "! grep -r KEY .", "{ grep -r KEY .; }", "bash <<'E'\ngrep -r KEY .\nE", "grep -r KEY ~someone",
                                  "grep -r KEY src ~/proj", "cat <(grep -r KEY .)"])
def test_other_ways_to_run_one(proj, line):
    assert refused(line, proj)


@pytest.mark.parametrize("line", [
    "D='src conf'; grep -rn KEY $D", "export D='src conf'; grep -rn KEY $D", "D='src co*'; grep -rn KEY $D",
    "D='src conf'; for d in $D; do grep -rn KEY $d; done", "I='--include=*.py --include=.env'; grep -rn KEY . $I",
])
def test_a_value_of_several_words(proj, line):
    assert refused(line, proj)


@pytest.mark.parametrize("line", ["D='src clean'; grep -rn KEY $D", "D='src nowhere'; grep -rn KEY $D",
                                  "I='--exclude=x --include=*.py'; grep -rn KEY src $I"])
def test_a_value_of_several_words_that_reach_none(proj, line):
    assert judged(line, proj).decision is None


def test_a_folder_with_a_blank_in_its_name(proj):
    (proj / "my src").mkdir()
    (proj / "my src" / "x.py").write_text("x", encoding="utf-8")
    (proj / "my").mkdir()
    (proj / "my" / ".env").write_text("x", encoding="utf-8")
    for line in ("grep -rn KEY 'my src'", "grep -rn KEY 'my src'/*"):
        assert judged(line, proj).decision is None


def test_a_folder_with_brackets_in_its_name(proj):
    (proj / "app" / "[slug]").mkdir(parents=True)
    assert judged("grep -rn KEY 'app/[slug]'", proj).decision is None
    (proj / "app" / "[slug]" / ".env").write_text("x", encoding="utf-8")
    assert refused("grep -rn KEY 'app/[slug]'", proj)
    assert refused("grep -rn KEY *", proj / "app")
    (proj / "app" / "[slug]" / "web").mkdir()
    (proj / "app" / "[slug]" / "web" / ".npmrc").write_text("x", encoding="utf-8")
    assert refused("grep -rn KEY w*", proj / "app" / "[slug]")


def test_the_reason_names_the_file(proj):
    (said,) = judged("grep -rn KEY conf", proj).reasons
    assert said.startswith("this search would show the secret file `") and ".npmrc`" in said


# --- the folder the search is in ---------------------------------------------------------------

@pytest.mark.parametrize("line", [
    "cd src && grep -rn KEY .", "cd src; grep -rn KEY .", "cd src\ngrep -rn KEY .", "cd src && ls; grep -rn KEY .",
    "cd src && cd a && grep -rn KEY . | head", "cd src && for d in a; do grep -rn KEY $d; done", "cd conf && cd ../src && grep -r KEY",
    "grep -rn KEY src; cd conf", 'cd "$(grep -rl KEY src | head -1)"', "cd -- src && grep -rn KEY . > /dev/null", "OLDPWD= && cd -- src && ls; grep -rn KEY .",
])
def test_only_the_folder_it_is_in_counts(proj, line):
    assert judged(line, proj).decision is None


@pytest.mark.parametrize("line", [
    "grep -rn KEY . ; cd src", "cd src && ls; cd .. && grep -rn KEY .", "cd src & grep -rn KEY .", "cd src || grep -rn KEY .",
    "cd nowhere; grep -rn KEY .", "true || cd src; grep -rn KEY .", "false && cd src; grep -rn KEY .", "(cd src && ls); grep -rn KEY .",
    "cd src | true; grep -rn KEY .", "pushd src && popd && grep -rn KEY .", "cd src && cd - && grep -rn KEY .",
    "cd(){ :; }; cd src && grep -rn KEY .", "cd src/.. && grep -rn KEY .", "cd ../other && grep -rn KEY ../proj",
    "cd src && for d in a b; do grep -rn KEY .; cd ..; done", "g(){ grep -rn KEY .; }; cd src && cd .. && g",
    "if false; then cd src; fi; grep -rn KEY .", "cd src && ls || cd .. ; grep -rn KEY .", "alias cd=true\ncd src && grep -rn KEY .",
])
def test_a_folder_it_may_still_be_in_counts(proj, line):
    assert refused(line, proj)


@pytest.mark.parametrize("line", [
    "mkdir -p build && cd build && grep -rn KEY ..", "mkdir -p b/x && cd b/x && grep -rn KEY ../../conf", "grep -rn KEY build/..",
    "pushd src; pushd; grep -rn KEY conf", "pushd -n src; grep -rn KEY .", "cd src && eval 'cd ..' && grep -rn KEY .",
    "X=$(false) && cd src; grep -rn KEY .",
])
def test_the_folder_it_is_in_is_settled_on_disk(proj, line):
    assert refused(line, proj)


def test_many_folders_it_may_be_in(proj):
    line = "; ".join(f"(cd d{n})" for n in range(40)) + "; grep -rn KEY "
    assert refused(line + ".", proj)
    assert judged(line + "src", proj).decision is None


LOGINS = (".claude/.credentials.json", ".claude/projects/x", ".config/gh/hosts.yml", ".docker/config.json", ".kube/config")


@pytest.fixture
def home(proj):
    for name in LOGINS:
        (proj.parent / name).parent.mkdir(parents=True, exist_ok=True)
        (proj.parent / name).write_text("KEY=x\n", encoding="utf-8")
    return proj.parent


@pytest.mark.parametrize("line", [
    "cd ~/.claude && grep -rn KEY .", "cd ~/.claude && grep -rn KEY", "cd ~/.claude && grep -rn KEY ./ --include='*.json'",
    "cd ~/.claude/projects && grep -rn KEY ..", "cd ~/.config/gh && grep -rn KEY ./*",
    "cd ~/.config && grep -rn KEY ./gh", "grep -rn KEY ~/.claude", "grep -rn KEY ~/.claude/projects/../.",
])
def test_a_file_secret_by_its_folder(proj, home, line):
    assert refused(line, proj)
    assert judged("cd ~/.claude && grep -rn KEY projects", proj).decision is None


@pytest.mark.parametrize("folder", [".claude", ".config/gh"])
def test_the_session_is_in_such_a_folder(home, folder):
    assert refused("grep -rn KEY .", home / folder) and refused("grep -rn KEY", home / folder)


def test_a_home_folder_with_more_than_is_looked_through(proj, home, monkeypatch):
    monkeypatch.setattr(grep_walk, "MOST", 1)
    for line in ("grep -rn KEY ~ --include='*.yml'", "grep -rn KEY .. --include='*.json'", "cd && grep -rn KEY . --include=config"):
        (said,) = judged(line, proj).reasons
        assert said.startswith("this search would show the secret file `"), line
    for line in ("grep -rn KEY ~ --include='*.py'", "grep -rn KEY ~ --include='*.yml' --exclude-dir=gh",
                 "grep -rn KEY src --include='*.yml'", "grep -rn KEY ~ --include='*.yml' --exclude-dir='.c*'"):
        assert judged(line, proj).decision is None, line


# --- its own filters, against the real grep -----------------------------------------------------

FILTERS = (
    "--include=*.py", "--include=*.py --include=*.ts", "--include *.py", "--inc=*.py", "--include=.env", "--include=*", "--include=.e*",
    "--include=[^x]*", "--include=[!x]*", "--include=\\.env", "--include=.[[:alpha:]]nv", "--exclude=.env", "--exclude=.env --exclude=.npmrc",
    "--exclude=.env --exclude-dir=conf", "--exclude-dir=conf", "--exclude=x --include=*.py", "--include=*.py --exclude=x",
    "--include=.env --exclude=.env", "--exclude=.env --include=.env", "--exclude=.* --include=.npmrc", "--include=*.json",
    "--exclude=.*", "--exclude=*", "-e --include=zzz -e KEY", "--exclude-dir=con* --exclude=.env", "--include=.npmrc --exclude-dir=conf",
    "--include=*conf*",
)


def _gnu_grep() -> bool:
    try:
        return "GNU grep" in subprocess.run(["grep", "--version"], capture_output=True, text=True, timeout=30).stdout
    except (OSError, subprocess.SubprocessError):
        return False


_GNU_GREP = shutil.which("grep") is not None and os.name != "nt" and _gnu_grep()


@pytest.mark.skipif(not sys.platform.startswith("linux"), reason="Linux, where the exact check below must run")
def test_on_linux_the_exact_check_runs():
    assert _GNU_GREP


@pytest.mark.skipif(shutil.which("grep") is None or os.name == "nt", reason="the system's grep, with no shell between")
@pytest.mark.parametrize("filters", FILTERS)
def test_a_filter_is_read_as_grep_reads_it(proj, filters):
    shutil.rmtree(proj / "node_modules")  # not looked into (`grep_walk._NOT_WALKED`)
    words = filters.split(" ")
    shown = subprocess.run(["grep", "-rl", *(() if "-e" in words else ("-e", "KEY")), *words, "."], cwd=proj,
                           capture_output=True, text=True, timeout=30).stdout
    secret = bool(re.search(r"/(\.env|\.npmrc)$", shown, re.M))
    quoted = " ".join(f"'{w}'" for w in words)
    said = refused(f"grep -rl {'' if '-e' in words else '-e KEY '}{quoted} .", proj)
    assert said or not secret, shown  # never quiet about one it shows
    # No more than it shows, where the system's grep is GNU grep, as the guard reads the filters
    # (`grep_walk`). macOS's grep keeps to `--include` whatever comes before it, so there the guard
    # may refuse one it does not show: GNU grep can be the one on the PATH there too.
    if _GNU_GREP and "/" not in filters and "\\" not in filters and "[[" not in filters and "[^" not in filters:
        assert said == secret, shown


@pytest.mark.parametrize("filters,asked", [
    ("--include='*.py'", False), ("--include=\\*.py", False), ("--include='*.json'", False), ("--include=.env", True),
    ("--exclude=.env", True), ("--exclude=.env --exclude=.npmrc", False), ("--exclude=x --include='*.py'", True),
])
def test_filters(proj, filters, asked):
    assert refused(f"grep -rn KEY . {filters}", proj) is asked


def test_an_include_that_fits_the_path_on_macos(proj, monkeypatch):
    # Apple's grep/util.c, `file_matching`: each glob is tried on the path as well as on the name.
    monkeypatch.setattr(grep_walk.sys, "platform", "linux")
    assert judged("grep -rn KEY . --include='*conf*'", proj).decision is None
    monkeypatch.setattr(grep_walk.sys, "platform", "darwin")
    filters = [("include", "*conf*")]
    assert grep_walk._read("/w/conf/.npmrc", filters) and not grep_walk._read("/w/src/.npmrc", filters)
    assert grep_walk._read("/w/conf/.npmrc", [("include", "conf*")]) and not grep_walk._read("/w/conf/.env", [("include", "*.py")])


# --- more than it looks through -----------------------------------------------------------------

@pytest.mark.parametrize("limit", ["MOST", "SECONDS"])
def test_past_the_limit_it_is_asked_about(proj, monkeypatch, limit):
    monkeypatch.setattr(grep_walk, limit, -1)
    (said,) = judged("grep -rn KEY src", proj).reasons
    assert said.startswith("the guard cannot look through all that this search covers")
    for quiet in ("--include='*.py'", "--include='*.json' --include='*.md'", "--include=.env.example"):
        assert judged(f"grep -rn KEY src {quiet}", proj).decision is None
    for named in (".env.production", "'.env.prod*'", "id_rsa.bak"):
        assert refused(f"grep -rn KEY src --include={named}", proj)


def test_the_limit_is_for_all_the_line_searches(proj, monkeypatch):
    monkeypatch.setattr(grep_walk, "MOST", 4)  # each folder with what is in it: clean 2, src 3, docs 4
    for line, decision in (("grep -rn KEY clean", None), ("grep -rn KEY clean src docs", "ask"),
                           ("grep -rn KEY clean; grep -rn KEY src", "ask"),
                           ("grep -rn KEY clean; grep -rn OTHER clean; grep -rn THIRD clean", None)):
        with grep_walk.one_line():
            assert judged(line, proj).decision == decision, line
        assert grep_walk._LINE.get() is None


def test_the_time_is_for_all_the_line_searches(proj, monkeypatch):
    monkeypatch.setattr(grep_walk, "SECONDS", 1.0)
    now = [0.0]
    monkeypatch.setattr(grep_walk.time, "monotonic", lambda: now[0])
    real = os.scandir

    def scandir(path):
        now[0] += 0.3
        return real(path)
    monkeypatch.setattr(grep_walk.os, "scandir", scandir)
    with grep_walk.one_line():
        assert judged("grep -rn KEY src", proj).decision is None  # two folders: 0.6 s
        assert judged("f(){ grep -rn KEY src; }; f; f", proj).decision is None  # known by now
        assert now[0] == pytest.approx(0.6)
        assert judged("grep -rn KEY clean", proj).decision is None
        assert judged("grep -rn KEY docs", proj).decision == "ask"
    assert judged("grep -rn KEY docs", proj).decision is None


@pytest.mark.parametrize("line", [
    'grep -rn KEY "$UNKNOWN"', "grep -rn KEY $(ls)", "find . -name x | xargs grep -rn KEY", 'cd "$UNKNOWN" && grep -rn KEY .',
    "ls | xargs -I{} sh -c 'grep -rn KEY {}'", "ls | xargs -I{} sh -c 'cd src && grep -rn KEY ../{}/x'", "grep -rn KEY [^s]*",
    "grep -rn KEY [[:lower:]]*",
])
def test_a_place_known_only_at_run_time_is_asked_about(proj, line):
    assert refused(line, proj)


@pytest.mark.skipif(os.name != "nt", reason="`//host` is another machine on Windows")
def test_another_machine_is_not_looked_at(proj, monkeypatch):
    monkeypatch.setattr(grep_walk.os, "scandir", lambda path: pytest.fail(path))
    real = os.path.realpath
    monkeypatch.setattr(os.path, "realpath", lambda p, **k: pytest.fail(p) if str(p)[2:6] == "host" else real(p, **k))
    assert refused("grep -rn KEY //host/share/x", proj) and refused("D='src //host/share/x'; grep -rn KEY $D", proj)


def test_a_folder_it_cannot_read_holds_nothing_up(proj, monkeypatch):
    real = os.scandir

    def scandir(path):
        if os.path.basename(path) == "docs":
            raise PermissionError(path)
        return real(path)
    monkeypatch.setattr(grep_walk.os, "scandir", scandir)
    assert judged("grep -rn KEY docs src", proj).decision is None
    assert refused("grep -rn KEY docs conf", proj)


@pytest.mark.skipif(os.name == "nt", reason="a link needs a privilege on Windows")
def test_links(proj):
    os.symlink(proj / "conf", proj / "src" / "link")
    assert judged("grep -rn KEY src", proj).decision is None  # `grep -r` does not follow it either
    assert refused("grep -rn KEY src/link/", proj)
    os.symlink(proj / "conf", proj.parent / "other" / "there")
    assert judged("grep -rn KEY ../other", proj).decision is None
    (proj.parent / ".npmrc").write_text("x", encoding="utf-8")
    (proj / "conf" / "in").mkdir()
    os.symlink(proj / "conf" / "in", proj / "src" / "up")
    assert refused("grep -rn KEY src/up/..", proj)  # `conf`, not `src`


@pytest.mark.skipif(os.name == "nt", reason="a link needs a privilege on Windows")
def test_a_file_secret_by_its_folder_through_a_link(proj, home):
    os.symlink(home / ".config" / "gh", proj / "src" / "login")
    assert refused("grep -rn KEY src/login", proj) and refused("grep -rn KEY src/l*", proj)
    (home / "keys").mkdir()
    (home / "keys" / "work").write_text("x", encoding="utf-8")
    assert judged("grep -rn KEY ~/keys", proj).decision is None
    os.symlink(home / "keys", home / ".ssh")  # secret by the link's name
    assert judged("grep -rn KEY ~/.ssh", proj).decision == "ask"
    os.symlink(home / ".claude" / ".credentials.json", proj / "src" / "a" / "c.txt")
    assert refused("grep -rn KEY src/a/c.txt", proj)
    assert judged("grep -rn KEY src/a", proj).decision is None  # `grep -r` does not follow it


# --- the hosts ----------------------------------------------------------------------------------

@pytest.mark.parametrize("host", [None, "opencode"])
def test_other_hosts_do_not_look(proj, monkeypatch, host):
    monkeypatch.setattr(grep_walk, "look", lambda *_: pytest.fail("looked"))
    if host:
        monkeypatch.setenv("BDX_GUARD_HOST", host)
    else:
        monkeypatch.delenv("BDX_GUARD_HOST")
    v = judged("grep -rn KEY .", proj)
    assert v.decision is None and v.grep_ends == (4,)


def test_gemini_cli_refuses_it(proj, monkeypatch):
    from boxdawn_guard import codex_hook, gemini_hook
    for name in ("CLAUDE_PLUGIN_OPTION_UNDO", "CLAUDE_PLUGIN_OPTION_JUDGMENT_LOG", "CLAUDE_PLUGIN_OPTION_KEEP_SECRETS_OUT_OF_GREP"):
        monkeypatch.setenv(name, "")  # the hook sets them: put back after the test
    monkeypatch.setenv("CLAUDE_PLUGIN_OPTION_LANGUAGE", "English")
    monkeypatch.delenv("CLAUDE_PLUGIN_DATA", raising=False)
    monkeypatch.setattr(codex_hook, "_SHELLS", ("Bash",))
    monkeypatch.setattr(gemini_hook, "_nobody_there", lambda argv: True)

    def call(command, **more):
        return gemini_hook.decide({"hook_event_name": "BeforeTool", "tool_name": "run_shell_command", "cwd": str(proj),
                                   "tool_input": {"command": command, **more}})
    looked = []
    real = grep_walk._walk
    monkeypatch.setattr(grep_walk, "_walk", lambda *a: (looked.append(a), real(*a))[1])
    out = call("grep -rn KEY .")
    assert len(looked) == 1  # judged again for nobody being there: not looked at again
    assert out["decision"] == "deny" and "this search would show the secret file" in out["reason"]
    assert call("grep -rn KEY .", dir_path="src") is None
    assert call("ls; grep -rn KEY .", dir_path="src") is None
    assert call("grep -rn KEY .", dir_path="conf")["decision"] == "deny"
