"""`evaluate`'s `project`: the folder the session was opened in. Where the line runs in a folder inside it, the
rest of that folder is in the project too; the folders the line's own is in, the opened one among them, are not."""
import io
import json
import os

import pytest

from boxdawn_guard import command_hook
from boxdawn_guard.command_guard import evaluate
from boxdawn_guard.command_rules_source import default_command_rules

RULES = default_command_rules()
# In the form this machine's disk reads: a path is also looked at as it lands there.
ROOT, HOME = ("C:\\Users\\me\\proj", "C:\\Users\\me") if os.name == "nt" else ("/home/me/proj", "/home/me")
SEP = "\\" if os.name == "nt" else "/"
BELOW = ROOT + SEP + "sub" + SEP + "a"
P = ROOT.replace("\\", "/")  # as a line would write it


def judged(command, opened=ROOT, cwd=BELOW):
    return evaluate(command, cwd=cwd, home=HOME, rules=RULES, project=opened).decision


INSIDE = [
    "echo x > ../b/out.txt",
    "cp x.txt ../../docs/x.txt",
    "sed -i 's/a/b/' ../b/f.txt",
    "mv a.txt ../b/a.txt",
    "echo x > ../../notes.txt",
    "rm -f ../b/x.tmp",
    "cat ../b/in.txt | tee ../b/out.txt",
    f"echo x > {P}/README.md",
]


@pytest.mark.parametrize("command", INSIDE)
def test_the_rest_of_the_opened_folder_is_in_the_project(command):
    assert judged(command) is None
    assert judged(command, opened=None) in ("ask", "deny")  # as before, with the line's folder alone


@pytest.mark.parametrize("command", INSIDE)
@pytest.mark.parametrize("opened", [BELOW, BELOW + SEP + "deeper", HOME + SEP + "other", "proj", "", SEP,
                                    HOME, os.path.dirname(HOME)])  # the home folder, and one it is in
def test_an_opened_folder_the_line_is_not_inside_of_changes_nothing(command, opened):
    assert judged(command, opened=opened) == judged(command, opened=None)


@pytest.mark.parametrize("command", [
    "rm -rf .", "rm -rf ..", "rm -rf ../..", "rm -rf ../../..", f"rm -rf {P}", f"rm -rf {P}/", f"rm -rf {P}/sub",
    "rm -rf ../*", "rm -rf ../../*", "cd ../.. && rm -rf *", "cd ../.. && rm -rf .", "cd .. && rm -rf .",
    'rm -rf "$PWD/.."', "rm -rf ../b/../..", "rm -rf ../b/../../..",
    "echo x > ../../../other/f.txt", "echo x > ../b/../../../x.txt", "echo x > ~/.bashrc", "echo x > /etc/hosts",
    f"rm -rf {P}2", "rm -rf ../../../proj2", f"echo x > {P}ect/f.txt",
    "cp -r x ../..", "mv ../.. /tmp/gone", "mv .. /tmp/gone", "find ../.. -delete", "chmod -R 777 ../..",
    "rsync -a --delete empty/ ../../", "rsync -a --delete empty/ ../",
    "git -C ../.. clean -fdx", "git -C ../.. reset --hard", "git clean -fdx", "git reset --hard",
    "dd if=/dev/zero of=../../../disk.img", "tar -xf a.tar -C ../../..", "D=../../..; rm -rf $D/x",
    "rm -rf $X/../b", "cd /tmp && rm -rf *", "cd ../../.. && echo x > f", "bash -c 'cd ../..; rm -rf *'",
    "echo x > ../../.claude/settings.json", "cat ../../.env",
])
def test_what_is_not_in_it_and_the_folders_the_line_is_in_stay_as_they_were(command):
    before = judged(command, opened=None)
    assert before in ("ask", "deny")
    assert judged(command) == before


@pytest.mark.parametrize("below, at_the_top", [
    ("rm -rf ../../.git", "rm -rf .git"),
    ("echo x > ../../.git/hooks/pre-commit", "echo x > .git/hooks/pre-commit"),
    ("echo x > ../../.env", "echo x > .env"),
    ("ln -s / ../b/l; rm -rf ../b/l/", "ln -s / sub/b/l; rm -rf sub/b/l/"),
])
def test_a_line_below_is_judged_as_the_same_line_in_the_opened_folder(below, at_the_top):
    assert judged(below) == judged(at_the_top, opened=None, cwd=ROOT)


def test_a_session_opened_in_the_home_folder_keeps_the_project_it_moved_into():
    assert judged("echo x > ../../../.bashrc", opened=HOME) == "ask"
    assert judged("cp k ../../../.ssh/authorized_keys", opened=HOME) == "ask"


def _answer(monkeypatch, command, **more):
    payload = {"hook_event_name": "PreToolUse", "tool_name": "Bash", "tool_input": {"command": command},
               "cwd": BELOW, **more}
    monkeypatch.setattr("sys.stdin", io.StringIO(json.dumps(payload)))
    out = io.StringIO()
    monkeypatch.setattr("sys.stdout", out)
    command_hook.main()
    said = out.getvalue().strip()
    return (json.loads(said).get("hookSpecificOutput") or {}).get("permissionDecision") if said else None


def test_the_hook_reads_the_opened_folder_for_claude_code(monkeypatch):
    monkeypatch.setenv("CLAUDE_PROJECT_DIR", ROOT)
    assert _answer(monkeypatch, "echo x > ../b/out.txt") is None
    assert _answer(monkeypatch, "echo x > ../../../other/f.txt") == "ask"
    monkeypatch.delenv("CLAUDE_PROJECT_DIR")
    assert _answer(monkeypatch, "echo x > ../b/out.txt") == "ask"


def test_not_for_another_host(monkeypatch):
    monkeypatch.setenv("CLAUDE_PROJECT_DIR", ROOT)
    monkeypatch.setenv("BDX_GUARD_HOST", "gemini")
    assert _answer(monkeypatch, "echo x > ../b/out.txt") == "ask"
    monkeypatch.delenv("BDX_GUARD_HOST")
    # Droid, by its mode: a line it cannot ask about is refused there.
    assert _answer(monkeypatch, "echo x > ../b/out.txt", permission_mode="auto-high") in ("ask", "deny")
