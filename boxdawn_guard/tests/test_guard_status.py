"""`bdxguard status` (guard_status.py): ON only where everything was read and nothing speaks against it. What Claude
Code answers is given here; the forms are the ones a real session was measured on (2.1.355, Windows, `-p`)."""
from __future__ import annotations

import io
import json
import os
import platform
import subprocess
import sys
import time
from pathlib import Path

import pytest

from boxdawn_guard import command_guard, guard_status, policy_managed

ID = "boxdawn-guard@boxdawn"
REPO = Path(__file__).resolve().parents[2]
OFF_KEY = {"disableAllHooks": True}
ANSWERS = guard_status._answers  # before the fixture puts its own in its place


def put(path, value):
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(value if isinstance(value, str) else json.dumps(value), "utf-8")


class Machine:
    def __init__(self, at):
        self.home, self.project, self.managed = at / "home", at / "project", at / "managed"
        self.config = self.home / ".claude"
        self.root = self.config / "plugins/cache/boxdawn/boxdawn-guard/0.4.59"
        self.data = self.config / "plugins/data/boxdawn-guard-boxdawn"
        self.local, self.shared = (self.project / ".claude" / n for n in ("settings.local.json", "settings.json"))
        self.project.mkdir()
        self.settings()
        put(self.root / "hooks/hooks.json", (REPO / "plugin/hooks/hooks.json").read_text("utf-8"))
        put(self.data / "current/bdxguard.exe", "x")
        self.build = self.root / "dist" / ("linux-arm64" if platform.machine().lower() in ("arm64", "aarch64") else "linux-x64")
        put(self.build / "bdxguard", "x")
        self.place(self.build)
        self.place(self.data / "current")
        self.answers = True
        self.lists = [{"id": ID, "version": "0.4.59", "enabled": True, "scope": "user", "installPath": str(self.root)}]
        self.why_not = None

    @staticmethod
    def place(at, version="0.4.59", build="a" * 40):
        put(at / "VERSION", version + "\n")
        put(at / "BUILD_ID", build + "\n")

    def settings(self, **more):
        put(self.config / "settings.json", {"enabledPlugins": {ID: True}, **more})

    def says(self, folder=None, env=None, **more):
        out = io.StringIO()
        assert guard_status.cli(["status", str(folder or self.project)], env=env or {}, home=str(self.home), platform="linux",
                                out=out, ask=lambda folder, env: (self.lists, self.why_not), **more) == 0
        return out.getvalue()

    def answer(self, **kw):
        first = self.says(**kw).splitlines()[0]
        return next(a for a in ("CANNOT TELL", "OFF", "ON") if first.startswith(f"Boxdawn guard: {a} "))


@pytest.fixture
def machine(tmp_path, monkeypatch):
    made = Machine(tmp_path)
    monkeypatch.setattr(policy_managed, "folder", lambda platform: str(made.managed))
    monkeypatch.setattr(guard_status, "_answers", lambda program, folder, env: made.answers)
    monkeypatch.setattr(guard_status, "_korean", lambda env: env.get("CLAUDE_PLUGIN_OPTION_LANGUAGE") == "한국어")
    return made


def test_on_speaks_of_a_new_session_only(machine):
    text = machine.says()
    assert text.startswith("Boxdawn guard: ON in a Claude Code session opened now.\n") and "Version: 0.4.59\n" in text
    assert "already open" in text and "Last ran: not known (no tool call is recorded)" in text


@pytest.mark.parametrize("off", ["local", "shared", "person"])
def test_hooks_turned_off_though_the_plugin_is_listed_as_on(machine, off):
    if off == "person":
        machine.settings(**OFF_KEY)
    else:
        put(getattr(machine, off), OFF_KEY)
    text = machine.says()
    assert text.startswith("Boxdawn guard: OFF ") and "`disableAllHooks`" in text


@pytest.mark.parametrize("higher,lower", [("local", "shared"), ("shared", "person")])
@pytest.mark.parametrize("value", [False, None, "true"])
def test_two_files_that_differ_are_not_settled(machine, higher, lower, value):
    put(getattr(machine, higher), {"disableAllHooks": value})
    machine.settings(**OFF_KEY) if lower == "person" else put(getattr(machine, lower), OFF_KEY)
    assert machine.answer() == "CANNOT TELL"


def test_hooks_said_to_be_on_change_nothing(machine):
    put(machine.shared, {"disableAllHooks": False})
    assert machine.answer() == "ON"


@pytest.mark.parametrize("text", ['{"a": 1,}', "[]", "", "{\n// x\n\"disableAllHooks\": true}"])
@pytest.mark.parametrize("which", ["local", "shared"])
def test_a_project_file_that_cannot_be_read(machine, which, text):
    put(getattr(machine, which), text)
    assert machine.answer() == "CANNOT TELL"


def test_the_plugin_listed_as_off(machine):
    machine.lists[0]["enabled"] = False
    assert "`claude doctor`" in machine.says() and machine.answer() == "OFF"  # turned on there, and left out
    put(machine.shared, {"enabledPlugins": {ID: False}})
    assert f"the plugin is turned off in {machine.shared}" in machine.says()
    machine.shared.unlink()
    put(machine.config / "settings.json", '{"enabledPlugins": {"' + ID + '": true},}')
    assert "`claude doctor`" in machine.says() and machine.answer() == "OFF"
    (machine.config / "settings.json").unlink()
    assert "no settings file read here turns it on" in machine.says() and machine.answer() == "OFF"
    machine.lists = []
    assert "not installed" in machine.says() and machine.answer() == "OFF"


@pytest.mark.parametrize("why", ["no_claude", "no_answer"])
def test_claude_code_that_gives_no_answer(machine, why):
    machine.lists, machine.why_not = None, why
    assert machine.answer() == "CANNOT TELL"
    machine.settings(hooks={"PreToolUse": [{"hooks": [{"type": "command"}]}]})
    assert "may leave out the whole of" in machine.says()  # the line `log` and `policy` start with
    machine.settings(**OFF_KEY)
    assert machine.answer() == "OFF"


@pytest.mark.parametrize("name,value,answer", [
    ("CLAUDE_CODE_SIMPLE", "1", "OFF"), ("CLAUDE_CODE_SIMPLE", "0", "CANNOT TELL"), ("CLAUDE_CODE_SAFE_MODE", "1", "CANNOT TELL"),
    ("CLAUDE_CODE_SIMPLE", "", "ON")])
@pytest.mark.parametrize("where", ["environment", "person", "shared", "managed"])
def test_bare_mode(machine, name, value, answer, where):
    if where == "person":
        machine.settings(env={name: value})
    elif where != "environment":
        put(machine.shared if where == "shared" else machine.managed / "managed-settings.json", {"env": {name: value}})
    assert machine.answer(env={name: value} if where == "environment" else None) == answer


def test_the_environment_of_the_process_is_looked_at(machine, monkeypatch):
    monkeypatch.setenv("CLAUDE_CODE_SIMPLE", "1")
    monkeypatch.setenv("CLAUDE_CONFIG_DIR", str(machine.config))
    out = io.StringIO()
    guard_status.cli(["status", str(machine.project)], home=str(machine.home), platform="linux", out=out,
                     ask=lambda folder, env: (machine.lists, None))
    assert out.getvalue().startswith("Boxdawn guard: OFF ")


@pytest.mark.parametrize("value", [OFF_KEY, {"allowManagedHooksOnly": True}, "{"])
@pytest.mark.parametrize("name", ["managed", "sent"])
def test_an_organizations_settings_that_may_stop_it(machine, name, value):
    put(machine.managed / "managed-settings.json" if name == "managed" else machine.config / "remote-settings.json", value)
    assert machine.answer() == "CANNOT TELL"


def test_an_organizations_settings_that_do_not(machine):
    put(machine.managed / "managed-settings.json", {"model": "x"})
    put(machine.config / "remote-settings.json", {"model": "x"})
    assert machine.answer() == "ON"


@pytest.mark.parametrize("change", ["broken", "without", "gone"])
def test_the_plugins_own_files(machine, change):
    lines = machine.root / "hooks/hooks.json"
    if change == "broken":
        put(lines, lines.read_text("utf-8")[:-3])
    elif change == "without":
        put(lines, {"hooks": {"PreToolUse": []}})
    else:
        lines.unlink()
    assert machine.answer() == "CANNOT TELL"


@pytest.mark.parametrize("gone", ["Bash|PowerShell", "Read|", "mcp__"])
def test_one_of_the_guards_hook_lines_is_missing(machine, gone):
    path = machine.root / "hooks/hooks.json"
    lines = json.loads(path.read_text("utf-8"))
    groups = lines["hooks"]["PreToolUse"]
    lines["hooks"]["PreToolUse"] = [g for g in groups if not g["matcher"].startswith(gone)]
    assert len(lines["hooks"]["PreToolUse"]) == len(groups) - 1
    put(path, json.dumps(lines))
    text = machine.says()
    assert text.startswith("Boxdawn guard: CANNOT TELL ") and "one of the guard's is missing" in text


@pytest.mark.parametrize("program", [r"C:\me\.grok\plugin-data\user/24ecdf64/boxdawn-guard/current/bdxguard.exe",
                                     "/home/me/g/plugin-data/user/24ecdf64/boxdawn-guard/current/bdxguard.exe"])
def test_in_grok_it_says_first_what_the_answer_is_about(machine, program):
    text = machine.says(program=program)
    assert text.startswith("This answer is about Claude Code. Whether the guard is on in Grok cannot be told from here.\nBoxdawn guard: ON ")
    assert "Grok" not in machine.says()


@pytest.mark.parametrize("error", [["Marketplace boxdawn not found"], "Marketplace boxdawn not found"])
def test_what_claude_code_says_is_wrong_with_the_plugin(machine, error):
    """It lists the plugin as on, and a session did not load it: a marketplace's folder or `known_marketplaces.json` gone."""
    machine.lists[0]["errors"] = error
    text = machine.says()
    assert text.startswith("Boxdawn guard: CANNOT TELL ") and "wrong with it: Marketplace boxdawn not found." in text
    machine.lists[0]["errors"] = []
    assert machine.answer() == "ON"


def test_the_program_in_place_does_not_answer(machine):
    machine.answers = False
    text = machine.says()
    assert text.startswith("Boxdawn guard: CANNOT TELL ") and f"Remove its folder ({machine.data / 'current'})" in text
    machine.place(machine.data / "current", "0.4.60", "b" * 40)  # newer than the plugin's: the session leaves it there
    assert "did not answer as the guard does" in machine.says()
    machine.answers = True
    assert machine.answer() == "ON"


def test_the_next_session_puts_the_program_there(machine):
    machine.place(machine.data / "current", "0.4.58", "b" * 40)
    assert "The next session puts it there" in machine.says() and machine.answer() == "CANNOT TELL"
    machine.place(machine.data / "current", "0.4.60", "b" * 40)
    (machine.data / "current/bdxguard.exe").unlink()
    assert "The next session puts it there" in machine.says()
    for name in ("VERSION", "BUILD_ID"):
        (machine.data / "current" / name).unlink()
    assert "The next session puts it there" in machine.says()
    (machine.build / "bdxguard").unlink()  # and nothing to put there
    assert "Installing the plugin again" in machine.says() and machine.answer() == "CANNOT TELL"


def test_a_program_is_asked(tmp_path):
    entry = [sys.executable, str(REPO / "packaging" / "guard_entry.py")]
    env = {**os.environ, "PYTHONPATH": str(REPO), "CLAUDE_PLUGIN_DATA": str(tmp_path / "data")}
    ask = ANSWERS
    assert ask(entry, str(tmp_path), env)
    assert os.listdir(tmp_path) == []  # nothing recorded
    (tmp_path / "empty.exe").write_bytes(b"")
    (tmp_path / "empty.exe").chmod(0o755)
    for other in ([str(tmp_path / "empty.exe")], [str(tmp_path / "none.exe")], [sys.executable, "-c", "print('host')"],
                  [sys.executable, "-c", "print('[]')"], [sys.executable, "-c", ""]):
        assert not ask(other, str(tmp_path), env)


@pytest.mark.parametrize("worktree", [False, True])
def test_the_local_file_at_the_top_of_the_repository(machine, worktree):
    top, below = machine.project, machine.project / "a" / "b"
    if worktree:
        below = machine.project.parent / "tree"
        put(below / ".git", f"gitdir: {top.as_posix()}/.git/worktrees/tree\n")
    below.mkdir(parents=True, exist_ok=True)
    (top / ".git").mkdir()
    assert machine.answer(folder=below) == "ON"
    put(machine.local, OFF_KEY)
    assert machine.answer(folder=below) == "CANNOT TELL"


def test_when_it_last_ran(machine):
    now = int(time.time())
    line = {"v": 1, "agent_host": "claude", "phase": "post", "kind": "shell", "tool": "Bash"}
    rows = [{**line, "t": now - 60.5}, {**line, "t": now - 3600}, {**line, "t": now, "agent_host": "grok"}, {**line, "t": "x"},
            {**line, "t": 1e300}]
    put(machine.data / "calls" / time.strftime("%Y%m%d.jsonl", time.gmtime(now)), "".join(json.dumps(r) + "\n" for r in rows))
    assert time.strftime("Last ran: %Y-%m-%d %H:%M (", time.localtime(now - 60.5)) in machine.says()
    put(machine.data / "calls-off", "")
    assert "Last ran: not known (the record of tool calls, `call_log`, is turned off)" in machine.says()


def test_the_version_in_place_is_another(machine):
    machine.lists[0]["version"] = "0.4.60"
    assert "Version: 0.4.60 (the program in place now is 0.4.59)\n" in machine.says()
    machine.lists.append({**machine.lists[0], "version": "0.4.59", "scope": "project", "projectPath": str(machine.project)})
    assert machine.answer() == "ON"  # either is the guard
    assert "Version: 0.4.59, 0.4.60 (the program in place now is 0.4.59)\n" in machine.says()


@pytest.mark.parametrize("scope", ["project", "local"])
def test_installed_for_one_project(machine, tmp_path, scope):
    """Turned on by this project's settings and installed for another only, it is listed as on and was not loaded."""
    machine.lists[0].update(scope=scope, projectPath=str(machine.project))
    assert machine.answer() == "ON"
    machine.lists[0]["projectPath"] = str(tmp_path / "other")
    text = machine.says()
    assert text.startswith("Boxdawn guard: CANNOT TELL ") and str(tmp_path / "other") in text and "`--scope user`" in text
    machine.lists[0]["enabled"] = False
    assert machine.answer() == "OFF"
    # What is installed for another project is not looked at where it is installed for this one too.
    machine.lists = [{**machine.lists[0], "enabled": True, "installPath": str(tmp_path / "gone"), "version": "0.4.1"},
                     {**machine.lists[0], "enabled": True, "scope": "user"}]
    assert machine.answer() == "ON" and "Version: 0.4.59\n" in machine.says()


def test_a_row_that_does_not_say_whom_it_is_installed_for(machine):
    del machine.lists[0]["scope"]
    assert machine.answer() == "CANNOT TELL"


def test_on_from_two_marketplaces(machine):
    machine.lists.append({**machine.lists[0], "id": "boxdawn-guard@other"})
    text = machine.says()
    assert text.startswith("Boxdawn guard: CANNOT TELL ") and "(boxdawn-guard@boxdawn, boxdawn-guard@other)" in text
    machine.lists[1]["enabled"] = False
    assert machine.answer() == "ON"


def test_in_korean_when_the_plugin_is_set_to_it(machine):
    machine.settings(pluginConfigs={ID: {"options": {"language": "한국어"}}})
    assert machine.says().startswith("Boxdawn guard: 켜짐: ")
    machine.settings(pluginConfigs={ID: {"options": {"language": "한국어"}}}, **OFF_KEY)
    assert machine.says().startswith("Boxdawn guard: 꺼짐: ")
    put(machine.shared, "{")
    machine.settings(pluginConfigs={ID: {"options": {"language": "한국어"}}})
    assert machine.says().startswith("Boxdawn guard: 확인 못 함: ")


def _stand_in(folder, body):
    folder.mkdir()
    (folder / "answer.py").write_text(body, "utf-8")
    if os.name == "nt":
        (folder / "claude.cmd").write_text(f'@"{sys.executable}" "%~dp0answer.py" %*\n')
    else:
        (folder / "claude").write_text(f'#!/bin/sh\nexec "{sys.executable}" "{folder}/answer.py" "$@"\n')
        (folder / "claude").chmod(0o755)
    return str(folder)


@pytest.mark.parametrize("body,got", [
    (f"import sys; print('[{{\"id\": \"{ID}\"}}, {{\"id\": \"x@y\"}}]' if sys.argv[1:] == ['plugin', 'list', '--json'] else '')",
     ([{"id": ID}], None)),
    ("print('error: unknown option')", (None, "no_answer")), ("print('{}')", ([], None)), ("print('[1]')", (None, "no_answer")),
    ("import time; time.sleep(60)", (None, "no_answer"))])
def test_claude_code_is_asked(tmp_path, monkeypatch, body, got):
    monkeypatch.setenv("PATH", _stand_in(tmp_path / "bin", body))
    monkeypatch.setattr(guard_status, "SECONDS", 5.0)
    (tmp_path / "w").mkdir()
    assert guard_status._ask_claude(str(tmp_path / "w"), dict(os.environ)) == got


def test_a_claude_in_the_project_is_not_run(tmp_path, monkeypatch):
    place = _stand_in(tmp_path / "w", "open('ran', 'w')")
    monkeypatch.setenv("PATH", os.pathsep.join([place, ".", ""]))
    monkeypatch.chdir(place)
    env = {k: v for k, v in os.environ.items() if k != "CLAUDE_CODE_EXECPATH"}
    assert guard_status._ask_claude(place, env) == (None, "no_claude")
    assert not (tmp_path / "w" / "ran").exists()


def test_the_program_takes_the_word_and_judges_no_input(tmp_path):
    entry = [sys.executable, str(REPO / "packaging" / "guard_entry.py"), "status"]
    env = {**os.environ, "PYTHONPATH": str(REPO), "PATH": "", "CLAUDE_CODE_EXECPATH": ""}
    run = subprocess.run([*entry, str(tmp_path)], env=env, capture_output=True, stdin=subprocess.DEVNULL, timeout=60)
    assert run.returncode == 0 and run.stdout.startswith(b"Boxdawn guard: ")
    bad = subprocess.run([*entry, str(tmp_path / "none")], env=env, capture_output=True, stdin=subprocess.DEVNULL, timeout=60)
    assert bad.returncode == 2 and b"usage: bdxguard status" in bad.stderr


def test_the_guard_does_not_ask_about_its_own_line():
    assert "status" in command_guard._BDXGUARD_OTHER
