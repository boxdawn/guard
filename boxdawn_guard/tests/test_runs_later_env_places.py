"""A file that runs by itself later, in a place the hook's own environment names
(`settings_paths._start_places`): `XDG_CONFIG_HOME` and `XDG_CONFIG_DIRS` (`autostart`, `systemd/user`,
`git`), `XDG_DATA_HOME` and `XDG_DATA_DIRS` (`systemd/user`), `SYSTEMD_UNIT_PATH`, and the files `BASH_ENV`
and `GIT_CONFIG_GLOBAL` name. The places are added: what is asked about without them still is."""
from __future__ import annotations

import json

import pytest

from boxdawn_guard import command_hook, settings_paths

CWD, HOME = "/work/proj", "/home/me"
RULE = "write.runs_later"
ENV = {
    "XDG_CONFIG_HOME": "/home/me/cfg", "XDG_CONFIG_DIRS": "/opt/xdg:/srv/xdg", "XDG_DATA_HOME": "/home/me/data",
    "XDG_DATA_DIRS": "/opt/share:/srv/share", "SYSTEMD_UNIT_PATH": "/home/me/units:/srv/units:",
    "BASH_ENV": "/home/me/work/env.sh", "GIT_CONFIG_GLOBAL": "/home/me/gitcfg",
}

# (the name that makes it one, the path)
NAMED = [
    ("XDG_CONFIG_HOME", "/home/me/cfg/autostart/thing.desktop"), ("XDG_CONFIG_HOME", "~/cfg/autostart/thing.desktop"),
    ("XDG_CONFIG_HOME", "/home/me/cfg/systemd/user/job.service"), ("XDG_CONFIG_HOME", "/home/me/cfg/systemd/user/job.timer"),
    ("XDG_CONFIG_HOME", "/home/me/cfg/systemd/user/job.service.d/override.conf"),
    ("XDG_CONFIG_HOME", "/home/me/cfg/systemd/user/default.target.wants/job"),
    ("XDG_CONFIG_HOME", "/home/me/cfg/git/config"), ("XDG_CONFIG_HOME", "/home/me/cfg/git/attributes"),
    ("XDG_CONFIG_HOME", "/home/me/CFG/Autostart/thing.desktop"), ("XDG_CONFIG_HOME", "/home/me/cfg/x/../autostart/a.desktop"),
    ("XDG_CONFIG_DIRS", "/opt/xdg/autostart/thing.desktop"), ("XDG_CONFIG_DIRS", "/srv/xdg/systemd/user/job.service"),
    ("XDG_DATA_HOME", "/home/me/data/systemd/user/job.service"),
    ("XDG_DATA_HOME", "/home/me/data/systemd/user/job.service.d/override.conf"),
    ("XDG_DATA_DIRS", "/opt/share/systemd/user/job.timer"), ("XDG_DATA_DIRS", "/srv/share/systemd/user/job.socket"),
    ("SYSTEMD_UNIT_PATH", "/home/me/units/job.service"), ("SYSTEMD_UNIT_PATH", "/srv/units/job.service.d/x.conf"),
    ("SYSTEMD_UNIT_PATH", "/srv/units/timers.target.wants/job"),
    ("BASH_ENV", "/home/me/work/env.sh"), ("BASH_ENV", "~/work/env.sh"),
    ("GIT_CONFIG_GLOBAL", "/home/me/gitcfg"),
]
# Asked about with or without the names: the places they are added to.
STILL = ["~/.config/autostart/thing.desktop", "~/.config/systemd/user/job.service", "~/.config/git/config",
         "~/.gitconfig", "~/.bashrc", "/etc/xdg/autostart/x.desktop", "~/.local/share/systemd/user/job.service"]
# No decision with the names set either.
NOT_ONE = [
    "/home/me/cfg/notes.txt", "/home/me/cfg/systemd/user/readme.md", "/home/me/cfg/systemd/notes.service",
    "/home/me/cfg/git/hooks.d/config", "/home/me/cfg/gitconfig", "/home/me/data/autostart/thing.desktop",
    "/home/me/data/git/config", "/home/me/data/systemd/user/readme.md", "/opt/share/autostart/thing.desktop",
    "/home/me/units/readme.md", "/home/me/units", "/home/me/work/env.sh.bak", "/home/me/work/other.sh",
    "/home/me/gitcfg.bak", "/work/proj/cfg/autostart/thing.desktop", "/work/proj/src/app.py",
]


def payload(path, mode="default"):
    return {"tool_name": "Write", "tool_input": {"file_path": path, "content": "x"}, "cwd": CWD,
            "permission_mode": mode}


def decided(path):
    out = command_hook.decide(payload(path))
    return ((out or {}).get("hookSpecificOutput") or {}).get("permissionDecision")


@pytest.fixture(autouse=True)
def _someone(monkeypatch):
    for name in ("CLAUDE_CONFIG_DIR", "CLAUDE_CODE_PLUGIN_CACHE_DIR", "CLAUDE_PLUGIN_ROOT", "CLAUDE_PLUGIN_DATA",
                 "CLAUDE_PLUGIN_OPTION_NEVER_ASK"):
        monkeypatch.delenv(name, raising=False)
    monkeypatch.setenv("CLAUDE_PLUGIN_OPTION_LANGUAGE", "English")
    monkeypatch.setattr(command_hook.os.path, "expanduser", lambda p: HOME + p[1:] if p.startswith("~") else p)


@pytest.fixture
def named(monkeypatch):
    for name, value in ENV.items():
        monkeypatch.setenv(name, value)


@pytest.mark.parametrize("name,path", NAMED)
def test_a_place_the_environment_names_is_asked_about(monkeypatch, name, path):
    assert decided(path) is None  # without the name it is no such place
    assert not settings_paths.writes_runs_later(path, cwd=CWD, home=HOME)
    monkeypatch.setenv(name, ENV[name])
    assert decided(path) == "ask" and command_hook.last_rules() == {RULE}
    assert settings_paths.writes_runs_later(path, cwd=CWD, home=HOME)
    assert not settings_paths.ordinary_change(json.dumps(payload(path)).encode())  # nor let through before


@pytest.mark.parametrize("path", STILL)
def test_the_places_known_without_them_are_still_asked_about(named, path):
    assert decided(path) == "ask" and command_hook.last_rules() == {RULE}


@pytest.mark.parametrize("path", NOT_ONE)
def test_another_file_there_gets_no_decision(named, path):
    assert decided(path) is None
    assert not settings_paths.writes_runs_later(path, cwd=CWD, home=HOME)


@pytest.mark.parametrize("value", ["", "  ", "cfg", "./cfg", "../cfg", "~/cfg"])
def test_a_value_that_is_not_a_whole_path_is_not_followed(monkeypatch, value):
    monkeypatch.setenv("XDG_CONFIG_HOME", value)
    for path in ("/work/proj/cfg/autostart/thing.desktop", "cfg/autostart/thing.desktop",
                 "/home/me/cfg/autostart/thing.desktop", "/autostart/thing.desktop"):
        assert decided(path) is None, (value, path)
    assert decided("~/.config/autostart/thing.desktop") == "ask"


def test_the_value_that_is_the_usual_folder_changes_nothing(monkeypatch):
    monkeypatch.setenv("XDG_CONFIG_HOME", "/home/me/.config")
    assert decided("~/.config/autostart/thing.desktop") == "ask"
    assert decided("~/.config/notes.txt") is None


def test_a_windows_path_is_one_folder_not_two(monkeypatch):
    monkeypatch.setenv("XDG_CONFIG_HOME", "C:\\Users\\me\\cfg")
    assert settings_paths.writes_runs_later("C:\\Users\\me\\cfg\\git\\config", cwd="C:/work", home="C:/Users/me",
                                            windows=True)
    assert not settings_paths.writes_runs_later("C:\\Users\\me\\other\\git\\config", cwd="C:/work",
                                                home="C:/Users/me", windows=True)


def test_the_file_env_names_is_not_one(monkeypatch):
    monkeypatch.setenv("ENV", "/home/me/work/env.sh")
    assert decided("/home/me/work/env.sh") is None


def test_with_nobody_present_it_is_denied(named):
    out = command_hook.decide(payload("/home/me/cfg/autostart/thing.desktop", "bypassPermissions"))
    assert out["hookSpecificOutput"]["permissionDecision"] == "deny"
