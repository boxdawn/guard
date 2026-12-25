"""Every test reads the guard's settings from an empty place, not from the machine it runs on."""
from __future__ import annotations

import errno
import os
import sys

import pytest

from boxdawn_guard import command_guard, command_hook, cursor_hook, hook_time, undo


def pytest_configure(config):
    config.addinivalue_line("markers", "shipped_hook_budget: keep undo's own HOOK_BUDGET for this test")


@pytest.fixture(autouse=True)
def _no_settings_of_this_machine(tmp_path_factory, monkeypatch):
    place = tmp_path_factory.mktemp("settings")
    monkeypatch.setenv("CLAUDE_CONFIG_DIR", str(place / "config"))
    monkeypatch.setenv("CLAUDE_PROJECT_DIR", str(place / "project"))
    monkeypatch.setattr(command_hook, "_MANAGED_SETTINGS", str(place / "managed-settings.json"))
    monkeypatch.setattr(command_hook, "_system_is_korean", lambda: False)  # not this machine's language either
    # Grok Build desktop's data folder is in the home folder: no test writes a snapshot record there.
    monkeypatch.setattr(cursor_hook, "data_dir", lambda: str(place / "cursor-data"))
    # Unset, as Claude Code leaves it for a user who never chose; recorded so that a test that
    # sets it some other way (the Copilot hook writes it) cannot pass it on to the next test.
    # So is the host a hook says it judges for (`settings_paths._HOST`).
    for name in ("CLAUDE_PLUGIN_OPTION_UNDO", "CLAUDE_PLUGIN_OPTION_UNDO_INSTEAD_OF_GIT_ASKS",
                 "CLAUDE_PLUGIN_OPTION_NEVER_ASK", "CLAUDE_PLUGIN_OPTION_JUDGMENT_LOG", "BDX_GUARD_HOST"):
        monkeypatch.setenv(name, "")
        monkeypatch.delenv(name)


@pytest.fixture(autouse=True)
def _snapshots_do_not_race_a_slow_machine(request, monkeypatch):
    """On a slow runner a snapshot can miss `HOOK_BUDGET` and finish in the background, after
    the test has already changed the files (Windows CI, 11-20: three tests). A test that is
    about what a snapshot holds waits for it here; a test about the budget sets its own, or
    keeps the shipped one with `shipped_hook_budget`."""
    if request.node.get_closest_marker("shipped_hook_budget") is None:
        monkeypatch.setattr(undo, "HOOK_BUDGET", 30.0)


@pytest.fixture(autouse=True)
def _judging_does_not_race_the_macos_automounter(monkeypatch):
    """The tests' home is under `/home`. On macOS that is the automounter's, and each path looked
    up there took about 70 ms on the runners (a home in `/Users` is an ordinary folder): a line
    with many paths ran out of time. Reading a makefile there once ran out of the second for a
    line's scripts too (v0.4.40 tag build), where it takes a few ms elsewhere. A test about the
    time sets its own."""
    if sys.platform == "darwin":
        monkeypatch.setattr(hook_time, "LINE_SECONDS", 60.0)
        monkeypatch.setattr(command_guard, "_INLINE_SECONDS", 30.0)
        monkeypatch.setattr(command_guard, "_SCRIPT_SECONDS", 30.0)
        _homes_not_there_answer_at_once(monkeypatch, {"/home", os.path.realpath("/home")})


# "/home/u" -> the automounter said there is no such folder. Kept for the whole run: nothing makes a home there.
_HOME_NOT_THERE: dict[str, bool] = {}


def _homes_not_there_answer_at_once(monkeypatch, roots):
    """The tests name about a dozen homes under `/home` (`/home/u`, `/home/me`), none of them there, and
    look up paths under them some 50,000 times in a run: on the macOS runners that was two thirds of
    the run's time. The automounter is asked about each home once; while it says there is none, a
    look-up of anything under it gets the same answer the system gives (no such file), without the
    wait. A home that is there, and every other path, goes to the system as before; so does a path the
    system refuses for its form (too long, a NUL in it), which gets another answer than "no such file".
    With this a line of many paths is judged to its end on macOS, where it used to run into the line's
    time: the times above (60, 30, 30) are from before, and are for the runners' numbers to lower."""
    def at_once(real):
        def look(path, *args, **kwargs):
            try:
                p = os.fspath(path)
            except TypeError:  # an open file's number
                return real(path, *args, **kwargs)
            if isinstance(p, str) and len(p) <= 1000 and "\0" not in p:
                for root in roots:
                    if p.startswith(root + "/"):
                        name = p[len(root) + 1:].split("/", 1)[0]
                        if name not in ("", ".", ".."):
                            home = root + "/" + name
                            if home not in _HOME_NOT_THERE:
                                try:
                                    _lstat(home)
                                    _HOME_NOT_THERE[home] = False
                                except FileNotFoundError:
                                    _HOME_NOT_THERE[home] = True
                                except OSError:
                                    _HOME_NOT_THERE[home] = False
                            if _HOME_NOT_THERE[home]:
                                raise FileNotFoundError(errno.ENOENT, os.strerror(errno.ENOENT), p)
                        break
            return real(path, *args, **kwargs)
        return look

    _lstat = os.lstat
    monkeypatch.setattr(os, "stat", at_once(os.stat))
    monkeypatch.setattr(os, "lstat", at_once(os.lstat))
