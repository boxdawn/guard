"""A writing tool (`Write`, `Edit`, `MultiEdit`, a patch) changing a file that runs by itself later: a
shell's start file, a PowerShell profile, a git hook, a start-up folder. Asked, or denied when nobody
is present; never a plain deny. By the path as written, inside the project or outside it: nothing is
looked up, so a link to such a file is not seen, nor a hooks folder named by `core.hooksPath`."""
from __future__ import annotations

import json

import pytest

from boxdawn_guard import command_hook, settings_paths
from boxdawn_guard.command_guard import RULE_IDS

CWD = "/work/proj"
HOME = "/home/me"
RULE = "write.runs_later"

ASKED = [
    # a shell's start file, wherever it is
    "~/.bashrc", "/home/me/.bashrc", "/home/me/.bash_profile", "~/.bash_login", "~/.profile", "~/.zshrc", "~/.zprofile", "~/.zshenv",
    "/work/proj/.bashrc", ".zshrc", "../other/.bashrc", "/work/proj/src/../.bashrc", "~/.BASHRC",
    "C:\\Users\\me\\.bashrc", "C:\\Users\\me\\.bashrc. ", "~/.config/fish/config.fish",
    "/home/me/.config/fish/config.fish", "~/.config/fish/conf.d/x.fish", "~/.zlogin", "~/.zlogout",
    "~/.bash_logout", "~/.bash_aliases", "/work/proj/.envrc", "~/.xprofile", "~/.ssh/rc",
    "/work/proj/dotfiles/.bashrc",  # a dotfiles repository installs what it holds
    # git's config: the hooks folder, an alias and `core.fsmonitor` are named there
    "~/.gitconfig", "~/.config/git/config", "~/.config/git/attributes", "/work/proj/.git/config",
    "/srv/repo.git/config", "/work/proj/.git/modules/lib/config",
    # a PowerShell profile
    "C:\\Users\\me\\Documents\\PowerShell\\Microsoft.PowerShell_profile.ps1",
    "C:\\Users\\me\\Documents\\WindowsPowerShell\\profile.ps1",
    "C:\\Users\\me\\OneDrive\\Documents\\PowerShell\\Microsoft.VSCode_profile.ps1",
    "~/Documents/powershell/PROFILE.PS1", "~/.config/powershell/Microsoft.PowerShell_profile.ps1",
    # a git hook
    ".git/hooks/pre-commit", "/work/proj/.git/hooks/post-checkout", "/work/proj/.git/hooks/pre-push",
    "C:\\proj\\.git\\hooks\\pre-commit", "/work/proj/.GIT/Hooks/pre-commit", "sub/.git/hooks/commit-msg",
    "/work/proj/.git/modules/lib/hooks/post-merge", "/work/proj/.git/hooks/sub/../pre-commit",
    "/srv/repo.git/hooks/pre-receive", "/work/proj/.git/hooks/pre-commit.d/10-x", "/work/proj/.git/hooks/_/husky.sh",
    "/work/proj/test/fixtures/.git/hooks/pre-commit",
    # what starts with the session of the person
    "C:\\Users\\me\\AppData\\Roaming\\Microsoft\\Windows\\Start Menu\\Programs\\Startup\\run.bat",
    "C:\\ProgramData\\Microsoft\\Windows\\Start Menu\\Programs\\StartUp\\x.lnk",
    "~/Library/LaunchAgents/com.me.job.plist", "/Library/LaunchAgents/x.plist", "/Library/LaunchDaemons/x.plist",
    "/etc/xdg/autostart/x.desktop", "/etc/systemd/system/job.service", "~/.config/systemd/user/job.timer",
    "~/.config/autostart/thing.desktop", "~/.config/systemd/user/job.service",
    "/home/me/.config/systemd/user/default.target.wants/job.service",
    # systemd's other folder of the home for a user's units, and what it reads beside a unit: a drop-in
    # (`<unit>.d/*.conf`, `service.d/*.conf`), and what a `.wants` or `.requires` folder holds
    "~/.local/share/systemd/user/job.service", "/home/me/.local/share/systemd/user/job.timer",
    "~/.local/share/systemd/user/job.service.d/override.conf",
    "~/.config/systemd/user/job.service.d/override.conf", "~/.config/systemd/user/service.d/10-all.conf",
    "~/.config/systemd/user/default.target.wants/job", "~/.config/systemd/user/job.service.requires/other",
    "/etc/systemd/system/job.service.d/override.conf", "/etc/systemd/user/job.service.d/x.conf",
    "/etc/systemd/system/multi-user.target.wants/job",
]

NOT_ASKED = [
    "/work/proj/.git/hooks/pre-commit.sample", ".git/hooks/README.sample",
    "/work/proj/docs/.bashrc.md", "/work/proj/bashrc", "/work/proj/notes/zshrc.txt", "/work/proj/.bashrc.bak",
    "/work/proj/.github/workflows/ci.yml",  # runs elsewhere, later: not asked about for now
    "/work/proj/hooks/pre-commit", "/work/proj/src/git/hooks/x.py",
    # a hook manager's files: ordinary work where there is one, not asked about
    "/work/proj/.husky/pre-commit", "/work/proj/.husky/_/husky.sh", "/work/proj/.pre-commit-config.yaml",
    "/work/proj/lefthook.yml",
    "/work/proj/.git/hooks",  # the folder's own name is not a file in it
    "/work/proj/.git/hooks/pre-commit.d/x.sample", "/work/proj/.git/description", "/work/proj/config",
    "/work/proj/pkg/LaunchAgents/x.plist", "/work/proj/.config/autostart/x.desktop",
    "/work/proj/.config/systemd/user/job.service", "~/.config/systemd/user/readme.md",
    "~/Documents/PowerShell/my_profile.ps1", "~/Documents/PowerShell/Scripts/profile.ps1",
    "~/.ssh/config", "~/.config/fish/functions/x.fish", "/work/proj/conf.d/x.fish",
    "/work/proj/profile.ps1", "/work/proj/scripts/Microsoft.PowerShell_profile.ps1", "/work/proj/powershell/build.ps1",
    "/work/proj/Startup/run.bat", "/work/proj/Programs/Startup/run.bat", "/work/proj/LaunchAgents.md",
    "/work/proj/autostart/x.desktop", "/work/proj/systemd/user/job.service", "/work/proj/fish/notes.fish",
    "/work/proj/config.fish", "/work/proj/src/app.py", "~/notes.txt",
    "~/.local/share/systemd/user/readme.md", "~/.config/systemd/user/job.service.d/readme.md",
    "~/.config/systemd/user/notes.d/readme.conf.md", "/work/proj/.local/share/systemd/user/job.service",
    "~/.local/share/applications/x.desktop", "~/.local/share/systemd/notes.service",
    "/work/proj/job.service.d/override.conf", "/etc/systemd/system.conf.d/x.conf",
]


def payload(tool, file_path, mode="default", cwd=CWD):
    return {"tool_name": tool, "tool_input": {"file_path": file_path, "content": "x"}, "cwd": cwd,
            "permission_mode": mode}


def seen(out):
    hook = (out or {}).get("hookSpecificOutput", {})
    return hook.get("permissionDecision"), hook.get("permissionDecisionReason", "")


@pytest.fixture(autouse=True)
def _someone(monkeypatch):
    for name in ("CLAUDE_CONFIG_DIR", "CLAUDE_CODE_PLUGIN_CACHE_DIR", "CLAUDE_PLUGIN_ROOT", "CLAUDE_PLUGIN_DATA",
                 "CLAUDE_PLUGIN_OPTION_NEVER_ASK", "CLAUDE_PLUGIN_OPTION_LANGUAGE"):
        monkeypatch.delenv(name, raising=False)
    monkeypatch.setenv("CLAUDE_PLUGIN_OPTION_LANGUAGE", "English")
    monkeypatch.setattr(command_hook.os.path, "expanduser", lambda p: HOME + p[1:] if p.startswith("~") else p)


def test_the_rule_has_a_name():
    assert RULE in RULE_IDS


@pytest.mark.parametrize("path", ASKED)
def test_a_file_that_runs_later_is_asked_about(path):
    decision, reason = seen(command_hook.decide(payload("Write", path)))
    assert decision == "ask" and "runs by itself later" in reason, (path, decision, reason)
    assert command_hook.last_rules() == {RULE}
    assert settings_paths.writes_runs_later(path, cwd=CWD, home=HOME)


@pytest.mark.parametrize("path", NOT_ASKED)
def test_another_file_gets_no_decision(path):
    assert command_hook.decide(payload("Write", path)) is None, path
    assert not settings_paths.writes_runs_later(path, cwd=CWD, home=HOME)


@pytest.mark.parametrize("tool", ["Write", "Edit", "MultiEdit"])
def test_every_writing_tool_is_asked(tool):
    assert seen(command_hook.decide(payload(tool, "~/.bashrc")))[0] == "ask"


@pytest.mark.parametrize("tool", ["Read", "Grep"])
def test_reading_one_is_not_asked_about(tool):
    key = "file_path" if tool == "Read" else "path"
    out = command_hook.decide({"tool_name": tool, "tool_input": {key: "/home/me/.bashrc", "pattern": "x"},
                               "cwd": CWD, "permission_mode": "default"})
    assert seen(out)[0] is None


def test_with_nobody_present_it_is_denied_and_says_so():
    decision, reason = seen(command_hook.decide(payload("Write", "~/.zshrc", mode="bypassPermissions")))
    assert decision == "deny" and "nobody is present" in reason


def test_it_is_never_let_through_before_the_judging_code_loads():
    for path in ASKED:
        assert not settings_paths.ordinary_change(json.dumps(payload("Write", path)).encode()), path
    for path in NOT_ASKED:
        raw = json.dumps(payload("Write", path)).encode()
        if settings_paths.ordinary_change(raw):
            assert command_hook.decide(payload("Write", path)) is None, path


def test_a_patch_that_writes_one_is_asked_about():
    patch = "*** Begin Patch\n*** Add File: .git/hooks/pre-commit\n+#!/bin/sh\n*** End Patch\n"
    out = command_hook.decide({"tool_name": "apply_patch", "tool_input": {"input": patch}, "cwd": CWD,
                               "permission_mode": "default"})
    assert seen(out)[0] == "ask" and command_hook.last_rules() == {RULE}
    plain = "*** Begin Patch\n*** Add File: src/a.py\n+x\n*** End Patch\n"
    assert command_hook.decide({"tool_name": "apply_patch", "tool_input": {"input": plain}, "cwd": CWD,
                                "permission_mode": "default"}) is None


def test_grok_builds_and_droids_writing_tools_are_asked_too():
    grok = {"tool_name": "write", "tool_input": {"target_file": "/work/proj/.git/hooks/pre-commit"}, "cwd": CWD,
            "workspaceRoot": CWD}
    assert seen(command_hook.decide(grok))[0] == "ask"
    droid = {"tool_name": "Create", "tool_input": {"file_path": "/home/me/.bashrc"}, "cwd": CWD,
             "permission_mode": "auto-high"}
    assert seen(command_hook.decide(droid))[0] == "deny"  # Droid: an ask reaches nobody


def test_a_settings_file_keeps_its_own_rule():
    command_hook.decide(payload("Write", "/work/proj/.claude/settings.json"))
    assert command_hook.last_rules() == {"claude.settings"}


def test_in_korean(monkeypatch):
    monkeypatch.setenv("CLAUDE_PLUGIN_OPTION_LANGUAGE", "한국어")
    _, reason = seen(command_hook.decide(payload("Write", "~/.bashrc")))
    assert "저절로 실행" in reason, reason


def test_with_never_ask_on_it_is_refused(monkeypatch):
    out = command_hook.decide({**payload("Write", "~/.bashrc"), command_hook._NEVER_ASK: True})
    decision, reason = seen(out)
    assert decision == "deny" and "never_ask" in reason
