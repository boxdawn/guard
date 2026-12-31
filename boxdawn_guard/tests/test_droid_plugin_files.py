"""The Factory Droid plugin tree (plugin-droid/), which the release assembles with the guard builds and
place scripts and pushes to boxdawn/guard-copilot under droid/ (.github/workflows/build.yml)."""
from __future__ import annotations

import json
import os
import shutil
import subprocess
import sys

import pytest

_REPO = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
_DROID = os.path.join(_REPO, "plugin-droid")
_PLUGIN = os.path.join(_REPO, "plugin")


def _json(*parts):
    with open(os.path.join(*parts), encoding="utf-8") as f:
        return json.load(f)


def _guard_entries(hooks: dict) -> dict:
    """PreToolUse entries that run the guard program, by whether they block when it cannot run."""
    out = {}
    for entry in hooks["hooks"]["PreToolUse"]:
        (hook,) = entry["hooks"]
        if hook["command"] == "${CLAUDE_PLUGIN_DATA}/current/bdxguard.exe":
            out[hook.get("onFailure")] = (set(entry["matcher"].split("|")), hook)
    return out


def test_droid_reads_its_own_manifest_at_the_plugin_version():
    manifest = _json(_DROID, ".factory-plugin", "plugin.json")
    claude = _json(_PLUGIN, ".claude-plugin", "plugin.json")
    assert manifest["name"] == claude["name"] == "boxdawn-guard"
    assert manifest["version"] == claude["version"]
    # Droid takes hooks from hooks/hooks.json, and commands from commands/; skills call Claude Code's
    # data folder.
    assert "hooks" not in manifest and "skills" not in manifest
    assert not os.path.exists(os.path.join(_DROID, "skills"))


def test_the_guard_runs_on_the_same_tools_as_in_claude_code_and_on_applypatch():
    # Droid runs plugin hooks the way Claude Code does, the guard program spawned with no shell
    # ("args") and a shell command stopped while it cannot run (onFailure). Its names `Execute` and
    # `Create` reach these matchers; `ApplyPatch` only one that names it (measured, droid 1.29.0).
    droid = _guard_entries(_json(_DROID, "hooks", "hooks.json"))
    hooks = _json(_PLUGIN, "hooks", "hooks.json")
    before = hooks["hooks"]["PreToolUse"]
    ours = [e for e in before if e["hooks"][0].get("args") == ["mcp-hook"]]
    assert len(ours) == 1  # a connected server's tool that deletes (`mcp_deletes`): in Claude Code only
    assert "mcp" not in json.dumps(_json(_DROID, "hooks", "hooks.json"))
    before.remove(ours[0])
    claude = _guard_entries(hooks)
    assert set(droid) == set(claude) == {"block", None}
    assert droid["block"] == claude["block"]
    assert droid[None][1] == claude[None][1]
    assert droid[None][0] == claude[None][0] - {"Delete"} | {"ApplyPatch"}  # `Delete` is Grok Build's


def test_every_file_tool_the_tree_names_gets_a_decision(monkeypatch):
    # A file tool's hook lets the call through when the guard has nothing to say, so a tool named in
    # the matcher that the guard does not judge is a hole: each one is refused on a secret or settings file.
    pytest.importorskip("tree_sitter_bash")
    from boxdawn_guard import command_hook
    monkeypatch.setenv("HOME", "/home/me")
    monkeypatch.setenv("USERPROFILE", "/home/me")
    monkeypatch.setenv("CLAUDE_PLUGIN_OPTION_LANGUAGE", "English")
    monkeypatch.setattr(command_hook.os.path, "expanduser", lambda p: "/home/me" + p[1:] if p.startswith("~") else p)
    cwd, settings = "/home/me/proj", "/home/me/proj/.factory/settings.json"
    inputs = {
        "Read": {"file_path": cwd + "/.env"},
        "Grep": {"pattern": "KEY", "path": cwd + "/.env"},
        "Write": {"file_path": settings, "content": "{}"},
        "Edit": {"file_path": settings, "old_str": "a", "new_str": "b"},
        "MultiEdit": {"file_path": settings, "edits": [{"old_string": "a", "new_string": "b"}]},
        "ApplyPatch": {"input": f"*** Begin Patch\n*** Add File: {settings}\n+{{}}\n*** End Patch\n"},
    }
    droid_name = {"Write": "Create"}  # Droid's own name for it; the matcher's `Write` reaches it
    (names, _), = [v for k, v in _guard_entries(_json(_DROID, "hooks", "hooks.json")).items() if k is None]
    assert names == set(inputs)
    for name in names:
        payload = {"session_id": "s", "cwd": cwd, "permission_mode": "auto-high", "hook_event_name": "PreToolUse",
                   "tool_name": droid_name.get(name, name), "tool_input": inputs[name]}
        out = command_hook.decide(command_hook._as_claude(payload))
        assert out is not None and out["hookSpecificOutput"]["permissionDecision"] == "deny", name


def test_only_the_events_droid_runs():
    # Droid warns at every session about an event it does not know (PreSkillShellCommand); Claude
    # Code's other entries (Antigravity's tools, the CI notice) have no place there. UserPromptSubmit
    # runs (measured with droid 1.29.0): it hands `/undo` its note (test_droid_undo.py).
    hooks = _json(_DROID, "hooks", "hooks.json")["hooks"]
    assert set(hooks) == {"SessionStart", "UserPromptSubmit", "PreToolUse"}
    assert len(hooks["PreToolUse"]) == 2
    ((hook,),) = [e["hooks"] for e in hooks["SessionStart"]]
    # Droid runs a hook command with sh on macOS and Linux, and on Windows with cmd (measured) or Git
    # Bash (its docs, when Git for Windows is installed), filling in ${CLAUDE_PLUGIN_ROOT} itself:
    # Claude Code's one sh-and-PowerShell line breaks in cmd. sh is named by its full path (/bin/sh):
    # cmd resolves a bare name from the current folder first, so the full path pins it; /bin/sh is
    # absent on Windows, so cmd still falls through to the .cmd as meant.
    assert hook["command"] == ('/bin/sh "${CLAUDE_PLUGIN_ROOT}/scripts/droid-place" || '
                               '"${CLAUDE_PLUGIN_ROOT}/scripts/droid-place.cmd"')


def test_the_launchers_hand_over_to_the_place_scripts_the_release_copies_in():
    with open(os.path.join(_DROID, "scripts", "droid-place"), encoding="utf-8") as f:
        sh = f.read()
    with open(os.path.join(_DROID, "scripts", "droid-place.cmd"), "rb") as f:
        cmd = f.read().decode("utf-8")
    assert 'exec sh "$d/place.sh" droid' in sh
    assert 'exec powershell.exe -NoProfile -ExecutionPolicy Bypass -File "$d/place.ps1" droid' in sh
    # The .cmd (run by cmd, which searches the current folder first) names PowerShell by its full path.
    assert ('"%SystemRoot%\\System32\\WindowsPowerShell\\v1.0\\powershell.exe" -NoProfile '
            '-ExecutionPolicy Bypass -File "%~dp0place.ps1" droid') in cmd
    assert "\npowershell.exe" not in cmd and cmd.count("powershell.exe") == 1  # no bare-name call left
    for name in ("place.sh", "place.ps1"):
        assert os.path.isfile(os.path.join(_PLUGIN, "scripts", name))
        assert not os.path.exists(os.path.join(_DROID, "scripts", name))  # the release copies plugin's
    with open(os.path.join(_REPO, ".github", "workflows", "build.yml"), encoding="utf-8") as f:
        build = f.read()
    assert "cp plugin/scripts/place.sh plugin/scripts/place.ps1 droid/scripts/" in build
    with open(os.path.join(_REPO, ".gitattributes"), encoding="utf-8") as f:
        attributes = f.read().splitlines()
    assert "plugin-droid/scripts/droid-place text eol=lf" in attributes
    assert "plugin-droid/scripts/droid-place.cmd text eol=crlf" in attributes
    # The tree carries its own, for the user's checkout of it (core.autocrlf would put CRLF in sh scripts).
    with open(os.path.join(_DROID, ".gitattributes"), encoding="utf-8") as f:
        own = f.read().splitlines()
    for line in ("scripts/droid-place text eol=lf", "scripts/place.sh text eol=lf",
                 "scripts/droid-place.cmd text eol=crlf"):
        assert line in own
    assert "cp -R plugin-droid/. droid/" in build  # dot files too


@pytest.mark.skipif(sys.platform == "win32" or shutil.which("sh") is None, reason="sh on macOS and Linux")
def test_the_sh_launcher_runs_place_sh_with_droid(tmp_path):
    scripts = tmp_path / "scripts"
    scripts.mkdir()
    shutil.copy(os.path.join(_DROID, "scripts", "droid-place"), scripts / "droid-place")
    (scripts / "place.sh").write_text('printf "%s" "$1" > "$OUT"\n')
    out = tmp_path / "out"
    subprocess.run(["sh", str(scripts / "droid-place")], check=True, env={**os.environ, "OUT": str(out)})
    assert out.read_text() == "droid"


def test_place_ps1_takes_droids_first_snapshot_unless_undo_off():
    with open(os.path.join(_PLUGIN, "scripts", "place.ps1"), encoding="utf-8") as f:
        ps1 = f.read()
    assert ("if ($args[0] -in @('copilot', 'droid')) {\n"
            "    $undoOn = -not (Test-Path (Join-Path $env:CLAUDE_PLUGIN_DATA 'undo-off'))\n} else {") in ps1


@pytest.mark.skipif(sys.platform == "win32", reason="place.sh; place.ps1 starts a Windows program, which no "
                                                     "stand-in script can be")
def test_place_sh_takes_droids_first_snapshot_unless_undo_off(tmp_path):
    import platform
    import threading
    root, data, proj = tmp_path / "root", tmp_path / "data", tmp_path / "proj"
    shutil.copytree(os.path.join(_PLUGIN, "scripts"), root / "scripts")
    arch = "arm64" if platform.machine().lower() in ("arm64", "aarch64") else "x64"
    dist = root / "dist" / (("macos" if sys.platform == "darwin" else "linux") + "-" + arch)
    dist.mkdir(parents=True)
    (dist / "BUILD_ID").write_text("a\n")
    seen = tmp_path / "seen.txt"
    (dist / "bdxguard").write_text(f'#!/bin/sh\necho "$@" >> "{seen}"\n')
    os.chmod(dist / "bdxguard", 0o755)
    proj.mkdir()
    (data / "undo").mkdir(parents=True)  # copies from before: still cleaned up
    env = {k: v for k, v in os.environ.items() if not k.startswith("CLAUDE_PLUGIN_OPTION_")}
    env.update(CLAUDE_PLUGIN_ROOT=str(root), CLAUDE_PLUGIN_DATA=str(data), CLAUDE_PROJECT_DIR=str(proj))

    def started(*args, lines=2):
        seen.unlink(missing_ok=True)
        done = subprocess.run(["sh", str(root / "scripts" / "place.sh"), *args], env=env, capture_output=True,
                              text=True, timeout=60)
        assert done.returncode == 0, done.stderr
        for _ in range(100):  # the script starts them in the background
            if seen.exists() and len(seen.read_text().splitlines()) == lines:
                break
            threading.Event().wait(0.05)
        threading.Event().wait(0.3)  # a late undo-start would show here
        return sorted(seen.read_text().splitlines())

    assert started() == sorted(["undo-clean", f"undo-start {proj}"])  # Claude Code
    assert started("droid") == sorted(["undo-clean", f"undo-start {proj}"])
    (data / "undo-off").write_text("")
    assert started("droid", lines=1) == ["undo-clean"]
    assert started(lines=2) == sorted(["undo-clean", f"undo-start {proj}"])  # not Claude Code's switch
