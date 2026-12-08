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
    # Droid takes hooks from hooks/hooks.json; skills call Claude Code's data folder.
    assert "hooks" not in manifest and "skills" not in manifest
    assert not os.path.exists(os.path.join(_DROID, "skills"))


def test_the_guard_runs_on_the_same_tools_as_in_claude_code_and_on_applypatch():
    # Droid runs plugin hooks the way Claude Code does, the guard program spawned with no shell
    # ("args") and a shell command stopped while it cannot run (onFailure). Its names `Execute` and
    # `Create` reach these matchers; `ApplyPatch` only one that names it (measured, droid 1.29.0).
    droid = _guard_entries(_json(_DROID, "hooks", "hooks.json"))
    claude = _guard_entries(_json(_PLUGIN, "hooks", "hooks.json"))
    assert set(droid) == set(claude) == {"block", None}
    assert droid["block"] == claude["block"]
    assert droid[None][1] == claude[None][1]
    assert droid[None][0] == claude[None][0] | {"ApplyPatch"}


def test_only_the_events_droid_runs():
    # Droid warns at every session about an event it does not know (PreSkillShellCommand); Claude
    # Code's other entries (Antigravity's tools, the CI notice) have no place there.
    hooks = _json(_DROID, "hooks", "hooks.json")["hooks"]
    assert set(hooks) == {"SessionStart", "PreToolUse"}
    assert len(hooks["PreToolUse"]) == 2
    ((hook,),) = [e["hooks"] for e in hooks["SessionStart"]]
    # Droid runs a hook command with sh on macOS and Linux and with cmd on Windows, filling in
    # ${CLAUDE_PLUGIN_ROOT} itself: Claude Code's one sh-and-PowerShell line breaks in cmd.
    assert hook["command"] == ('sh "${CLAUDE_PLUGIN_ROOT}/scripts/droid-place" || '
                               '"${CLAUDE_PLUGIN_ROOT}/scripts/droid-place.cmd"')


def test_the_launchers_hand_over_to_the_place_scripts_the_release_copies_in():
    with open(os.path.join(_DROID, "scripts", "droid-place"), encoding="utf-8") as f:
        sh = f.read()
    with open(os.path.join(_DROID, "scripts", "droid-place.cmd"), "rb") as f:
        cmd = f.read().decode("utf-8")
    assert 'exec sh "$d/place.sh" droid' in sh
    assert 'exec powershell.exe -NoProfile -ExecutionPolicy Bypass -File "$d/place.ps1" droid' in sh
    assert 'powershell.exe -NoProfile -ExecutionPolicy Bypass -File "%~dp0place.ps1" droid' in cmd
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


@pytest.mark.skipif(sys.platform == "win32" or shutil.which("sh") is None, reason="sh on macOS and Linux")
def test_the_sh_launcher_runs_place_sh_with_droid(tmp_path):
    scripts = tmp_path / "scripts"
    scripts.mkdir()
    shutil.copy(os.path.join(_DROID, "scripts", "droid-place"), scripts / "droid-place")
    (scripts / "place.sh").write_text('printf "%s" "$1" > "$OUT"\n')
    out = tmp_path / "out"
    subprocess.run(["sh", str(scripts / "droid-place")], check=True, env={**os.environ, "OUT": str(out)})
    assert out.read_text() == "droid"
