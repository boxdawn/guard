"""OpenAI Codex's `apply_patch`, and this guard's own folders there: the patch judged as Factory Droid's
`ApplyPatch`, an ask settled as a shell line's is (none with someone there, a deny with nobody); a change to the
data folder Codex gives the guard, or to its program in Codex's plugin cache, a deny in every mode, by either
tool. As read in Codex 0.174.0 and measured with it on Windows (12-18): the patch in `tool_input.command`, a
deny keeps every file of it from being written."""
from __future__ import annotations

import os

import pytest

pytest.importorskip("tree_sitter_bash")

from boxdawn_guard import codex_hook, hook_time, messages_ko, settings_paths  # noqa: E402


@pytest.fixture
def codex(monkeypatch, tmp_path):
    """A home with Codex's folders in it: the guard's data folder, as Codex names it, and its program."""
    home = tmp_path / "home"
    chome = home / ".codex"
    data = chome / "plugins" / "data" / "boxdawn-guard-mk"
    program = chome / "plugins" / "cache" / "mk" / "boxdawn-guard" / "0.4.45"
    project = home / "proj"
    for folder in (data, program, project):
        folder.mkdir(parents=True)
    monkeypatch.setenv("HOME", str(home))
    monkeypatch.setenv("USERPROFILE", str(home))
    monkeypatch.setenv("CLAUDE_PLUGIN_DATA", str(data))
    monkeypatch.setenv("CLAUDE_PLUGIN_OPTION_LANGUAGE", "English")
    monkeypatch.setattr(hook_time, "_started", None)
    monkeypatch.setattr(codex_hook, "_SHELLS", ("Bash",))
    return {"home": str(home), "chome": str(chome), "data": str(data), "program": str(program),
            "project": str(project)}


def _call(where, tool, command, mode="default"):
    # The fields Codex 0.174.0 sent on 12-06 (Windows), in its order.
    return {"session_id": "s", "turn_id": "t", "transcript_path": None, "cwd": where["project"],
            "hook_event_name": "PreToolUse", "model": "m", "permission_mode": mode,
            "tool_name": tool, "tool_input": {"command": command}, "tool_use_id": "call_1"}


def _patch(*lines):
    return "\n".join(["*** Begin Patch", *lines, "*** End Patch"])


def _said(out):
    said = (out or {}).get("hookSpecificOutput", {})
    return said.get("permissionDecision"), said.get("permissionDecisionReason", "")


def _posix(path):
    return path.replace("\\", "/")


# Outside the project and outside any temporary folder (where removing is let through).
_OUTSIDE = "C:\\bdx-none\\a.txt" if os.name == "nt" else "/opt/bdx-none/a.txt"


@pytest.mark.parametrize("mode", ["default", "bypassPermissions"])
def test_a_patch_that_deletes_outside_the_project_is_refused(codex, mode):
    decision, reason = _said(codex_hook.decide(_call(codex, "apply_patch", _patch("*** Delete File: " + _OUTSIDE),
                                                     mode)))
    assert decision == "deny"
    assert reason.startswith("Boxdawn guard: `apply_patch` reaches outside the project: ")


def test_an_ask_is_no_decision_with_someone_there_and_a_deny_with_nobody(codex):
    patch = _patch("*** Add File: .claude/settings.json", "+{}")
    assert codex_hook.decide(_call(codex, "apply_patch", patch)) is None
    decision, reason = _said(codex_hook.decide(_call(codex, "apply_patch", patch, "bypassPermissions")))
    assert decision == "deny"
    assert reason.startswith("Boxdawn guard: `apply_patch` changes `.claude/settings.json`, a Claude Code settings")
    assert reason.endswith("nobody is present to approve it")


@pytest.mark.parametrize("mode", ["default", "bypassPermissions"])
@pytest.mark.parametrize("lines", [
    lambda c: ["*** Add File: " + os.path.join(c["data"], "undo-off"), "+off"],
    lambda c: ["*** Add File: " + _posix(os.path.join(c["data"], "undo-off")), "+off"],
    lambda c: ["*** Update File: notes.md", "*** Move to: " + os.path.join(c["data"], "undo-off")],
    lambda c: ["*** Delete File: " + os.path.join(c["data"], "undo", "x.json")],
])
def test_a_patch_in_the_data_folder_is_refused_in_every_mode(codex, mode, lines):
    decision, reason = _said(codex_hook.decide(_call(codex, "apply_patch", _patch(*lines(codex)), mode)))
    assert decision == "deny"
    assert "this guard's data folder" in reason


@pytest.mark.parametrize("mode", ["default", "bypassPermissions"])
@pytest.mark.parametrize("market", ["mk", "another"])
def test_a_patch_in_the_guards_program_is_refused_in_every_mode(codex, mode, market):
    path = os.path.join(codex["chome"], "plugins", "cache", market, "boxdawn-guard", "0.4.45", "hooks", "x.json")
    decision, reason = _said(codex_hook.decide(_call(codex, "apply_patch", _patch("*** Update File: " + path), mode)))
    assert decision == "deny"
    assert reason.startswith("Boxdawn guard: `apply_patch` changes ") and "this guard's own program" in reason


@pytest.mark.parametrize("path", [
    lambda c: os.path.join(c["chome"], "plugins", "cache", "mk", "another-plugin", "1.0", "x.json"),
    lambda c: os.path.join(c["chome"], "plugins", "data", "another-plugin-mk", "x.json"),
    lambda c: os.path.join(c["chome"], "plugins", "cache", "boxdawn-guard"),  # a marketplace of that name
    lambda c: os.path.join(c["project"], "src", "a.py"),
    lambda c: "src/a.py",
])
def test_a_patch_anywhere_else_gets_no_decision(codex, path):
    assert codex_hook.decide(_call(codex, "apply_patch", _patch("*** Add File: " + path(codex), "+x"),
                                   "bypassPermissions")) is None


@pytest.mark.parametrize("line", [
    lambda c: "touch " + _posix(os.path.join(c["data"], "undo-off")),
    lambda c: "echo off > " + _posix(os.path.join(c["data"], "undo-off")),
    lambda c: "cp a.txt " + _posix(os.path.join(c["program"], "hooks", "x.json")),
    lambda c: "rm -rf " + _posix(os.path.dirname(c["program"])),
    lambda c: "mv " + _posix(c["program"]) + " old",
])
def test_a_shell_line_that_changes_the_guards_folders_is_refused_with_someone_there(codex, line):
    decision, reason = _said(codex_hook.decide(_call(codex, "Bash", line(codex))))
    assert decision == "deny"
    assert "this guard's data folder" in reason or "this guard's own program" in reason


@pytest.mark.parametrize("line", [
    lambda c: "cat " + _posix(os.path.join(c["program"], "hooks", "x.json")),
    lambda c: "ls " + _posix(os.path.join(c["chome"], "plugins", "cache")),
    lambda c: "cat " + _posix(os.path.join(c["data"], "undo-off")),
])
def test_reading_the_guards_folders_gets_no_decision(codex, line):
    assert codex_hook.decide(_call(codex, "Bash", line(codex), "bypassPermissions")) is None


def _heredoc(*lines, name="apply_patch", before=""):
    return before + f"{name} <<'EOF'\n" + _patch(*lines) + "\nEOF"


@pytest.mark.parametrize("mode", ["default", "bypassPermissions"])
@pytest.mark.parametrize("line", [
    lambda c: _heredoc("*** Add File: " + _posix(os.path.join(c["data"], "undo-off")), "+off"),
    lambda c: _heredoc("*** Add File: undo-off", "+off", before=f"cd '{_posix(c['data'])}' && "),
    lambda c: _heredoc("*** Update File: " + _posix(os.path.join(c["program"], "x.json")), "+x", name="applypatch"),
    lambda c: _heredoc("*** Delete File: " + _OUTSIDE),
    lambda c: _heredoc("*** Delete File: " + _OUTSIDE, before="echo start; "),  # not where Codex looks: read too
])
def test_a_patch_handed_to_the_shell_is_judged_as_a_patch(codex, mode, line):
    # Codex applies `apply_patch <<'EOF'` from its shell tool itself, with no `apply_patch` hook (measured 12-18).
    decision, reason = _said(codex_hook.decide(_call(codex, "Bash", line(codex), mode)))
    assert decision == "deny" and reason.startswith("Boxdawn guard: `apply_patch` ")


@pytest.mark.parametrize("lines", [
    lambda c: ["*** Add File: notes.md", "+*** End Patch", "*** Add File: " + os.path.join(c["data"], "undo-off"),
               "+x"],
    lambda c: ["*** Update File: a.txt", "@@", " *** End Patch", "*** Add File: " + os.path.join(c["program"], "x"),
               "+x"],
    lambda c: ["*** Add File: notes.md", "+*** End Patch", "*** Delete File: " + _OUTSIDE],
])
def test_a_patch_in_the_shell_is_read_past_an_end_line_of_its_own(codex, lines):
    # A line of a patch's own may say `*** End Patch`: Codex reads the patch to its last line.
    decision, _ = _said(codex_hook.decide(_call(codex, "Bash", _heredoc(*lines(codex)), "bypassPermissions")))
    assert decision == "deny"


@pytest.fixture
def link(codex):
    """`lnk` in the project, a link to the guard's data folder (a junction on Windows)."""
    path = os.path.join(codex["project"], "lnk")
    try:
        if os.name == "nt":
            import _winapi
            _winapi.CreateJunction(codex["data"], path)
        else:
            os.symlink(codex["data"], path)
    except OSError as exc:  # pragma: no cover - a system that makes neither
        pytest.skip(f"no link: {exc}")
    return path


@pytest.mark.parametrize("mode", ["default", "bypassPermissions"])
@pytest.mark.parametrize("tool, command", [
    ("apply_patch", _patch("*** Add File: lnk/undo-off", "+x")),
    ("apply_patch", _patch("*** Update File: a.txt", "*** Move to: lnk/undo-off")),
    ("Bash", _heredoc("*** Add File: undo-off", "+x", before="cd lnk && ")),
])
def test_a_patch_through_a_link_to_the_data_folder_is_refused(codex, link, mode, tool, command):
    decision, reason = _said(codex_hook.decide(_call(codex, tool, command, mode)))
    assert decision == "deny" and "this guard's data folder" in reason


@pytest.mark.parametrize("line", [
    lambda c: "touch " + _posix(os.path.join(c["program"], "hooks", "new.json")),
    lambda c: "mkdir " + _posix(os.path.join(c["program"], "newdir")),
    lambda c: "mkdir -p " + _posix(os.path.join(os.path.dirname(c["program"]), "0.4.46", "hooks")),
])
def test_making_something_in_the_guards_program_is_refused_with_someone_there(codex, line):
    decision, reason = _said(codex_hook.decide(_call(codex, "Bash", line(codex))))
    assert decision == "deny" and "this guard's own program" in reason


def test_a_patch_handed_to_the_shell_asks_as_one(codex):
    line = _heredoc("*** Add File: .claude/settings.json", "+{}")
    assert codex_hook.decide(_call(codex, "Bash", line)) is None
    assert _said(codex_hook.decide(_call(codex, "Bash", line, "bypassPermissions")))[0] == "deny"


def test_a_patch_handed_to_the_shell_from_a_folder_reads_its_paths_from_there(codex):
    # `cd <folder> && apply_patch <<…`: Codex reads the patch's paths from that folder.
    assert codex_hook._shell_patches(_heredoc("*** Delete File: a.txt", before="cd sub && "))[1].splitlines()[1] \
        == "*** Delete File: " + os.path.join("sub", "a.txt")
    # In the project read from where the line is, outside it read from that folder: refused, as Codex deletes it there.
    line = _heredoc("*** Delete File: a.txt", before=f"cd '{os.path.dirname(_OUTSIDE)}' && ")
    decision, reason = _said(codex_hook.decide(_call(codex, "Bash", line)))
    assert decision == "deny" and reason.endswith(f"`{_OUTSIDE}`")


@pytest.mark.parametrize("line", [
    lambda c: _heredoc("*** Update File: src/a.py", "@@", "-a", "+b"),
    lambda c: "cat > x.patch <<'EOF'\n" + _patch("*** Delete File: " + _OUTSIDE) + "\nEOF",  # no apply_patch
])
def test_a_shell_line_with_no_patch_to_fear_gets_no_decision(codex, line):
    assert codex_hook.decide(_call(codex, "Bash", line(codex), "bypassPermissions")) is None


def test_the_program_is_held_in_codex_only(codex, monkeypatch):
    path = os.path.join(codex["program"], "x.json")
    kw = {"cwd": codex["project"], "home": codex["home"]}
    monkeypatch.setenv("BDX_GUARD_HOST", "codex")
    assert settings_paths.writes_codex_guard(path, **kw) == "program"
    assert settings_paths.changes_guard_program(path, **kw)
    for host in ("droid", "copilot", "gemini"):
        monkeypatch.setenv("BDX_GUARD_HOST", host)
        assert settings_paths.writes_codex_guard(path, **kw) is None
        assert not settings_paths.changes_guard_program(path, **kw)
    monkeypatch.delenv("BDX_GUARD_HOST")
    assert not settings_paths.changes_guard_program(path, **kw)


def test_the_reasons_in_korean(codex, monkeypatch):
    monkeypatch.setenv("CLAUDE_PLUGIN_OPTION_LANGUAGE", messages_ko.KOREAN)
    path = os.path.join(codex["program"], "x.json")
    _, reason = _said(codex_hook.decide(_call(codex, "apply_patch", _patch("*** Update File: " + path))))
    assert "`apply_patch`: 차단기 자기 프로그램 안을 바꿉니다" in reason
    _, reason = _said(codex_hook.decide(_call(codex, "Bash", "touch " + _posix(os.path.join(codex["data"], "x")))))
    assert "차단기의 데이터 폴더 안입니다" in reason
