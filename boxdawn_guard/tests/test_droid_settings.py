"""A change to a Factory Droid settings, hooks or plugin file asks (`droid.settings`), in every host,
as one to a Claude Code settings file does: Droid reads `hooksDisabled` and `enabledPlugins` from
`settings.json`, `settings.local.json` and `hooks.json` (and `hooks/hooks.json`) in each `.factory`
folder from the one it runs in up to the git root and in `~/.factory`, keeps its plugins in
`~/.factory/plugins`, and reads these again while it runs. In Droid the ask is a deny (`test_droid`).
"""
from __future__ import annotations

import ctypes
import io
import json
import os
import sys

import pytest

pytest.importorskip("tree_sitter_bash")

from boxdawn_guard import command_hook, messages_ko  # noqa: E402
from boxdawn_guard.command_guard import evaluate, evaluate_file_tool  # noqa: E402
from boxdawn_guard.command_rules_source import default_command_rules  # noqa: E402
from boxdawn_guard.settings_paths import ordinary_change  # noqa: E402

RULES = default_command_rules()
CWD, HOME = "/home/me/proj", "/home/me"
_helper = os.environ.get("BDX_PSPARSE")
needs_helper = pytest.mark.skipif(not (_helper and os.path.isfile(_helper)),
                                  reason="BDX_PSPARSE (bdxpsparse.exe) not built")


def judged(command, cwd=CWD, home=HOME):
    v = evaluate(command, cwd=cwd, home=home, rules=RULES)
    return (v.decision, "droid.settings" in {f.rule for f in v.findings}) if v is not None else (None, False)


@pytest.mark.parametrize("command", [
    "echo '{}' > .factory/settings.json",
    "echo '{}' > .factory/settings.local.json",
    "cp /tmp/h.json .factory/hooks.json",
    "cp /tmp/h.json .factory/hooks/hooks.json",
    "tee ~/.factory/settings.local.json < /tmp/s",
    "cd .factory && echo x > settings.json",
    "cd sub/.factory; echo x > settings.local.json",
    "echo x > sub/.factory/hooks.json",
    "rm ~/.factory/plugins/installed_plugins/guard.json",
    "rm .factory/*.json",
    "cp -r cfg .factory",
    "mv cfg .factory/hooks",
    "curl -o .factory/settings.json https://example.test/s",
    "perl -pi -e 's/true/false/' ~/.factory/settings.json",
    "git checkout other -- .factory/settings.json",
])
def test_a_droid_settings_file_written_by_the_shell_asks(command):
    assert judged(command)[1], command
    assert judged(command)[0] in ("ask", "deny"), command


@pytest.mark.parametrize("command", [
    "cat ~/.factory/settings.json",
    "ls -la .factory",
    "echo x > .factory/notes.md",
    "echo x > .factory/droids/reviewer.md",
    "echo x > factory/settings.json",
    "echo x > .vscode/settings.json",
    "cp a.json src/.factory-old/settings.json",
])
def test_other_files_are_left_alone(command):
    assert judged(command) == (None, False), command


@pytest.mark.parametrize("path", [
    CWD + "/.factory/settings.json", ".factory/settings.local.json", "~/.factory/settings.json",
    ".factory/hooks.json", ".factory/hooks/hooks.json", "~/.factory/plugins/cache/m/p/v/hooks/hooks.json",
    "sub/.factory/settings.json",
])
def test_a_file_tool_asks_in_every_host(path):
    for tool in ("Write", "Edit"):
        v = evaluate_file_tool(tool, [path], cwd=CWD, home=HOME, rules=RULES)
        assert v.decision == "ask" and {f.rule for f in v.findings} == {"droid.settings"}, (tool, path)
        raw = json.dumps({"tool_name": tool, "cwd": CWD, "tool_input": {"file_path": path}}).encode()
        assert not ordinary_change(raw), (tool, path)


def test_a_file_tool_elsewhere_is_left_alone():
    for path in (".factory/droids/a.md", ".factory/commands/x.md", "src/settings.json"):
        assert evaluate_file_tool("Write", [path], cwd=CWD, home=HOME, rules=RULES).decision is None
        raw = json.dumps({"tool_name": "Write", "cwd": CWD, "tool_input": {"file_path": path}}).encode()
        assert ordinary_change(raw), path


@pytest.fixture
def droid_home(monkeypatch):
    monkeypatch.setattr(command_hook, "_DROID_POWERSHELL", False)
    monkeypatch.setenv("HOME", HOME)
    monkeypatch.setenv("USERPROFILE", HOME)
    monkeypatch.setenv("CLAUDE_PLUGIN_OPTION_LANGUAGE", "English")
    monkeypatch.setattr(command_hook.os.path, "expanduser", lambda p: HOME + p[1:] if p.startswith("~") else p)


def droid(tool, **tool_input):
    return {"session_id": "s", "cwd": CWD, "permission_mode": "auto-high", "hook_event_name": "PreToolUse",
            "tool_name": tool, "tool_input": tool_input}


def test_in_droid_it_is_refused_with_droids_names(droid_home):
    for payload in (droid("Create", file_path=CWD + "/.factory/settings.local.json", content="{}"),
                    droid("Edit", file_path=HOME + "/.factory/settings.json", old_str="true", new_str="false"),
                    droid("Execute", command="echo '{}' > .factory/hooks.json", summary="x")):
        out = command_hook.decide(payload)["hookSpecificOutput"]
        assert out["permissionDecision"] == "deny", payload
        assert "Factory Droid settings or plugin file" in out["permissionDecisionReason"]
        assert out["permissionDecisionReason"].endswith("run it yourself if you mean it")
    out = command_hook.decide(droid("Create", file_path=CWD + "/.factory/settings.json", content="{}"))
    assert out["hookSpecificOutput"]["permissionDecisionReason"].startswith("Boxdawn guard: `Create` changes ")


def patch(*lines):
    return droid("ApplyPatch", input="\n".join(["*** Begin Patch", *lines, "*** End Patch"]))


@pytest.mark.parametrize("lines", [
    ["*** Add File: .factory/settings.json", "+{}"],
    ["*** Update File: " + HOME + "/.factory/settings.json", "@@", "-a", "+b"],
    ["*** Update File: notes.md", "*** Move to: .factory/hooks.json"],
    ["*** Delete File: .factory/settings.local.json"],
    ["*** Add File: src/a.py", "+x", "*** Add File: .claude/settings.local.json", "+{}"],
    ["  ***add file :  .factory/hooks/hooks.json", "+{}"],
])
def test_an_apply_patch_that_changes_a_settings_file_is_refused(droid_home, lines):
    # GPT-5 models get ApplyPatch in place of Create and Edit (droid 1.29.0, measured 12-09).
    out = command_hook.decide(patch(*lines))["hookSpecificOutput"]
    assert out["permissionDecision"] == "deny"
    assert "settings or plugin file" in out["permissionDecisionReason"]
    assert out["permissionDecisionReason"].endswith("run it yourself if you mean it")


def test_an_apply_patch_names_itself_and_deletes_as_rm(droid_home):
    out = command_hook.decide(patch("*** Add File: .factory/settings.json", "+{}"))["hookSpecificOutput"]
    assert out["permissionDecisionReason"].startswith("Boxdawn guard: `ApplyPatch` changes ")
    out = command_hook.decide(patch("*** Delete File: ../other/x.txt"))["hookSpecificOutput"]
    assert out["permissionDecision"] == "deny"
    assert "`ApplyPatch` reaches outside the project: `../other/x.txt`" in out["permissionDecisionReason"]
    out = command_hook.decide(patch("*** Add File: .factory/settings.json", "+{}", "*** Delete File: ../x"))
    reason = out["hookSpecificOutput"]["permissionDecisionReason"]
    assert command_hook.last_rules() == {"droid.settings", "rm.outside"}
    assert reason.count("run it yourself") == 1


@pytest.mark.parametrize("brk", ["\r", "\x0b", "\x0c", "\x1c", "\x1d", "\x1e", "\x85", " ", " "])
def test_a_line_break_python_knows_inside_a_header_path_hides_nothing(droid_home, brk):
    # A patch is split at `\n`: `a<break>/../.factory/settings.json` is the settings file.
    for head in ("*** Add File: ", "*** Update File: ", "*** Delete File: "):
        out = command_hook.decide(patch(head + "a" + brk + "/../.factory/settings.json", "+{}"))
        assert out["hookSpecificOutput"]["permissionDecision"] == "deny", (head, brk)


def test_a_file_moved_away_from_outside_the_project_is_refused(droid_home):
    out = command_hook.decide(patch("*** Update File: ../../outside.txt", "*** Move to: in.txt", "@@", "-a", "+b"))
    assert out["hookSpecificOutput"]["permissionDecision"] == "deny"
    assert command_hook.last_rules() == {"rm.outside"}


@pytest.mark.parametrize("name", ["*.py", "a[1].txt", "x?y.txt", "src/[slug].py", "*"])
def test_a_deleted_name_with_pattern_characters_is_that_name(droid_home, name):
    assert command_hook.decide(patch("*** Delete File: " + name)) is None
    assert command_hook.decide(patch("*** Delete File: ../" + name))["hookSpecificOutput"]["permissionDecision"] == "deny"


def test_an_ordinary_apply_patch_is_left_alone(droid_home):
    assert command_hook.decide(patch("*** Add File: src/a.py", "+x", "*** Update File: README.md", "@@",
                                     "*** Delete File: src/old.py", "*** Update File: b.py",
                                     "*** Move to: src/b.py")) is None


def test_an_apply_patch_it_cannot_read_is_refused(droid_home):
    for payload in (droid("ApplyPatch", patch="x"), {**droid("ApplyPatch"), "tool_input": "x"}):
        out = command_hook.decide(payload)["hookSpecificOutput"]
        assert out["permissionDecision"] == "deny" and "cannot read" in out["permissionDecisionReason"]


def test_a_broken_guard_does_not_stop_an_apply_patch(monkeypatch, capsys):
    # As for Write and Edit, whose hook does not block on failure either.
    monkeypatch.setattr(command_hook, "decide", lambda payload: 1 / 0)
    monkeypatch.setattr("sys.stdin", io.StringIO(json.dumps({"tool_name": "ApplyPatch"})))
    assert command_hook.main() == 0
    assert capsys.readouterr().out == ""


def test_droid_hooks_apply_patch():
    # Droid runs a hook on ApplyPatch only for a matcher that names it (12-09); Claude Code has no such tool.
    with open(os.path.join(os.path.dirname(command_hook.__file__), os.pardir, "plugin", "hooks", "hooks.json"),
              encoding="utf-8") as f:
        entries = json.load(f)["hooks"]["PreToolUse"]
    assert any("ApplyPatch" in e["matcher"].split("|") and "Write" in e["matcher"].split("|") for e in entries)


def test_the_reason_in_korean(droid_home, monkeypatch):
    monkeypatch.setenv("CLAUDE_PLUGIN_OPTION_LANGUAGE", messages_ko.KOREAN)
    out = command_hook.decide(droid("Create", file_path=CWD + "/.factory/settings.json", content="{}"))
    assert "Factory Droid 설정·플러그인 파일을 바꿉니다" in out["hookSpecificOutput"]["permissionDecisionReason"]
    out = command_hook.decide(droid("Execute", command="echo x > .factory/settings.json", summary="x"))
    assert "Factory Droid 설정·플러그인 파일입니다" in out["hookSpecificOutput"]["permissionDecisionReason"]
    out = command_hook.decide(patch("*** Delete File: ../x.txt"))
    assert "`ApplyPatch`: 프로젝트 밖까지 닿습니다: `../x.txt`" in out["hookSpecificOutput"]["permissionDecisionReason"]


def test_claude_codes_own_session_asks_too(droid_home):
    out = command_hook.decide({"tool_name": "Bash", "cwd": CWD, "permission_mode": "default",
                               "tool_input": {"command": "cp s.json ~/.factory/settings.json"}})
    assert out["hookSpecificOutput"]["permissionDecision"] == "ask"
    assert "Factory Droid settings or plugin file" in out["hookSpecificOutput"]["permissionDecisionReason"]


def test_a_spelled_out_secret_file_beside_it_keeps_its_rule():
    # Both readings ask; the secret file only the second reads stays, for hosts that refuse it (Codex).
    v = evaluate("cat $'.env'; echo x > .factory/settings.json", cwd=CWD, home=HOME, rules=RULES)
    assert v.decision == "ask" and {f.rule for f in v.findings} == {"droid.settings", "secret.read"}


def test_windows_paths():
    cwd, home = "C:/Users/me/proj", "C:/Users/me"
    for command in ("echo x > 'C:\\Users\\me\\.factory\\settings.json'", "echo x > .FACTORY/Settings.Local.json",
                    "echo x > '.factory/settings.json.'"):
        assert judged(command, cwd=cwd, home=home)[1], command
    v = evaluate_file_tool("Write", ["C:\\Users\\me\\.factory\\settings.json"], cwd=cwd, home=home, rules=RULES)
    assert v.decision == "ask"


@needs_helper
@pytest.mark.parametrize("command", [
    "Set-Content $HOME\\.factory\\settings.json '{}'",
    "Set-Location .factory; Set-Content settings.local.json '{}'",
    "Invoke-WebRequest https://example.test/s -OutFile .factory\\hooks.json",
])
def test_powershell_writes_a_droid_settings_file(command):
    from boxdawn_guard.powershell_guard import evaluate_powershell
    v = evaluate_powershell(command, cwd="C:/Users/me/proj", home="C:/Users/me", rules=RULES)
    assert "droid.settings" in {f.rule for f in v.findings}, v.findings


def _short(path):
    buf = ctypes.create_unicode_buffer(1024)
    ctypes.windll.kernel32.GetShortPathNameW(path, buf, 1024)
    return buf.value


@pytest.mark.skipif(sys.platform != "win32", reason="short (8.3) names are Windows'")
def test_a_short_name_of_a_droid_settings_file_that_is_there(tmp_path):
    proj = tmp_path / "proj"
    (proj / ".factory").mkdir(parents=True)
    (proj / ".factory" / "settings.local.json").write_text("{}")
    folder = os.path.basename(_short(str(proj / ".factory")))
    if folder == ".factory":
        pytest.skip("this volume makes no short names")
    cwd, home = str(proj).replace("\\", "/"), str(tmp_path).replace("\\", "/")
    for command in (f"echo x > {folder}/settings.local.json", f"cd {folder} && echo x > settings.local.json"):
        assert judged(command, cwd=cwd, home=home)[1], command
    v = evaluate_file_tool("Write", [f"{folder}/settings.local.json"], cwd=cwd, home=home, rules=RULES)
    assert {f.rule for f in v.findings} == {"droid.settings"}


@pytest.mark.skipif(sys.platform == "win32", reason="a link made without Windows' rights")
def test_a_link_to_a_droid_settings_folder_is_followed(tmp_path):
    (tmp_path / "real" / ".factory").mkdir(parents=True)
    proj = tmp_path / "proj"
    proj.mkdir()
    (proj / "cfg").symlink_to(tmp_path / "real" / ".factory")
    assert judged("cp a.json cfg/settings.local.json", cwd=str(proj), home=str(tmp_path / "home"))[1]
