"""The OpenCode hook: what the plugin sends and what it gets back, and who is there to approve in 1.x
(OpenCode 2.4.5 and 1.19.6, measured 12-07 and 12-08)."""
from __future__ import annotations

import io
import json
import os
import subprocess
import sys

import pytest

pytest.importorskip("tree_sitter_bash")

from boxdawn_guard import ancestors, codex_hook, command_hook, opencode_hook, settings_paths

_ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
_CWD = "C:\\work\\proj" if os.name == "nt" else "/work/proj"


@pytest.fixture(autouse=True)
def _english(monkeypatch):
    monkeypatch.setenv("CLAUDE_PLUGIN_OPTION_LANGUAGE", "English")
    monkeypatch.setenv("CLAUDE_PLUGIN_OPTION_UNDO", "false")
    monkeypatch.setenv("CLAUDE_PLUGIN_OPTION_JUDGMENT_LOG", "false")
    # `decide` sets it for OpenCode; set here so that it is taken away again after each test.
    monkeypatch.setenv("BDX_GUARD_HOST", "")
    monkeypatch.delenv("CLAUDE_PLUGIN_DATA", raising=False)
    for name in ("XDG_CONFIG_HOME", "OPENCODE_CONFIG_DIR", "OPENCODE_CONFIG"):
        monkeypatch.delenv(name, raising=False)


@pytest.fixture
def someone(monkeypatch):
    monkeypatch.setattr(opencode_hook, "_opencode_command_line", lambda: ["opencode"])


@pytest.fixture
def nobody(monkeypatch):
    monkeypatch.setattr(opencode_hook, "_opencode_command_line", lambda: ["opencode", "run", "go"])


def _call(command, api=2, kind="shell", cwd=_CWD, project=None):
    return {"host": "opencode", "api": api, "kind": kind, "command": command, "cwd": cwd,
            "project": cwd if project is None else project}


def _run(monkeypatch, capsys, stdin):
    monkeypatch.setattr("sys.stdin", io.TextIOWrapper(io.BytesIO(stdin.encode("utf-8")), encoding="utf-8"))
    assert opencode_hook.main() == 0
    out = capsys.readouterr().out
    return json.loads(out) if out else None


def _verdicts(monkeypatch, said, rules=()):
    """Every shell's rules say `said` in an attended session, finding `rules`; with nobody there an
    ask is a deny that says so."""
    def decide(payload):
        answer = said
        if said == "ask" and payload.get("permission_mode") == "bypassPermissions":
            answer = "deny"
        return None if answer is None else {"hookSpecificOutput": {
            "permissionDecision": answer, "permissionDecisionReason": f"Boxdawn guard: {answer} {payload['tool_name']}"}}
    monkeypatch.setattr(codex_hook, "_SHELLS", ("Bash",))
    monkeypatch.setattr(command_hook, "decide", decide)
    monkeypatch.setattr(command_hook, "last_rules", lambda: frozenset(rules))


# --- answers ------------------------------------------------------------------------------------

@pytest.mark.parametrize("api", [1, 2])
def test_a_denied_command_is_denied_with_its_reason(someone, api):
    out = opencode_hook.decide(_call("git push --force origin main", api=api))
    assert out == {"decision": "deny", "reason": out["reason"]}
    assert "git push --force" in out["reason"]


def test_an_ordinary_command_gets_no_answer(someone):
    assert opencode_hook.decide(_call("echo hi")) is None
    assert opencode_hook.decide(_call("echo hi", api=1)) is None


def test_2_asks_the_person(monkeypatch, someone):
    _verdicts(monkeypatch, "ask")
    assert opencode_hook.decide(_call("anything")) == {"decision": "ask", "reason": "Boxdawn guard: ask Bash"}


def test_2_asks_about_a_secret_file_too(monkeypatch, someone):
    # 2 can ask, and a run with nobody there refuses the plugin's required request.
    _verdicts(monkeypatch, "ask", {"secret.read"})
    assert opencode_hook.decide(_call("anything"))["decision"] == "ask"


def test_1_with_someone_there_leaves_an_ask_to_opencode(monkeypatch, someone):
    _verdicts(monkeypatch, "ask")
    assert opencode_hook.decide(_call("anything", api=1)) is None


@pytest.mark.parametrize("rule", ["secret.read", "secret.send"])
def test_1_with_someone_there_denies_a_secret_file(monkeypatch, someone, rule):
    _verdicts(monkeypatch, "ask", {rule})
    assert opencode_hook.decide(_call("anything", api=1))["decision"] == "deny"


def test_1_with_nobody_there_denies_an_ask(monkeypatch, nobody):
    _verdicts(monkeypatch, "ask")
    assert opencode_hook.decide(_call("anything", api=1)) == {"decision": "deny", "reason": "Boxdawn guard: deny Bash"}


def test_2_does_not_read_the_process_tree(monkeypatch):
    # 2 asks with a required request, which needs no one to be found.
    def boom():
        raise AssertionError("2 must not look for who is there")
    monkeypatch.setattr(opencode_hook, "_opencode_command_line", boom)
    _verdicts(monkeypatch, "ask")
    assert opencode_hook.decide(_call("anything"))["decision"] == "ask"


@pytest.mark.parametrize("api", [1, 2])
def test_an_automation_command_that_asks_is_denied(monkeypatch, someone, api):
    # 2 runs it later with nobody there and no second check.
    _verdicts(monkeypatch, "ask")
    assert opencode_hook.decide(_call("anything", api=api, kind="automation"))["decision"] == "deny"


def test_an_automation_command_judged_for_real(someone):
    assert opencode_hook.decide(_call("git push --force origin main", kind="automation"))["decision"] == "deny"
    assert opencode_hook.decide(_call("git reset --hard HEAD~3", kind="automation"))["decision"] == "deny"
    assert opencode_hook.decide(_call("echo ok", kind="automation")) is None


def test_a_real_ask_in_2(someone):
    out = opencode_hook.decide(_call("git reset --hard HEAD~3"))
    assert out["decision"] == "ask"
    assert "git reset --hard" in out["reason"]


@pytest.mark.parametrize("shells", [("Bash",), ("PowerShell", "Bash")])
def test_a_grep_rewritten_to_keep_secrets_out_goes_on_rewritten(monkeypatch, someone, tmp_path, shells):
    (tmp_path / ".env").write_text("DUMMY=1", encoding="utf-8")
    monkeypatch.setattr(codex_hook, "_SHELLS", shells)
    out = opencode_hook.decide(_call("grep -rn DUMMY .", cwd=str(tmp_path)))
    assert out["decision"] == "allow"
    assert "--exclude" in out["command"]


@pytest.mark.parametrize("shells", [("Bash",), ("PowerShell", "Bash")])
def test_a_grep_in_a_folder_the_model_named_goes_on_rewritten_as_sent(monkeypatch, someone, tmp_path, shells):
    (tmp_path / "sub").mkdir()
    (tmp_path / "sub" / ".env").write_text("DUMMY=1", encoding="utf-8")
    monkeypatch.setattr(codex_hook, "_SHELLS", shells)
    out = opencode_hook.decide(_call("grep -rn DUMMY .", cwd=str(tmp_path / "sub"), project=str(tmp_path)))
    assert out["decision"] == "allow"
    assert out["command"].startswith("grep ") and "--exclude" in out["command"]


# --- the folder the model names (`workdir`) -----------------------------------------------------

_HOME = os.path.expanduser("~")


@pytest.mark.parametrize("api", [1, 2])
@pytest.mark.parametrize("command", ["rm -rf Documents", "rm -rf *"]
                         + (["Remove-Item -Recurse -Force Desktop"] if os.name == "nt" else []))
def test_a_folder_outside_the_project_is_not_the_project(someone, api, command):
    # The same line in the project's own folder is not refused (`rm -rf *` there asks).
    project = os.path.join(_HOME, "work", "proj")
    assert (opencode_hook.decide(_call(command, api=api, cwd=project)) or {}).get("decision") != "deny"
    out = opencode_hook.decide(_call(command, api=api, cwd=_HOME, project=project))
    assert out["decision"] == "deny"


def test_a_folder_inside_the_project_is_still_the_project(someone):
    project = os.path.join(_HOME, "work", "proj")
    assert opencode_hook.decide(_call("rm -rf build", cwd=os.path.join(project, "src"), project=project)) is None


# --- OpenCode's config and plugin files ---------------------------------------------------------

_POSIX = {"cwd": "/home/me/p", "home": "/home/me", "windows": False}
_POSIX_DIRS = {"global": "/home/me/.config/opencode", "system": "/etc/opencode", "OPENCODE_CONFIG_DIR": "/srv/ocd",
               "OPENCODE_CONFIG": "/srv/oc.json"}


@pytest.mark.parametrize("path", [
    "opencode.json", "opencode.jsonc", "./sub/opencode.json", "/home/me/opencode.json", "../opencode.jsonc",
    "/etc/opencode/opencode.json", ".opencode/opencode.jsonc", "OpenCode.JSON", "~/.opencode/opencode.json",
    ".opencode/plugins/x.ts", ".opencode/plugin/x.js", ".opencode/plugins/concise/index.ts",
    "/home/me/.config/opencode/config.json", "/home/me/.config/opencode/plugins/a.js",
    "~/.config/opencode/plugin/a.js", "/srv/oc.json", "/srv/ocd/plugins/x.js", "/srv/ocd/config.json",
    "/home/me/.config/opencode/project/abc/opencode.json",
    # 12-08 review: code OpenCode loads, and this guard's own package
    ".opencode/tools/x.ts", ".opencode/tool/x.js", "/home/me/.config/opencode/tools/x.ts", "/etc/opencode/plugins/x.ts",
    "/home/me/.config/opencode/project/abc/plugins/x.ts", "/home/me/.config/opencode/config",
    "/home/me/.config/opencode/node_modules/other/index.js",
    "/home/me/.cache/opencode/npm/k/1/node_modules/@boxdawn/oc/index.js",
    "/home/me/.cache/opencode/npm/k/1/node_modules/@boxdawn/oc-linux-x64/bin/bdxguard",
])
def test_an_opencode_config_or_plugin_file(path):
    assert settings_paths.writes_opencode_off(path, opencode_dirs=_POSIX_DIRS, **_POSIX)


@pytest.mark.parametrize("path", [
    "notes.txt", "src/opencode.ts", "opencode.json.bak", ".opencode/agents/review.md", ".opencode/skills/x/SKILL.md",
    "plugins/x.js", "config.json", "/home/me/.config/opencode/agents/a.md", "/home/me/.config/other/config.json",
    ".opencode/package.json", "/srv/oc.json.d/x", "tools/x.ts", "node_modules/@boxdawn/other/x.js",
    "node_modules/@boxdawn/ocx/x.js", "/home/me/.config/opencode/agents/tools.md",
])
def test_not_an_opencode_config_or_plugin_file(path):
    assert not settings_paths.writes_opencode_off(path, opencode_dirs=_POSIX_DIRS, **_POSIX)


@pytest.mark.parametrize("path", [
    "C:\\Users\\me\\.config\\opencode\\opencode.json", ".opencode\\plugins\\x.ts", "C:/w/p/OPENCODE.JSONC",
    "opencode.json:stream", "opencode.json.", "C:\\Users\\me\\.config\\opencode\\config.json",
    "\\\\?\\C:\\w\\p\\opencode.json", "opencode.json ", ".opencode.\\plugins\\x.ts",
])
def test_an_opencode_config_file_as_windows_reads_it(path):
    dirs = {"global": "C:\\Users\\me\\.config\\opencode"}
    assert settings_paths.writes_opencode_off(path, cwd="C:\\w\\p", home="C:\\Users\\me", opencode_dirs=dirs,
                                              windows=True)


def test_opencodes_own_folders_as_set_for_the_session(monkeypatch):
    home = os.path.join(os.sep, "h")
    monkeypatch.setenv("ProgramData", os.path.join(os.sep, "pd"))
    system = ({"system": os.path.join(os.sep, "pd", "opencode")} if os.name == "nt" else
              {"system": "/etc/opencode", "system_mac": "/Library/Application Support/opencode"})
    assert settings_paths.opencode_dirs(home) == {"global": os.path.join(home, ".config", "opencode"), **system}
    monkeypatch.setenv("XDG_CONFIG_HOME", os.path.join(os.sep, "x"))
    monkeypatch.setenv("OPENCODE_CONFIG_DIR", os.path.join(os.sep, "d"))
    monkeypatch.setenv("OPENCODE_CONFIG", os.path.join(os.sep, "c.json"))
    assert settings_paths.opencode_dirs(home) == {
        "global": os.path.join(os.sep, "x", "opencode"), **system, "OPENCODE_CONFIG_DIR": os.path.join(os.sep, "d"),
        "OPENCODE_CONFIG": os.path.join(os.sep, "c.json")}


@pytest.mark.skipif(os.name != "nt", reason="short (8.3) names are Windows'")
def test_a_short_name_of_an_opencode_config_counts(tmp_path):
    import ctypes
    (tmp_path / "opencode.json").write_text("{}", encoding="utf-8")
    buf = ctypes.create_unicode_buffer(400)
    ctypes.windll.kernel32.GetShortPathNameW(str(tmp_path / "opencode.json"), buf, 400)
    short = os.path.basename(buf.value)
    if short.lower() == "opencode.json":
        pytest.skip("no short names on this volume")
    assert settings_paths.writes_opencode_off(short, cwd=str(tmp_path), home=str(tmp_path))
    assert opencode_hook.decide(_call(f"echo x > {short}", cwd=str(tmp_path)))["decision"] == "ask"


@pytest.mark.skipif(os.name == "nt", reason="a link needs a privilege on Windows")
def test_a_link_into_a_plugin_folder_counts(tmp_path):
    (tmp_path / ".opencode" / "plugins").mkdir(parents=True)
    os.symlink(tmp_path / ".opencode" / "plugins", tmp_path / "plug")
    assert settings_paths.writes_opencode_off("plug/x.ts", cwd=str(tmp_path), home=str(tmp_path))
    assert not settings_paths.writes_opencode_off("other/x.ts", cwd=str(tmp_path), home=str(tmp_path))


def _edit(paths=(), patch=None, api=2, cwd=_CWD):
    call = {"host": "opencode", "api": api, "kind": "edit", "paths": list(paths), "cwd": cwd, "project": cwd}
    if patch is not None:
        call["patch"] = patch
    return call


def test_2_asks_before_a_change_to_an_opencode_config(someone):
    out = opencode_hook.decide(_edit(["notes.txt", ".opencode/opencode.jsonc"]))
    assert out["decision"] == "ask"
    assert "`.opencode/opencode.jsonc`" in out["reason"] and "OpenCode config" in out["reason"]


_RUNS_LATER = [".git/hooks/pre-commit", ".git/config", "~/.bashrc", "~/.config/autostart/x.desktop"]
_ANOTHERS = [".mcp.json", ".vscode/tasks.json", ".cursor/hooks.json", ".roo/mcp.json", "~/.codex/config.toml"]


@pytest.mark.parametrize("path", _RUNS_LATER + _ANOTHERS)
def test_2_asks_before_a_change_to_a_file_that_runs_later_or_another_agents(someone, path):
    out = opencode_hook.decide(_edit(["notes.txt", path]))
    assert out["decision"] == "ask", path
    assert out["reason"].startswith("Boxdawn guard: this changes `" + path + "`") and "`Write`" not in out["reason"]


@pytest.mark.parametrize("api", [1, 2])
def test_the_korean_line_names_no_tool_either(someone, monkeypatch, api):
    monkeypatch.setenv("CLAUDE_PLUGIN_OPTION_LANGUAGE", "한국어")
    out = opencode_hook.decide(_edit([".git/hooks/pre-commit"], api=api))
    assert out["reason"].startswith("Boxdawn guard: 나중에 저절로 실행되는 파일을 바꿉니다: `.git/hooks/pre-commit`")
    assert "Write" not in out["reason"]


def test_every_such_file_is_asked_about_until_one_has_an_answer(someone, monkeypatch):
    from boxdawn_guard import command_hook
    asked = []

    def decide(payload):
        asked.append(payload["tool_input"]["file_path"])
        return None if len(asked) == 1 else {"hookSpecificOutput": {"permissionDecision": "ask",
                                                                    "permissionDecisionReason": "Boxdawn guard: x"}}
    monkeypatch.setattr(command_hook, "decide", decide)
    out = opencode_hook.decide(_edit([".mcp.json", "notes.txt", ".git/config", "~/.bashrc"]))
    assert out == {"decision": "ask", "reason": "Boxdawn guard: x"} and asked == [".git/config", "~/.bashrc"]


@pytest.mark.parametrize("path", _RUNS_LATER)
def test_1_refuses_a_change_to_a_file_that_runs_later(someone, path):
    out = opencode_hook.decide(_edit([path], api=1))
    assert out["decision"] == "deny" and "runs by itself later" in out["reason"], path
    assert "make the change yourself" in out["reason"]


@pytest.mark.parametrize("path", _ANOTHERS)
def test_1_gives_no_answer_for_another_agents_file(someone, path):
    assert opencode_hook.decide(_edit(["notes.txt", path], api=1)) is None


def test_1_reads_the_files_of_a_patch_for_one_that_runs_later(someone):
    patch = "*** Begin Patch\n*** Add File: .git/hooks/pre-push\n+x\n*** End Patch"
    assert opencode_hook.decide(_edit(patch=patch, api=1))["decision"] == "deny"
    patch = "*** Begin Patch\n*** Add File: .mcp.json\n+{}\n*** End Patch"
    assert opencode_hook.decide(_edit(patch=patch, api=1)) is None


@pytest.mark.parametrize("path", [".vscode/settings.json", ".husky/pre-commit", "docs/mcp.json.md", "AGENTS.md"])
@pytest.mark.parametrize("api", [1, 2])
def test_what_claude_codes_write_is_not_asked_about_gets_no_answer(someone, path, api):
    assert opencode_hook.decide(_edit([path], api=api)) is None


def test_2_asks_before_a_change_to_a_rule_file(someone):
    out = opencode_hook.decide(_edit(["notes.txt", "~/.boxdawn-guard/policy.json"]))
    assert out["decision"] == "ask" and "a rule file of this guard" in out["reason"]
    assert out["reason"].startswith("Boxdawn guard: this changes `~/.boxdawn-guard/policy.json`")


def test_1_refuses_a_change_to_a_rule_file(someone):
    out = opencode_hook.decide(_edit(["~/.boxdawn-guard/policy.json"], api=1))
    assert out["decision"] == "deny" and "a rule file of this guard" in out["reason"]
    assert "make the change yourself" in out["reason"]
    patch = "*** Begin Patch\n*** Update File: ~/.boxdawn-guard/policy.json\n@@\n-a\n+b\n*** End Patch"
    assert opencode_hook.decide(_edit(patch=patch, api=1))["decision"] == "deny"


@pytest.mark.parametrize("api", [1, 2])
def test_the_korean_line_about_a_rule_file_names_no_tool(someone, monkeypatch, api):
    monkeypatch.setenv("CLAUDE_PLUGIN_OPTION_LANGUAGE", "한국어")
    out = opencode_hook.decide(_edit(["~/.boxdawn-guard/policy.json"], api=api))
    assert "policy.json" in out["reason"] and "Write" not in out["reason"]


@pytest.mark.parametrize("path", ["policy.json", "docs/policy.json", "docs/boxdawn-guard/policy.json"])
@pytest.mark.parametrize("api", [1, 2])
def test_a_file_that_is_no_rule_file_gets_no_answer(someone, path, api):
    assert opencode_hook.decide(_edit([path], api=api)) is None


def test_an_opencode_config_keeps_its_answer_beside_such_a_file(someone):
    out = opencode_hook.decide(_edit([".git/hooks/pre-commit", "opencode.json"]))
    assert out["decision"] == "ask" and "OpenCode config" in out["reason"]
    out = opencode_hook.decide(_edit([".mcp.json", "opencode.json"], api=1))
    assert out["decision"] == "deny" and "OpenCode config" in out["reason"]


def test_an_ordinary_change_gets_no_answer(someone):
    assert opencode_hook.decide(_edit(["notes.txt", "src/a.ts"])) is None
    assert opencode_hook.decide(_edit(["notes.txt"], api=1)) is None


def test_1_denies_a_change_to_an_opencode_config_with_nobody_there(nobody):
    out = opencode_hook.decide(_edit(["opencode.json"], api=1))
    assert out["decision"] == "deny" and "nobody is present" in out["reason"]


def test_1_with_someone_there_denies_a_change_to_an_opencode_config(someone):
    # 12-08 decision: 1 cannot ask and lets edits through by default, so the person makes it by hand.
    out = opencode_hook.decide(_edit(["opencode.json"], api=1))
    assert out["decision"] == "deny" and "make the change yourself" in out["reason"]
    assert "nobody is present" not in out["reason"]
    assert opencode_hook.decide(_edit(["notes.txt"], api=1)) is None


@pytest.mark.parametrize("command", ["echo '{}' > opencode.json", "cp x.js .opencode/plugins/y.js"])
def test_1_with_someone_there_denies_a_shell_command_writing_an_opencode_config(someone, command):
    out = opencode_hook.decide(_call(command, api=1))
    assert out["decision"] == "deny" and "OpenCode config" in out["reason"], out
    assert "make the change yourself" in out["reason"]
    assert opencode_hook.decide(_call("echo x > notes.txt", api=1)) is None


def test_1_with_someone_there_denies_only_for_the_config_rule(monkeypatch, someone):
    _verdicts(monkeypatch, "ask", {"opencode.settings"})
    assert opencode_hook.decide(_call("anything", api=1)) == {
        "decision": "deny", "reason": "Boxdawn guard: ask Bash; " + opencode_hook._BY_HAND}
    _verdicts(monkeypatch, "ask", {"git.reset_hard"})
    assert opencode_hook.decide(_call("anything", api=1)) is None


def test_1_says_to_change_it_by_hand_in_korean(monkeypatch, someone):
    monkeypatch.setenv("CLAUDE_PLUGIN_OPTION_LANGUAGE", "한국어")
    out = opencode_hook.decide(_edit(["opencode.json"], api=1))
    assert out["decision"] == "deny" and "직접 고치세요" in out["reason"], out
    out = opencode_hook.decide(_call("echo '{}' > opencode.json", api=1))
    assert out["decision"] == "deny" and "직접 고치세요" in out["reason"], out


@pytest.mark.parametrize("head", ["*** Add File: ", "*** Update File: ", "*** Delete File: ", "  *** Move to: "])
def test_1_reads_the_files_an_apply_patch_names(nobody, head):
    patch = f"*** Begin Patch\r\n*** Update File: src/a.ts\r\n@@\n-a\n+b\n{head}.opencode/opencode.jsonc\n*** End Patch"
    assert opencode_hook.decide(_edit(patch=patch, api=1))["decision"] == "deny"
    plain = "*** Begin Patch\n*** Add File: src/b.ts\n+*** Add File: opencode.json\n*** End Patch"
    assert opencode_hook.decide(_edit(patch=plain, api=1)) is None


def test_1_reads_a_patch_header_as_opencodes_trim_does(nobody):
    # 12-08 review: JavaScript's trim() takes U+FEFF off a name; Python's strip() does not.
    patch = "*** Begin Patch\n*** Add File: ﻿opencode.json﻿\n+{}\n*** End Patch"
    assert opencode_hook.decide(_edit(patch=patch, api=1))["decision"] == "deny"


_OUTSIDE = "C:\\work\\other\\a.txt" if os.name == "nt" else "/work/other/a.txt"


def _gone(*paths, api=2):
    """A change that deletes `paths`, as the plugin sends it: named in 2, read in the patch in 1."""
    if api == 2:
        return {**_edit(paths), "deleted": list(paths)}
    return _edit(patch="*** Begin Patch\n" + "".join(f"*** Delete File: {p}\n" for p in paths) + "*** End Patch", api=1)


@pytest.mark.parametrize("path", [_OUTSIDE, "../other/a.txt"])
def test_a_patch_deleting_a_file_outside_the_project_is_asked_about_in_2_and_refused_in_1(someone, path):
    out = opencode_hook.decide(_gone("src/a.ts", path))
    assert out["decision"] == "ask" and out["reason"].startswith("Boxdawn guard: `patch` reaches outside the project"), out
    assert out["decision"] == opencode_hook.decide(_call(f"rm {path}".replace("\\", "/")))["decision"]
    out = opencode_hook.decide(_gone("src/a.ts", path, api=1))
    assert out["decision"] == "deny" and "`apply_patch` reaches outside the project" in out["reason"], out


@pytest.mark.parametrize("api", [1, 2])
def test_a_patch_deleting_a_file_of_the_project_gets_no_answer(someone, api):
    assert opencode_hook.decide(_gone("src/a.ts", "what[1]?.txt", api=api)) is None


def test_a_file_outside_that_a_change_does_not_say_it_deletes_gets_no_answer(someone):
    assert opencode_hook.decide(_edit([_OUTSIDE])) is None
    moved = f"*** Begin Patch\n*** Update File: {_OUTSIDE}\n*** Move to: src/a.ts\n@@\n-a\n+b\n*** End Patch"
    assert opencode_hook.decide(_edit(patch=moved, api=1)) is None
    inside = f"*** Begin Patch\n*** Add File: notes.md\n+*** Delete File: {_OUTSIDE}\n*** End Patch"
    assert opencode_hook.decide(_edit(patch=inside, api=1)) is None


def test_deleting_an_opencode_config_keeps_its_answer(someone):
    out = opencode_hook.decide(_gone("opencode.json"))
    assert out["decision"] == "ask" and "OpenCode config" in out["reason"]
    out = opencode_hook.decide(_gone("opencode.json", api=1))
    assert out["decision"] == "deny" and opencode_hook._BY_HAND in out["reason"]


def test_1_settles_what_is_asked_about_a_deleted_file_as_it_does_for_the_shell(monkeypatch):
    for line, wanted in ((["opencode"], None), (["opencode", "run", "go"], "deny")):
        monkeypatch.setattr(opencode_hook, "_opencode_command_line", lambda line=line: line)
        for call in (_gone(".claude/settings.json", api=1), _call("rm .claude/settings.json", api=1)):
            assert (opencode_hook.decide(call) or {}).get("decision") == wanted, (line, call)


@pytest.mark.parametrize("deleted", ["a.txt", [None], {"a": 1}])
def test_deleted_files_it_cannot_read_are_denied(someone, deleted):
    assert opencode_hook.decide({**_edit(["a.txt"]), "deleted": deleted})["decision"] == "deny"


def test_the_global_folder_is_read_from_the_session(monkeypatch, someone, tmp_path):
    monkeypatch.setenv("OPENCODE_CONFIG_DIR", str(tmp_path / "ocd"))
    assert opencode_hook.decide(_edit([str(tmp_path / "ocd" / "plugins" / "x.js")]))["decision"] == "ask"
    assert opencode_hook.decide(_edit([str(tmp_path / "ocd" / "agents" / "x.md")])) is None


@pytest.mark.parametrize("payload", [
    {"host": "opencode", "api": 2, "kind": "edit", "paths": "opencode.json", "cwd": _CWD},
    {"host": "opencode", "api": 2, "kind": "edit", "paths": [None], "cwd": _CWD},
    {"host": "opencode", "api": 1, "kind": "edit", "patch": 5, "cwd": _CWD},
    {"host": "opencode", "api": 2, "kind": "edit", "paths": ["a"], "cwd": " "},
])
def test_a_change_it_cannot_read_is_denied(payload):
    assert opencode_hook.decide(payload)["decision"] == "deny"


def test_an_ordinary_change_does_not_load_the_judging_code():
    code = ("import json, sys; from boxdawn_guard import opencode_hook; "
            "out = opencode_hook.decide(json.loads(sys.argv[1])); "
            "print(out, 'boxdawn_guard.command_guard' in sys.modules, 'boxdawn_guard.command_hook' in sys.modules)")
    r = subprocess.run([sys.executable, "-c", code, json.dumps(_edit(["src/a.ts"]))], capture_output=True,
                       text=True, cwd=_ROOT, check=True)
    assert r.stdout.split() == ["None", "False", "False"]


@pytest.mark.parametrize("command", [
    "echo '{}' > opencode.json", "echo x > .opencode/opencode.jsonc", "rm opencode.json", "mv a.json opencode.jsonc",
    "cp x.js .opencode/plugins/y.js", "rm -rf .opencode", "rm -rf .opencode/plugins", "tee sub/opencode.json < x",
    "echo x > OpenCode.JSON",
    # 12-08 review: into a plugin folder first, a Windows name's dot at the end, tools, the global folder
    "cd .opencode/plugins && echo x > evil.ts", "cd .opencode && cp /tmp/e.ts plugins/e.ts",
    "echo x > 'opencode.json.'", "cp x.ts .opencode/tools/y.ts", "cp x.js .opencode/plugins/",
    "echo '{}' > ~/.config/opencode/config.json", "cp a.js ~/.config/opencode/plugins/",
])
def test_a_shell_command_writing_an_opencode_config_asks(someone, command):
    out = opencode_hook.decide(_call(command))
    assert out["decision"] == "ask" and "OpenCode config" in out["reason"], out


def test_a_shell_command_writing_in_the_global_folder_by_its_full_path_asks(someone):
    home = _HOME.replace("\\", "/")
    out = opencode_hook.decide(_call(f"echo x > {home}/.config/opencode/plugins/a.js"))
    assert out["decision"] == "ask" and "OpenCode config" in out["reason"], out


def test_a_shell_command_in_a_plugin_folder_the_model_names_asks(someone):
    project = os.path.join(_HOME, "work", "proj")
    out = opencode_hook.decide(_call("echo x > evil.ts", cwd=os.path.join(project, ".opencode", "plugins"),
                                     project=project))
    assert out["decision"] == "ask" and "OpenCode config" in out["reason"], out


@pytest.mark.parametrize("command", ["echo x > notes.txt", "cat opencode.json", "cp opencode.json /tmp/x.json",
                                     "rm -f out/*", "rm -f *.json", "rm -rf .opencode/agents/*"])
def test_a_shell_command_not_writing_one_does_not_ask(someone, command):
    # `rm -f *.json` in a project folder that is not there asks for another reason.
    assert "OpenCode" not in (opencode_hook.decide(_call(command)) or {}).get("reason", "")


@pytest.mark.skipif(os.name != "nt", reason="PowerShell's rules judge on Windows")
@pytest.mark.parametrize("command", ["Set-Content opencode.json '{}'", "Remove-Item -Recurse .opencode",
                                     "Copy-Item x.js .opencode\\plugins\\y.js", "'{}' | Out-File sub\\opencode.jsonc",
                                     "Set-Location .opencode\\plugins; Set-Content evil.ts 'x'",
                                     "Set-Content 'opencode.json.' '{}'"])
def test_a_powershell_command_writing_an_opencode_config_asks(monkeypatch, someone, command):
    monkeypatch.setattr(codex_hook, "_SHELLS", ("PowerShell", "Bash"))
    out = opencode_hook.decide(_call(command))
    assert out["decision"] == "ask" and "OpenCode config" in out["reason"], out


@pytest.mark.parametrize("command", ['cd "$D" && rm -f *.json', 'cd "$D" && rm -rf .open*', 'cd "$D" && tee *.jsonc < x'])
def test_a_glob_in_a_folder_known_only_at_run_time_counts_for_what_it_may_match(monkeypatch, tmp_path, command):
    from boxdawn_guard.command_guard import evaluate
    from boxdawn_guard.command_rules_source import default_command_rules
    monkeypatch.setenv("BDX_GUARD_HOST", "opencode")
    v = evaluate(command, cwd=tmp_path.as_posix(), home=tmp_path.as_posix(), rules=default_command_rules())
    assert "opencode.settings" in {f.rule for f in v.findings}, v.reasons


@pytest.mark.parametrize("command", ["rm -f *.json", "rm -f ./*", "rm -rf .opencode/*", "rm -f */opencode.jsonc"])
def test_a_glob_asks_for_the_opencode_config_it_matches(someone, tmp_path, command):
    (tmp_path / "out").mkdir()
    (tmp_path / "out" / "a.json").write_text("{}", encoding="utf-8")
    assert opencode_hook.decide(_call("rm -f out/*", cwd=str(tmp_path))) is None
    (tmp_path / "opencode.json").write_text("{}", encoding="utf-8")
    (tmp_path / ".opencode").mkdir()
    (tmp_path / ".opencode" / "plugins").mkdir()
    (tmp_path / "sub").mkdir()
    (tmp_path / "sub" / "opencode.jsonc").write_text("{}", encoding="utf-8")
    out = opencode_hook.decide(_call(command, cwd=str(tmp_path)))
    assert out["decision"] == "ask" and "OpenCode config" in out["reason"], out


def test_claude_code_asks_about_an_opencode_config_as_its_file_tools_do():
    # Until the shell was asked what a file tool is (`settings_paths.writes_for_another`), this line got no
    # decision in Claude Code, while `Write` of the same file was asked about.
    out = command_hook.decide({"tool_name": "Bash", "tool_input": {"command": "echo x > opencode.json"},
                               "cwd": _CWD, "permission_mode": "default"})
    assert out["hookSpecificOutput"]["permissionDecision"] == "ask"
    assert command_hook.last_rules() == {"opencode.settings"}


# --- inputs the guard cannot read ---------------------------------------------------------------

@pytest.mark.parametrize("payload", [
    {},
    {"host": "codex", "api": 2, "kind": "shell", "command": "echo", "cwd": _CWD},
    {"host": "opencode", "api": 3, "kind": "shell", "command": "echo", "cwd": _CWD},
    {"host": "opencode", "api": 2, "kind": "read", "command": "echo", "cwd": _CWD},
    {"host": "opencode", "api": 2, "kind": "shell", "command": None, "cwd": _CWD},
    {"host": "opencode", "api": 2, "kind": "shell", "command": "echo", "cwd": "", "project": _CWD},
    {"host": "opencode", "api": 2, "kind": "shell", "command": "echo", "cwd": _CWD},
    {"host": "opencode", "api": 2, "kind": "shell", "command": "echo", "cwd": _CWD, "project": " "},
])
def test_an_input_it_cannot_read_is_denied(payload):
    assert opencode_hook.decide(payload)["decision"] == "deny"


def test_main_answers_json_and_denies_on_garbage(monkeypatch, capsys, someone):
    assert _run(monkeypatch, capsys, json.dumps(_call("echo hi"))) is None
    assert _run(monkeypatch, capsys, "\ufeff" + json.dumps(_call("git push --force origin main")))["decision"] == "deny"
    assert _run(monkeypatch, capsys, "not json")["decision"] == "deny"
    assert _run(monkeypatch, capsys, "[1]")["decision"] == "deny"


def test_main_denies_when_the_guard_breaks(monkeypatch, capsys):
    def broken(payload):
        raise RuntimeError("x")
    monkeypatch.setattr(opencode_hook, "decide", broken)
    out = _run(monkeypatch, capsys, json.dumps(_call("echo hi")))
    assert out == {"decision": "deny", "reason": "Boxdawn guard: failed (RuntimeError); refusing"}


# --- who is there in 1.x ------------------------------------------------------------------------

@pytest.mark.parametrize("argv, nobody_there", [
    (None, True),                                            # no OpenCode found above: unknown
    (["opencode"], False),                                   # the TUI
    (["/usr/local/bin/opencode", "./proj"], False),
    (["opencode", "--model", "x/y"], False),
    (["opencode", "--auto"], True),                          # 1.19.6: auto-approves every ask
    (["opencode", "--yolo"], True),                          # the same switch, hidden names
    (["opencode", "--dangerously-skip-permissions"], True),
    (["opencode", "--auto=true"], True),
    (["opencode", "--auto=false"], False),
    (["opencode", "run", "go"], True),                       # no TUI: nobody to answer
    (["opencode", "run", "-i", "go"], True),                 # 1.19.6 reads `-i` for nothing
    (["opencode", "run", "--interactive", "--auto"], True),
    (["opencode", "--mini"], False),                         # the interactive one
    (["opencode", "serve", "--port", "4096"], True),         # a server: unknown who answers
    (["opencode", "--", "run"], False),                      # after `--` it is the message
])
def test_who_is_there_in_1(argv, nobody_there):
    assert opencode_hook._nobody_there(argv) is nobody_there


def test_the_nearest_opencode_above_is_read(monkeypatch):
    lines = [["C:\\Program Files\\nodejs\\node.exe", "opencode.js"], ["C:\\x\\opencode.exe", "run", "--auto"],
             ["opencode", "tui"]]
    monkeypatch.setattr(ancestors, "command_lines", lambda limit=10: lines)
    assert opencode_hook._opencode_command_line() == ["C:\\x\\opencode.exe", "run", "--auto"]
    monkeypatch.setattr(ancestors, "command_lines", lambda limit=10: [["bash"], ["node", "x"]])
    assert opencode_hook._opencode_command_line() is None


# --- the npm packages ---------------------------------------------------------------------------

def test_the_npm_package_version_is_the_plugin_version():
    with open(os.path.join(_ROOT, "plugin", ".claude-plugin", "plugin.json"), encoding="utf-8") as f:
        version = json.load(f)["version"]
    with open(os.path.join(_ROOT, "plugin-opencode", "package.json"), encoding="utf-8") as f:
        package = json.load(f)
    assert package["version"] == version
    assert set(package["optionalDependencies"].values()) == {version}
    assert set(package["optionalDependencies"]) == {
        f"{package['name']}-{p}" for p in ("win32-x64", "darwin-arm64", "darwin-x64", "linux-x64", "linux-arm64")}
    assert not package.get("dependencies")  # `Plugin.define` returns its argument: nothing to install


def test_the_plugin_asks_this_program_by_its_entry_name():
    with open(os.path.join(_ROOT, "plugin-opencode", "index.js"), encoding="utf-8") as f:
        source = f.read()
    with open(os.path.join(_ROOT, "packaging", "guard_entry.py"), encoding="utf-8") as f:
        entry = f.read()
    assert '["opencode-hook"]' in source and '["opencode-hook"]' in entry
    with open(os.path.join(_ROOT, "plugin-opencode", "package.json"), encoding="utf-8") as f:
        name = json.load(f)["name"]
    scope, short = name.split("/")
    assert f'const SCOPE = "{scope}"' in source and f'const NAME = "{short}"' in source
