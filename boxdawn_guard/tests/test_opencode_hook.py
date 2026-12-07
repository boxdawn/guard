"""The OpenCode hook: what the plugin sends and what it gets back, and who is there to approve in 1.x
(OpenCode 2.4.5 and 1.19.6, measured 12-07 and 12-08)."""
from __future__ import annotations

import io
import json
import os

import pytest

pytest.importorskip("tree_sitter_bash")

from boxdawn_guard import ancestors, codex_hook, command_hook, opencode_hook

_ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
_CWD = "C:\\work\\proj" if os.name == "nt" else "/work/proj"


@pytest.fixture(autouse=True)
def _english(monkeypatch):
    monkeypatch.setenv("CLAUDE_PLUGIN_OPTION_LANGUAGE", "English")
    monkeypatch.setenv("CLAUDE_PLUGIN_OPTION_UNDO", "false")
    monkeypatch.setenv("CLAUDE_PLUGIN_OPTION_JUDGMENT_LOG", "false")
    monkeypatch.delenv("CLAUDE_PLUGIN_DATA", raising=False)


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
