"""The Grok Build desktop (formerly Cursor) hooks: inputs and answers as measured on Cursor 3.28.7."""
from __future__ import annotations

import io
import json
import os

import pytest

pytest.importorskip("tree_sitter_bash")

from boxdawn_guard import command_hook, cursor_hook

_helper = os.environ.get("BDX_PSPARSE")
needs_helper = pytest.mark.skipif(not (_helper and os.path.isfile(_helper)),
                                  reason="BDX_PSPARSE (bdxpsparse.exe) not built")
_PLUGIN = os.path.join(os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__)))), "plugin")


@pytest.fixture(autouse=True)
def _no_project_env(monkeypatch, tmp_path):
    monkeypatch.delenv("CURSOR_PROJECT_DIR", raising=False)
    # The guard's folder for the app in the test's folder, snapshots off there: undo has its own tests
    # (test_cursor_undo.py). Set here, then unset: the hook sets them itself, and each is put back after.
    monkeypatch.setattr(cursor_hook, "data_dir", lambda: str(tmp_path / "cursor-data"))
    os.makedirs(str(tmp_path / "cursor-data"))
    open(os.path.join(str(tmp_path / "cursor-data"), "undo-off"), "w").close()
    for name in ("CLAUDE_PLUGIN_DATA", "CLAUDE_PLUGIN_OPTION_UNDO", "CLAUDE_PLUGIN_OPTION_UNDO_INSTEAD_OF_GIT_ASKS",
                 "CLAUDE_PLUGIN_OPTION_JUDGMENT_LOG", "CLAUDE_PROJECT_DIR"):
        monkeypatch.setenv(name, "")
        monkeypatch.delenv(name)


def _common(event, roots):
    return {"conversation_id": "c", "generation_id": "g", "model": "m", "hook_event_name": event,
            "cursor_version": "3.28.7", "workspace_roots": list(roots), "transcript_path": None}


def _shell(command, roots=("/C:/work/proj",)):
    return {**_common("beforeShellExecution", roots), "command": command, "cwd": "", "sandbox": False}


def _read(path, roots=("/C:/work/proj",)):
    return {**_common("beforeReadFile", roots), "file_path": path, "content": "X=1", "attachments": []}


def _run(monkeypatch, capsys, stdin):
    monkeypatch.setattr("sys.stdin", io.StringIO(stdin))
    assert cursor_hook.main() == 0
    return json.loads(capsys.readouterr().out)


def _verdicts(monkeypatch, by_shell, rules_by_shell=None):
    last = {"rules": frozenset()}

    def decide(payload):
        said = by_shell[payload["tool_name"]]
        last["rules"] = frozenset((rules_by_shell or {}).get(payload["tool_name"], ()))
        return None if said is None else {"hookSpecificOutput": {
            "permissionDecision": said, "permissionDecisionReason": f"Boxdawn guard: {payload['tool_name']}"}}
    monkeypatch.setattr(cursor_hook, "_SHELLS", tuple(by_shell))
    monkeypatch.setattr(command_hook, "decide", decide)
    monkeypatch.setattr(command_hook, "last_rules", lambda: last["rules"])


def test_a_denied_command_says_why_to_both_readers():
    out = cursor_hook.decide(_shell("rm -rf /"))
    assert out["permission"] == "deny"
    assert out["user_message"] == out["agent_message"]
    assert out["user_message"].startswith("Boxdawn guard: ")


def test_an_ordinary_command_is_allowed_out_loud(monkeypatch, capsys):
    # failClosed stops a hook that prints nothing, so no decision still has to answer.
    assert _run(monkeypatch, capsys, json.dumps(_shell("echo hello"))) == {"permission": "allow"}


@needs_helper
@pytest.mark.parametrize("command", [
    "Remove-Item -Recurse -Force C:\\Users\\someone\\Documents",
    "ri -r -fo C:\\Users\\someone\\Documents",
])
def test_powershell_rules_run_though_the_shell_is_not_named(monkeypatch, command):
    monkeypatch.setattr(cursor_hook, "_SHELLS", ("PowerShell", "Bash"))
    assert cursor_hook.decide(_shell(command))["permission"] == "deny"


def test_one_deny_among_the_shells_is_enough(monkeypatch):
    _verdicts(monkeypatch, {"PowerShell": None, "Bash": "deny"})
    assert cursor_hook.decide(_shell("anything")) == {
        "permission": "deny", "user_message": "Boxdawn guard: Bash", "agent_message": "Boxdawn guard: Bash"}


def test_an_ask_from_every_shell_asks(monkeypatch):
    _verdicts(monkeypatch, {"PowerShell": "ask", "Bash": "ask"})
    assert cursor_hook.decide(_shell("anything"))["permission"] == "ask"


def test_a_powershell_ask_on_a_line_it_read_asks_alone(monkeypatch):
    # Review 12-06: PowerShell runs the line, and the Bash rules read `.\.env` as harmless.
    _verdicts(monkeypatch, {"PowerShell": "ask", "Bash": None}, {"PowerShell": {"secret.read"}})
    assert cursor_hook.decide(_shell("anything"))["permission"] == "ask"


@pytest.mark.parametrize("by_shell, rules", [
    ({"PowerShell": "ask", "Bash": None}, {"PowerShell": {"parse.unreadable"}}),
    ({"PowerShell": None, "Bash": "ask"}, {"Bash": {"name.runtime"}}),
])
def test_an_ask_that_is_one_shell_not_reading_the_other_does_not(monkeypatch, by_shell, rules):
    # One set of rules asks about most commands written for the other shell.
    _verdicts(monkeypatch, by_shell, rules)
    assert cursor_hook.decide(_shell("anything")) == {"permission": "allow"}


@needs_helper
@pytest.mark.parametrize("command", ["Get-Content .\\.env", "type .\\.env", "Remove-Item -Recurse -Force .",
                                     "Get-Content .\\.env && echo done", "cat .e\\nv", "git reset --ha\\rd"])
def test_what_one_set_of_rules_alone_asks_about_is_asked(monkeypatch, tmp_path, command):
    # The last three: the second review of 12-06 (pwsh 7 syntax; a line written for bash).
    # Shipped in 0.4.30 as an allow (review of 12-06).
    (tmp_path / ".env").write_text("X=1", encoding="utf-8")
    monkeypatch.setattr(cursor_hook, "_SHELLS", ("PowerShell", "Bash"))
    out = cursor_hook.decide(_shell(command, roots=("/" + str(tmp_path).replace("\\", "/"),)))
    assert out["permission"] == "ask"


def test_one_shell_where_only_one_runs(monkeypatch):
    _verdicts(monkeypatch, {"Bash": "ask"})
    assert cursor_hook.decide(_shell("anything"))["permission"] == "ask"


def test_a_secret_file_read_is_denied_not_asked():
    # beforeReadFile takes only allow or deny: Claude Code's ask about a secret file is a deny here.
    out = cursor_hook.decide(_read("C:/work/proj/.env"))
    assert out["permission"] == "deny"
    assert out["user_message"].startswith("Boxdawn guard: ")


def test_an_ordinary_file_read_is_allowed():
    assert cursor_hook.decide(_read("C:/work/proj/src/app.py")) == {"permission": "allow"}


def test_a_read_goes_on_when_the_guard_fails(monkeypatch, capsys):
    def broken(_):
        raise RuntimeError("boom")

    monkeypatch.setattr(command_hook, "decide", broken)
    assert _run(monkeypatch, capsys, json.dumps(_read("C:/work/proj/.env"))) == {"permission": "allow"}


def test_another_event_is_let_through():
    assert cursor_hook.decide({**_common("afterFileEdit", ["/C:/work/proj"])}) == {"permission": "allow"}


@pytest.mark.parametrize("event", ["BeforeShellExecution", "beforeshellexecution", " beforeShellExecution",
                                   "beforeShellExecution\n", "BEFOREREADFILE", "beforeReadFile "])
def test_one_of_the_judged_events_written_another_way_is_refused(event, monkeypatch, capsys):
    """Not let through as another event would be: what it holds may be run, and it is not judged as one."""
    payload = {**_shell("echo hi"), "file_path": "/C:/work/proj/a.txt", "hook_event_name": event}
    assert cursor_hook.decide(payload)["permission"] == "deny"
    out = _run(monkeypatch, capsys, json.dumps(payload))
    assert out["permission"] == "deny" and "named the event" in out["agent_message"] + out.get("user_message", "")


@pytest.mark.parametrize("event", ["afterFileEdit", "beforeMCPExecution", "beforeShellExecution2", "before Shell Execution",
                                   "beforeSubmitPrompt", "stop"])
def test_an_event_of_another_name_is_let_through_as_before(event):
    assert cursor_hook.decide({**_shell("rm -rf ~"), "hook_event_name": event}) == {"permission": "allow"}


@pytest.mark.parametrize("event", [None, 3, ["beforeShellExecution"], "", "  "])
def test_an_input_that_does_not_say_which_event_it_is_is_refused(event, monkeypatch, capsys):
    """It may have come by the line for a command: what is in it is not judged, and it is not let through."""
    payload = _shell("rm -rf ~")
    payload["hook_event_name"] = event
    assert cursor_hook.decide(payload)["permission"] == "deny"
    del payload["hook_event_name"]
    out = _run(monkeypatch, capsys, json.dumps(payload))
    assert out["permission"] == "deny" and "which event" in out["agent_message"] + out.get("user_message", "")


@pytest.mark.parametrize("root, want", [
    ("/C:/Users/me/proj", "C:/Users/me/proj"),
    ("/c:/Users/me/proj", "c:/Users/me/proj"),
    ("/home/me/proj", "/home/me/proj"),
])
def test_workspace_roots_become_paths(root, want):
    assert cursor_hook._project(_shell("x", [root])) == want


def test_the_project_variable_comes_before_workspace_roots(monkeypatch):
    monkeypatch.setenv("CURSOR_PROJECT_DIR", "C:\\Users\\me\\한글폴더")
    assert cursor_hook._project(_shell("x", ["/C:/other"])) == "C:\\Users\\me\\한글폴더"


def test_a_cwd_from_the_app_comes_first(monkeypatch):
    monkeypatch.setenv("CURSOR_PROJECT_DIR", "C:\\Users\\me\\a")
    assert cursor_hook._project({**_shell("x"), "cwd": "C:\\Users\\me\\b"}) == "C:\\Users\\me\\b"


def test_the_plugin_folder_is_never_taken_for_the_project(monkeypatch):
    seen = {}
    monkeypatch.setattr(command_hook, "decide", lambda p: seen.update(p))
    cursor_hook.decide(_shell("echo hi"))
    assert seen["cwd"] == "C:/work/proj"


def test_no_project_is_refused():
    assert cursor_hook.decide(_shell("echo hi", []))["permission"] == "deny"


def test_no_record_and_no_snapshot_in_place_of_an_ask(monkeypatch):
    # Nothing in the app shows the record; the answers stay as they were with undo on (test_cursor_undo.py).
    monkeypatch.setattr(command_hook, "decide", lambda p: None)
    cursor_hook.decide(_shell("echo hi"))
    assert os.environ["CLAUDE_PLUGIN_OPTION_JUDGMENT_LOG"] == "false"
    assert os.environ["CLAUDE_PLUGIN_OPTION_UNDO_INSTEAD_OF_GIT_ASKS"] == "false"
    assert os.environ["CLAUDE_PLUGIN_OPTION_UNDO"] == "false"  # turned off in this file's folder


def test_a_bom_is_read(monkeypatch, capsys):
    class Bytes:
        buffer = io.BytesIO(b"\xef\xbb\xbf" + json.dumps(_shell("echo hi")).encode("utf-8"))

    monkeypatch.setattr("sys.stdin", Bytes)
    assert cursor_hook.main() == 0
    assert json.loads(capsys.readouterr().out) == {"permission": "allow"}


@pytest.mark.parametrize("stdin", ["not json", "[]"])
def test_broken_input_is_refused(monkeypatch, capsys, stdin):
    assert _run(monkeypatch, capsys, stdin)["permission"] == "deny"


def test_a_crash_in_the_rules_is_refused(monkeypatch, capsys):
    def broken(_):
        raise RuntimeError("boom")

    monkeypatch.setattr(command_hook, "decide", broken)
    assert _run(monkeypatch, capsys, json.dumps(_shell("echo hi")))["permission"] == "deny"


def test_no_command_is_refused():
    assert cursor_hook.decide({**_shell("x"), "command": None})["permission"] == "deny"


def test_the_address_of_the_person_is_not_read(monkeypatch, capsys):
    payload = {**_shell("rm -rf /"), "user_email": "someone@example.com"}
    assert "someone" not in json.dumps(_run(monkeypatch, capsys, json.dumps(payload)))


def test_the_app_reads_its_own_manifest_and_hooks():
    with open(os.path.join(_PLUGIN, ".cursor-plugin", "plugin.json"), encoding="utf-8") as f:
        manifest = json.load(f)
    assert manifest["name"] == "boxdawn-guard"
    # Not Claude Code's skills, which call its data folder: the app gives none (test_cursor_undo.py).
    assert manifest["skills"] == "./skills-cursor"
    with open(os.path.join(_PLUGIN, manifest["hooks"]), encoding="utf-8") as f:
        hooks = json.load(f)["hooks"]
    assert set(hooks) == {"sessionStart", "beforeShellExecution", "beforeReadFile"}
    for event, entries in hooks.items():
        (entry,) = entries
        # The desktop app fills in ${CLAUDE_PLUGIN_ROOT} as it does ${CURSOR_PLUGIN_ROOT} (read in its
        # code); Grok Build's terminal sets CLAUDE_PLUGIN_ROOT for a Claude plugin's hooks (measured 12-03).
        assert entry["command"] == '. "${CLAUDE_PLUGIN_ROOT}/scripts/cursor.ps1"'
        assert entry.get("failClosed", False) == (event == "beforeShellExecution")


def test_the_launcher_is_one_file_for_both_shells():
    with open(os.path.join(_PLUGIN, "scripts", "cursor.ps1"), "rb") as f:
        text = f.read()
    assert b"\r" not in text  # sh reads it too
    assert max(text) < 128  # Windows PowerShell reads a file without a BOM in the system code page
    assert text.startswith(b"echo `# <#` >/dev/null\n")
    assert text.count(b"cursor-hook") == 2
