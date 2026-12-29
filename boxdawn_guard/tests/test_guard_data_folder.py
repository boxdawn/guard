"""In Copilot CLI, Factory Droid and Gemini CLI a file in this guard's data folder (`CLAUDE_PLUGIN_DATA`) turns
its snapshots off (`copilot_hook.UNDO_OFF`). There an agent's change to that folder asks as one to the host's
settings does (`copilot.settings`, `droid.settings`, `gemini.settings`), a file or folder made there by
`touch`, `mkdir`, `md` or `New-Item` too; in Droid the ask is a deny. Copilot's own file tools ask there. The
guard's prompt hooks, which make that file, are refused when the agent runs them (`copilot_hook.OWN_SWITCH`).
Claude Code keeps the folder elsewhere, and nothing changes there."""
from __future__ import annotations

import json
import os

import pytest

pytest.importorskip("tree_sitter_bash")

from boxdawn_guard import command_hook, copilot_hook, messages_ko  # noqa: E402
from boxdawn_guard.command_guard import evaluate  # noqa: E402
from boxdawn_guard.command_rules_source import default_command_rules  # noqa: E402

RULES = default_command_rules()
_helper = os.environ.get("BDX_PSPARSE")
needs_helper = pytest.mark.skipif(not (_helper and os.path.isfile(_helper)),
                                  reason="BDX_PSPARSE (bdxpsparse.exe) not built")


@pytest.fixture
def place(tmp_path, monkeypatch):
    """A project, a home and a data folder under it, as full paths of this machine (written with `/`)."""
    for name in ("proj", "home"):
        (tmp_path / name).mkdir()
    data = tmp_path / "home" / ".copilot" / "plugin-data" / "boxdawn" / "boxdawn-guard"
    (data / "current").mkdir(parents=True)
    monkeypatch.setenv("CLAUDE_PLUGIN_DATA", str(data))
    monkeypatch.setenv("CLAUDE_PLUGIN_OPTION_LANGUAGE", "English")
    return {k: str(v).replace("\\", "/") for k, v in
            (("cwd", tmp_path / "proj"), ("home", tmp_path / "home"), ("data", data))}


def rules(command, place):
    v = evaluate(command, cwd=place["cwd"], home=place["home"], rules=RULES)
    return v.decision, {f.rule for f in v.findings}


@pytest.mark.parametrize("command", [
    'touch "{data}/undo-off"',
    "touch {data}/undo-off",
    'touch -d yesterday "{data}/undo-off"',
    'mkdir "{data}/undo-off"',
    'mkdir -p "{data}/undo-off/x"',
    'mkdir -m 700 "{data}/undo-off"',
    'cd "{data}" && touch undo-off',
    'echo off > "{data}/undo-off"',
    'rm -rf "{data}/undo"',
    'cp x "{data}/undo-off"',
    'touch "{data}"/*',
])
def test_a_change_in_the_data_folder_asks_in_copilot(place, monkeypatch, command):
    monkeypatch.setenv("BDX_GUARD_HOST", "copilot")
    decision, found = rules(command.format(**place), place)
    assert decision in ("ask", "deny") and "copilot.settings" in found, command


@pytest.mark.parametrize("command", [
    "touch notes.txt",
    "mkdir -p build/out",
    'mkdir -p "{home}/.cache/x"',
    'touch "{home}/.copilot/plugin-data/boxdawn/other"',
    'touch "{data}x/undo-off"',
    "cat {data}/undo-off",
    "ls {data}",
])
def test_the_same_commands_elsewhere_are_left_alone(place, monkeypatch, command):
    monkeypatch.setenv("BDX_GUARD_HOST", "copilot")
    assert "copilot.settings" not in rules(command.format(**place), place)[1], command


@pytest.mark.parametrize("host", [None, "another"])  # OpenCode 2 holds its own now (test_opencode_undo)
def test_in_claude_code_and_other_hosts_nothing_changes(place, monkeypatch, host):
    if host:
        monkeypatch.setenv("BDX_GUARD_HOST", host)
    assert rules('touch "{data}/undo-off"'.format(**place), place) == (None, set())
    assert rules('mkdir "{data}/undo-off"'.format(**place), place) == (None, set())


def test_a_data_folder_that_is_not_a_full_path_is_not_judged(place, monkeypatch):
    monkeypatch.setenv("BDX_GUARD_HOST", "copilot")
    monkeypatch.setenv("CLAUDE_PLUGIN_DATA", "data")
    assert rules("touch data/undo-off", place) == (None, set())


@pytest.mark.parametrize("host", ["droid", "gemini"])
def test_droid_and_gemini_use_their_own_rule(place, monkeypatch, host):
    monkeypatch.setenv("BDX_GUARD_HOST", host)
    assert f"{host}.settings" in rules('touch "{data}/undo-off"'.format(**place), place)[1]


@needs_helper
@pytest.mark.parametrize("command", [
    "New-Item -ItemType File '{data}/undo-off'",
    "New-Item -Path '{data}' -Name undo-off -ItemType File",
    "ni '{data}/undo-off'",
    "mkdir '{data}/undo-off'",
    "md '{data}/undo-off'",
])
def test_powershell_makes_a_file_in_the_data_folder(place, monkeypatch, command):
    from boxdawn_guard.powershell_guard import evaluate_powershell
    monkeypatch.setenv("BDX_GUARD_HOST", "copilot")
    v = evaluate_powershell(command.format(**place), cwd=place["cwd"], home=place["home"], rules=RULES)
    assert "copilot.settings" in {f.rule for f in v.findings}, command
    v = evaluate_powershell("New-Item -ItemType Directory build", cwd=place["cwd"], home=place["home"], rules=RULES)
    assert v.decision is None


def copilot(tool, args, place):
    return copilot_hook.decide({"toolName": tool, "toolArgs": args if isinstance(args, str) else json.dumps(args),
                                "cwd": place["cwd"]})


def test_copilot_asks_for_a_shell_line_that_makes_the_file(place):
    out = copilot("bash", {"command": 'touch "{data}/undo-off"'.format(**place)}, place)
    assert out["permissionDecision"] == "ask"
    assert "in this guard's data folder" in out["permissionDecisionReason"]


@pytest.mark.parametrize("tool,args", [
    ("create", {"path": "{data}/undo-off", "file_text": "off"}),
    ("edit", {"path": "{data}/undo-off", "old_str": "", "new_str": "off"}),
    ("str_replace_editor", {"command": "create", "path": "{data}/undo-off", "file_text": "off"}),
    ("apply_patch", "*** Begin Patch\n*** Add File: {data}/undo-off\n+off\n*** End Patch\n"),
    ("apply_patch", {"input": "*** Begin Patch\n*** Delete File: {data}/undo/x\n*** End Patch\n"}),
])
def test_copilots_file_tools_ask_in_the_data_folder(place, tool, args):
    args = args.format(**place) if isinstance(args, str) else {k: v.format(**place) for k, v in args.items()}
    out = copilot(tool, args, place)
    assert out["permissionDecision"] == "ask", tool
    assert f"`{tool}` changes " in out["permissionDecisionReason"]


@pytest.mark.parametrize("tool,args", [
    ("create", {"path": "notes.txt", "file_text": "x"}),
    ("str_replace_editor", {"command": "view", "path": "{data}/undo-off"}),
    ("apply_patch", {"input": "*** Begin Patch\n*** Add File: notes.txt\n+x\n*** End Patch\n"}),
    ("view", {"path": "{data}/undo-off"}),
])
def test_copilots_file_tools_elsewhere_get_no_decision(place, tool, args):
    assert copilot(tool, {k: v.format(**place) for k, v in args.items()}, place) is None


@pytest.mark.parametrize("command", [
    '"{data}/current/bdxguard.exe" copilot-prompt < p.json',
    "echo '{{\"prompt\": \"x\"}}' | bdxguard copilot-prompt",
    "bdxguard droid-prompt",
    "BDXGUARD COPILOT-PROMPT",
    "bdxguard gemini-undo off",  # one pattern for every host that has the file
])
def test_copilot_refuses_the_guards_own_prompt_hook(place, command):
    out = copilot("bash", {"command": command.format(**place)}, place)
    assert out["permissionDecision"] == "deny", command
    assert "`/boxdawn-guard:undo off`" in out["permissionDecisionReason"]


@pytest.mark.parametrize("command", ["copilot --help", "echo copilot-promptx", "ls my-copilot-prompt", "gh copilot"])
def test_other_lines_with_the_word_are_left_alone(place, command):
    assert copilot("bash", {"command": command}, place) is None


def droid(tool, place, **tool_input):
    return command_hook.decide({"session_id": "s", "cwd": place["cwd"], "permission_mode": "auto-high",
                                "hook_event_name": "PreToolUse", "tool_name": tool, "tool_input": tool_input})


@pytest.fixture
def droid_place(place, monkeypatch):
    monkeypatch.setattr(command_hook, "_DROID_POWERSHELL", False)
    return place


def test_droid_refuses_a_shell_line_that_makes_the_file(droid_place):
    out = droid("Execute", droid_place, command='touch "{data}/undo-off"'.format(**droid_place), summary="x")
    assert out["hookSpecificOutput"]["permissionDecision"] == "deny"
    assert "droid.settings" in command_hook.last_rules()


def test_droid_refuses_the_guards_own_prompt_hook(droid_place):
    out = droid("Execute", droid_place, command='"{data}/current/bdxguard.exe" droid-prompt'.format(**droid_place),
                summary="x")
    assert out["hookSpecificOutput"]["permissionDecision"] == "deny"
    assert "`/undo off`" in out["hookSpecificOutput"]["permissionDecisionReason"]
    assert droid("Execute", droid_place, command="touch notes.txt", summary="x") is None


@pytest.fixture
def data_link(droid_place):
    """`lnk` in the project, a link to the data folder (a junction on Windows)."""
    link = os.path.join(droid_place["cwd"], "lnk")
    try:
        if os.name == "nt":
            import _winapi
            _winapi.CreateJunction(droid_place["data"].replace("/", "\\"), link)
        else:
            os.symlink(droid_place["data"], link)
    except OSError as exc:  # pragma: no cover - a system that makes neither
        pytest.skip(f"no link: {exc}")
    return droid_place


@pytest.mark.parametrize("tool,args", [
    ("Create", {"file_path": "lnk/undo-off", "content": "off"}),
    ("Edit", {"file_path": "lnk/undo-off", "old_str": "", "new_str": "off"}),
    ("ApplyPatch", {"input": "*** Begin Patch\n*** Add File: lnk/undo-off\n+off\n*** End Patch\n"}),
    ("Create", {"file_path": "{data}/undo-off", "content": "off"}),
])
def test_droids_file_tools_are_refused_in_the_data_folder_through_a_link_too(data_link, tool, args):
    out = droid(tool, data_link, **{k: v.format(**data_link) for k, v in args.items()})
    assert out["hookSpecificOutput"]["permissionDecision"] == "deny", tool
    assert "in this guard's data folder" in out["hookSpecificOutput"]["permissionDecisionReason"]
    assert "droid.settings" in command_hook.last_rules()


@pytest.mark.parametrize("mode", sorted(command_hook._DROID_MODES))
@pytest.mark.parametrize("tool,args", [
    ("Create", {"file_path": "{data}/undo-off", "content": "off"}),
    ("Edit", {"file_path": "{data}/undo-off", "old_str": "", "new_str": "off"}),
    ("ApplyPatch", {"input": "*** Begin Patch\n*** Add File: {data}/undo-off\n+off\n*** End Patch\n"}),
])
def test_droids_file_tools_in_the_data_folder_are_refused_at_every_autonomy(droid_place, mode, tool, args):
    # By the host's rule now (`droid.settings`, once `claude.settings`): Droid cannot ask, so the ask is a deny
    # whatever the rule, and no snapshot stands in for it there.
    out = command_hook.decide({"session_id": "s", "cwd": droid_place["cwd"], "permission_mode": mode,
                               "hook_event_name": "PreToolUse", "tool_name": tool,
                               "tool_input": {k: v.format(**droid_place) for k, v in args.items()}})
    assert out["hookSpecificOutput"]["permissionDecision"] == "deny", (mode, tool)
    assert command_hook.last_rules() == {"droid.settings"}


def test_droids_file_tools_elsewhere_get_no_decision(data_link):
    assert droid("Create", data_link, file_path="notes.txt", content="x") is None
    assert droid("Edit", data_link, file_path="src/a.py", old_str="a", new_str="b") is None
    assert droid("Read", data_link, file_path="lnk/undo-off") is None


def test_claude_code_runs_the_prompt_hook_line_as_before(place):
    out = command_hook.decide({"tool_name": "Bash", "cwd": place["cwd"], "permission_mode": "default",
                               "tool_input": {"command": "bdxguard droid-prompt < p.json"}})
    assert out is None or out["hookSpecificOutput"]["permissionDecision"] != "deny"


def test_the_reasons_in_korean(place, monkeypatch):
    monkeypatch.setenv("CLAUDE_PLUGIN_OPTION_LANGUAGE", messages_ko.KOREAN)
    out = copilot("bash", {"command": 'touch "{data}/undo-off"'.format(**place)}, place)
    assert "차단기의 데이터 폴더 안입니다" in out["permissionDecisionReason"]
    out = copilot("create", {"path": "{data}/undo-off".format(**place)}, place)
    assert "차단기의 데이터 폴더 안을 바꿉니다" in out["permissionDecisionReason"]
    out = copilot("bash", {"command": "bdxguard copilot-prompt"}, place)
    assert "사본 뜨기를 끄거나 켭니다" in out["permissionDecisionReason"]
    assert "직접 치세요" in out["permissionDecisionReason"]
