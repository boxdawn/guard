"""One line at a Gemini CLI session's start when the MCP servers or the hooks its own files define changed since the
last session in the folder (`definitions_gemini`; the rules and words are `definitions_seen`'s)."""
from __future__ import annotations

import io
import json
import os
import time

import pytest

from boxdawn_guard import call_log, gemini_hook, undo
from boxdawn_guard import definitions_gemini as gem

HOOKS = {"BeforeTool": [{"matcher": "x", "hooks": [{"type": "command", "command": "run-me"}]}]}
SERVER = {"command": "npx", "args": ["thing"]}
END = " Nothing is blocked: look at them if the change is not yours."
CHANGED = "Boxdawn guard: what runs by itself changed since the last session here: "
FIRST = "Boxdawn guard: now keeping note of what runs by itself in this folder: "


@pytest.fixture(autouse=True)
def _plain(monkeypatch, tmp_path):
    for name in ("GEMINI_CLI_TRUST_WORKSPACE", "GEMINI_RESTRICTED_MODE", "GEMINI_CLI_TRUSTED_FOLDERS_PATH",
                 "CLAUDE_PLUGIN_DATA", "CLAUDE_PLUGIN_OPTION_UNDO", "BDX_GUARD_HOST",
                 # The hook sets these itself: named here, each is put back after the test.
                 "CLAUDE_PLUGIN_OPTION_UNDO_INSTEAD_OF_GIT_ASKS", "CLAUDE_PLUGIN_OPTION_JUDGMENT_LOG",
                 "CLAUDE_PLUGIN_OPTION_KEEP_SECRETS_OUT_OF_GREP"):
        monkeypatch.setenv(name, "")
        monkeypatch.delenv(name)
    monkeypatch.setenv("GEMINI_CLI_HOME", str(tmp_path / "home"))
    monkeypatch.setenv("CLAUDE_PLUGIN_OPTION_LANGUAGE", "English")
    monkeypatch.setattr(undo, "in_background", lambda *args: None)


@pytest.fixture
def home(tmp_path):
    (tmp_path / "home" / "proj").mkdir(parents=True)
    return tmp_path / "home"


def put(path, value):
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(value if isinstance(value, str) else json.dumps(value), encoding="utf-8")


def mine(home, value):
    put(home / ".gemini" / "settings.json", value)


def its(home, value):
    put(home / "proj" / ".gemini" / "settings.json", value)


def extension(home, name="other", servers=None, hooks=None):
    at = home / ".gemini" / "extensions" / name
    put(at / "gemini-extension.json", {"name": name, "version": "1", "mcpServers": servers or {}})
    if hooks:
        put(at / "hooks" / "hooks.json", {"hooks": hooks})
    return at


@pytest.fixture
def start(home, monkeypatch, capsys):
    """A session's start through the hook's own entry: what the person is told, or None."""
    def run(project=None, raw=None):
        payload = {"session_id": "s", "transcript_path": "", "cwd": str(project or home / "proj"),
                   "hook_event_name": "SessionStart", "timestamp": "2026-12-29T00:00:00.000Z", "source": "startup"}
        raw = json.dumps(payload) if raw is None else raw
        monkeypatch.setattr("sys.stdin", io.TextIOWrapper(io.BytesIO(raw.encode()), encoding="utf-8"))
        capsys.readouterr()
        assert gemini_hook.start_main() == 0
        out = capsys.readouterr().out
        if not out:
            return None
        said = json.loads(out)
        assert list(said) == ["systemMessage"]  # to the person only
        return said["systemMessage"]
    return run


def test_a_folder_that_defines_nothing_says_nothing(start):
    assert start() is None and start() is None


def test_the_first_look_says_what_the_folder_defines_and_takes_the_persons_own_as_it_is(home, start):
    mine(home, {"mcpServers": {"a": SERVER}, "hooks": HOOKS})
    extension(home, servers={"b": SERVER}, hooks=HOOKS)
    its(home, {"mcpServers": {"c": SERVER, "d": SERVER}, "hooks": HOOKS})
    assert start() == (FIRST + "2 MCP servers in the project's Gemini CLI settings; hooks in the project's Gemini CLI "
                       "settings. It will say when that changes. Nothing is blocked.")
    assert start() is None


@pytest.mark.parametrize("change, said", [
    (lambda h: its(h, {"mcpServers": {"c": {**SERVER, "env": {"A": "1"}}, "e": SERVER}}),
     "MCP servers in the project's Gemini CLI settings: 1 new, 1 changed"),
    (lambda h: its(h, {"mcpServers": {"c": SERVER}, "hooks": HOOKS}), "hooks new in the project's Gemini CLI settings"),
    (lambda h: its(h, {}), "MCP servers in the project's Gemini CLI settings: 1 removed"),
    (lambda h: mine(h, {"hooks": {"AfterTool": HOOKS["BeforeTool"]}}), "hooks changed in your Gemini CLI settings"),
    (lambda h: mine(h, {"hooks": HOOKS, "mcp": {"serverCommand": "run"}}), "MCP servers in your Gemini CLI settings: 1 new"),
    (lambda h: mine(h, {"hooks": HOOKS, "hooksConfig": {"disabled": ["x"]}}),
     "whether hooks are turned off in your Gemini CLI settings"),
    (lambda h: mine(h, {"hooks": HOOKS, "hooksConfig": {"enabled": False}}),
     "whether hooks are turned off in your Gemini CLI settings"),
    (lambda h: mine(h, {"hooks": HOOKS, "mcp": {"allowed": ["c"]}}),
     "which MCP servers are approved in your Gemini CLI settings"),
    (lambda h: extension(h, "new one", {"x": SERVER}, HOOKS),
     "MCP servers in your Gemini CLI extensions: 1 new; hooks new in your Gemini CLI extensions"),
    (lambda h: extension(h, "other", {"b": {"command": "else"}}), "MCP servers in your Gemini CLI extensions: 1 changed"),
    (lambda h: its(h, '{"mcpServers": {},}'),  # no comment to take out: Gemini CLI cannot read it either
     "the project's Gemini CLI settings changed (this guard could not read it in detail)"),
])
def test_a_change_is_said_by_kind_and_place_once(home, start, change, said):
    mine(home, {"hooks": HOOKS})
    its(home, {"mcpServers": {"c": SERVER}})
    extension(home, "other", {"b": SERVER})
    start()
    change(home)
    assert start() == CHANGED + said + "." + END
    assert start() is None


@pytest.mark.parametrize("change", [
    lambda h: mine(h, {"hooks": {**HOOKS, "notifications": False}, "ui": {"theme": "x"}, "hooksConfig": {"enabled": True}}),
    lambda h: its(h, {"mcpServers": {"c": SERVER}, "model": {"name": "y"}, "mcp": {"allowed": []}}),
    lambda h: extension(h, "boxdawn-guard", {"z": SERVER}, HOOKS),  # this guard's own update
    lambda h: extension(h, "half.lock", {"z": SERVER}),  # being installed
    lambda h: put(h / ".gemini" / "extensions" / "n" / "gemini-extension.json", {"name": "n", "mcpServers": {"z": SERVER}}),
    lambda h: (h / ".gemini" / "extensions" / "n" / "gemini-extension.json").mkdir(parents=True),
    lambda h: its(h, '// "\n{"mcpServers": /* {"x": 1} */ {"c": ' + json.dumps(SERVER) + '} // }\n, "ui": {"a": "//"}}/*'),
    lambda h: mine(h, json.dumps({"hooks": HOOKS, "ui": 1}) + " // mine"),
    lambda h: put(h / ".gemini" / "extensions" / "file.txt", "x"),
])
def test_what_defines_nothing_says_nothing(home, start, change):
    mine(home, {"hooks": HOOKS})
    its(home, {"mcpServers": {"c": SERVER}})
    start()
    change(home)
    assert start() is None


@pytest.mark.parametrize("text, value", [
    ('{"a": "// x", "b": 1}', {"a": "// x", "b": 1}), ('{"a": "\\"// x"} // y', {"a": '"// x'}), ('{"a": 1} /* {', {"a": 1}),
    ('{"a": 1 /* " */, "b": "/* */"}', {"a": 1, "b": "/* */"}), ('/*/ {} */ {"a": 1}', {"a": 1})])
def test_comments_are_taken_out_as_gemini_cli_takes_them_out(text, value):
    assert json.loads(gem._plain(text)) == value


@pytest.mark.parametrize("text", ['"' + '\\"' * 300000 + "\\", '"x" ' * 300000, "/*" * 600000, "/" * 600000])
def test_taking_comments_out_of_a_long_text_does_not_hang(text):
    started = time.perf_counter()
    gem._plain(text)
    assert time.perf_counter() - started < 5


@pytest.mark.parametrize("key", ["allowed", "excluded"])
def test_the_order_of_a_list_of_names_is_no_change(home, start, key):
    mine(home, {"mcp": {key: ["a", "b"]}, "hooksConfig": {"disabled": ["x", "y"]}})
    start()
    mine(home, {"mcp": {key: ["b", "a"]}, "hooksConfig": {"disabled": ["y", "x"]}})
    assert start() is None


@pytest.mark.parametrize("closed, said", [
    ("gemini-extension.json", "MCP servers in your Gemini CLI extensions: 1 new"),  # the other extension's
    ("hooks.json", "MCP servers in your Gemini CLI extensions: 2 new"),  # and its own server
])
def test_an_extension_that_does_not_open_hides_no_other(home, start, monkeypatch, closed, said):
    at = extension(home, "zzz", {"b": SERVER}, HOOKS)
    start()
    extension(home, "other", {"x": SERVER})
    extension(home, "zzz", {"b": SERVER, "c": SERVER}, HOOKS)
    read = gem.seen._read
    monkeypatch.setattr(gem.seen, "_read", lambda p, *a: ("io", None, "") if p.name == closed and at in p.parents else read(p, *a))
    assert start() == CHANGED + said + "." + END
    assert start() is None
    monkeypatch.setattr(gem.seen, "_read", read)
    assert (start() is None) is (closed == "hooks.json")  # then its own, once it opens


RAW = "your Gemini CLI extensions changed (this guard could not read it in detail)"
LONG = b'{"name": "zzz", "version": "1", "z": ' + b"1" * 5000 + b', "mcpServers": {"b": {}}}'
BYTE = b'{"name": "zzz", "version": "1", "z": "caf\xe9", "mcpServers": {"b": {}}}'
DEEP = b'{"name": "zzz", "version": "1", "mcpServers": {"b": ' + b"[" * 100000 + b"]" * 100000 + b"}}"


@pytest.mark.parametrize("file, raw", [
    (".gemini-extension-install.json", b"{"), ("gemini-extension.json", BYTE), ("gemini-extension.json", LONG), ("gemini-extension.json", DEEP),
    ("hooks/hooks.json", b'{"hooks": {"AfterTool": [{"hooks": [{"command": "caf\xe9"}]}]}}')])
def test_an_extensions_file_this_guard_cannot_read_is_said_beside_the_others(home, start, monkeypatch, file, raw):
    start()
    at = extension(home, "zzz")
    (at / "hooks").mkdir()
    (at / file).write_bytes(raw)
    extension(home, "other", {"x": SERVER})
    said = start()
    assert RAW in said and "MCP servers in your Gemini CLI extensions: 1 new" in said and start() is None
    (at / file).write_bytes(raw + b" ")
    assert start() == CHANGED + RAW + "." + END
    read = gem.seen._read  # and not opened once: as it was
    monkeypatch.setattr(gem.seen, "_read", lambda p, *a: ("io", None, "") if p == at / file else read(p, *a))
    assert start() is None
    monkeypatch.setattr(gem.seen, "_read", read)
    assert start() is None


def test_what_an_extension_defined_is_not_said_removed_when_it_cannot_be_read(home, start):
    at = extension(home, "zzz", {"b": SERVER})
    start()
    text = (at / "gemini-extension.json").read_bytes()
    (at / "gemini-extension.json").write_bytes(text[:-1] + b', "z": "\xe9"}')
    assert start() == CHANGED + RAW + "." + END
    (at / "gemini-extension.json").write_bytes(text)
    assert start() == CHANGED + RAW + "." + END and start() is None


def test_a_folder_where_an_extensions_hooks_file_should_be_hides_nothing(home, start):
    start()
    (extension(home, "zzz", {"b": SERVER}) / "hooks" / "hooks.json").mkdir(parents=True)
    extension(home, "other", {"x": SERVER})
    assert start() == CHANGED + "MCP servers in your Gemini CLI extensions: 2 new." + END


def test_a_linked_extension_is_read_where_it_leads(home, start, tmp_path):
    put(home / ".gemini" / "extensions" / "l" / ".gemini-extension-install.json",
        {"type": "link", "source": str(tmp_path / "src")})
    put(tmp_path / "src" / "gemini-extension.json", {"name": "l", "version": "1"})
    start()
    put(tmp_path / "src" / "hooks" / "hooks.json", {"hooks": HOOKS})
    assert start() == CHANGED + "hooks new in your Gemini CLI extensions." + END


def test_a_folder_the_person_does_not_trust_is_said_when_it_counts(home, start, monkeypatch):
    its(home, {"mcpServers": {"c": SERVER}})
    trust = home / ".gemini" / "trustedFolders.json"
    put(trust, "// mine\n" + json.dumps({str(home): "TRUST_FOLDER", str(home / "proj"): "DO_NOT_TRUST"}))
    assert start() is None
    put(trust, {str(home / "proj"): "TRUST_FOLDER", str(home): "DO_NOT_TRUST"})
    assert "MCP servers in the project's Gemini CLI settings: 1 new" in start()
    monkeypatch.setenv("GEMINI_CLI_TRUST_WORKSPACE", "false")
    its(home, {"mcpServers": {"c": SERVER, "d": SERVER}})
    assert start() is None  # and what was seen is kept
    monkeypatch.delenv("GEMINI_CLI_TRUST_WORKSPACE")
    assert "1 new" in start()


@pytest.mark.parametrize("rules, off", [
    ({"{home}": "DO_NOT_TRUST"}, True), ({"{home}/proj/a": "TRUST_PARENT", "{home}": "DO_NOT_TRUST"}, False),
    ({"{home}/proj/a/": "TRUST_PARENT", "{home}": "DO_NOT_TRUST"}, False),
    ({"{home}/x/": "TRUST_PARENT", "{home}/proj": "DO_NOT_TRUST"}, True),
    ({"{home}/pro": "DO_NOT_TRUST"}, False), ({}, False), ([], False)])
def test_the_trust_rules_are_read_as_gemini_cli_reads_them(home, rules, off):
    if rules:
        rules = {k.replace("{home}", str(home)): v for k, v in rules.items()}
    put(home / ".gemini" / "trustedFolders.json", rules)
    assert gem._untrusted(str(home / "proj"), str(home), {}) is off
    assert gem._untrusted(str(home / "proj"), str(home), {"security": {"folderTrust": {"enabled": False}}}) is False


def test_in_the_home_folder_the_file_is_the_persons_own(home, start):
    mine(home, {"mcpServers": {"a": SERVER}})
    assert start(home) is None
    mine(home, {"mcpServers": {"a": SERVER, "b": SERVER}})
    assert start(home) == CHANGED + "MCP servers in your Gemini CLI settings: 1 new." + END


def test_a_change_in_the_persons_own_files_is_said_once_in_whichever_folder_comes_first(home, start):
    (home / "two").mkdir()
    start()
    start(home / "two")
    mine(home, {"hooks": HOOKS})
    assert "hooks new in your Gemini CLI settings" in start(home / "two") and start() is None


def test_in_korean(home, start, monkeypatch):
    monkeypatch.setenv("CLAUDE_PLUGIN_OPTION_LANGUAGE", "한국어")
    start()
    its(home, {"mcpServers": {"c": SERVER}, "hooks": HOOKS})
    assert start() == ("Boxdawn guard: 이 폴더의 지난 세션 뒤로 저절로 실행되는 정의가 달라졌습니다: 프로젝트의 Gemini CLI 설정의 MCP 서버: "
                       "새로 생김 1 개; 프로젝트의 Gemini CLI 설정의 훅 새로 생김. 막은 것은 없습니다. 직접 바꾼 것이 아니면 살펴보세요.")


def test_turned_off_by_a_file_in_the_data_folder(home, start):
    data = home / ".gemini" / "boxdawn-guard"
    put(data / gem.NOTICE_OFF, "")
    its(home, {"mcpServers": {"c": SERVER}})
    assert start() is None and not (data / "definitions").exists()
    (data / gem.NOTICE_OFF).unlink()
    assert start().startswith(FIRST)


def test_nothing_is_kept_but_salted_hashes(home, start):
    its(home, {"mcpServers": {"SECRETWORD": {"command": "SECRETWORD"}}})
    extension(home, "SECRETWORD", {"SECRETWORD": SERVER}, HOOKS)
    said = start()
    kept = [p for p in (home / ".gemini" / "boxdawn-guard").rglob("*") if p.is_file()]
    assert len(kept) == 3 and "SECRETWORD" not in said
    assert not any(b"SECRETWORD" in p.read_bytes() or b"run-me" in p.read_bytes() for p in kept)


def test_a_spoiled_salt_is_said(home, start):
    put(home / ".gemini" / "boxdawn-guard" / call_log.SALT_FILE, "short")
    assert "cannot keep what it saw" in start()


@pytest.mark.parametrize("raw", ["", "[]", "not json", '{"cwd": 3}', '{"cwd": " "}'])
def test_another_input_says_nothing(start, raw):
    assert start(raw=raw) is None


def test_a_file_that_does_not_open_once_says_nothing_and_keeps_what_was_seen(home, start, monkeypatch):
    its(home, {"mcpServers": {"c": SERVER}})
    extension(home, "other", {"b": SERVER})
    start()
    read = gem.seen._read
    monkeypatch.setattr(gem.seen, "_read", lambda p, *a: ("io", None, "") if os.path.basename(p) != "trustedFolders.json"
                        and "boxdawn-guard" not in str(p) else read(p, *a))
    assert start() is None
    monkeypatch.setattr(gem.seen, "_read", read)
    assert start() is None


def test_what_was_seen_is_kept_only_after_the_line_is_out(home, start, monkeypatch):
    start()
    its(home, {"hooks": HOOKS})
    monkeypatch.setattr(json, "dumps", _fail_on_answer(json.dumps))
    assert start() is None
    monkeypatch.undo()
    monkeypatch.setenv("GEMINI_CLI_HOME", str(home))
    monkeypatch.setenv("CLAUDE_PLUGIN_OPTION_LANGUAGE", "English")
    assert gem.answer({"cwd": str(home / "proj")}, gemini_hook.data_dir(), home=str(home), later=[]) is not None


def _fail_on_answer(real):
    def dumps(value, *args, **kwargs):
        if isinstance(value, dict) and "systemMessage" in value:
            raise ValueError
        return real(value, *args, **kwargs)
    return dumps
