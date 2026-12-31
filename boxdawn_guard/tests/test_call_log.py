"""The record of every tool call kept on this machine: one line per call that ran, no content in a
line, written by a hook that decides nothing and loads no judging code."""
from __future__ import annotations

import hashlib
import json
import os
import subprocess
import sys

import pytest

from boxdawn_guard import call_log, definitions_seen, settings_paths

ROOT = os.path.join(os.path.dirname(call_log.__file__), os.pardir)
ENTRY = os.path.join(ROOT, "packaging", "guard_entry.py")
NOW = 1798329600.0  # 2026-12-27 00:00 UTC
SECRET = "hunter2-PGPASSWORD"
PROJECT = "C:\\work\\proj" if os.name == "nt" else "/work/proj"
OUTSIDE = "C:\\Users\\me\\notes.txt" if os.name == "nt" else "/home/me/notes.txt"


def call(tool, tool_input, event="PostToolUse", **extra):
    return {"hook_event_name": event, "tool_name": tool, "tool_input": tool_input, "cwd": PROJECT,
            "session_id": "0f3c1e8a-1111-2222-3333-444455556666", "prompt_id": "p-1", "tool_use_id": "toolu_01",
            "permission_mode": "default", "transcript_path": f"/home/me/{SECRET}.jsonl", **extra}


@pytest.fixture(autouse=True)
def _settings(monkeypatch):
    for name in ("CLAUDE_PLUGIN_OPTION_CALL_LOG", "CLAUDE_PROJECT_DIR"):
        monkeypatch.delenv(name, raising=False)


def lines(data_dir):
    folder = data_dir / call_log.LOG_DIR
    return [json.loads(row) for p in sorted(folder.glob("*.jsonl")) for row in p.read_text("ascii").splitlines()] \
        if folder.is_dir() else []


@pytest.mark.parametrize("tool,kind,effect", [
    ("Bash", "shell", "run"), ("PowerShell", "shell", "run"), ("Read", "file_read", "read"), ("Grep", "search", "read"),
    ("Glob", "search", "read"), ("Write", "file_write", "write"), ("Edit", "file_write", "write"),
    ("WebFetch", "web", "read"), ("WebSearch", "web", "read"), ("Agent", "agent", "run"),
    ("mcp__gmail__send_message", "mcp", "unknown"), ("SomethingNew", "other", "unknown"),
])
def test_each_tool_has_its_kind(tool, kind, effect):
    line = call_log.entry(call(tool, {}), now=NOW)
    assert (line["kind"], line["effect"], line["tool"], line["phase"]) == (kind, effect, tool, "post")


def test_no_content_reaches_a_line(tmp_path):
    inputs = [
        call("Bash", {"command": f"PGPASSWORD={SECRET} psql", "description": SECRET}, tool_response={"stdout": SECRET}),
        call("Read", {"file_path": f"{PROJECT}/{SECRET}.env"}, tool_response=SECRET * 3),
        call("WebFetch", {"url": f"https://{SECRET}.example.com/{SECRET}?k={SECRET}", "prompt": SECRET},  # hashed
             tool_response={"result": SECRET, "url": f"https://{SECRET}.example.com/"}),
        call("mcp__db__query", {"sql": f"select '{SECRET}'"}, tool_response=[{"type": "text", "text": SECRET}],
             mcp_server={"name": "db", "source": "user"}),
        call("Bash", {"command": SECRET}, event="PostToolUseFailure", error=SECRET),
        call(f"mcp__x__{SECRET} with a space", {}),  # a name that is not a name: no line at all
        call("Bash", {}, session_id=f"{SECRET} {SECRET}", agent_type=SECRET, agent_id=f"{SECRET}\n"),
    ]
    for payload in inputs:
        call_log.record(str(tmp_path), payload, now=NOW)
    text = "".join(p.read_text("ascii") for p in (tmp_path / call_log.LOG_DIR).glob("*.jsonl"))
    assert SECRET not in text and len(lines(tmp_path)) == 6
    allowed = {"v", "t", "agent_host", "phase", "kind", "tool", "effect", "server", "server_from", "where", "host",
               "from", "session", "prompt", "call", "agent", "mode", "took_ms", "chars", "hidden", "build"}
    assert all(set(line) <= allowed and line["agent_host"] == "claude" for line in lines(tmp_path))


def grok(tool, tool_input, event="PostToolUse", **extra):
    """A hook input as Grok Build's terminal sends it (2.0.25): its own names, and the event in its spelling too."""
    own = {"PostToolUse": "post_tool_use", "PostToolUseFailure": "post_tool_use_failure"}[event]
    return call(tool, tool_input, event, hookEventName=own, workspaceRoot=PROJECT, toolName=tool, **extra)


@pytest.mark.parametrize("tool,tool_input,kind,effect,where", [
    ("run_terminal_command", {"command": "echo hi"}, "shell", "run", None),
    ("read_file", {"target_file": f"{PROJECT}/notes.txt"}, "file_read", "read", "inside"),
    ("read_file", {"target_file": OUTSIDE}, "file_read", "read", "outside"),
    ("read_file", {"target_file": "file:///work/proj/notes.txt"}, "file_read", "read", "unknown"),
    ("grep", {"pattern": "x", "path": PROJECT}, "search", "read", "inside"),
    ("grep", {"pattern": "x"}, "search", "read", "unknown"),
    ("list_dir", {"pattern": "*.txt", "target_directory": PROJECT}, "search", "read", "inside"),
    ("write", {"file_path": f"{PROJECT}/new.txt", "content": "x"}, "file_write", "write", "inside"),
    ("search_replace", {"file_path": f"{PROJECT}/notes.txt"}, "file_write", "write", "inside"),
    ("spawn_subagent", {"prompt": "x"}, "agent", "run", None),
    ("web_search", {"query": "x"}, "web", "read", "remote"),
    ("Read", {"path": f"{PROJECT}/notes.txt"}, "file_read", "read", "inside"),
    ("todo_write", {"todos": []}, "other", "unknown", None),
    ("something__new", {"text": "x"}, "other", "unknown", None),  # not said to be an MCP call: not guessed
])
def test_a_call_in_groks_terminal_is_named_as_groks(tool, tool_input, kind, effect, where):
    line = call_log.entry(grok(tool, tool_input), now=NOW)
    assert (line["agent_host"], line["tool"], line["kind"], line["effect"], line.get("where")) == ("grok", tool, kind, effect, where)
    assert "server" not in line and line.get("from") == ("file_outside" if where == "outside" else "web" if kind == "web" else None)


def test_an_mcp_call_in_groks_terminal_names_its_server():
    given = {"tool_name": "my-srv__fail", "tool_input": {"text": SECRET}}
    line = call_log.entry(grok("my-srv__fail", given, "PostToolUseFailure"), now=NOW)
    assert (line["agent_host"], line["phase"], line["kind"], line["server"], line["from"]) == ("grok", "post_failed", "mcp", "my-srv", "mcp")
    assert "server_from" not in line and SECRET not in json.dumps(line)


@pytest.mark.parametrize("language,kept", [("English", "`/boxdawn-guard:log` shows it. This is said once."),
                                            ("한국어", "`/boxdawn-guard:log` 로 볼 수 있습니다. 이 안내는")])
def test_the_first_notice_in_groks_terminal_does_not_say_how_to_turn_it_off(tmp_path, monkeypatch, language, kept):
    monkeypatch.setenv("CLAUDE_PLUGIN_OPTION_LANGUAGE", language)
    monkeypatch.setenv("CLAUDE_CONFIG_DIR", str(tmp_path / "config"))
    start = {"hook_event_name": "SessionStart", "cwd": str(tmp_path)}
    said = definitions_seen.answer({**start, "hookEventName": "session_start"}, str(tmp_path / "grok"), home=str(tmp_path))["systemMessage"]
    assert kept in said and "call_log" not in said and "/plugin" not in said
    said = definitions_seen.answer(start, str(tmp_path / "claude"), home=str(tmp_path))["systemMessage"]
    assert "`call_log`" in said and "/plugin" in said


def test_groks_names_are_only_groks():
    line = call_log.entry(call("run_terminal_command", {"command": "x"}), now=NOW)
    assert (line["agent_host"], line["kind"], line["effect"]) == ("claude", "other", "unknown")
    assert not set(call_log.GROK_KINDS) & set(call_log.KINDS) and set(call_log.GROK_KINDS.values()) <= set(call_log.EFFECTS)


def test_a_subagents_type_is_not_kept():
    line = call_log.entry(call("Bash", {}, agent_id="a1", agent_type="my-reviewer"), now=NOW)
    assert line["agent"] == "a1" and "agent_type" not in line and "my-reviewer" not in json.dumps(line)


def test_an_mcp_call_names_its_server():
    line = call_log.entry(call("mcp__tiny__echo", {"text": "x"}, mcp_server={"name": "tiny", "source": "dynamic"},
                               tool_response=[{"type": "text", "text": "hello"}], duration_ms=12), now=NOW)
    assert (line["server"], line["server_from"], line["from"], line["took_ms"]) == ("tiny", "dynamic", "mcp", 12)
    assert call_log.entry(call("mcp__tiny__echo", {}), now=NOW)["server"] == "tiny"  # from the name alone


def test_a_file_tool_says_inside_or_outside_by_the_path_as_text():
    inside = call_log.entry(call("Read", {"file_path": os.path.join(PROJECT, "src", "a.py")}), now=NOW)
    assert inside["where"] == "inside" and "from" not in inside
    relative = call_log.entry(call("Edit", {"file_path": "src/a.py"}), now=NOW)
    assert relative["where"] == "inside"
    outside = call_log.entry(call("Read", {"file_path": OUTSIDE}), now=NOW)
    assert (outside["where"], outside["from"]) == ("outside", "file_outside")
    up = call_log.entry(call("Grep", {"pattern": "x", "path": os.path.join(PROJECT, "..", "other")}), now=NOW)
    assert up["where"] == "outside"
    written = call_log.entry(call("Write", {"file_path": OUTSIDE, "content": "x"}), now=NOW)
    assert written["where"] == "outside" and "from" not in written  # writing brings nothing in
    assert "from" not in call_log.entry(call("Bash", {}), now=NOW)
    assert call_log.entry(call("Grep", {"pattern": "x"}), now=NOW)["where"] == "unknown"


SALT = bytes(range(32))


def test_a_web_call_keeps_a_salted_hash_of_the_host_only():
    one = call_log.entry(call("WebFetch", {"url": "https://Example.com/a?b=c", "prompt": "x"}), now=NOW, salted=SALT)
    two = call_log.entry(call("WebFetch", {"url": "http://example.com:8080/other", "prompt": "y"}), now=NOW,
                         salted=SALT)
    assert one["host"] == two["host"] and len(one["host"]) == 16 and (one["where"], one["from"]) == ("remote", "web")
    assert one["host"] == call_log.host_hash("example.com", SALT)  # a rule's host can be counted the same way
    assert one["host"] != hashlib.sha256(b"example.com").hexdigest()[:16]
    other = call_log.entry(call("WebFetch", {"url": "https://example.com/"}), now=NOW, salted=bytes(32))
    assert other["host"] != one["host"]  # another machine's salt, another hash
    assert "host" not in call_log.entry(call("WebSearch", {"query": "x"}), now=NOW, salted=SALT)
    assert "host" not in call_log.entry(call("WebFetch", {"url": "http://[bad"}), now=NOW, salted=SALT)


@pytest.mark.parametrize("url", ["https://example.com./", "https://EXAMPLE.com:8443/x", "http://u:p@example.com/",
                                 "HTTPS://Example.COM"])
def test_a_host_written_another_way_has_the_same_hash(url):
    assert call_log.web_host(url) == "example.com"
    assert call_log.entry(call("WebFetch", {"url": url}), now=NOW, salted=SALT)["host"] == \
        call_log.host_hash("example.com", SALT) == call_log.host_hash("Example.com.", SALT)


@pytest.mark.parametrize("url", [
    "https://ex\u00ADample.com/", "https://example\u3002com/", "https://ex%61mple.com/", "https://example.com\\@evil/",
    "https://exa mple.com/", "https://example.com/\x07", "ftp://example.com/", "example.com:8443", "//example.com/",
    "https://" + "a" * 254 + "/", "https:///", "https://\uFF45xample.com/", 7, None,
])
def test_a_host_that_cannot_be_told_for_sure_has_no_hash(url):
    assert call_log.web_host(url) is None
    assert "host" not in call_log.entry(call("WebFetch", {"url": url}), now=NOW, salted=SALT)


@pytest.mark.parametrize("salted", [None, b"", b"short", bytes(31), bytes(33)])
def test_no_salt_no_hash(salted):
    assert "host" not in call_log.entry(call("WebFetch", {"url": "https://example.com/"}), now=NOW, salted=salted) \
        or salted is not None and len(salted) == 32
    assert call_log.host_hash("example.com", salted) is None


def test_the_salt_is_made_once_and_a_spoiled_one_gives_no_hash(tmp_path):
    web = call("WebFetch", {"url": "https://example.com/"})
    assert call_log.record(str(tmp_path), web, now=NOW) and call_log.record(str(tmp_path), web, now=NOW)
    salt_file = tmp_path / call_log.SALT_FILE  # outside the record's folder: a copy of the record leaves it
    assert not (tmp_path / call_log.LOG_DIR / "salt").exists() and not list(tmp_path.glob("*.tmp"))
    assert "salt file" not in call_log.show(str(tmp_path))
    salted = salt_file.read_bytes()
    assert len(salted) == 32 and call_log.salt(str(tmp_path)) == salted
    first, second = lines(tmp_path)
    assert first["host"] == second["host"] == call_log.host_hash("example.com", salted)
    salt_file.write_bytes(b"cut short")
    assert call_log.salt(str(tmp_path)) is None and call_log.record(str(tmp_path), web, now=NOW)
    assert "host" not in lines(tmp_path)[-1] and salt_file.read_bytes() == b"cut short"  # not made again over it
    assert call_log.salt_spoiled(str(tmp_path)) and "salt file" in call_log.show(str(tmp_path))
    assert call_log.salt(None) is None and call_log.salt(str(tmp_path / "none")) is None


def test_a_second_salt_made_at_the_same_moment_does_not_replace_the_first(tmp_path):
    path = tmp_path / call_log.SALT_FILE
    call_log._make_salt(path)
    first = path.read_bytes()
    call_log._make_salt(path)
    assert path.read_bytes() == first and len(first) == 32
    assert [p.name for p in tmp_path.iterdir()] == [call_log.SALT_FILE]  # nothing half made is left


@pytest.mark.parametrize("text,hidden", [
    ("plain text", None), ("tag \U000E0041\U000E0042", ["tags"]), ("override \u202E", ["bidi"]),
    ("isolate \u2066", ["bidi"]), ("run " + "\u200B" * 8, ["zero_width_run"]),
    ("mixed run \u200B\u200C\u200D\u2060\u200B\u200C\u200D\u2060", ["zero_width_run"]),
    ("\U000E0041 \u202E " + "\u200B" * 9, ["tags", "bidi", "zero_width_run"]),
    # ordinary text
    ("한글과 emoji 🙂", None), ("zero\u200Bwidth", None), ("seven " + "\u200B" * 7, None),
    ("family 👨\u200D👩\u200D👧", None), ("heart ❤\uFE0F", None), ("می\u200Cخواهم", None),
    ("\uFEFFstarts with a mark", None), ("flag 🏴\U000E0067\U000E0062\U000E0065\U000E006E\U000E0067\U000E007F", None),
    ("written out \\u200b\\u200b\\u200b\\u200b\\u200b\\u200b\\u200b\\u200b", None),
])
def test_a_result_says_its_size_and_which_characters_it_hides(text, hidden):
    line = call_log.entry(call("WebFetch", {"url": "https://example.com/"}, tool_response={"result": text}), now=NOW)
    assert line.get("hidden") == hidden and line["chars"] > len(text)
    assert call_log.entry(call("Read", {}, tool_response=text), now=NOW)["chars"] == len(text)


def test_a_failed_call_and_a_call_before_it_runs():
    failed = call_log.entry(call("Bash", {"command": "false"}, event="PostToolUseFailure", error="x"), now=NOW)
    assert failed["phase"] == "post_failed" and "chars" not in failed
    before = call_log.entry(call("Bash", {"command": "ls"}, event="PreToolUse", tool_response="x"), now=NOW)
    assert before["phase"] == "pre" and "chars" not in before


@pytest.mark.parametrize("payload", [None, [], "x", {}, {"tool_name": "Bash"}, {"hook_event_name": "PostToolUse"},
                                     {"hook_event_name": "SessionStart", "tool_name": "Bash"},
                                     {"hook_event_name": "PostToolUse", "tool_name": 5}])
def test_what_is_not_a_tool_call_gets_no_line(tmp_path, payload):
    assert call_log.entry(payload, now=NOW) is None and not call_log.record(str(tmp_path), payload, now=NOW)
    assert not (tmp_path / call_log.LOG_DIR).exists()


def test_off_writes_nothing_and_no_folder_never_raises(tmp_path, monkeypatch):
    assert not call_log.record(None, call("Bash", {}), now=NOW)
    assert not call_log.record(str(tmp_path / "a-file" / "under"), call("Bash", {}), now=NOW) or True
    (tmp_path / "file").write_text("x")
    assert not call_log.record(str(tmp_path / "file"), call("Bash", {}), now=NOW)
    monkeypatch.setenv("CLAUDE_PLUGIN_OPTION_CALL_LOG", "false")
    assert not call_log.record(str(tmp_path), call("Bash", {}), now=NOW) and not lines(tmp_path)


def test_the_summary_says_that_the_record_is_off_where_no_setting_is_given(tmp_path, monkeypatch):
    # A hook is given the plugin's settings; the summary, run from a shell, is not.
    data = str(tmp_path)
    assert call_log.record(data, call("Bash", {}), now=NOW) and not (tmp_path / call_log.CALLS_OFF).exists()
    assert "turned off" not in call_log.show(data)
    monkeypatch.setenv("CLAUDE_PLUGIN_OPTION_CALL_LOG", "false")
    assert not call_log.record(data, call("Bash", {}), now=NOW)  # the hook, with the record turned off
    assert (tmp_path / call_log.CALLS_OFF).read_bytes() == b""
    monkeypatch.delenv("CLAUDE_PLUGIN_OPTION_CALL_LOG")  # the summary's shell
    text = call_log.show(data)
    assert "The record is turned off (`call_log`): nothing new is written" in text and "1 calls" in text
    assert call_log.record(data, call("Bash", {}), now=NOW)  # the hook again, turned on
    assert not (tmp_path / call_log.CALLS_OFF).exists() and "turned off" not in call_log.show(data)


def test_a_session_started_with_the_record_off_says_so_before_any_call(tmp_path, monkeypatch):
    monkeypatch.setenv("CLAUDE_PLUGIN_OPTION_CALL_LOG", "false")
    assert call_log.notice(str(tmp_path), False) is None
    monkeypatch.delenv("CLAUDE_PLUGIN_OPTION_CALL_LOG")
    text = call_log.show(str(tmp_path))
    assert "The record is turned off (`call_log`)." in text and "Nothing recorded yet" not in text
    assert not (tmp_path / call_log.LOG_DIR).exists()
    said, keep_it = call_log.notice(str(tmp_path), False)  # the next session, turned on
    assert "a record of the agent's tool calls is kept" in said and not (tmp_path / call_log.CALLS_OFF).exists()
    assert "Nothing recorded yet" in call_log.show(str(tmp_path))


def test_marking_the_record_off_makes_no_folder_and_never_raises(tmp_path, monkeypatch):
    monkeypatch.setenv("CLAUDE_PLUGIN_OPTION_CALL_LOG", "false")
    for data in (None, str(tmp_path / "none"), str(tmp_path / "file" / "under")):
        call_log.keep_off(data)
        call_log.record(data, call("Bash", {}), now=NOW)
    assert not (tmp_path / "none").exists() and "turned off" in call_log.show(None)
    (tmp_path / call_log.CALLS_OFF).mkdir()  # something else has the name
    call_log.keep_off(str(tmp_path))
    monkeypatch.delenv("CLAUDE_PLUGIN_OPTION_CALL_LOG")
    call_log.keep_off(str(tmp_path))  # cannot be taken away as a file: left, and nothing raises
    assert call_log.record(str(tmp_path), call("Bash", {}), now=NOW)


def test_old_day_files_go_when_a_new_day_starts(tmp_path):
    folder = tmp_path / call_log.LOG_DIR
    folder.mkdir()
    for name in ("20261101.jsonl", "20261201.jsonl", "notes.txt"):
        (folder / name).write_text("")
    assert call_log.record(str(tmp_path), call("Bash", {}), now=NOW)
    assert sorted(p.name for p in folder.iterdir()) == ["20261201.jsonl", "20261227.jsonl", "notes.txt"]


def test_the_summary_counts_by_kind_and_says_what_is_not_kept(tmp_path):
    for payload in (call("Bash", {}), call("Bash", {}, event="PostToolUseFailure"),
                    call("WebFetch", {"url": "https://example.com/"}, tool_response="a\u202Eb"),
                    call("mcp__tiny__echo", {}), call("Read", {"file_path": "a"}, event="PreToolUse")):
        call_log.record(str(tmp_path), payload, now=NOW)
    (tmp_path / call_log.LOG_DIR / "20261227.jsonl").open("a").write("not json\n{\"v\": 99}\n")
    text = call_log.show(str(tmp_path))
    assert "4 calls" in text and "(1 failed)" in text
    assert "2 brought text in from outside the project, 1 web, 1 mcp" in text
    assert "1 results held characters a reader does not see, 1 bidi" in text
    assert "tiny" in text and "No command, path, address" in text
    assert "Nothing recorded yet" in call_log.show(str(tmp_path / "none"))


def test_the_summary_counts_as_it_reads_and_does_not_hold_the_record(tmp_path, monkeypatch):
    for day in range(3):
        for payload in (call("Bash", {}), call("Read", {"file_path": "a"}, event="PostToolUseFailure"),
                        call("mcp__tiny__echo", {}, tool_response="a\u202Eb")):
            call_log.record(str(tmp_path), payload, now=NOW - day * 86400)
    (tmp_path / call_log.LOG_DIR / "20261226.jsonl").open("a").write("not json\n{\"v\": 99}\n")
    kept = call_log.read(str(tmp_path))
    assert isinstance(kept, list) and len(kept) == 9 and list(call_log.each(str(tmp_path))) == kept
    assert list(call_log.each(None)) == [] and list(call_log.each(str(tmp_path / "none"))) == []
    text = call_log.show(str(tmp_path))
    assert "9 calls" in text and "(3 failed)" in text and "3 results held characters" in text
    most = []
    whole = call_log.each

    def counted(data_dir):
        import gc
        for line in whole(data_dir):
            most.append(sum(1 for o in gc.get_objects() if isinstance(o, dict) and o.get("v") == call_log.LOG_VERSION
                            and "tool" in o))
            yield line

    monkeypatch.setattr(call_log, "each", counted)
    monkeypatch.setattr(call_log, "read", lambda data_dir: pytest.fail("the summary read the whole record"))
    del kept
    assert call_log.show(str(tmp_path)) == text and len(most) == 9 and max(most) <= 2, most


def run(argv, payload, data_dir, extra=None):
    """The entry point, with which of the guard's modules it loaded."""
    code = ("import json, runpy, sys\n"
            "sys.argv = [sys.argv[1], *sys.argv[2:]]\n"
            "try:\n"
            "    runpy.run_path(sys.argv[0], run_name='__main__')\n"
            "except SystemExit as done:\n"
            "    code = done.code\n"
            "sys.stderr.write(json.dumps([code, sorted(m[14:] for m in sys.modules "
            "if m.startswith('boxdawn_guard.'))]))\n")
    env = {k: v for k, v in os.environ.items() if not k.startswith(("CLAUDE_", "BDX_"))}
    env["PYTHONPATH"] = os.path.abspath(ROOT) + os.pathsep + env.get("PYTHONPATH", "")
    env["CLAUDE_PLUGIN_DATA"] = str(data_dir)
    env.update(extra or {})
    done = subprocess.run([sys.executable, "-c", code, ENTRY, *argv], input=payload, cwd=ROOT, env=env,
                          capture_output=True, timeout=120)
    code, modules = json.loads(done.stderr.decode().splitlines()[-1])
    return code, done.stdout, set(modules)


def test_the_hook_writes_a_line_decides_nothing_and_loads_no_judging_code(tmp_path):
    payload = json.dumps(call("mcp__tiny__echo", {"text": "x"}, tool_response=[{"type": "text", "text": "y"}]))
    code, out, modules = run(["record"], payload.encode(), tmp_path)
    assert (code, out) == (0, b"") and modules <= {"hook_time", "call_log", "append_only", "result_notice"}, modules
    assert [line["tool"] for line in lines(tmp_path)] == ["mcp__tiny__echo"]
    code, out, _ = run(["record"], b"\xef\xbb\xbf" + payload.encode(), tmp_path)  # a BOM in front
    assert (code, out) == (0, b"") and len(lines(tmp_path)) == 2
    # A result with hidden text: a line to the agent, still no decision and no judging code.
    code, out, modules = run(["record"], payload.replace('"y"', '"y\\u202e"').encode(), tmp_path)
    assert code == 0 and list(json.loads(out)) == ["hookSpecificOutput"] and "command_guard" not in modules
    assert set(json.loads(out)["hookSpecificOutput"]) == {"hookEventName", "additionalContext"}


@pytest.mark.parametrize("raw", [b"", b"{", b"\xff\xfe", b"[]", b"null"])
def test_the_hook_ends_quietly_on_odd_input(tmp_path, raw):
    code, out, _ = run(["record"], raw, tmp_path)
    assert (code, out) == (0, b"") and not lines(tmp_path)


def test_the_summary_command(tmp_path):
    call_log.record(str(tmp_path), call("Bash", {}), now=NOW)
    code, out, modules = run(["calls"], b"", tmp_path)
    assert code == 0 and b"1 calls" in out and "command_guard" not in modules
    # Turned off: the hook is given the setting, the summary's shell is not.
    code, out, _ = run(["record"], json.dumps(call("Bash", {})).encode(), tmp_path,
                       {"CLAUDE_PLUGIN_OPTION_CALL_LOG": "false"})
    assert (code, out) == (0, b"") and len(lines(tmp_path)) == 1
    code, out, _ = run(["calls"], b"", tmp_path)
    assert code == 0 and b"The record is turned off (`call_log`): nothing new is written" in out and b"1 calls" in out


# Claude Code's built-in tools, from the names its hooks reference gives for a `PreToolUse` matcher
# (code.claude.com/docs/en/hooks.md, read 2026-12-26: "built-in tools such as Bash, PowerShell, Edit, Write,
# Read, Glob, Grep, Agent, Workflow, WebFetch, WebSearch, AskUserQuestion, and ExitPlanMode") and the ones in
# this machine's transcripts. A new one goes into `call_log.KINDS` and the manifest's matcher, or here.
CLAUDE_TOOLS = {"Bash", "PowerShell", "Edit", "Write", "Read", "Glob", "Grep", "Agent", "Workflow", "WebFetch",
                "WebSearch", "MultiEdit", "NotebookEdit", "Task", "Skill"}
NOT_RECORDED = {"AskUserQuestion", "ExitPlanMode"}  # a question to the person, a plan shown: nothing is called


def test_the_recorded_names_are_one_list():
    with open(os.path.join(ROOT, "plugin", "hooks", "hooks.json"), encoding="utf-8") as f:
        hooks = json.load(f)["hooks"]
    for event in ("PostToolUse", "PostToolUseFailure"):
        matcher, = [group["matcher"] for group in hooks[event]
                    if any(h.get("args") == ["record"] for h in group["hooks"])]
        names = matcher.split("|")
        assert names[-1] == "mcp__.*" and set(names[:-1]) == {*call_log.KINDS, "Delete"} and len(names) == len(set(names))
    assert set(call_log.KINDS) == CLAUDE_TOOLS and not CLAUDE_TOOLS & NOT_RECORDED
    # Every tool the guard judges under a Claude Code name is recorded too.
    assert {"Bash", "PowerShell", "Read", "Grep", *settings_paths.WRITING_TOOLS} <= set(call_log.KINDS)
    assert {"Bash", "PowerShell", "Read", "Grep", *settings_paths.WRITING_TOOLS} <= settings_paths.JUDGED_TOOLS


def test_the_plugin_runs_the_record_in_the_background_after_a_call():
    with open(os.path.join(ROOT, "plugin", "hooks", "hooks.json"), encoding="utf-8") as f:
        hooks = json.load(f)["hooks"]
    for event in ("PostToolUse", "PostToolUseFailure"):
        ours = [h for group in hooks[event] for h in group["hooks"] if h.get("args") == ["record"]]
        assert len(ours) == 1 and ours[0]["async"] is True and "onFailure" not in ours[0], event
    assert not any(h.get("args") == ["record"] for group in hooks["PreToolUse"] for h in group["hooks"])
    with open(os.path.join(ROOT, "plugin", ".claude-plugin", "plugin.json"), encoding="utf-8") as f:
        option = json.load(f)["userConfig"]["call_log"]
    assert option["default"] is True and option["type"] == "boolean"


def test_a_word_the_program_does_not_know_judges_nothing_after_a_call_ran(tmp_path):
    # A newer hooks.json's line run by this program, in a session kept open through an update: before this
    # the word fell to the judging hook, which judged the call a second time and wrote it to the judgment
    # record again.
    env = {**os.environ, "PYTHONPATH": ROOT, "CLAUDE_PLUGIN_DATA": str(tmp_path), "CLAUDE_PROJECT_DIR": PROJECT,
           "CLAUDE_PLUGIN_OPTION_LANGUAGE": "English"}
    env.pop("CLAUDE_PLUGIN_OPTION_JUDGMENT_LOG", None)

    def run(word, event):
        payload = call("Bash", {"command": "rm -rf ~"}, event=event)
        if event is None:
            del payload["hook_event_name"]
        done = subprocess.run([sys.executable, ENTRY] + word, input=json.dumps(payload).encode(), env=env,
                              capture_output=True, timeout=120)
        return done.returncode, done.stdout

    for event in ("PostToolUse", "PostToolUseFailure", "ConfigChange", "SessionStart", "Stop", "UserPromptSubmit",
                  "SubagentStop", "SessionEnd", "Notification", "PreCompact"):
        assert run(["a-word-of-a-later-build"], event) == (0, b"")
    assert not (tmp_path / "judged").exists()
    # Only those names give no output. Any other event is judged as ever, whatever the word: Claude Code's
    # before a call, another agent's name for it, a name in another case, an empty one, none at all. And so
    # is the line with no word, whose event the judging hook reads for itself.
    for word, event in [(["a-word-of-a-later-build"], e) for e in (
            "PreToolUse", "PreSkillShellCommand", "BeforeTool", "beforeShellExecution", "preToolUse", "posttooluse",
            "", None)] + [([], "PreToolUse")]:
        code, out = run(word, event)
        assert code == 0 and json.loads(out)["hookSpecificOutput"]["permissionDecision"] == "deny", event
    done = subprocess.run([sys.executable, ENTRY, "a-word-of-a-later-build"], input=b"not json", env=env,
                          capture_output=True, timeout=120)
    assert done.stdout  # an input it cannot read: the judging hook's own answer, as with no word


def test_only_a_manifest_that_records_says_that_the_record_is_kept():
    # The line that says the record is kept is the `definitions` hook's: an agent whose manifest ran it
    # without the lines that record would be told of a record that is not kept there.
    top = os.path.abspath(ROOT)
    plugins = sorted(name for name in os.listdir(top) if name == "plugin" or name.startswith("plugin-"))
    assert {"plugin", "plugin-droid", "plugin-codex", "plugin-copilot"} <= set(plugins)
    found = {}
    for plugin in plugins:
        for folder, folders, files in os.walk(os.path.join(top, plugin)):
            folders[:] = [f for f in folders if f not in ("dist", "node_modules")]
            for name in files:
                if name.endswith(".json"):
                    text = open(os.path.join(folder, name), encoding="utf-8", errors="replace").read()
                    if "definitions" in text and "bdxguard" in text and '"hooks"' in text:
                        found[os.path.relpath(os.path.join(folder, name), top).replace(os.sep, "/")] = '"record"' in text
    assert found == {"plugin/hooks/hooks.json": True, "plugin/hooks/grok-hooks.json": True}
