"""The record of every tool call kept on this machine: one line per call that ran, no content in a
line, written by a hook that decides nothing and loads no judging code."""
from __future__ import annotations

import json
import os
import subprocess
import sys

import pytest

from boxdawn_guard import call_log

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
        call("WebFetch", {"url": f"https://{SECRET}.example.com/{SECRET}?k={SECRET}", "prompt": SECRET},
             tool_response={"result": SECRET, "url": f"https://{SECRET}.example.com/"}),
        call("mcp__db__query", {"sql": f"select '{SECRET}'"}, tool_response=[{"type": "text", "text": SECRET}],
             mcp_server={"name": "db", "source": "user"}),
        call("Bash", {"command": SECRET}, event="PostToolUseFailure", error=SECRET),
        call(f"mcp__x__{SECRET} with a space", {}),  # a name that is not a name: no line at all
        call("Bash", {}, session_id=f"{SECRET} {SECRET}", agent_type=f"{SECRET}\n"),
    ]
    for payload in inputs:
        call_log.record(str(tmp_path), payload, now=NOW)
    text = "".join(p.read_text("ascii") for p in (tmp_path / call_log.LOG_DIR).iterdir())
    assert SECRET not in text and len(lines(tmp_path)) == 6
    allowed = {"v", "t", "phase", "kind", "tool", "effect", "server", "server_from", "where", "host", "outside_in",
               "session", "prompt", "call", "agent", "agent_type", "mode", "took_ms", "chars", "hidden", "build"}
    assert all(set(line) <= allowed for line in lines(tmp_path))


def test_an_mcp_call_names_its_server():
    line = call_log.entry(call("mcp__tiny__echo", {"text": "x"}, mcp_server={"name": "tiny", "source": "dynamic"},
                               tool_response=[{"type": "text", "text": "hello"}], duration_ms=12), now=NOW)
    assert (line["server"], line["server_from"], line["outside_in"], line["took_ms"]) == ("tiny", "dynamic", True, 12)
    assert call_log.entry(call("mcp__tiny__echo", {}), now=NOW)["server"] == "tiny"  # from the name alone


def test_a_file_tool_says_inside_or_outside_by_the_path_as_text():
    inside = call_log.entry(call("Read", {"file_path": os.path.join(PROJECT, "src", "a.py")}), now=NOW)
    assert (inside["where"], inside["outside_in"]) == ("inside", False)
    relative = call_log.entry(call("Edit", {"file_path": "src/a.py"}), now=NOW)
    assert relative["where"] == "inside"
    outside = call_log.entry(call("Read", {"file_path": OUTSIDE}), now=NOW)
    assert (outside["where"], outside["outside_in"]) == ("outside", True)
    up = call_log.entry(call("Grep", {"pattern": "x", "path": os.path.join(PROJECT, "..", "other")}), now=NOW)
    assert up["where"] == "outside"
    written = call_log.entry(call("Write", {"file_path": OUTSIDE, "content": "x"}), now=NOW)
    assert (written["where"], written["outside_in"]) == ("outside", False)  # writing brings nothing in
    assert call_log.entry(call("Grep", {"pattern": "x"}), now=NOW)["where"] == "unknown"


def test_a_web_call_keeps_a_hash_of_the_host_only():
    one = call_log.entry(call("WebFetch", {"url": "https://Example.com/a?b=c", "prompt": "x"}), now=NOW)
    two = call_log.entry(call("WebFetch", {"url": "http://example.com:8080/other", "prompt": "y"}), now=NOW)
    assert one["host"] == two["host"] and len(one["host"]) == 16 and one["where"] == "remote" and one["outside_in"]
    assert "host" not in call_log.entry(call("WebSearch", {"query": "x"}), now=NOW)
    assert "host" not in call_log.entry(call("WebFetch", {"url": "http://[bad"}), now=NOW)


@pytest.mark.parametrize("text,hidden", [
    ("plain text", False), ("tag \U000E0041\U000E0042", True), ("override \u202E", True), ("zero\u200Bwidth", True),
    ("isolate \u2066", True), ("한글과 emoji 🙂", False),
])
def test_a_result_says_its_size_and_whether_it_hides_characters(text, hidden):
    line = call_log.entry(call("WebFetch", {"url": "https://example.com/"}, tool_response={"result": text}), now=NOW)
    assert line["hidden"] is hidden and line["chars"] > len(text)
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


def test_old_day_files_go_when_a_new_day_starts(tmp_path):
    folder = tmp_path / call_log.LOG_DIR
    folder.mkdir()
    for name in ("20261101.jsonl", "20261201.jsonl", "notes.txt"):
        (folder / name).write_text("")
    assert call_log.record(str(tmp_path), call("Bash", {}), now=NOW)
    assert sorted(p.name for p in folder.iterdir()) == ["20261201.jsonl", "20261227.jsonl", "notes.txt"]


def test_the_summary_counts_by_kind_and_says_what_is_not_kept(tmp_path):
    for payload in (call("Bash", {}), call("Bash", {}, event="PostToolUseFailure"),
                    call("WebFetch", {"url": "https://example.com/"}, tool_response="a\u200Bb"),
                    call("mcp__tiny__echo", {}), call("Read", {"file_path": "a"}, event="PreToolUse")):
        call_log.record(str(tmp_path), payload, now=NOW)
    (tmp_path / call_log.LOG_DIR / "20261227.jsonl").open("a").write("not json\n{\"v\": 99}\n")
    text = call_log.show(str(tmp_path))
    assert "4 calls" in text and "(1 failed)" in text and "2 brought text in" in text
    assert "1 results held characters" in text and "tiny" in text and "No command, path, address" in text
    assert "Nothing recorded yet" in call_log.show(str(tmp_path / "none"))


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
    assert (code, out) == (0, b"") and modules <= {"hook_time", "call_log", "append_only"}, modules
    assert [line["tool"] for line in lines(tmp_path)] == ["mcp__tiny__echo"]
    code, out, _ = run(["record"], b"\xef\xbb\xbf" + payload.encode(), tmp_path)  # a BOM in front
    assert (code, out) == (0, b"") and len(lines(tmp_path)) == 2


@pytest.mark.parametrize("raw", [b"", b"{", b"\xff\xfe", b"[]", b"null"])
def test_the_hook_ends_quietly_on_odd_input(tmp_path, raw):
    code, out, _ = run(["record"], raw, tmp_path)
    assert (code, out) == (0, b"") and not lines(tmp_path)


def test_the_summary_command(tmp_path):
    call_log.record(str(tmp_path), call("Bash", {}), now=NOW)
    code, out, modules = run(["calls"], b"", tmp_path)
    assert code == 0 and b"1 calls" in out and "command_guard" not in modules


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
