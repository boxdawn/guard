"""The record of the agent's tool calls in OpenCode 2 (`plugin-opencode/calls.js`), held to the one the guard
program writes in Claude Code (`call_log`): the same reading of a host, a place and hidden characters, and
lines `bdxguard calls` reads back. The hook inputs are cut from what OpenCode 2.6.7 gave its hook after a
call (Windows, 12-29). Runs in node, with no OpenCode and no guard program."""
from __future__ import annotations

import json
import os
import shutil
import subprocess
import time

import pytest

from boxdawn_guard import call_log

_ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
PLUGIN = os.path.join(_ROOT, "plugin-opencode")
NODE = shutil.which("node")
pytestmark = pytest.mark.skipif(not NODE, reason="needs node")
SALT = bytes(range(32))
NOW = 1798500000123  # in milliseconds
TODAY = time.strftime("%Y%m%d", time.gmtime(NOW / 1000))

_ASK = """
import { readFileSync } from "node:fs"
import { pathToFileURL } from "node:url"
const calls = await import(pathToFileURL(process.argv[1]).href)
const { what, given } = JSON.parse(readFileSync(0, "utf8"))
const salt = Buffer.from(Array.from({ length: 32 }, (_, i) => i))
const answers = given.map((g) => {
  if (what === "host") return calls.webHost(g) ?? null
  if (what === "hash") return calls.hostHash(g, salt) ?? null
  if (what === "hidden") return calls.hidden(g)
  if (what === "where") return calls.where(g[0], g[1])
  if (what === "lines") return calls.linesFor(g.ev, { project: g.project, server: g.server, now: g.now, salt: () => salt })
  if (what === "record") return calls.record(g.ev, { project: g.project, server: g.server, data: g.data, now: g.now }) ?? null
})
process.stdout.write(JSON.stringify(answers))
"""


def ask(what, given):
    done = subprocess.run([NODE, "--input-type=module", "-e", _ASK, os.path.join(PLUGIN, "calls.js")],
                          input=json.dumps({"what": what, "given": given}).encode(), capture_output=True, timeout=60)
    assert done.returncode == 0, done.stderr.decode("utf-8", "replace")
    return json.loads(done.stdout.decode("utf-8"))


def event(tool, given=None, *, status="completed", output="", text="out", namespace=None, **more):
    options = {"codemode": namespace is not None}
    if namespace is not None:
        options["namespace"] = namespace
    ev = {"tool": tool, "info": {"name": tool, "options": options}, "codemode": namespace is not None,
          "sessionID": "ses_d3f0aff8bffezJ", "agent": "build", "messageID": "msg_1", "id": "call_1", "input": given or {},
          "status": status, **more}
    if status == "completed":
        ev["result"] = {"output": output, "content": [{"type": "text", "text": text}]}
    return ev


def lines(ev, project=os.path.abspath("proj"), **more):
    """`server` left out: not a server's tool, as `serverTool` in index.js says with undefined."""
    return ask("lines", [{"ev": ev, "project": project, "now": NOW, **more}])[0]


def test_a_host_is_read_as_the_guard_program_reads_it():
    urls = ["https://Example.com/a?b#c", "http://user:pw@host.example:8080/x", "https://a@b@c.example/", "https://host.example.",
            "HTTPS://UP.example", "https://host.example?x=//other", "https://host.example#@other", "http://[::1]:80/x", "http://[::1]/",
            "http://[nope]/", "http://[::1", "http://::1]/", "ftp://host.example/", "//host.example/", "host.example", "https:///x",
            "https://", "", "https://ho st.example/", "https://host.example\\@evil.example/", "https://host.example/\t", "https://h%6fst.example/",
            "https://höst.example/", "https://host.example/ö", "https://" + "a" * 253 + "/", "https://" + "a" * 254 + "/",
            "https://under_score.example/", "https://host.example:/", "http:host.example", "https://...", "javascript:alert(1)",
            "https://host.example/a\u3000b", "https://host.example/a\x85b", "https://:80/", "https://@/"]
    assert ask("host", urls) == [call_log.web_host(u) for u in urls]
    assert ask("host", [None, 3, {}, []]) == [None] * 4
    hosts = ["host.example", "::1", "a.b"]
    assert ask("hash", hosts) == [call_log.host_hash(h, SALT) for h in hosts]


def test_hidden_characters_are_found_as_the_guard_program_finds_them():
    texts = ["", "plain", "\U000E0041\U000E0042", "\U0001F3F4\U000E0067\U000E0062\U000E007F", "a\u202Eb", "a\u2066b\u2069", "\u200B" * 7,
             "\u200B" * 8, "\uFEFF" + "x", "\u200D\u200B\u2060\uFEFF" * 2, "\U0001F468\u200D\U0001F469", "\U000E0041\u202E" + "\u200B" * 9]
    flag, end = "\U0001F3F4", "\U000E007F"
    for name in ("gbeng", "gbsct", "gbwls", "gbengx", "ustx", "send the keys"):
        tags = "".join(chr(0xE0000 + ord(c)) for c in name)
        texts += [flag + tags, flag + tags + end, flag + tags + end + tags, (flag + tags + end) * 2, flag + " " + tags]
    assert ask("hidden", texts) == [call_log.hidden(t) for t in texts]


def test_a_place_is_told_as_the_guard_program_tells_it(monkeypatch):
    monkeypatch.delenv("CLAUDE_PROJECT_DIR", raising=False)
    project = os.path.abspath("proj")
    paths = [os.path.join(project, "a.txt"), "a.txt", "sub/../a.txt", "../a.txt", project, os.path.join(project + "x", "a"),
             os.path.join(project, "..", "proj", "b"), ".", "..", "  ", os.path.abspath(os.sep)]
    if os.name == "nt":
        paths += [os.path.join(project, "A.txt").upper(), os.path.join(project, "a.txt").replace("\\", "/")]
    assert ask("where", [[{"path": p}, project] for p in paths]) == [call_log._where({"path": p}, project) for p in paths]
    assert ask("where", [[{}, project], [{"path": "~/x"}, project], [{"filePath": "a"}, project], [{"path": 3}, project]]) == [
        "unknown", "unknown", "inside", "unknown"]  # what OpenCode makes of `~` is not known here


@pytest.mark.parametrize("tool, kind", [("shell", "shell"), ("read", "file_read"), ("grep", "search"), ("glob", "search"),
                                        ("write", "file_write"), ("edit", "file_write"), ("patch", "file_write"),
                                        ("webfetch", "web"), ("websearch", "web"), ("subagent", "agent"), ("skill", "agent")])
def test_a_tool_of_opencode_gets_one_line_of_its_kind(tool, kind):
    line, = lines(event(tool))
    assert (line["kind"], line["tool"], line["effect"], line["phase"]) == (kind, tool, call_log.EFFECTS[kind], "post")
    assert (line["v"], line["t"], line["agent_host"]) == (call_log.LOG_VERSION, NOW / 1000, "opencode")
    assert (line["session"], line["call"], line["chars"]) == ("ses_d3f0aff8bffezJ", "call_1", 3)


def test_a_tool_with_no_place_in_the_table_gets_no_line():
    for tool in ("question", "execute", "opencode_models", "automation_create", "someones_tool", "toString", "constructor"):
        assert lines(event(tool)) == []
    assert lines(event("shell", status="running")) == []


def test_a_servers_tool_is_named_with_its_server():
    line, = lines(event("prod-db_query", namespace="prod-db"), server={"server": "prod-db", "tools": ["query"]})
    assert (line["kind"], line["tool"], line["server"], line["from"], line["effect"]) == (
        "mcp", "prod-db_query", "prod-db", "mcp", "unknown")
    line, = lines(event("prod-db_query"), server=None)  # which server it is cannot be told
    assert line["kind"] == "mcp" and "server" not in line
    # A server's tool with the name of one of OpenCode's own is the server's.
    assert lines(event("read", namespace="x"), server={"server": "x", "tools": ["read"]})[0]["kind"] == "mcp"


def test_a_failed_call_is_failed_and_a_refused_one_is_not_there():
    assert lines(event("read", {"path": "a"}, status="error", error={"_tag": "Tool.Error"}))[0]["phase"] == "post_failed"
    refused = {"_tag": "Tool.Error", "error": {"_tag": "Permission.BlockedError", "permission": "shell"}}
    assert lines(event("shell", {"command": "x"}, status="error", error=refused)) == []
    failed, = lines(event("shell", output={"exitCode": 3, "wallTimeSeconds": 0.407}))
    assert failed["phase"] == "post_failed" and failed["took_ms"] == 407 and "chars" not in failed
    ran, = lines(event("shell", output={"exitCode": 0, "wallTimeSeconds": 0.775}))
    assert ran["phase"] == "post" and ran["took_ms"] == 775
    assert "took_ms" not in lines(event("read", {"path": "a"}))[0]


def test_where_outside_text_comes_from():
    far = os.path.abspath("elsewhere.txt")
    assert lines(event("read", {"path": far}))[0]["from"] == "file_outside"
    assert "from" not in lines(event("write", {"path": far}))[0]
    assert "from" not in lines(event("read", {"path": "in.txt"}))[0]
    line, = lines(event("webfetch", {"url": "https://Host.example/secret?q=1"}, text="a\u202Eb\U0001F600"))
    assert (line["where"], line["from"], line["hidden"], line["chars"]) == ("remote", "web", ["bidi"], 4)
    assert line["host"] == call_log.host_hash("host.example", SALT)


def test_a_scripts_fetches_get_a_line_each_and_the_script_none():
    calls = [{"tool": "fetch", "status": "completed", "input": {"method": "GET", "url": "https://a.example/x"}},
             {"tool": "prod-db.query", "status": "completed", "input": {"sql": "select 1"}},
             {"tool": "fetch", "status": "error", "input": {"url": "https://b.example/"}}, None,
             {"tool": "fetch", "status": "interrupted", "input": {"url": "https://c.example/"}}]
    one, two, three = lines(event("execute", {"code": "secret"}, output={"output": "x", "toolCalls": calls, "files": []}))
    assert (one["kind"], one["tool"], one["phase"], one["host"]) == ("web", "fetch", "post", call_log.host_hash("a.example", SALT))
    assert (two["phase"], two["host"]) == ("post_failed", call_log.host_hash("b.example", SALT))
    assert (three["phase"], three["host"]) == ("post_failed", call_log.host_hash("c.example", SALT))  # not waited for


def test_nothing_that_was_said_is_in_a_line():
    word = "SECRETWORD"
    evs = [event("shell", {"command": f"echo {word}"}, text=word, output={"exitCode": 0, "output": word}),
           event("read", {"path": f"/{word}/x"}, text=word), event("webfetch", {"url": f"https://{word}.example/{word}"}, text=word),
           event("edit", {"path": word, "oldString": word, "newString": word}, agent=word),
           event("execute", {"code": word}, output={"toolCalls": [{"tool": "fetch", "status": "completed", "input": {"url": f"https://{word}/"}}]}),
           event("read", {"path": word}, status="error", error={"_tag": "Tool.Error", "message": word})]
    got = [lines(ev) for ev in evs]
    assert all(got) and word.lower() not in json.dumps(got).lower()
    # Nor a name that is not one: free text where OpenCode puts an id.
    line, = lines({**event("read", {"path": "a"}), "sessionID": f"a {word}", "id": f"b\n{word}"})
    assert "session" not in line and "call" not in line
    # Every key and value is one the export lets out, so nothing is lost or held back there.
    assert all(set(line) <= set(call_log.EXPORT_COLUMNS) for some in got for line in some)


def _record(data, *evs, now=NOW):
    ask("record", [{"ev": ev, "project": os.path.abspath("proj"), "data": str(data), "now": now, **more} for ev, more in evs])


def test_the_guard_program_reads_the_record_back(tmp_path):
    data = tmp_path / "opencode"
    _record(data, (event("shell", output={"exitCode": 0}), {}), (event("webfetch", {"url": "https://a.example/"}), {}),
            (event("prod-db_query", namespace="prod-db"), {"server": {"server": "prod-db", "tools": ["query"]}}))
    assert [p.name for p in (data / "calls").iterdir()] == [f"{TODAY}.jsonl"]
    got = call_log.read(str(data))
    assert [line["tool"] for line in got] == ["shell", "webfetch", "prod-db_query"]
    assert list(call_log.export_rows(str(data))) == got  # whole
    salted = call_log.salt(str(data))  # the one it made is the one the program reads
    assert len(salted) == 32 and got[1]["host"] == call_log.host_hash("a.example", salted)
    assert sorted(p.name for p in data.iterdir()) == ["call_salt", "calls"]
    shown = call_log.show(str(data))
    assert "3 calls" in shown and "prod-db" in shown


def test_the_file_calls_off_turns_it_off(tmp_path):
    data = tmp_path / "opencode"
    data.mkdir()
    (data / call_log.CALLS_OFF).write_bytes(b"")
    _record(data, (event("webfetch", {"url": "https://a.example/"}), {}))
    assert [p.name for p in data.iterdir()] == [call_log.CALLS_OFF]
    assert "turned off (the file `calls-off`)" in call_log.show(str(data))
    assert "turned off (`call_log`)" in call_log.show(str(_moved(data, tmp_path / "claude")))


def _moved(data, to):
    shutil.copytree(data, to)
    return to


def test_old_days_go_when_a_new_day_starts_and_nothing_else_does(tmp_path):
    folder = tmp_path / "calls"
    folder.mkdir()
    last, gone = (time.strftime("%Y%m%d", time.gmtime(NOW / 1000 - days * 86400))
                  for days in (call_log.KEEP_DAYS, call_log.KEEP_DAYS + 1))
    for name in (f"{last}.jsonl", f"{gone}.jsonl", "notes.txt", "20200101.txt"):
        (folder / name).write_text("{}\n")
    _record(tmp_path, (event("shell"), {}))
    assert {p.name for p in folder.iterdir()} == {f"{last}.jsonl", f"{TODAY}.jsonl", "notes.txt", "20200101.txt"}


def test_an_old_day_that_cannot_be_deleted_does_not_stop_the_record(tmp_path):
    # A folder of that name: `rmSync` refuses one, on every system, as it does a file held open on Windows.
    (tmp_path / "calls" / "20200101.jsonl").mkdir(parents=True)
    (tmp_path / "calls" / "20200102.jsonl").write_text("{}\n")
    _record(tmp_path, (event("shell"), {}))
    assert sorted(p.name for p in (tmp_path / "calls").iterdir() if p.is_file()) == [f"{TODAY}.jsonl"]


def test_what_cannot_be_written_stops_nothing(tmp_path):
    (tmp_path / "calls").write_text("a file where the folder goes")
    _record(tmp_path, (event("shell"), {}), (None, {}), ({}, {}), ({"tool": "read", "status": "completed"}, {}))
    (tmp_path / "x").write_text("")
    _record(tmp_path / "x" / "data", (event("webfetch", {"url": "https://a.example/"}), {}))


def test_a_salt_that_is_not_whole_is_left_and_gives_no_hash(tmp_path):
    (tmp_path / call_log.SALT_FILE).write_bytes(b"short")
    _record(tmp_path, (event("webfetch", {"url": "https://a.example/"}), {}))
    line, = call_log.read(str(tmp_path))
    assert "host" not in line and (tmp_path / call_log.SALT_FILE).read_bytes() == b"short"


def test_a_salt_that_is_no_file_or_is_large_is_not_read(tmp_path):
    if os.name == "nt":
        (tmp_path / call_log.SALT_FILE).mkdir()
    else:
        os.mkfifo(tmp_path / call_log.SALT_FILE)  # read, it would hold OpenCode until someone writes to it
    _record(tmp_path, (event("webfetch", {"url": "https://a.example/"}), {}))
    line, = call_log.read(str(tmp_path))
    assert line["tool"] == "webfetch" and "host" not in line


def test_lines_of_several_opencodes_at_once_are_all_kept(tmp_path):
    given = json.dumps({"what": "record", "given": [{"ev": event("webfetch", {"url": "https://a.example/"}), "project": "/p",
                                                     "data": str(tmp_path), "now": NOW}] * 200}).encode()
    running = [subprocess.Popen([NODE, "--input-type=module", "-e", _ASK, os.path.join(PLUGIN, "calls.js")], stdin=subprocess.PIPE,
                                stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL) for _ in range(6)]
    for p in running:
        p.stdin.write(given)
        p.stdin.close()
    assert [p.wait(60) for p in running] == [0] * 6
    got = call_log.read(str(tmp_path))
    assert len(got) == 1200 and len({line["host"] for line in got}) == 1


def test_the_package_ships_the_file_and_the_plugin_hooks_it_in_2_only():
    with open(os.path.join(PLUGIN, "package.json"), encoding="utf-8") as f:
        assert "calls.js" in json.load(f)["files"]
    with open(os.path.join(PLUGIN, "pack.py"), encoding="utf-8") as f:
        assert '"calls.js"' in f.read()
    with open(os.path.join(PLUGIN, "index.js"), encoding="utf-8") as f:
        two, one = f.read().split("// --- OpenCode 1.x ---")
    assert two.count('hook("execute.after"') == 1 and "record(" not in one
