"""`bdxguard calls export`: the call record of this machine printed as JSON lines or as a table. Only what
a line of the record may hold is written out; nothing is written to a file or sent by the program."""
from __future__ import annotations

import csv
import io
import json
import os
import subprocess
import sys

import pytest

from boxdawn_guard import call_log

ROOT = os.path.join(os.path.dirname(call_log.__file__), os.pardir)
ENTRY = os.path.join(ROOT, "packaging", "guard_entry.py")
NOW = 1798329600.0  # 2026-12-27 00:00 UTC
DAY = 86400
SECRET = "hunter2-PGPASSWORD"
PROJECT = "C:\\work\\proj" if os.name == "nt" else "/work/proj"


def call(tool, tool_input, event="PostToolUse", **extra):
    return {"hook_event_name": event, "tool_name": tool, "tool_input": tool_input, "cwd": PROJECT,
            "session_id": "0f3c1e8a-1111-2222-3333-444455556666", "prompt_id": "p-1", "tool_use_id": "toolu_01",
            "permission_mode": "default", "transcript_path": f"/home/me/{SECRET}.jsonl", **extra}


@pytest.fixture(autouse=True)
def _settings(monkeypatch):
    for name in ("CLAUDE_PLUGIN_OPTION_CALL_LOG", "CLAUDE_PROJECT_DIR"):
        monkeypatch.delenv(name, raising=False)


@pytest.fixture
def data(tmp_path, monkeypatch):
    """A data folder with four calls on two days, each given something that must not be written out."""
    monkeypatch.setenv("CLAUDE_PLUGIN_DATA", str(tmp_path))
    d = str(tmp_path)
    call_log.record(d, call("Bash", {"command": f"psql {SECRET}"}, duration_ms=12,
                            tool_response={"stdout": SECRET}), now=NOW - 3 * DAY)
    call_log.record(d, call("WebFetch", {"url": f"https://example.com/{SECRET}?k={SECRET}"},
                            tool_response="a \u202e page"), now=NOW - 3 * DAY + 1)
    call_log.record(d, call("mcp__tiny__echo", {"text": SECRET}, mcp_server={"name": "tiny", "source": "project"},
                            tool_response=[{"type": "text", "text": SECRET}]), now=NOW)
    call_log.record(d, call("Read", {"file_path": f"/etc/{SECRET}"}, event="PostToolUseFailure"), now=NOW + 1)
    return tmp_path


def cli(capfd, *args):
    code = call_log._cli(["calls", "export", *args])
    out = capfd.readouterr()
    return code, out.out, out.err


def test_json_lines_one_per_call_with_the_records_columns_only(data, capfd):
    code, out, err = cli(capfd)
    rows = [json.loads(row) for row in out.splitlines()]
    assert (code, err) == (0, "") and [row["tool"] for row in rows] == ["Bash", "WebFetch", "mcp__tiny__echo", "Read"]
    assert all(set(row) <= set(call_log.EXPORT_COLUMNS) for row in rows)
    assert all(list(row) == [c for c in call_log.EXPORT_COLUMNS if c in row] for row in rows)   # a fixed order
    assert rows[0]["took_ms"] == 12 and rows[1]["hidden"] == ["bidi"] and len(rows[1]["host"]) == 16
    assert (rows[2]["server"], rows[2]["server_from"], rows[2]["from"]) == ("tiny", "project", "mcp")
    assert rows[3]["phase"] == "post_failed" and rows[3]["where"] == "outside"
    assert cli(capfd, "jsonl")[1] == out
    assert SECRET not in out and "example.com" not in out and "/etc/" not in out


def test_every_key_a_line_is_written_with_is_a_column(data):
    written = {key for p in (data / call_log.LOG_DIR).glob("*.jsonl") for row in p.read_text("ascii").splitlines()
               for key in json.loads(row)}
    assert written <= set(call_log.EXPORT_COLUMNS), written - set(call_log.EXPORT_COLUMNS)
    assert set(call_log.EXPORT_NAMES) | set(call_log.EXPORT_NUMBERS) | {"hidden"} == set(call_log.EXPORT_COLUMNS)
    # What is written out is what was written: no value is lost on the way.
    kept = [json.loads(row) for p in sorted((data / call_log.LOG_DIR).glob("*.jsonl"))
            for row in p.read_text("ascii").splitlines()]
    assert list(call_log.export_rows(str(data))) == kept


def test_it_writes_as_it_reads_and_since_opens_no_file_of_a_day_before(data, capfd, monkeypatch):
    monkeypatch.setattr(call_log, "read", lambda data_dir: pytest.fail("the export read the whole record"))
    opened = []
    whole = call_log.Path.read_text

    def read_text(self, *args, **kwargs):
        opened.append(self.name)
        return whole(self, *args, **kwargs)

    monkeypatch.setattr(call_log.Path, "read_text", read_text)
    assert len(cli(capfd)[1].splitlines()) == 4 and opened == ["20261224.jsonl", "20261227.jsonl"]
    del opened[:]
    assert len(cli(capfd, "csv", "--since", "2026-12-25")[1].splitlines()) == 3 and opened == ["20261227.jsonl"]
    del opened[:]
    assert cli(capfd, "--since", "2026-12-28")[1] == "" and opened == []
    # The first text is out before the second day's file is opened.
    del opened[:]
    texts = call_log.export_texts(str(data), "csv")
    assert next(texts).startswith("v,t,") and opened == []
    assert "Bash" in next(texts) and opened == ["20261224.jsonl"]
    assert len(list(texts)) == 3 and call_log.export(str(data), "csv").count("\n") == 5


def test_the_table_has_a_head_and_every_column_in_each_row(data, capfd):
    code, out, err = cli(capfd, "csv")
    table = list(csv.reader(io.StringIO(out)))
    assert (code, err) == (0, "") and tuple(table[0]) == call_log.EXPORT_COLUMNS and len(table) == 5
    assert all(len(row) == len(call_log.EXPORT_COLUMNS) for row in table) and "\r" not in out
    rows = [dict(zip(table[0], row)) for row in table[1:]]
    assert rows[0]["tool"] == "Bash" and rows[0]["server"] == "" and rows[1]["hidden"] == "bidi"
    assert rows[2]["server"] == "tiny" and rows[3]["took_ms"] == ""
    assert SECRET not in out


def test_since_takes_the_lines_from_that_day_of_utc_on(data, capfd):
    assert len(cli(capfd, "--since", "2026-12-24")[1].splitlines()) == 4
    assert len(cli(capfd, "--since", "2026-12-25")[1].splitlines()) == 2
    assert [json.loads(r)["tool"] for r in cli(capfd, "jsonl", "--since", "2026-12-27")[1].splitlines()] == [
        "mcp__tiny__echo", "Read"]
    code, out, err = cli(capfd, "csv", "--since", "2026-12-28")
    assert code == 0 and out.count("\n") == 1 and err == "Nothing recorded.\n"


def test_what_someone_added_to_a_day_file_is_not_written_out(data, capfd):
    odd = {"v": 1, "t": NOW + 2, "phase": "post", "kind": "shell", "tool": "Bash", "effect": "run",
           "command": f"rm -rf {SECRET}", "path": f"/home/{SECRET}",          # keys the record never has
           "server": f"a server {SECRET}", "session": f"../{SECRET}", "host": "x" * 121,   # not a name
           "took_ms": f"{SECRET}", "chars": True, "t2": 1, "hidden": ["bidi", SECRET, 7], "build": ["x"],
           "mode": {"a": SECRET}}
    with (data / call_log.LOG_DIR / "20261227.jsonl").open("a", encoding="ascii") as f:
        f.write(json.dumps(odd) + "\n" + "not json\n" + json.dumps({"v": 99, "tool": SECRET}) + "\n")
    for how in ("jsonl", "csv"):
        code, out, _ = cli(capfd, how)
        assert code == 0 and SECRET not in out and len(out.splitlines()) == 5 + (how == "csv")
    last = json.loads(cli(capfd)[1].splitlines()[-1])
    assert last == {"v": 1, "t": NOW + 2, "phase": "post", "kind": "shell", "tool": "Bash", "effect": "run",
                    "hidden": ["bidi"]}


def test_a_name_a_table_program_would_read_as_a_formula_is_marked(data, capfd):
    call_log.record(str(data), call("mcp__-x__-y", {}, mcp_server={"name": "-x"}), now=NOW + 3)
    table = list(csv.reader(io.StringIO(cli(capfd, "csv")[1])))
    row = dict(zip(table[0], table[-1]))
    assert row["server"] == "'-x" and row["tool"] == "mcp__-x__-y" and row["t"] == str(NOW + 3)
    assert json.loads(cli(capfd)[1].splitlines()[-1])["server"] == "-x"   # the lines keep it as it is


def test_turned_off_it_says_so_and_still_writes_out_what_was_kept(data, capfd, monkeypatch):
    (data / call_log.CALLS_OFF).write_bytes(b"")          # as a hook leaves it; this shell has no setting
    code, out, err = cli(capfd)
    assert code == 0 and len(out.splitlines()) == 4
    assert err == "The record is turned off (`call_log`): nothing new is written.\n"
    (data / call_log.CALLS_OFF).unlink()
    monkeypatch.setenv("CLAUDE_PLUGIN_OPTION_CALL_LOG", "false")
    assert cli(capfd, "csv")[2].startswith("The record is turned off")


def test_with_nothing_recorded_it_says_so_and_ends_well(tmp_path, capfd, monkeypatch):
    monkeypatch.setenv("CLAUDE_PLUGIN_DATA", str(tmp_path / "none"))
    assert cli(capfd) == (0, "", "Nothing recorded.\n")
    code, out, err = cli(capfd, "csv")
    assert code == 0 and out == ",".join(call_log.EXPORT_COLUMNS) + "\n" and err == "Nothing recorded.\n"
    (tmp_path / "off").mkdir()
    (tmp_path / "off" / call_log.CALLS_OFF).write_bytes(b"")
    monkeypatch.setenv("CLAUDE_PLUGIN_DATA", str(tmp_path / "off"))
    assert cli(capfd)[2] == "The record is turned off (`call_log`): nothing new is written.\nNothing recorded.\n"
    assert not (tmp_path / "none").exists()               # asking makes no folder


@pytest.mark.parametrize("args", [
    ["xml"], ["csv", "jsonl"], ["--since"], ["--since", "yesterday"], ["--since", "2026-13-01"],
    ["--since", "20261227"], ["csv", "--since", "2026-12-27", "x"], ["--out", "file.csv"], ["--days", "7"],
    ["jsonl", "csv"], ["--since", "2026-12-27", "csv"],
])
def test_a_word_it_does_not_take_prints_nothing_and_ends_with_2(data, capfd, args):
    code, out, err = cli(capfd, *args)
    assert (code, out) == (2, "") and err == USAGE


USAGE = ("usage: bdxguard calls export [jsonl|csv] [--since YYYY-MM-DD]\n"
         "    --since: the lines from that day on; the day is a day of UTC, as the day files are\n")


def test_the_usage_says_that_the_day_is_a_day_of_utc(data, capfd):
    assert "day of UTC" in cli(capfd, "--help")[2]


@pytest.mark.parametrize("day", ["3000-12-31", "3001-01-01", "9999-12-31"])
def test_a_day_later_than_this_machine_can_tell_is_a_day_with_nothing(data, capfd, monkeypatch, day):
    # Windows tells no day after the year 3000 (`time.gmtime`): here every machine is made to be so.
    real = call_log.time.gmtime

    def gmtime(seconds=None):
        if seconds is not None and seconds > 32503680000:  # 3000-01-01
            raise OSError(22, "Invalid argument")
        return real(seconds)
    monkeypatch.setattr(call_log.time, "gmtime", gmtime)
    for how, head in (("jsonl", ""), ("csv", ",".join(call_log.EXPORT_COLUMNS) + "\n")):
        assert cli(capfd, how, "--since", day) == (0, head, "Nothing recorded.\n")


def test_a_build_that_is_not_a_builds_id_is_not_written_out(data, capfd):
    line = {"v": 1, "t": NOW + 2, "phase": "post", "kind": "shell", "tool": "Bash"}
    with (data / call_log.LOG_DIR / "20261227.jsonl").open("a", encoding="ascii") as f:
        for build in ("0123abc", "a" * 40, "hunter2-PGPASSWORD", "sk-ant-api03-abc", "0123ABC", "a" * 41, "abc12"):
            f.write(json.dumps(dict(line, build=build)) + "\n")
    rows = [json.loads(row) for row in cli(capfd)[1].splitlines()[-7:]]
    assert [row.get("build") for row in rows] == ["0123abc", "a" * 40, None, None, None, None, None]
    table = list(csv.reader(io.StringIO(cli(capfd, "csv")[1])))[-7:]
    assert [row[-1] for row in table] == ["0123abc", "a" * 40, "", "", "", "", ""]


@pytest.mark.parametrize("how", ["jsonl", "csv"])
def test_a_reader_that_closes_early_ends_it_with_0_and_nothing_said(data, how):
    line = json.dumps({"v": 1, "t": NOW + 2, "phase": "post", "kind": "shell", "tool": "Bash"}) + "\n"
    with (data / call_log.LOG_DIR / "20261227.jsonl").open("a", encoding="ascii") as f:
        f.write(line * 40000)  # more than a pipe holds
    env = {k: v for k, v in os.environ.items() if not k.startswith(("CLAUDE_", "BDX_"))}
    env["PYTHONPATH"] = os.path.abspath(ROOT) + os.pathsep + env.get("PYTHONPATH", "")
    env["CLAUDE_PLUGIN_DATA"] = str(data)
    run = subprocess.Popen([sys.executable, ENTRY, "calls", "export", how], cwd=ROOT, env=env,
                           stdout=subprocess.PIPE, stderr=subprocess.PIPE)
    assert run.stdout.readline()
    run.stdout.close()
    said = run.stderr.read()
    run.stderr.close()
    assert (run.wait(120), said) == (0, b"")


def test_an_invalid_argument_is_a_closed_reader_on_windows_and_where_the_output_is_a_pipe_alone(tmp_path):
    import errno
    invalid, broken = OSError(errno.EINVAL, "Invalid argument"), BrokenPipeError(errno.EPIPE, "Broken pipe")
    read, write = os.pipe()
    try:
        with open(write, "wb", closefd=False) as pipe, open(tmp_path / "out.jsonl", "wb") as file, \
                open(os.devnull, "wb") as device:
            assert call_log._reader_closed(invalid, pipe, True)
            assert not call_log._reader_closed(invalid, file, True)
            assert not call_log._reader_closed(invalid, device, True)
            assert not call_log._reader_closed(invalid, pipe, False)  # elsewhere it is not what a closed pipe says
            for out in (pipe, file, device):
                assert call_log._reader_closed(broken, out, True) and call_log._reader_closed(broken, out, False)
                assert call_log._reader_closed(OSError(errno.EPIPE, "x"), out, True)
                assert not call_log._reader_closed(OSError(errno.ENOSPC, "No space left"), out, True)
                assert not call_log._reader_closed(OSError(errno.EBADF, "Bad file descriptor"), out, True)
        assert not call_log._reader_closed(invalid, io.BytesIO(), True)  # nothing to ask what it is
    finally:
        os.close(read)
        os.close(write)


def test_an_output_that_is_not_a_pipe_and_cannot_be_written_to_is_not_passed_over(data, tmp_path, monkeypatch):
    import errno

    class Full:
        def write(self, _):
            raise OSError(errno.EINVAL, "Invalid argument")

        def flush(self):
            pass

    with open(tmp_path / "out.jsonl", "wb") as file:
        class Out:
            buffer = Full()

            def fileno(self):
                return file.fileno()

        monkeypatch.setattr(sys, "stdout", Out())
        monkeypatch.setenv("CLAUDE_PLUGIN_DATA", str(data))
        with pytest.raises(OSError) as raised:
            call_log._export_cli([])
    assert raised.value.errno == errno.EINVAL


def test_the_summary_is_as_it_was(data, capfd):
    assert call_log._cli(["calls"]) == 0
    out = capfd.readouterr()
    assert "4 calls" in out.out and out.err == ""
    assert call_log._cli(["calls", "--days", "7"]) == 2 and capfd.readouterr().err == "usage: bdxguard calls\n"


def test_nothing_is_written_under_the_data_folder_or_the_working_folder(data, capfd, tmp_path, monkeypatch):
    work = tmp_path / "work"
    work.mkdir()
    monkeypatch.chdir(work)
    before = sorted((p.relative_to(data).as_posix(), p.stat().st_size, p.stat().st_mtime_ns)
                    for p in data.rglob("*") if p.is_file())
    for args in ([], ["csv"], ["--since", "2026-12-26"]):
        assert cli(capfd, *args)[0] == 0
    after = sorted((p.relative_to(data).as_posix(), p.stat().st_size, p.stat().st_mtime_ns)
                   for p in data.rglob("*") if p.is_file())
    assert before == after and not list(work.iterdir())


def test_through_the_entry_point_it_loads_no_judging_code_and_nothing_that_opens_a_connection(data):
    code = ("import runpy, sys, json\nsys.argv = sys.argv[1:]\ntry:\n    runpy.run_path(sys.argv[0], run_name='__main__')\n"
            "except SystemExit as e:\n    code = e.code\n"
            "sys.stderr.write('\\n' + json.dumps([code, sorted(m for m in sys.modules)]))\n")
    env = {k: v for k, v in os.environ.items() if not k.startswith(("CLAUDE_", "BDX_"))}
    env["PYTHONPATH"] = os.path.abspath(ROOT) + os.pathsep + env.get("PYTHONPATH", "")
    env["CLAUDE_PLUGIN_DATA"] = str(data)
    for how, n in (("jsonl", 4), ("csv", 5)):
        done = subprocess.run([sys.executable, "-c", code, ENTRY, "calls", "export", how], cwd=ROOT, env=env,
                              capture_output=True, timeout=120)
        exit_code, modules = json.loads(done.stderr.decode().splitlines()[-1])
        assert exit_code == 0 and len(done.stdout.splitlines()) == n and b"\r" not in done.stdout
        assert done.stdout.isascii() and SECRET.encode() not in done.stdout
        mine = {m.rpartition(".")[2] for m in modules if m.startswith("boxdawn_guard.")}
        assert mine <= {"hook_time", "call_log", "append_only"}, mine
        assert not {"socket", "ssl", "http.client", "urllib.request", "ftplib", "smtplib"} & set(modules)


def test_the_judging_of_the_word_is_the_summarys():
    pytest.importorskip("tree_sitter_bash")
    from boxdawn_guard.command_guard import evaluate
    from boxdawn_guard.command_rules_source import default_command_rules

    def judged(command):
        verdict = evaluate(command, cwd="/work/proj", home="/home/me", rules=default_command_rules())
        return verdict.decision, {f.rule for f in verdict.findings}

    assert judged("bdxguard calls export") == judged("bdxguard calls")
    assert judged("bdxguard calls export csv --since 2026-12-01") == judged("bdxguard calls")
    assert "guard.own_state" not in judged("bdxguard calls export csv > calls.csv")[1]
    # The file it is sent to is judged as any redirect is: outside the project it is asked about.
    assert judged("bdxguard calls export > /home/me/.bashrc") == judged("bdxguard calls > /home/me/.bashrc")
    assert judged("bdxguard calls export > /home/me/.bashrc")[0] in ("ask", "deny")
