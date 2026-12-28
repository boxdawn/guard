"""The CI action (`ci/`): what its last step says, from records as the guard writes them. Its first step needs root and a
download, and is not run here."""
import json
import os
import re
import shutil
import subprocess
from pathlib import Path

import pytest

from boxdawn_guard import call_log
from boxdawn_guard.settings_paths import WRITING_TOOLS

CI =Path(__file__).resolve().parents[2] / "ci"
NODE = shutil.which("node")
DENIED, ASKED = ("deny", ["rm.outside", "rm.outside"]), ("ask", ["secret.read"])  # a decision and the rules it has

pytestmark = pytest.mark.skipif(not CI.is_dir(), reason="not a checkout")


def test_the_program_is_named_by_tag_and_hash():
    named = json.loads((CI / "program.json").read_text(encoding="utf-8"))
    assert re.fullmatch(r"v\d+\.\d+\.\d+(-rc\.\d+)?", named["tag"])
    assert set(named["sha256"]) == {"x64", "arm64"}
    assert all(re.fullmatch(r"[0-9a-f]{64}", one) for one in named["sha256"].values())


def test_the_hook_lines_name_what_the_plugin_names():
    """The action's settings are written in guard.js, and the plugin's in hooks.json: every tool of Claude Code's that the
    plugin judges or records. The plugin's lines also name other agents' tools."""
    script = (CI / "guard.js").read_text(encoding="utf-8")
    plugin = json.loads((CI.parent / "plugin/hooks/hooks.json").read_text(encoding="utf-8"))["hooks"]

    def named(event, args):
        return {name for e in plugin[event] if e["hooks"][0].get("args") == args for name in e["matcher"].split("|")}

    record = set(re.search(r'const every = "([^"]+)";', script)[1].split("|"))
    assert record == {*call_log.KINDS, "mcp__.*"} and record <= named("PostToolUse", ["record"]) & named("PostToolUseFailure", ["record"])
    judged = set(re.search(r'PreToolUse: \[\{ matcher: "([^"]+)", hooks: \[judge\]', script)[1].split("|"))
    assert {"Bash", "PowerShell", "Read", "Grep", *WRITING_TOOLS} <= judged <= named("PreToolUse", [])
    skill = set(re.search(r'PreSkillShellCommand: \[\{ matcher: "([^"]+)", hooks: \[judge\]', script)[1].split("|"))
    assert skill == named("PreSkillShellCommand", [])


def _run(tmp_path, **env):
    summary = tmp_path / "summary.md"
    summary.write_text("", encoding="utf-8")
    p = subprocess.run([NODE, str(tmp_path / "guard.js")], env={**os.environ, "GITHUB_STEP_SUMMARY": str(summary), **env},
                       capture_output=True, text=True, encoding="utf-8", timeout=60)
    return p.returncode, p.stdout, summary.read_text(encoding="utf-8")


def _post(tmp_path, judged=(), calls=(), fail="false", change=lambda _: None):
    """The last step with this record, and the program and the managed settings in folders of the test; `change` is what
    the job did to them."""
    data, program, managed = (tmp_path / name for name in ("data", "program", "managed"))
    (program / "_internal").mkdir(parents=True)
    (managed / "managed-settings.d").mkdir(parents=True)
    for file in (program / "bdxguard", program / "_internal/one.so", managed / "managed-settings.d/50-boxdawn-guard.json"):
        file.write_text(file.name, encoding="ascii")
    data.mkdir()
    (data / "in-place").write_text("", encoding="ascii")
    # Made here and not kept: test_call_log.py counts the lines of a record that are in memory.
    judged = [{"v": 1, "t": 1, "tool": "Bash", "decision": decision, "escalated": False, "build": None,
               "findings": [{"rule": rule, "level": decision, "target": "outside"} for rule in rules]} for decision, rules in judged]
    for name, lines in (("judged", judged), ("calls", calls)):
        if lines:
            (data / name).mkdir()
            (data / name / "20261228.jsonl").write_text("".join(json.dumps(x) + "\n" for x in lines), encoding="ascii")
    script = (CI / "guard.js").read_text(encoding="utf-8")
    for const, folder in (("PROGRAM_DIR", program), ("MANAGED_DIR", managed)):
        script, n = re.subn(rf"^const {const} = .*$", lambda _: f"const {const} = {json.dumps(str(folder))};", script, flags=re.M)
        assert n == 1
    (tmp_path / "guard.js").write_text(script, encoding="utf-8")
    ask = script[:script.index("(process.env.STATE_started")] + "console.log(digestOf(PROGRAM_DIR), digestOf(MANAGED_DIR));"
    (tmp_path / "digests.js").write_text(ask, encoding="utf-8")
    was = subprocess.run([NODE, str(tmp_path / "digests.js")], capture_output=True, text=True, check=True, timeout=60).stdout.split()
    change(tmp_path)
    return _run(tmp_path, **{"INPUT_FAIL-ON-REFUSAL": fail, "STATE_started": "1", "STATE_data": str(data),
                             "STATE_program": was[0], "STATE_managed": was[1]})


def _call(n, phase="post"):
    return {"v": 1, "phase": phase, "session": "s", "call": f"toolu_{n}"}


@pytest.mark.skipif(not NODE, reason="no node here")
class TestLastStep:
    def test_denied_and_asked_are_told_apart(self, tmp_path):
        code, out, summary = _post(tmp_path, [DENIED, DENIED, ASKED], [_call(n) for n in range(4)])
        assert code == 0 and "::warning" in out
        assert "Denied 2 shell commands and asked about 1; 4 tool calls ran." in summary
        assert "| `rm.outside` | 2 |" in summary and "| `secret.read` | 1 |" in summary

    @pytest.mark.parametrize("fail, code", [("true", 1), ("True", 1), ("false", 0)])
    @pytest.mark.parametrize("one", [DENIED, ASKED])
    def test_a_refusal_fails_the_job_when_asked_to(self, tmp_path, one, fail, code):
        assert _post(tmp_path, [one], fail=fail)[0] == code

    def test_no_refusal_does_not_fail_the_job(self, tmp_path):
        code, out, summary = _post(tmp_path, calls=[_call(1)], fail="true")
        assert (code, out) == (0, "") and "Denied no shell command and asked about none; 1 tool call ran." in summary

    def test_a_call_that_failed_is_one_call(self, tmp_path):
        """Claude Code 2.1.358 gave it to both hooks of the managed settings."""
        assert "; 1 tool call ran." in _post(tmp_path, calls=[_call(1, "post_failed"), _call(1)])[2]

    def test_no_call_at_all_is_said(self, tmp_path):
        code, out, summary = _post(tmp_path)
        assert code == 0 and "::warning" in out and "No tool call ran" in summary

    @pytest.mark.parametrize("what, change", [
        ("the guard's program", lambda d: (d / "program/_internal/one.so").write_text("other")),
        ("the guard's program", lambda d: shutil.rmtree(d / "program")),
        ("the managed settings", lambda d: (d / "managed/managed-settings.d/50-boxdawn-guard.json").unlink()),
        ("the managed settings", lambda d: (d / "managed/managed-settings.d/99-off.json").write_text("{}")),
        ("the guard's record", lambda d: shutil.rmtree(d / "data")),
    ])
    def test_what_changed_on_the_way_fails_the_job(self, tmp_path, what, change):
        code, out, summary = _post(tmp_path, [DENIED], change=change)
        assert code == 1 and "::error" in out
        assert re.search(rf"\*\*Changed or deleted after the guard was put in place: {what}[^,]*\.\*\*", summary)

    def test_a_failed_first_step_is_said(self, tmp_path):
        shutil.copy(CI / "guard.js", tmp_path)
        code, out, summary = _run(tmp_path, STATE_started="1")
        assert (code, out) == (0, "") and "did not put the guard in place" in summary


@pytest.mark.skipif(not NODE, reason="no node here")
def test_a_value_fail_on_refusal_does_not_know_stops_the_first_step(tmp_path):
    shutil.copy(CI / "guard.js", tmp_path)
    code, out, _ = _run(tmp_path, **{"INPUT_FAIL-ON-REFUSAL": "yes", "GITHUB_STATE": str(tmp_path / "state")})
    assert code == 1 and "fail-on-refusal is" in out
