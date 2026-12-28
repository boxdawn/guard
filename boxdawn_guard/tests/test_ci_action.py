"""The CI action (`ci/`): what its last step says, from records as the guard writes them. Its first step needs root and a
download, and is not run here."""
import hashlib
import json
import os
import re
import shutil
import subprocess
from pathlib import Path

import pytest

CI = Path(__file__).resolve().parents[2] / "ci"
NODE = shutil.which("node")
DENIED = {"v": 1, "t": 1, "tool": "Bash", "decision": "deny", "escalated": False, "build": None,
          "findings": [{"rule": "rm.outside", "level": "deny", "target": "outside"}, {"rule": "rm.outside", "level": "deny", "target": "outside"}]}
ASKED = {**DENIED, "decision": "ask", "findings": [{"rule": "secret.read", "level": "ask", "target": "project"}]}

pytestmark = pytest.mark.skipif(not CI.is_dir(), reason="not a checkout")


def test_the_program_is_named_by_tag_and_hash():
    named = json.loads((CI / "program.json").read_text(encoding="utf-8"))
    assert re.fullmatch(r"v\d+\.\d+\.\d+(-rc\.\d+)?", named["tag"])
    assert set(named["sha256"]) == {"x64", "arm64"}
    assert all(re.fullmatch(r"[0-9a-f]{64}", one) for one in named["sha256"].values())


def _post(tmp_path, judged=(), calls=0, kept=True, fail="false", started=True):
    """The last step with this record; the program and settings are named as they were, or not (`kept`)."""
    data = tmp_path / "data"
    for name, lines in (("judged", judged), ("calls", [{"v": 1}] * calls)):
        if lines:
            (data / name).mkdir(parents=True)
            (data / name / "20261228.jsonl").write_text("".join(json.dumps(x) + "\n" for x in lines), encoding="ascii")
    script = (CI / "guard.js").read_text(encoding="utf-8")
    for const in ("PROGRAM", "SETTINGS"):
        file = tmp_path / const
        file.write_text(const, encoding="ascii")
        script, n = re.subn(rf"^const {const} = .*$", lambda _: f"const {const} = {json.dumps(str(file))};", script, flags=re.M)
        assert n == 1
    (tmp_path / "guard.js").write_text(script, encoding="utf-8")
    summary = tmp_path / "summary.md"
    summary.write_text("", encoding="utf-8")
    env = {**os.environ, "GITHUB_STEP_SUMMARY": str(summary), "INPUT_FAIL-ON-REFUSAL": fail, "STATE_started": "1"}
    if started:
        env["STATE_data"] = str(data)
        for const in ("PROGRAM", "SETTINGS"):
            env[f"STATE_{const.lower()}"] = hashlib.sha256((const if kept else "other").encode()).hexdigest()
    p = subprocess.run([NODE, str(tmp_path / "guard.js")], env=env, capture_output=True, text=True, timeout=60)
    return p.returncode, p.stdout, summary.read_text(encoding="utf-8")


@pytest.mark.skipif(not NODE, reason="no node here")
class TestLastStep:
    def test_refusals_are_counted_once_a_reason(self, tmp_path):
        code, out, summary = _post(tmp_path, [DENIED, DENIED, ASKED], calls=4)
        assert code == 0 and "::warning" in out
        assert "Refused 3 shell commands; 4 tool calls ran." in summary
        assert "| `rm.outside` | 2 |" in summary and "| `secret.read` | 1 |" in summary

    def test_a_refusal_fails_the_job_when_asked_to(self, tmp_path):
        assert _post(tmp_path, [DENIED], fail="true")[0] == 1

    def test_no_refusal_does_not_fail_the_job(self, tmp_path):
        code, out, summary = _post(tmp_path, calls=1, fail="true")
        assert (code, out) == (0, "") and "Refused no shell command" in summary

    def test_no_call_at_all_is_said(self, tmp_path):
        code, out, summary = _post(tmp_path)
        assert code == 0 and "::warning" in out and "Saw no tool call" in summary

    def test_a_changed_program_fails_the_job(self, tmp_path):
        code, out, summary = _post(tmp_path, [DENIED], kept=False)
        assert code == 1 and "::error" in out and "program and settings changed or went away" in summary

    def test_a_failed_first_step_has_nothing_to_say(self, tmp_path):
        assert _post(tmp_path, started=False) == (0, "", "")
