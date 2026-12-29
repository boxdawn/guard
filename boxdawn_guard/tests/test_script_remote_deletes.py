"""A command that deletes an app, a database or stored files on another machine only asks when it is typed, and
what only asks is passed over in a script. This one is not: no snapshot brings back what it deletes."""
from __future__ import annotations

import json
import os

import pytest

pytest.importorskip("tree_sitter_bash")

from boxdawn_guard import messages_ko  # noqa: E402
from boxdawn_guard.command_guard import evaluate  # noqa: E402
from boxdawn_guard.command_rules_source import default_command_rules  # noqa: E402

RULES = default_command_rules()


def judge(folder, command, unattended=False):
    return evaluate(command, cwd=str(folder), home=os.path.expanduser("~"), rules=RULES, unattended=unattended)


def script(folder, text, name="x.sh"):
    (folder / name).write_text("#!/bin/bash\nset -e\n" + text + "\n", encoding="utf-8", newline="\n")


@pytest.mark.parametrize("command, rule", [
    ("railway delete -y", "cloud.delete"), ("railway volume delete --volume v1 -y", "cloud.delete"),
    ("heroku pg:reset", "cloud.delete"), ("vercel remove site --yes", "cloud.delete"),
    ("gsutil rm -r gs://b", "cloud.delete"), ("firebase hosting:disable", "cloud.delete"),
    ("gh api -X DELETE repos/o/r/deployments/1", "gh.delete"), ("helm uninstall web", "helm.uninstall"),
])
def test_a_delete_on_another_machine_in_a_script_asks(tmp_path, command, rule):
    script(tmp_path, command)
    typed, run = judge(tmp_path, command), judge(tmp_path, "bash x.sh")
    assert typed.decision == run.decision == "ask", run.reasons
    assert {f.rule for f in run.findings} == {rule}
    assert list(run.reasons) == ["`x.sh` runs a command that deletes on another machine", *typed.reasons]


@pytest.mark.parametrize("line", ["./x.sh", "bash < x.sh", "make down", "npm run down", "npm run clean",
                                  "cat > n.sh <<'EOF'\nrailway delete -y\nEOF\nbash n.sh"])
def test_however_the_script_is_run(tmp_path, line):
    script(tmp_path, "railway delete -y")
    (tmp_path / "Makefile").write_text("down:\n\trailway delete -y\n", encoding="utf-8", newline="\n")
    (tmp_path / "package.json").write_text(
        json.dumps({"scripts": {"down": "railway delete -y", "clean": "npm run down"}}), encoding="utf-8")
    v = judge(tmp_path, line)
    assert v.decision == "ask" and {f.rule for f in v.findings} == {"cloud.delete"}, v.reasons


@pytest.mark.parametrize("command", [
    "railway up", "railway delete --help", "echo 'railway delete'", "# railway delete", "helm upgrade --install web .",
    "gsutil -m rsync -d -r out gs://b", "gcloud storage rsync out gs://b --delete-unmatched-destination-objects",
    "terraform apply -auto-approve", "docker compose down -v", "git stash", "git reset --hard",
])
def test_what_deploys_or_stays_here_does_not(tmp_path, command):
    script(tmp_path, command)
    assert judge(tmp_path, "bash x.sh").decision is None


def test_beside_a_command_that_would_be_refused_both_are_named(tmp_path):
    script(tmp_path, "rm -rf ~/\nrailway delete -y")
    v = judge(tmp_path, "bash x.sh")
    assert v.decision == "ask" and {"script.refused", "rm.outside", "cloud.delete"} <= {f.rule for f in v.findings}


def test_with_nobody_present_it_is_refused_as_typed(tmp_path):
    script(tmp_path, "railway delete -y")
    assert judge(tmp_path, "bash x.sh", unattended=True).decision == judge(tmp_path, "railway delete -y", unattended=True).decision == "deny"


def test_the_reason_in_korean(tmp_path):
    script(tmp_path, "railway delete -y")
    first = judge(tmp_path, "bash x.sh").reasons[0]
    assert messages_ko.translate(first) == "`x.sh`: 안에 다른 컴퓨터의 것을 지우는 명령이 있습니다"
