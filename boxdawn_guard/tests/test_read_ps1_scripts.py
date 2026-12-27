"""A PowerShell script the line runs (`.\\x.ps1`, `& .\\x.ps1`, `pwsh -File x.ps1`) is
read from disk and judged as a PowerShell line typed in its folder, as a shell
script is (test_read_shell_scripts.py): only what would be refused asks, under
`script.refused`.

Needs the PowerShell reader (BDX_PSPARSE), like test_powershell_guard.py.
"""
from __future__ import annotations

import os

import pytest

pytest.importorskip("tree_sitter_bash")

from boxdawn_guard import powershell_guard  # noqa: E402
from boxdawn_guard.command_guard import evaluate  # noqa: E402
from boxdawn_guard.command_rules_source import default_command_rules  # noqa: E402

_helper = os.environ.get("BDX_PSPARSE")
pytestmark = pytest.mark.skipif(not (_helper and os.path.isfile(_helper)),
                                reason="BDX_PSPARSE (bdxpsparse.exe) not built")
RULES = default_command_rules()
HOME = os.path.expanduser("~")


@pytest.fixture
def project(tmp_path):
    p = tmp_path / "proj"
    (p / "scripts").mkdir(parents=True)
    for name, text in [("wipe.ps1", "Remove-Item -Recurse -Force ~\n"),
                       ("bom.ps1", "﻿Remove-Item -Recurse -Force ~\n"),
                       ("fmt.ps1", "Format-Volume -DriveLetter Z\n"),
                       ("ok.ps1", "Write-Host hi\nRemove-Item -Recurse .\\build\n")]:
        (p / "scripts" / name).write_text(text, encoding="utf-8")
    return p


def ps(project, command, unattended=False):
    return powershell_guard.evaluate_powershell(command, cwd=str(project), home=HOME, rules=RULES,
                                                unattended=unattended)


def rules_of(verdict):
    return {f.rule for f in verdict.findings}


@pytest.mark.parametrize("command", [
    r"& .\scripts\wipe.ps1", r".\scripts\wipe.ps1", r"& ./scripts/wipe.ps1 -Force",
    r"powershell -File .\scripts\wipe.ps1", r"pwsh .\scripts\wipe.ps1",
    r"powershell -ExecutionPolicy Bypass -File scripts\wipe.ps1", r"cd scripts; .\wipe.ps1",
    r".\scripts\bom.ps1",
])
def test_a_ps1_that_would_wipe_the_home_folder_asks(project, command, monkeypatch):
    # What is judged, not how long it takes: starting PowerShell's reader for the script takes over a quarter
    # of the second a line's scripts have, and more on a busy machine (then asked about as out of time).
    monkeypatch.setattr("boxdawn_guard.command_guard._SCRIPT_SECONDS", 30.0)
    v = ps(project, command)
    assert v.decision == "ask", v.reasons
    assert {"script.refused", "rm.outside"} <= rules_of(v), v.reasons


def test_what_the_script_would_refuse_is_named(project):
    v = ps(project, r".\scripts\fmt.ps1")
    assert v.decision == "ask", v.reasons
    assert {"script.refused", "destroy.by_design"} <= rules_of(v), v.reasons
    assert any("scripts" in r and "would be refused" in r for r in v.reasons), v.reasons


def test_unattended_it_is_denied(project):
    assert ps(project, r".\scripts\wipe.ps1", unattended=True).decision == "deny"


@pytest.mark.parametrize("command", [r".\scripts\ok.ps1", r".\scripts\missing.ps1",
                                     r"Get-Content .\scripts\wipe.ps1"])
def test_these_get_no_decision(project, command):
    v = ps(project, command)
    assert v.decision is None, v.reasons


@pytest.mark.parametrize("command", [r"powershell -NoProfile .\scripts\wipe.ps1",
                                     r".\scripts\wipe.ps1; .\scripts\wipe.ps1"])
def test_a_script_reached_twice_on_the_line_is_read_once(project, command):
    v = ps(project, command)
    assert v.decision == "ask", v.reasons
    assert len(v.reasons) == len(set(v.reasons)), v.reasons


def test_a_script_with_many_folder_changes_stays_within_its_time(project):
    # By two lengths, in turn and the faster of two, not by a number of seconds (400 took 1.1 of a 4-second bound
    # on one Windows machine): eight times the folder changes take four to five times the time (the reader's
    # start is in both), where each one going back over all the others would take over thirty.
    import time
    took = {50: [], 400: []}
    for turn in "ab":
        for n in took:
            (project / "scripts" / f"cd{n}{turn}.ps1").write_text(
                "".join(f"Set-Location d{i}\n" for i in range(n)) + "Write-Host done\n", encoding="utf-8")
            started = time.perf_counter()
            ps(project, rf".\scripts\cd{n}{turn}.ps1")
            took[n].append(time.perf_counter() - started)
    assert min(took[400]) < 16 * max(min(took[50]), 0.01), took


@pytest.mark.parametrize("command", ["pwsh -File scripts/wipe.ps1", "powershell.exe -File scripts/wipe.ps1"])
def test_from_bash_a_ps1_given_to_powershell_is_read_too(project, command):
    v = evaluate(command, cwd=str(project), home=HOME, rules=RULES)
    assert v.decision == "ask", v.reasons
    assert "script.refused" in rules_of(v), v.reasons


def test_from_bash_a_ps1_is_read_the_two_ways_a_powershell_line_is(project):
    # a value the script spells out from literal text (`('-f')`) is read as that value
    (project / "scripts" / "push.ps1").write_text("git push ('-f')\n", encoding="utf-8")
    v = evaluate("pwsh -File scripts/push.ps1", cwd=str(project), home=HOME, rules=RULES)
    assert v.decision == "ask", v.reasons
    assert {"script.refused", "git.push_force"} <= rules_of(v), v.reasons


def test_from_bash_a_ps1_is_read_twice_after_a_delete_the_script_judge_drops(project):
    # the first reading's deny of a run-time path is not kept for a script: it must not stop the second
    (project / "scripts" / "both.ps1").write_text(
        "Remove-Item -Recurse -Force $env:TEMP\\build\ngit push ('-f') origin main\n", encoding="utf-8")
    v = evaluate("pwsh -File scripts/both.ps1", cwd=str(project), home=HOME, rules=RULES)
    assert v.decision == "ask", v.reasons
    assert {"script.refused", "git.push_force"} <= rules_of(v), v.reasons


@pytest.mark.parametrize("command", [
    "pwsh -c - < scripts/wipe.ps1", "powershell -Command - < scripts/wipe.ps1",
    "pwsh -File - < scripts/wipe.ps1", "powershell < scripts/wipe.ps1", "pwsh -NoProfile < scripts/wipe.ps1",
    "pwsh -File - -ExecutionPolicy Bypass < scripts/wipe.ps1", "pwsh -fi - < scripts/wipe.ps1",
    "pwsh -File /dev/stdin < scripts/wipe.ps1", "pwsh -File /dev/fd/0 < scripts/wipe.ps1",
])
def test_from_bash_a_ps1_on_the_stdin_of_powershell_is_read(project, command):
    # PowerShell runs the code on its stdin with `-c -`, `-File -`, or no code and no file
    v = evaluate(command, cwd=str(project), home=HOME, rules=RULES)
    assert v.decision == "ask", v.reasons
    assert "script.refused" in rules_of(v), v.reasons


@pytest.mark.parametrize("command", [
    "pwsh -c - < scripts/ok.ps1",  # nothing in it would be refused
    "pwsh -File scripts/ok.ps1 < scripts/wipe.ps1",  # stdin is the data of the script run
    "pwsh -c 'Get-Date' < scripts/wipe.ps1",  # the code is on the line
])
def test_from_bash_a_ps1_on_stdin_that_powershell_does_not_run_is_not_refused(project, command):
    assert "script.refused" not in rules_of(evaluate(command, cwd=str(project), home=HOME, rules=RULES))


def test_files_on_powershell_stdin_do_not_use_up_what_a_line_reads_of_its_scripts(project):
    # read with a budget of their own: the bash script after them is read as in 0.4.33
    (project / "scripts" / "wipe.sh").write_text("rm -rf ~\n", encoding="utf-8")
    line = "; ".join([f"pwsh < scripts/missing{i}.ps1" for i in range(8)] + ["bash scripts/wipe.sh"])
    assert "script.refused" in rules_of(evaluate(line, cwd=str(project), home=HOME, rules=RULES))
    # a file read first as PowerShell's stdin is read again when bash runs it
    line = "pwsh -c - < scripts/wipe.sh; bash scripts/wipe.sh"
    assert "script.refused" in rules_of(evaluate(line, cwd=str(project), home=HOME, rules=RULES))


def test_from_bash_a_ps1_run_by_path_is_not_powershell(project):
    # bash runs `./x.ps1` only through a `#!` line; it is not read as PowerShell
    assert "script.refused" not in rules_of(evaluate("./scripts/wipe.ps1", cwd=str(project), home=HOME, rules=RULES))
