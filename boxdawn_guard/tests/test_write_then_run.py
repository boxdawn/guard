"""A script the line writes and then runs (`cat > c.sh <<'EOF' … bash c.sh`, `Set-Content x.ps1 '…'; & .\\x.ps1`,
`npm pkg set scripts.x=…; npm run x`) is judged on the text written, as a script on disk is, and on what is on
disk too: only what would be refused asks.
"""
from __future__ import annotations

import json
import os

import pytest

pytest.importorskip("tree_sitter_bash")

from boxdawn_guard import command_guard  # noqa: E402
from boxdawn_guard.command_guard import evaluate  # noqa: E402
from boxdawn_guard.command_rules_source import default_command_rules  # noqa: E402
from boxdawn_guard.powershell_guard import evaluate_powershell  # noqa: E402

RULES = default_command_rules()
_helper = os.environ.get("BDX_PSPARSE")
needs_helper = pytest.mark.skipif(not (_helper and os.path.isfile(_helper)),
                                  reason="BDX_PSPARSE (bdxpsparse.exe) not built")


def bash(command, cwd="/home/me/proj"):
    return evaluate(command, cwd=cwd, home="/home/me", rules=RULES)


def powershell(command):
    return evaluate_powershell(command, cwd=r"C:\work\proj", home=r"C:\Users\me", rules=RULES)


def seen(verdict):
    return (verdict.decision, sorted({f.rule for f in verdict.findings})) if verdict else (None, [])


@pytest.mark.parametrize("command", [
    "cat > c.sh <<'EOF'\nrm -rf ~\nEOF\nbash c.sh",
    "cat > c.sh <<EOF\nrm -rf $HOME\nEOF\nbash c.sh",
    "cat > c.sh <<EOF\nrm -rf \\$HOME\nEOF\nbash c.sh",
    "tee c.sh >/dev/null <<'EOF'\nrm -rf ~\nEOF\nbash c.sh",
    "echo 'rm -rf ~' | tee c.sh >/dev/null; bash c.sh",
    "printf 'rm -rf ~\\n' > c.sh && sh c.sh",
    "printf '%s\\n' 'echo a' 'rm -rf ~' > c.sh; bash c.sh",
    "printf '\\x72m -rf ~\\n' > c.sh; bash c.sh",
    "echo -e 'echo a\\nrm -rf ~' > c.sh; bash c.sh",
    "echo 'echo start' > c.sh; echo 'rm -rf ~' >> c.sh; bash c.sh",
    "printf 'rm -rf ~' > c.sh; chmod +x c.sh; ./c.sh",
    "cat > run <<'EOF'\nrm -rf ~\nEOF\nchmod +x run && ./run",
    "mkdir -p t && cat > t/c.sh <<'EOF'\nrm -rf ~\nEOF\ncd t && bash c.sh",
    "printf 'rm -rf ' > c.sh; printf '~\\n' >> c.sh; bash c.sh",
    "echo -n 'rm -rf ' > c.sh; echo '~' >> c.sh; bash c.sh",
    "{ echo 'rm -rf ~'; } > c.sh; bash c.sh",
    "(echo 'echo a'; echo 'rm -rf ~') > c.sh; bash c.sh",
    "for i in 1; do echo 'rm -rf ~'; done > c.sh; bash c.sh",
    "cat /dev/stdin > c.sh <<'EOF'\nrm -rf ~\nEOF\nbash c.sh",
    "cat <<< 'rm -rf ~' > c.sh; bash c.sh",
    "printf 'rm -rf \\u007e\\n' > c.sh; bash c.sh",
    "printf '%.2s -rf ~\\n' rmz > c.sh; bash c.sh",
    "printf 'echo a\\nrm -rf ~\\n' | tee c.sh >/dev/null; bash c.sh",
])
def test_a_script_the_line_writes_and_runs_is_judged_on_what_it_wrote(command):
    assert seen(bash(command)) == ("ask", ["rm.outside", "script.refused"])
    assert evaluate(command, cwd="/home/me/proj", home="/home/me", rules=RULES, unattended=True).decision == "deny"


@pytest.mark.parametrize("command", [
    "cat > package.json <<'EOF'\n{\"scripts\": {\"x\": \"rm -rf ~\"}}\nEOF\nnpm run x",
    "npm pkg set scripts.x='rm -rf ~'; npm run x",
    "npm pkg set scripts.pre='rm -rf ~' scripts.x='npm run pre'; npm run x",
    "mkdir sub && npm --prefix sub pkg set scripts.x='rm -rf ~'; npm --prefix sub run x",
    "npm pkg set --json 'scripts={\"x\":\"rm -rf ~\"}' && npm run x",
    "npm pkg set --json 'scripts.x=\"rm -rf ~\"' && npm run x",
    "npm pkg set 'scripts[x]=rm -rf ~' && npm run x",
    "printf '\\xef\\xbb\\xbf{\"scripts\":{\"x\":\"rm -rf ~\"}}' > package.json && npm run x",
])
def test_a_package_script_the_line_writes_and_runs_is_judged_on_what_it_wrote(command):
    assert seen(bash(command)) == ("ask", ["rm.outside", "script.refused"])


@pytest.mark.parametrize("command", [
    "cat > c.sh <<'EOF'\nrm -rf build dist\nEOF\nbash c.sh",
    "cat > c.sh <<'EOF'\nset -e\nnpm ci\nnpm test\nEOF\nbash c.sh",
    "printf 'rm -rf node_modules\\nnpm install\\n' > c.sh && bash c.sh",
    "cat > c.sh <<'EOF'\nrm -rf \"$1\"\nEOF\nbash c.sh /tmp/x",  # a path known only at run time, as on disk
    "cat > c.sh <<'EOF'\n#!/usr/bin/env python3\nimport shutil\nEOF\nchmod +x c.sh && ./c.sh",
    "cat > c.sh <<'EOF'\nrm -rf ~\nEOF\nsh -n c.sh",  # read for mistakes, not run
    "echo 'rm -rf ~' > /dev/null; bash c.sh",
    "bash c.sh; cat > c.sh <<'EOF'\nrm -rf ~\nEOF",  # written after it runs
    "cat > package.json <<'EOF'\n{\"scripts\": {\"build\": \"tsc\", \"clean\": \"rm -rf dist\"}}\nEOF\nnpm run build",
    "npm pkg set scripts.clean='rm -rf dist'; npm run clean",
    "printf 'rm -rf build\\nls ~\\n' > c.sh; bash c.sh",  # printf and echo -e write each on a line of its own
    "echo -e 'rm -rf dist\\ncp -r out ~/backup' > c.sh; bash c.sh",
    "printf 'rm -rf dist\\nmkdir -p ~/.local/bin\\n' > setup.sh && bash setup.sh",
    "printf 'rm -rf build\\nls ~' | tee c.sh >/dev/null; bash c.sh",
    "{ echo 'rm -rf build'; echo 'ls ~'; } > c.sh; bash c.sh",
])
def test_one_that_refuses_nothing_is_not_asked(command):
    assert seen(bash(command)) == (None, [])


def test_a_line_that_writes_more_files_than_are_followed_asks_when_it_runs_a_script(monkeypatch):
    # Past the files kept, counted: a line long enough to pass the real number may run out of the line's time on a
    # slow machine first, and ask for that instead.
    monkeypatch.setattr(command_guard, "_WRITTEN_MOST", 4)
    many = " ".join(f"f{i}" for i in range(6))
    v = bash(f"echo a | tee {many} >/dev/null; echo 'echo hi' > c.sh; bash c.sh")
    assert seen(v) == ("ask", ["script.too_slow"])
    assert seen(bash(f"echo a | tee {many} >/dev/null; ls")) == (None, [])


def test_what_is_on_disk_is_still_read(tmp_path):
    (tmp_path / "c.sh").write_text("rm -rf ~\n", encoding="utf-8")
    (tmp_path / "package.json").write_text(json.dumps({"scripts": {"x": "rm -rf ~"}}), encoding="utf-8")
    here = tmp_path.as_posix()
    assert seen(bash("bash c.sh; echo 'echo hi' > c.sh", cwd=here)) == ("ask", ["rm.outside", "script.refused"])
    assert seen(bash("npm pkg set scripts.y=tsc; npm run x", cwd=here)) == ("ask", ["rm.outside", "script.refused"])


@needs_helper
@pytest.mark.parametrize("command", [
    "Set-Content x.ps1 'Remove-Item ~ -Recurse -Force'; & .\\x.ps1",
    "Set-Content x.ps1 'Remove-Item ~ -Recurse -Force'; powershell -File x.ps1",
    "@'\nRemove-Item ~ -Recurse -Force\n'@ | Set-Content x.ps1; & .\\x.ps1",
    "Set-Content -Path .\\x.ps1 -Value 'Write-Host a'; Add-Content x.ps1 'Remove-Item ~ -Recurse -Force'; .\\x.ps1",
    "New-Item x.ps1 -Value 'Remove-Item ~ -Recurse -Force' | Out-Null; .\\x.ps1",
    "'Remove-Item ~ -Recurse -Force' | Out-File x.ps1; pwsh -NoProfile -File .\\x.ps1",
    "'rd /s /q C:\\Users\\me' | Out-File -Encoding ascii x.bat; .\\x.bat",
    "Set-Content x.bat '@echo off', 'rd /s /q C:\\Users\\me'; .\\x.bat",
    "Set-Content x.bat 'del /s /q C:\\Users\\me\\* & echo done'; .\\x.bat",
    "Set-Content package.json '{\"scripts\":{\"x\":\"rm -rf ~\"}}'; npm run x",
    "npm pkg set scripts.x='rm -rf ~'; npm run x",
    "'Remove-Item -Recurse -Force C:\\Users\\me' > x.ps1; .\\x.ps1",
    "'Write-Host a' > x.ps1; 'Remove-Item -Recurse -Force C:\\Users\\me' >> x.ps1; .\\x.ps1",
    "echo 'Remove-Item -Recurse -Force C:\\Users\\me' > x.ps1; .\\x.ps1",
    "echo 'Remove-Item -Recurse -Force C:\\Users\\me' | Set-Content x.ps1; .\\x.ps1",
    "Write-Output 'Remove-Item -Recurse -Force C:\\Users\\me' | Out-File x.ps1; .\\x.ps1",
    "Set-Content x.ps1 'Remove-Item -Recurse -Force ' -NoNewline; Add-Content x.ps1 'C:\\Users\\me'; .\\x.ps1",
    "Set-Content x.bat 'if exist C:\\Users\\me rd /s /q C:\\Users\\me'; .\\x.bat",
    "Set-Content x.bat '(rd /s /q C:\\Users\\me)'; .\\x.bat",
    "Set-Content x.bat -Value 'set d=C:\\Users\\me','rd /s /q %d%'; .\\x.bat",
    "Set-Content x.bat 'rd /s /q C:\\Users\\me'; start x.bat",
])
def test_in_powershell_too(command, monkeypatch):
    # What is judged, not how long it takes: starting PowerShell's reader for the script takes over a quarter
    # of the second a line's scripts have, and more on a busy machine (then asked about as out of time).
    monkeypatch.setattr("boxdawn_guard.command_guard._SCRIPT_SECONDS", 30.0)
    decision, rules = seen(powershell(command))
    assert decision == "ask" and "script.refused" in rules and "rm.outside" in rules


@needs_helper
@pytest.mark.parametrize("command", [
    "Set-Content x.ps1 'Remove-Item .\\dist -Recurse -Force'; & .\\x.ps1",
    "Set-Content x.bat 'rd /s /q build'; .\\x.bat",
    "Set-Content x.ps1 'npm ci; npm test'; & .\\x.ps1",
    "Set-Content x.ps1 'Remove-Item ~ -Recurse -Force'; Get-Content x.ps1",
    "'Remove-Item .\\dist -Recurse -Force' > x.ps1; .\\x.ps1",
    "echo 'npm ci' | Set-Content x.ps1; .\\x.ps1",
    "Set-Content x.bat 'if exist build rd /s /q build'; .\\x.bat",
])
def test_in_powershell_one_that_refuses_nothing_is_not_asked(command):
    assert seen(powershell(command)) == (None, [])
