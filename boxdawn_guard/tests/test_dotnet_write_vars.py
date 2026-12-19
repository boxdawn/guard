"""A .NET write (`[IO.File]::WriteAllText(…)` and the like) is judged as `Set-Content` to the same path is: a path
named by a variable is read as what it holds, and one known only at run time asks.

Needs the helper: set BDX_PSPARSE to a built bdxpsparse.exe (Windows only)."""
from __future__ import annotations

import os

import pytest

pytest.importorskip("tree_sitter_bash")

from boxdawn_guard import powershell_guard  # noqa: E402
from boxdawn_guard.command_rules_source import default_command_rules  # noqa: E402

CWD, HOME = r"C:\Users\me\proj", r"C:\Users\me"
ENV = {"TEMP": r"C:\Users\me\AppData\Local\Temp", "USERPROFILE": HOME}
_helper = os.environ.get("BDX_PSPARSE")
pytestmark = pytest.mark.skipif(not (_helper and os.path.isfile(_helper)), reason="BDX_PSPARSE (bdxpsparse.exe) not built")


def judge(command):
    v = powershell_guard.evaluate_powershell(command, cwd=CWD, home=HOME, rules=default_command_rules(),
                                             known_env=ENV)
    return v.decision if v else None


# (a path, given to Set-Content and to a .NET write the same way)
SAME_ANSWER = [
    ("$p = 'C:\\Users\\me\\AppData\\Local\\Temp\\x\\a.txt'; ", "$p"),
    ("$p = 'C:\\Users\\me\\proj\\a.md'; ", "$p"),
    ("$p = 'C:\\Users\\me\\Desktop\\notes\\a.md'; ", "$p"),
    ("$p = \"$HOME\\.bashrc\"; ", "$p"),
    ("$p = \"$PWD\\a.md\"; ", "$p"),
    ("$d = 'C:\\Users\\me\\AppData\\Local\\Temp\\x'; foreach ($f in 'a.txt','b.txt') { ", "\"$d\\$f\""),
    ("$d = 'C:\\Users\\me\\proj\\web'; foreach ($f in 'a.txt','b.txt') { ", "\"$d\\$f\""),
    ("$tmp = New-TemporaryFile; ", "$tmp"),
    ("$f = Join-Path $PWD 'a.md'; ", "$f"),
    ("", "$PROFILE"),
    ("", "\"$PROFILE\""),
    ("", "\"$env:ProgramData\\x.txt\""),
    ("", "\"$env:HOMEDRIVE$env:HOMEPATH\\.bashrc\""),
    ("", "\"$($env:USERPROFILE)\\.bashrc\""),
    ("", "$where"),
]


@pytest.mark.parametrize("before, path", SAME_ANSWER)
def test_a_dotnet_write_is_judged_as_set_content_is(before, path):
    close = " }" if before.startswith("$d") else ""
    assert judge(f"{before}[IO.File]::WriteAllText({path}, 'x'){close}") == \
        judge(f"{before}Set-Content {path} x{close}")


@pytest.mark.parametrize("command", [
    "[IO.File]::WriteAllText($PROFILE, 'x')",
    "[IO.File]::AppendAllText(\"$env:ProgramData\\x.txt\", 'x')",
    "$p = 'C:\\Users\\me\\Desktop\\notes\\a.md'; [IO.File]::WriteAllText($p, 'x')",
    "$p = 'C:\\Users\\me\\Desktop\\notes\\a.md'; [System.IO.File]::WriteAllLines($p, @('x'))",
    "foreach ($f in 'a.txt','b.txt') { [IO.File]::WriteAllText(\"$PWD\\$f\", 'x') }",
    "[IO.File]::Create($f).Close()",
    "[IO.File]::OpenWrite($f).Close()",
    "[IO.StreamWriter]::new($f).Close()",
    "(New-Object IO.StreamWriter $f).Close()",
    "[Microsoft.VisualBasic.FileIO.FileSystem]::WriteAllText($f, 'x', $false)",
])
def test_a_dotnet_write_to_a_path_outside_or_known_only_at_run_time_asks(command):
    assert judge(command) == "ask"


@pytest.mark.parametrize("command", [
    "$p = 'C:\\Users\\me\\proj\\a.md'; [IO.File]::WriteAllText($p, 'x')",
    "$p = 'C:\\Users\\me\\AppData\\Local\\Temp\\a.txt'; [IO.File]::AppendAllText($p, 'x')",
    "$p = '.\\a.md'; $t = [IO.File]::ReadAllText($p); [IO.File]::WriteAllText($p, $t)",
    "[IO.File]::WriteAllText(\"$PWD\\a.md\", 'x')",
    "[IO.File]::WriteAllText('a.md', 'x')",
    "$t = [IO.File]::ReadAllText($p)",
    "[IO.FileInfo]::new(\"$env:TEMP\\a.txt\").AppendText().Close()",
    "[IO.DirectoryInfo]::new(\"$env:TEMP\\d\").Create()",
])
def test_a_dotnet_write_inside_the_project_or_a_read_is_not_asked_about(command):
    assert judge(command) is None
