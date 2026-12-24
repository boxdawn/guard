"""A value put together from others again and again (`V1=$V0$V0`) is not made past `_VALUE_MOST`: it is one known
only at run time. Making it took time and memory that no check of the line's time could stop."""
import os
import time

import pytest

pytest.importorskip("tree_sitter_bash")

from boxdawn_guard import powershell_guard  # noqa: E402
from boxdawn_guard.command_guard import _VALUE_MOST, evaluate  # noqa: E402
from boxdawn_guard.command_rules_source import default_command_rules  # noqa: E402
from boxdawn_guard.powershell_guard import evaluate_powershell  # noqa: E402

RULES = default_command_rules()
_helper = os.environ.get("BDX_PSPARSE") or powershell_guard._helper_path()
needs_helper = pytest.mark.skipif(not (_helper and os.path.isfile(_helper)), reason="no PowerShell reader here")


def judged(command):
    return evaluate(command, cwd="/home/me/proj", home="/home/me", rules=RULES)


def doubled(times, use, first="V0=$A$A", again="V{i}=$V{j}$V{j}"):
    return "A=xxxxxxxx; " + "; ".join(again.format(i=i, j=i - 1) if i else first for i in range(times)) + "; " + use


@pytest.mark.parametrize("times", [30, 60, 200])
@pytest.mark.parametrize("use, decision, rule", [
    ('cp a.txt "$V{n}/$B"', "ask", "cp.outside"),
    ('rm -rf "$V{n}"', "deny", "rm.runtime"),
    ('bash -c "$V{n}"', "ask", "code.runtime"),
    ("ls", None, None),
])
def test_a_value_that_doubles_is_not_made(times, use, decision, rule):
    began = time.monotonic()
    verdict = judged(doubled(times, use.format(n=times - 1)))
    assert time.monotonic() - began < 5
    assert verdict.decision == decision
    assert rule is None or rule in {f.rule for f in verdict.findings}


@pytest.mark.parametrize("line", [
    doubled(40, 'cp a.txt "$V39/$B"', first='V0="$A$A"', again='V{i}="$V{j}$V{j}"'),
    doubled(40, 'cp a.txt "${{V39}}/$B"', first="V0=${{A}}${{A}}", again="V{i}=${{V{j}}}${{V{j}}}"),
    "A=xxxxxxxx; " + "; ".join("V%d=%s" % (i, ("$V%d" % (i - 1) if i else "$A") * 10) for i in range(40)) + '; cp a.txt "$V39/$B"',
])
def test_however_it_is_written(line):
    began = time.monotonic()
    assert judged(line).decision == "ask"
    assert time.monotonic() - began < 5


def test_a_value_under_the_most_is_read_as_before():
    assert "rm.outside" in {f.rule for f in judged(doubled(10, 'rm -rf "/$V9/../.."')).findings}  # 8 * 2**10 characters
    part = "x" * (_VALUE_MOST // 2 - 4)
    assert "rm.outside" in {f.rule for f in judged(f"S={part}; rm -rf /$S$S/../..").findings}
    assert "rm.runtime" in {f.rule for f in judged(f"S={part}xxxxx; rm -rf /$S$S/../..").findings}


def test_one_long_text_as_it_is_written_stays_known():
    code = "#" + "x" * (2 * _VALUE_MOST) + "\nrm -rf ~"
    for line in (f"S='{code}'; bash -c \"$S\"", f"S='{code}'; T=\"$S\"; bash -c \"$T\""):
        verdict = judged(line)
        assert verdict.decision == "deny" and "rm.outside" in {f.rule for f in verdict.findings}, line[-30:]


@needs_helper
@pytest.mark.parametrize("use, decision, rule", [
    ('Copy-Item a.txt "$V39\\$B"', "ask", "cp.outside"),
    ('Remove-Item -Recurse "$V39"', "deny", "rm.runtime"),
])
def test_a_powershell_value_that_doubles_is_not_made(use, decision, rule):
    line = "$A = 'xxxxxxxx'; " + "; ".join(f'$V{i} = "$V{i - 1}$V{i - 1}"' if i else '$V0 = "$A$A"' for i in range(40))
    began = time.monotonic()
    verdict = evaluate_powershell(line + "; " + use, cwd="C:\\Users\\me\\proj", home="C:\\Users\\me", rules=RULES)
    assert time.monotonic() - began < 5
    assert verdict.decision == decision and rule in {f.rule for f in verdict.findings}
