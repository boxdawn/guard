"""A tool called by the name of its `.cmd` file, as npm, the Google Cloud CLI and the Azure CLI install it on Windows."""
import pytest

from boxdawn_guard.command_guard import evaluate
from boxdawn_guard.command_rules_source import default_command_rules
from boxdawn_guard.powershell_guard import evaluate_powershell

RULES = default_command_rules()
LINES = [
    "claude{} plugin disable x@y", "firebase{} firestore:delete --all-collections", "opencode{} api post /api/shell",
    "gcloud{} projects delete p1", "az{} group delete -n g1", "git{} reset --hard", "gcloud{} projects list", "claude{} plugin list",
    "opencode{} api get /api/session", "git{} status",
]


def bash(command):
    v = evaluate(command, cwd="/home/u/proj", home="/home/u", rules=RULES)
    return v.decision, {f.rule for f in v.findings}


def powershell(command):
    v = evaluate_powershell(command, cwd="C:\\Users\\u\\proj", home="C:\\Users\\u", rules=RULES)
    if v is None:
        pytest.skip("no PowerShell parser on this machine")
    return v.decision, {f.rule for f in v.findings}


@pytest.mark.parametrize("judged", [bash, powershell])
@pytest.mark.parametrize("line", LINES)
def test_the_answer_is_that_of_the_tool(judged, line):
    assert judged(line.format(".cmd")) == judged(line.format(""))


def test_the_lines_that_ask_do():
    assert [bash(line.format(".cmd"))[0] is not None for line in LINES] == [True] * 6 + [False] * 4
