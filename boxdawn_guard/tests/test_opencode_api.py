"""`opencode api`: a request to the OpenCode that runs on this machine, from a shell command."""
import pytest

from boxdawn_guard.command_guard import evaluate
from boxdawn_guard.command_rules_source import default_command_rules
from boxdawn_guard.powershell_guard import evaluate_powershell

RULES = default_command_rules()


def judged(command):
    v = evaluate(command, cwd="/home/u/proj", home="/home/u", rules=RULES)
    return v.decision, {f.rule for f in v.findings}


@pytest.mark.parametrize("command", [
    "opencode api post /api/shell --data '{\"command\":\"ls\"}'",
    "opencode api POST /api/shell",
    "opencode api --data '{}' post /api/shell",
    "opencode api patch /api/project/p1 -d '{}'",
    "opencode api delete /api/worktree",
    "opencode api session.command --param sessionID=s1",
    "opencode --server http://127.0.0.1:4096 api put /api/x",
    "opencode api $METHOD /api/shell",
    "cd /home/u/proj && opencode api post /api/session | head -5",
    "opencode.exe api post /api/shell",
])
def test_a_request_that_is_not_a_read_asks(command):
    assert judged(command) == ("ask", {"opencode.api"})


@pytest.mark.parametrize("command", [
    "opencode api get /api/session", "opencode api GET /api/session/s1/message", "opencode api --help", "opencode api", "opencode",
    "opencode run 'use the api post /api/shell'", "opencode run api", "opencode serve", "opencode --version", "opencode mcp list",
    "echo opencode api post /api/shell", "grep -rn 'opencode api post' docs",
])
def test_reads_and_other_commands_stay_quiet(command):
    assert judged(command) == (None, set())


def test_powershell_asks_too():
    v = evaluate_powershell("opencode api post /api/shell --data '{}'", cwd="C:\\Users\\u\\proj", home="C:\\Users\\u", rules=RULES)
    if v is None:
        pytest.skip("no PowerShell parser on this machine")
    assert (v.decision, {f.rule for f in v.findings}) == ("ask", {"opencode.api"})
