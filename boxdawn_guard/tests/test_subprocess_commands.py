"""Python code that only runs commands written out in full with `subprocess` is judged by those commands;
any other use of `subprocess`, and code that does more, is asked about as before."""
import pytest

from boxdawn_guard import command_guard
from boxdawn_guard.command_guard import evaluate
from boxdawn_guard.command_rules_source import default_command_rules

RULES = default_command_rules()


@pytest.fixture(autouse=True)
def not_on_windows(monkeypatch):
    """Where the guard runs on Windows, `shell=True` is cmd whatever the folder looks like."""
    monkeypatch.setattr(command_guard.sys, "platform", "linux")


def seen(command, cwd="/home/me/proj"):
    verdict = evaluate(command, cwd=cwd, home="/home/me", rules=RULES)
    return (verdict.decision, sorted({f.rule for f in verdict.findings})) if verdict else (None, [])


def py(code):
    return "python3 - <<'EOF'\n" + code + "\nEOF"


@pytest.mark.parametrize("code", [
    'import subprocess\nprint(subprocess.run(["git", "status"], capture_output=True, text=True).stdout)',
    'import subprocess as sp\nr = sp.run(["git", "log", "-1"], stdout=sp.PIPE, stderr=sp.DEVNULL, check=False)',
    'import subprocess\nout = subprocess.check_output("git diff --stat | tail -1", shell=True, text=True)',
    'import subprocess\nprint(subprocess.getoutput("ls src"))',
    'import subprocess, json\ntry:\n    subprocess.run(["gh", "pr", "list"], timeout=5)\nexcept subprocess.TimeoutExpired:\n    pass',
    'import subprocess\nsubprocess.run(["ls"], cwd="src")\nprint(open("a.txt").read(), open("b.txt", "r").read())',
    'import subprocess, sys\nsubprocess.run(("git", "status"))\nsys.stdout.write("done")',
])
def test_commands_written_out_are_judged_as_commands(code):
    assert seen(py(code)) == (None, [])
    assert seen("python -c " + command_guard.shlex.quote(code)) == (None, [])


@pytest.mark.parametrize("code, rule", [
    ('import subprocess\nsubprocess.run(["rm", "-rf", "/home/me"])', "rm.outside"),
    ('import subprocess\nsubprocess.run("rm -rf ~", shell=True)', "rm.outside"),
    ('import subprocess\nsubprocess.run(["git", "status"])\nsubprocess.run(["git", "push", "--force"])', "git.push_force"),
    ('import subprocess\nsubprocess.run(["bash", "-c", "rm -rf /home/me/x"])', "rm.outside"),
    ('import subprocess\nsubprocess.run(["rm", "-rf", "x"], cwd="/")', "rm.outside"),
])
def test_a_harmful_command_written_out_is_denied(code, rule):
    decision, rules = seen(py(code))
    assert decision == "deny" and rule in rules and "code.inline_risky" not in rules


def test_a_command_that_asks_when_typed_asks_by_its_own_rule():
    assert seen(py('import subprocess\nsubprocess.Popen(["git", "reset", "--hard"])')) == ("ask", ["git.reset_hard"])


@pytest.mark.parametrize("code", [
    'import subprocess\ncmd = ["git", "status"]\nsubprocess.run(cmd)',
    'import subprocess\nd = "x"\nsubprocess.run(["rm", "-rf", d])',
    'import subprocess\nsubprocess.run(f"git {1}", shell=True)',
    'import subprocess\nsubprocess.run(["git", "status"], shell=x)',
    'import subprocess\nsubprocess.run(["bash"], input="rm -rf ~", text=True)',
    'import subprocess\nsubprocess.run(["bash"], stdin=open("x.sh"))',
    'import subprocess\nsubprocess.run(["git", "status"], env={"PATH": "/tmp"})',
    'import subprocess\nsubprocess.run(["x"], executable="/bin/rm")',
    'import subprocess\nsubprocess.run(["x"], 0, "/bin/rm")',
    'import subprocess\nsubprocess.run(["git", "status"], **k)',
    'import subprocess\nsubprocess.run(*a)',
    'import subprocess\nsubprocess.run(["git", "status"], cwd=d)',
    'import subprocess\nsubprocess.run(args=["rm", "-rf", "x"])',
    'from subprocess import run\nrun(["git", "status"])',
    'from os import *\nimport subprocess\nsubprocess.run(["git", "status"])',
    'import subprocess\ns = subprocess\ns.run(["git", "status"])',
    'import subprocess\ngetattr(subprocess, "run")(["git", "status"])',
    'import subprocess\nsubprocess.run = print\nsubprocess.run(["git", "status"])',
    'import subprocess, os\nos.chdir("/")\nsubprocess.run(["rm", "-rf", "home"])',
    'import subprocess, os\nos.environ["PATH"] = "/tmp"\nsubprocess.run(["git", "status"])',
    'import subprocess\np = subprocess.Popen(["bash"])\np.stdin.write(b"rm -rf ~")',
    'import subprocess\nsubprocess.Popen(["bash"]).communicate(b"rm -rf ~")',
    'import subprocess\nsubprocess.run(["git", "status"])\nopen("/home/me/.bashrc", "w").write("x")',
    'import subprocess\nsubprocess.run(["git", "status"])\nopen("/home/me/.bashrc", mode=m)',
    'import subprocess, pathlib\nsubprocess.run(["git", "status"])\npathlib.Path("/home/me/.bashrc").write_text("x")',
    'import subprocess, pathlib\nsubprocess.run(["git", "status"])\npathlib.Path("/home/me/.bashrc").open("a")',
    'import subprocess, os\nsubprocess.run(["git", "status"])\nos.rename("a", "/home/me/.bashrc")',
    'import subprocess, os\nsubprocess.run(["git", "status"])\nos.replace("a", "/home/me/.bashrc")',
    'import subprocess, shutil\nsubprocess.run(["git", "status"])\nshutil.copy("a", "/home/me/.bashrc")',
    'import subprocess\nsubprocess.run(["git", "status"])\nimport os; os.remove("/home/me/x")',
    'import subprocess\nsubprocess.run(["git", "status"])\nexec(x)',
    'import subprocess\nsubprocess.run(["git", "status"], shell=True)',
    'import subprocess\nsubprocess.getoutput("ls", shell=True)',
    'import subprocess\nsubprocess.run("")',
    'import subprocess\nprint(subprocess)',
    'import subprocess\nprint "old"\nsubprocess.run(["git", "status"])',
])
def test_any_other_use_is_asked_about_as_before(code):
    assert seen(py(code)) == ("ask", ["code.inline_risky"])


def test_a_program_the_code_runs_reads_the_stdin_of_the_line():
    assert seen("""echo 'rm -rf ~' | python3 -c 'import subprocess; subprocess.run(["bash"])'""") == (
        "ask", ["pipe.into_interpreter"])  # as `echo 'rm -rf ~' | bash` is
    assert seen("""python3 -c 'import subprocess; subprocess.run(["bash"])' <<< 'rm -rf ~'""")[0] == "deny"
    assert seen("""echo hello | python3 -c 'import subprocess; subprocess.run(["cat"])'""") == (None, [])


def test_on_windows_a_shell_is_cmd_and_one_text_is_a_command_line():
    cwd = "C:\\Users\\me\\proj"
    assert seen(py('import subprocess\nsubprocess.run("dir", shell=True)'), cwd) == (None, [])
    assert seen(py('import subprocess\nsubprocess.run("rd /s /q C:\\\\Users", shell=True)'), cwd)[0] in ("ask", "deny")
    assert seen(py('import subprocess\nsubprocess.run("git clean -fdx")'), cwd) == ("ask", ["code.inline_risky"])
    assert seen(py('import subprocess\nsubprocess.run("dir", shell=True, cwd="C:\\\\")'), cwd) == ("ask", ["code.inline_risky"])
    assert seen(py('import subprocess\nsubprocess.run(["git", "status"])'), cwd) == (None, [])


def test_where_the_guard_runs_on_windows_a_shell_is_cmd_in_any_folder(monkeypatch):
    monkeypatch.setattr(command_guard.sys, "platform", "win32")
    assert seen(py('import subprocess\nsubprocess.run("rd /s /q build | more", shell=True)'))[0] == "ask"
    assert seen(py('import subprocess\nsubprocess.run("git clean -fdx")')) == ("ask", ["code.inline_risky"])


@pytest.mark.parametrize("command", [
    "ssh host python3 <<'EOF'\nimport subprocess\nsubprocess.run(['git', 'status'])\nEOF",
    """ssh host "python3 << 'PYEOF'\nimport subprocess\nsubprocess.run(['git', 'status'])\nPYEOF\"""",
    """ssh host 'python3 -c "import subprocess; subprocess.run([\\"git\\", \\"status\\"])"'""",
    """docker exec app python3 -c 'import subprocess; subprocess.run(["git", "status"])'""",
    """ssh host 'bash -c "python3 -c \\"import subprocess; subprocess.run([1 and \\\\\\"ls\\\\\\"])\\""'""",
])
def test_code_run_on_another_machine_or_in_a_container_is_asked_about_as_before(command):
    decision, rules = seen(command)
    assert decision == "ask" and "remote.run" in rules


def test_the_commands_are_given_in_the_order_written():
    code = 'import subprocess\nif subprocess.run(["a", "1"]).returncode:\n    subprocess.run("b 2", shell=True)\nsubprocess.run(["c"], cwd="d")'
    assert command_guard._subprocess_commands(code, False) == [(False, "a 1"), (True, "b 2"), (False, "cd d && c")]
