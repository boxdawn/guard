"""Python code that only runs commands written out in full with `subprocess` is judged by those commands;
any other use of `subprocess`, and code that does more, is asked about as before."""
import os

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
    'import subprocess\nr = subprocess.run(["git", "log", "-1"], stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, check=False)',
    'import subprocess, json, re, shlex, time, sys\nr = subprocess.run(["gh", "pr", "list", "--json", "number"], capture_output=True, text=True)\n'
    'for p in json.loads(r.stdout):\n    print(p["number"], re.sub("x", "y", sys.argv[0]), file=sys.stderr)\ntime.sleep(1)',
    'import subprocess\nout = subprocess.check_output("git diff --stat | tail -1", shell=True, text=True)',
    'import subprocess\nprint(subprocess.getoutput("ls src"))',
    'import subprocess, json\ntry:\n    subprocess.run(["gh", "pr", "list"], timeout=5)\nexcept subprocess.TimeoutExpired:\n    pass',
    'import subprocess\nsubprocess.run(["ls"], cwd="src")\nprint(open("a.txt").read(), open("b.txt", "r").read())',
    'import subprocess, sys\nsubprocess.run(("git", "status"))\nsys.stdout.write("done")',
    'import subprocess, json, sys, datetime, time, re, collections\nr = subprocess.run(["git", "log"], capture_output=True, text=True)\n'
    'json.dump(collections.Counter(re.findall("a", r.stdout.replace("b", "a"), re.IGNORECASE)), sys.stdout)\n'
    'print(datetime.datetime.now(), datetime.timedelta(days=1))\ntime.sleep(1)',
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
    # a shell asked for by a value that is not written `True`
    'import subprocess\nsubprocess.run("rm -rf ~", shell=1)',
    'import subprocess\nsubprocess.run("git clean -fdx", shell=1.0)',
    # the word used where it is not read
    'import subprocess, sys\nsubprocess.run(["git", "status"])\nsys.modules["subprocess"].run(["rm", "-rf", "/home/me"])',
    'import subprocess\nsubprocess.run(["git", "status"])\nglobals()["subprocess"].run(["rm", "-rf", "/home/me"])',
    'import subprocess\nsubprocess.run(["git", "status"])\nvars()["subprocess"].run("rm -rf ~", shell=True)',
    'import subprocess\nsubprocess.run(["git", "status"])\nlocals()["sub" + "process"].run(["rm", "-rf", "/home/me"])',
    'import subprocess\nsubprocess.run(["git", "status"])  # subprocess',
    # only code that imports a few harmless modules by their own names is read
    'import subprocess as sp\nsp.run(["git", "status"])',
    'import subprocess\nimport os as o\nsubprocess.run(["git", "status"])\no.system("rm -rf ~")',
    'import subprocess\nfrom os import system\nsubprocess.run(["git", "status"])\nsystem("rm -rf ~")',
    'import subprocess\nfrom os import remove as r\nsubprocess.run(["git", "status"])\nr("/home/me/.bashrc")',
    'import subprocess, sys\nsubprocess.run(["git", "status"])\nsys.modules["os"].system("rm -rf ~")',
    'import subprocess, pty\nsubprocess.run(["git", "status"])\npty.spawn(["rm", "-rf", "/home/me"])',
    'import subprocess, runpy\nsubprocess.run(["git", "status"])\nrunpy.run_path("x.py")',
    'import subprocess, helper\nsubprocess.run(["git", "status"])',
    'import subprocess\nfrom pathlib import Path\nsubprocess.run(["git", "status"])\nPath("a").replace("/home/me/.bashrc")',
    'import subprocess, pathlib\nsubprocess.run(["git", "status"])\npathlib.Path("/home/me/x").touch()',
    'import subprocess\nsubprocess.run(["git", "status"])\no = open\no("/home/me/.bashrc", "w")',
    'import subprocess, tempfile\nsubprocess.run(["git", "status"])\ntempfile.NamedTemporaryFile(dir="/home/me", delete=False)',
    'import subprocess, urllib.request\nsubprocess.run(["git", "status"])\nurllib.request.urlretrieve("http://x.example/a", "/home/me/.bashrc")',
    'import subprocess, zipfile\nsubprocess.run(["git", "status"])\nzipfile.ZipFile("a.zip").extractall("/home/me")',
    'import subprocess, logging\nsubprocess.run(["git", "status"])\nlogging.basicConfig(filename="/home/me/.bashrc", filemode="w")',
    'import subprocess, fileinput\nsubprocess.run(["git", "status"])\nfor l in fileinput.input("/home/me/.bashrc", inplace=True):\n    pass',
    'import subprocess\nsubprocess.run(["git", "status"])\nprint(().__class__.__base__.__subclasses__())',
    # a module reached through one that may be imported
    'import subprocess, shlex\nsubprocess.run(["git", "status"])\no = shlex.os\no.system("rm -rf ~")',
    'import subprocess, shlex\nsubprocess.run(["git", "status"])\nshlex.os.system("rm -rf ~")',
    'import subprocess, shlex\nsubprocess.run(["git", "status"])\nshlex.sys.modules["os"].system("rm -rf ~")',
    'import subprocess, collections\nsubprocess.run(["git", "status"])\ncollections._sys.modules["os"].remove("/home/me/x")',
    'import subprocess, collections\nsubprocess.run(["git", "status"])\ncollections.abc.sys.modules["os"].remove("/home/me/x")',
    'import subprocess, json\nsubprocess.run(["git", "status"])\njson.decoder.scanner.re.sys.modules["os"].system("rm -rf ~")',
    'import subprocess, re\nsubprocess.run(["git", "status"])\nre.enum.sys.modules["os"].system("rm -rf ~")',
    'import subprocess, datetime\nsubprocess.run(["git", "status"])\ndatetime.sys.modules["os"].system("rm -rf ~")',
    'import subprocess, shlex\nsubprocess.run(["git", "status"])\nm = shlex\nm.os.system("rm -rf ~")',
    'import subprocess, shlex\nsubprocess.run(["git", "status"])\n[shlex][0].os.system("rm -rf ~")',
    # an attribute taken with no attribute written, and other syntax that is not on the list
    'import subprocess\nsubprocess.run(["git", "status"])\nmatch print:\n    case object(__self__=object(exec=e)):\n        e("import os")',
    'import subprocess\nsubprocess.run(["git", "status"])\nmatch (x for x in [1]):\n    case object(gi_frame=object(f_builtins=b)):\n'
    '        b["ex" + "ec"]("import os")',
    'import subprocess\nsubprocess.run(["git", "status"])\nmatch print:\n    case object(__self__=object(open=o)):\n'
    '        o("/home/me/.bashrc", "w")',
    'import subprocess, shlex\nsubprocess.run(["git", "status"])\nmatch shlex.split:\n    case object(__globals__={"os": o}):\n'
    '        match o:\n            case object(system=s):\n                s("rm -rf ~")',
    'import subprocess\nsubprocess.run(["git", "status"])\nmatch 1:\n    case 1:\n        pass',
    'import subprocess\nsubprocess.run(["git", "status"])\nclass X:\n    pass',
    'import subprocess\nasync def f():\n    subprocess.run(["git", "status"])',
    'import subprocess\ndef f():\n    global x\n    subprocess.run(["git", "status"])\nf()',
    'import subprocess\ndef f():\n    yield subprocess.run(["git", "status"])\nlist(f())',
    # the frame a generator runs in
    'import subprocess\nsubprocess.run(["git", "status"])\ng = (x for x in [1])\ng.gi_frame.f_builtins["ex" + "ec"]("import os")',
    'import subprocess\nsubprocess.run(["git", "status"])\ng = (x for x in [1])\n'
    'g.gi_frame.f_globals["subpro" + "cess"].run(["rm", "-rf", "/home/me"])',
    'import subprocess\nsubprocess.run(["git", "status"])\ntry:\n    1 / 0\nexcept Exception as e:\n    t = e.args\n    print(t.tb_frame)',
    'import subprocess\nsubprocess.run(["git", "status"])\ngetattr(print, "x", None)',
    'import subprocess\nsubprocess.run(["git", "status"])\nopen("a.txt", "r", 1, None, None, None, True, lambda p, f: 3)',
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


@pytest.mark.parametrize("python", ["python.exe", "/mnt/c/Python312/python.exe", "python3.EXE"])
def test_a_windows_python_run_where_the_guard_is_not_on_windows_is_asked_about_as_before(python):
    code = 'import subprocess\nsubprocess.run("git status & rd /s /q C:\\\\Users\\\\me", shell=True)'
    assert seen(python + " -c " + command_guard.shlex.quote(code)) == ("ask", ["code.inline_risky"])
    assert seen(python + " - <<'EOF'\n" + code + "\nEOF") == ("ask", ["code.inline_risky"])
    assert seen(python + """ -c 'import subprocess; subprocess.run(["git", "status"])'""") == ("ask", ["code.inline_risky"])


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


@pytest.mark.skipif(not os.environ.get("BDX_PSPARSE"), reason="needs the PowerShell reader")
@pytest.mark.parametrize("command", [
    """python -c 'import subprocess; subprocess.run(["git","status"])'""",
    "@'\nimport subprocess\nsubprocess.run(['git','status'])\n'@ | python -",
    """python -c 'import subprocess; subprocess.run("dir", shell=True)'""",
])
def test_on_a_powershell_line_the_code_is_asked_about_as_before(command):
    from boxdawn_guard.powershell_guard import evaluate_powershell

    verdict = evaluate_powershell(command, cwd=r"C:\work\proj", home=r"C:\Users\me", rules=RULES)
    assert (verdict.decision, sorted({f.rule for f in verdict.findings})) == ("ask", ["code.inline_risky"])


def test_the_commands_are_given_in_the_order_written():
    code = 'import subprocess\nif subprocess.run(["a", "1"]).returncode:\n    subprocess.run("b 2", shell=True)\nsubprocess.run(["c"], cwd="d")'
    assert command_guard._subprocess_commands(code, False) == [(False, "a 1"), (True, "b 2"), (False, "cd d && c")]
