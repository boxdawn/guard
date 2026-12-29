"""The OpenAI Codex CLI hook: inputs as read in Codex 0.174.0 and measured with it on Windows."""
from __future__ import annotations

import io
import json
import os

import pytest

pytest.importorskip("tree_sitter_bash")

from boxdawn_guard import codex_hook, command_hook

_helper = os.environ.get("BDX_PSPARSE")
needs_helper = pytest.mark.skipif(not (_helper and os.path.isfile(_helper)),
                                  reason="BDX_PSPARSE (bdxpsparse.exe) not built")
_ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
_CODEX = os.path.join(_ROOT, "plugin-codex")


def _call(command, cwd="/work/proj", mode="default", tool="Bash"):
    # The fields Codex 0.174.0 sent on 12-06 (Windows), in its order.
    return {"session_id": "s", "turn_id": "t", "transcript_path": None, "cwd": cwd,
            "hook_event_name": "PreToolUse", "model": "m", "permission_mode": mode,
            "tool_name": tool, "tool_input": {"command": command}, "tool_use_id": "call_1"}


def _run(monkeypatch, capsys, stdin):
    monkeypatch.setattr("sys.stdin", io.StringIO(stdin))
    assert codex_hook.main() == 0
    out = capsys.readouterr().out
    return json.loads(out) if out else None


def _decision(out):
    return (out or {}).get("hookSpecificOutput", {}).get("permissionDecision")


def _verdicts(monkeypatch, by_shell, rules_by_shell=None):
    """Each shell's rules say `by_shell[shell]` in an attended session, finding `rules_by_shell[shell]`;
    with nobody there an ask is a deny."""
    last = {"rules": frozenset()}

    def decide(payload):
        said = by_shell[payload["tool_name"]]
        last["rules"] = frozenset((rules_by_shell or {}).get(payload["tool_name"], ()))
        if said == "ask" and payload.get("permission_mode") in ("bypassPermissions", "dontAsk"):
            said = "deny"
        return None if said is None else {"hookSpecificOutput": {
            "permissionDecision": said, "permissionDecisionReason": f"Boxdawn guard: {payload['tool_name']}"}}
    monkeypatch.setattr(codex_hook, "_SHELLS", tuple(by_shell))
    monkeypatch.setattr(command_hook, "decide", decide)
    monkeypatch.setattr(command_hook, "last_rules", lambda: last["rules"])


def test_a_denied_command_says_why():
    out = codex_hook.decide(_call("rm -rf /"))
    assert _decision(out) == "deny"
    assert out["hookSpecificOutput"]["hookEventName"] == "PreToolUse"
    assert out["hookSpecificOutput"]["permissionDecisionReason"].startswith("Boxdawn guard: ")


def test_an_ordinary_command_prints_nothing(monkeypatch, capsys):
    assert _run(monkeypatch, capsys, json.dumps(_call("echo hello"))) is None


@needs_helper
@pytest.mark.parametrize("command", [
    "Remove-Item -Recurse -Force C:\\Users\\someone\\Documents",
    "ri -r -fo C:\\Users\\someone\\Documents",
])
def test_powershell_rules_run_though_codex_says_bash(monkeypatch, command):
    # Measured on Windows: Codex runs these in PowerShell and calls the tool Bash.
    monkeypatch.setattr(codex_hook, "_SHELLS", ("PowerShell", "Bash"))
    assert _decision(codex_hook.decide(_call(command, cwd="C:\\work\\proj"))) == "deny"


def test_one_deny_among_the_shells_is_enough(monkeypatch):
    _verdicts(monkeypatch, {"PowerShell": None, "Bash": "deny"})
    out = codex_hook.decide(_call("anything"))
    assert out["hookSpecificOutput"] == {"hookEventName": "PreToolUse", "permissionDecision": "deny",
                                         "permissionDecisionReason": "Boxdawn guard: Bash"}


def test_an_ask_with_someone_there_is_no_decision(monkeypatch):
    # Codex runs a command whose hook asks; the guard leaves it to Codex's own sandbox and approvals.
    _verdicts(monkeypatch, {"PowerShell": "ask", "Bash": "ask"})
    assert codex_hook.decide(_call("anything", mode="default")) is None


@pytest.mark.parametrize("mode", ["bypassPermissions", "dontAsk"])
def test_an_ask_with_nobody_there_is_a_deny(monkeypatch, mode):
    _verdicts(monkeypatch, {"PowerShell": "ask", "Bash": "ask"})
    assert _decision(codex_hook.decide(_call("anything", mode=mode))) == "deny"


def test_a_powershell_ask_on_a_line_it_read_counts_alone(monkeypatch):
    # Review 12-06: the Bash rules read `.\.env` as harmless, and PowerShell is what runs on Windows.
    _verdicts(monkeypatch, {"PowerShell": "ask", "Bash": None}, {"PowerShell": {"rm.project_root"}})
    assert _decision(codex_hook.decide(_call("anything", mode="bypassPermissions"))) == "deny"
    assert codex_hook.decide(_call("anything", mode="default")) is None


@pytest.mark.parametrize("by_shell, rules", [
    ({"PowerShell": "ask", "Bash": None}, {"PowerShell": {"parse.unreadable"}}),
    ({"PowerShell": "ask", "Bash": None}, {"PowerShell": {"parse.unreadable", "redirect.outside"}}),
    ({"PowerShell": None, "Bash": "ask"}, {"Bash": {"name.runtime"}}),
])
def test_a_lone_ask_that_is_one_shell_not_reading_the_other_does_not_count(monkeypatch, by_shell, rules):
    # On this PC's commands, most lone asks were that (12-06: 1281 of 1814 PowerShell lines by the Bash rules).
    _verdicts(monkeypatch, by_shell, rules)
    assert codex_hook.decide(_call("anything", mode="bypassPermissions")) is None


@pytest.mark.parametrize("mode", ["default", "bypassPermissions", "dontAsk", None])
@pytest.mark.parametrize("said", [None, "ask", "deny"])
def test_an_ask_is_never_printed(monkeypatch, capsys, mode, said):
    # Codex takes no ask: it would run the command, or refuse it without the reason.
    _verdicts(monkeypatch, {"Bash": said})
    assert _decision(_run(monkeypatch, capsys, json.dumps(_call("anything", mode=mode)))) in (None, "deny")


@pytest.mark.parametrize("mode", ["default", "bypassPermissions"])
def test_a_secret_file_read_by_a_shell_command_is_denied_with_someone_there_too(tmp_path, mode):
    # Measured on Linux before this: with someone there `cat .env` ran and the model got the file.
    (tmp_path / ".env").write_text("X=1", encoding="utf-8")
    out = codex_hook.decide(_call("cat .env", cwd=str(tmp_path), mode=mode))
    assert _decision(out) == "deny"
    assert ".env" in out["hookSpecificOutput"]["permissionDecisionReason"]


@pytest.mark.parametrize("line", ["cat $'.env'; git reset --hard", "cat $(echo .env); echo x > .claude/settings.json"])
def test_a_spelled_out_secret_file_beside_another_ask_is_denied(tmp_path, line):
    (tmp_path / ".env").write_text("X=1", encoding="utf-8")
    assert _decision(codex_hook.decide(_call(line, cwd=str(tmp_path)))) == "deny"


@pytest.mark.parametrize("rule", ["secret.read", "secret.send"])
def test_a_secret_ask_is_a_deny_with_someone_there(monkeypatch, rule):
    _verdicts(monkeypatch, {"PowerShell": "ask", "Bash": "ask"}, {"Bash": {rule}})
    assert _decision(codex_hook.decide(_call("anything", mode="default"))) == "deny"


@pytest.mark.parametrize("rule", ["git.reset_hard", "git.clean", "rm.outside", "claude.settings"])
def test_another_ask_stays_no_decision_with_someone_there(monkeypatch, rule):
    _verdicts(monkeypatch, {"PowerShell": "ask", "Bash": "ask"}, {"PowerShell": {rule}, "Bash": {rule}})
    assert codex_hook.decide(_call("anything", mode="default")) is None


def test_a_secret_ask_the_powershell_rules_raise_alone_is_a_deny(monkeypatch):
    _verdicts(monkeypatch, {"PowerShell": "ask", "Bash": None}, {"PowerShell": {"secret.read"}})
    assert _decision(codex_hook.decide(_call("anything", mode="default"))) == "deny"


@pytest.mark.parametrize("by_shell, rules, counts", [
    ([("Bash", "ask", set())], None, True),
    ([("PowerShell", "ask", {"secret.read"}), ("Bash", "ask", {"parse.unreadable"})], None, True),
    ([("PowerShell", "ask", {"secret.read"}), ("Bash", None, set())], None, True),
    ([("PowerShell", "ask", {"parse.unreadable"}), ("Bash", None, set())], None, False),
    ([("PowerShell", None, set()), ("Bash", "ask", {"git.reset_hard"})], None, True),  # the model can ask for bash
    ([("PowerShell", None, set()), ("Bash", "ask", {"name.runtime"})], None, False),
    ([("PowerShell", None, set()), ("Bash", "ask", {"git.reset_hard", "parse.unreadable"})], None, False),
    ([("PowerShell", None, set()), ("Bash", None, set())], None, False),
    # a script too slow to read is not a shell's syntax it could not read
    ([("PowerShell", "ask", {"script.too_slow", "script.refused", "rm.outside"}), ("Bash", None, set())], None, True),
    ([("PowerShell", "ask", {"script.too_slow"}), ("Bash", None, set())], None, True),
    ([("PowerShell", None, set()), ("Bash", "ask", {"script.too_slow"})], None, True),
])
def test_which_asks_count(by_shell, rules, counts):
    rows = [(shell, {"permissionDecision": d} if d else {}, frozenset(r)) for shell, d, r in by_shell]
    assert bool(codex_hook.counted_asks(rows)) is counts


@needs_helper
@pytest.mark.parametrize("mode, line", [
    ("default", "Get-Content .\\.env"),
    ("default", "type .\\.env"),
    ("default", "gc -LiteralPath .\\.env"),
    ("bypassPermissions", "Remove-Item -Recurse -Force ."),
    ("bypassPermissions", "Clear-Content important.txt"),
    ("default", "type .e^nv"),
    ("bypassPermissions", "g^it push --force origin main"),
    ("default", "g^it push --force origin main"),
])
def test_what_the_powershell_and_cmd_readings_find_on_windows(monkeypatch, tmp_path, mode, line):
    # Review 12-06, F1 and F2: each of these was let through.
    (tmp_path / ".env").write_text("X=1", encoding="utf-8")
    monkeypatch.setattr(codex_hook, "_SHELLS", ("PowerShell", "Bash"))
    assert _decision(codex_hook.decide(_call(line, cwd=str(tmp_path), mode=mode))) == "deny"


@pytest.mark.parametrize("line, plain", [
    ('g^it push "a^b" %BDX_NO_SUCH_VAR%', 'git push "a^b" %BDX_NO_SUCH_VAR%'),  # unknown: left as cmd /c does
    ("git re%BDX_T:~0,0%set --hard", "git reset --hard"),
    ("type .e%BDX_T:*.exe=%nv", "type .env"),
    ("x%BDX_T:~-4%", "x.exe"),
    ("x%BDX_T:~3,3%", "xcmd"),
    ("%BDX_T:cmd=pwsh%", "C:\\pwsh.exe"),
    ("date +%Y%m%d", "date +%Y%m%d"),
])
def test_cmd_carets_and_variables_are_read_as_cmd_would(monkeypatch, line, plain):
    monkeypatch.setenv("BDX_T", "C:\\cmd.exe")
    monkeypatch.delenv("BDX_NO_SUCH_VAR", raising=False)
    for name in ("Y", "m", "d"):
        monkeypatch.delenv(name, raising=False)
    assert codex_hook._cmd_plain(line) == plain


@needs_helper
@pytest.mark.parametrize("mode, line", [
    ("default", "Get-Content .\\.env && echo done"),          # pwsh 7 syntax the 5.1 reader cannot parse
    ("bypassPermissions", "git re%COMSPEC:~0,0%set --hard"),  # cmd substring
    ("default", "type .e%COMSPEC:~0,0%nv"),
    ("default", "type .e%COMSPEC:*.exe=%nv"),
    ("default", "cat .e\\nv"),                                # bash escapes, the model asked for bash
    ("bypassPermissions", "git reset --ha\\rd"),
])
def test_what_the_second_review_found_on_windows(monkeypatch, tmp_path, mode, line):
    (tmp_path / ".env").write_text("X=1", encoding="utf-8")
    monkeypatch.setattr(codex_hook, "_SHELLS", ("PowerShell", "Bash"))
    assert _decision(codex_hook.decide(_call(line, cwd=str(tmp_path), mode=mode))) == "deny"


@needs_helper
@pytest.mark.parametrize("line", [
    "node --version", "node -v", "python --version", "python -V", "py -0", "bash --version", "pwsh -v",
    "perl -v", "ruby -v", "cmd /?", "tmux ls", "screen -ls", "curl https://example.com/caf%C3%A9",
    "date +%Y%m%d", "git log --pretty=format:%h%x09%s", "echo %ERRORLEVEL%", "git status", "npm test",
])
def test_everyday_lines_are_not_refused_with_nobody_there(monkeypatch, tmp_path, line):
    # Review 12-06 (second round): these were denied as sessions or as unreadable cmd.
    monkeypatch.setattr(codex_hook, "_SHELLS", ("PowerShell", "Bash"))
    monkeypatch.delenv("Y", raising=False)
    assert _decision(codex_hook.decide(_call(line, cwd=str(tmp_path), mode="bypassPermissions"))) != "deny"


@pytest.mark.parametrize("line, powershell", [
    ("Remove-Item -Recurse -Force $HOME", True), ("Get-Content .\\.env", True), ("cd x; remove-item y", True),
    ("ri -r -fo ~", True), ("del -r -fo ~/projects", True), ("clear-content important.txt", True),
    ("write-output x | out-file -force ~/.bashrc", True),
    ("update-alternatives --list java", False), ("apt-get install x", False), ("docker-compose up", False),
    ("ls -la", False), ("rm -rf build", False), ("start-stop-daemon --stop", False),
])
def test_powershell_is_recognised_off_windows(line, powershell):
    assert codex_hook._looks_like_powershell(line) is powershell


def test_powershell_off_windows_is_unreadable_with_nobody_there(monkeypatch, tmp_path):
    # Review 12-06, F2: the model can run a line in pwsh; there is no PowerShell reader off Windows.
    monkeypatch.setattr(codex_hook, "_SHELLS", ("Bash",))
    line = "Remove-Item -Recurse -Force $HOME"
    assert _decision(codex_hook.decide(_call(line, cwd=str(tmp_path), mode="bypassPermissions"))) == "deny"
    assert codex_hook.decide(_call(line, cwd=str(tmp_path), mode="default")) is None


@pytest.mark.parametrize("shells", [("Bash",), ("PowerShell", "Bash")])
def test_a_grep_rewritten_to_keep_secrets_out_goes_on_rewritten(monkeypatch, tmp_path, shells):
    # Review 12-06, F4: Codex takes the rewrite as an allow carrying the new input.
    (tmp_path / ".env").write_text("DUMMY=1", encoding="utf-8")
    monkeypatch.setattr(codex_hook, "_SHELLS", shells)
    out = codex_hook.decide(_call("grep -rn DUMMY .", cwd=str(tmp_path)))
    said = out["hookSpecificOutput"]
    assert said["permissionDecision"] == "allow"
    assert "--exclude" in said["updatedInput"]["command"]


def test_an_allow_always_carries_new_input(monkeypatch, tmp_path):
    # Codex takes an allow without updatedInput as a failure, which onFailure block refuses.
    for line in ["echo hi", "ls -la", "git status", "grep -rn x ."]:
        out = codex_hook.decide(_call(line, cwd=str(tmp_path)))
        if out and out["hookSpecificOutput"]["permissionDecision"] == "allow":
            assert out["hookSpecificOutput"].get("updatedInput")


def test_the_guard_says_which_rules_its_last_call_found(tmp_path):
    (tmp_path / ".env").write_text("X=1", encoding="utf-8")
    command_hook.decide({"tool_name": "Bash", "tool_input": {"command": "cat .env"}, "cwd": str(tmp_path)})
    assert "secret.read" in command_hook.last_rules()
    command_hook.decide({"tool_name": "Bash", "tool_input": {"command": "echo hi"}, "cwd": str(tmp_path)})
    assert command_hook.last_rules() == frozenset()
    command_hook.decide({"tool_name": "Glob", "tool_input": {"pattern": "*"}, "cwd": str(tmp_path)})
    assert command_hook.last_rules() == frozenset()


_OPENERS = [
    "bash", "bash -i", "bash -l", "bash -s", "bash --norc --noprofile", "bash -o pipefail", "sh", "zsh", "fish",
    "/bin/bash", "env bash", "env -i FOO=1 bash", "A=1 bash", "nohup bash &", "exec bash", "nice -n 5 bash",
    "time bash", "cd src && bash", "true; sh", "echo hi || zsh", "(bash)",
    "powershell", "pwsh", "pwsh -NoProfile", "powershell -NoExit -Command Get-Date", "pwsh -ExecutionPolicy Bypass",
    "powershell -w hidden", "& pwsh", '& "C:\\Program Files\\PowerShell\\7\\pwsh.exe"',
    "cmd", "cmd.exe /k", "C:\\Windows\\System32\\cmd.exe",
    "python", "python3", "py", "python -u", "python3 -i", "python -i manage.py", "python -", "ipython",
    "node", "node -i", "irb", "script -q /dev/null",
    "ssh example.com", "ssh -p 2222 me@example.com", "ssh -o StrictHostKeyChecking=no host", "ssh -t host bash",
    "docker exec -it app sh", "docker run -it --rm python", "podman exec -i app bash", "kubectl exec -it pod -- bash",
    # review 12-06, F3
    "pwsh # start", "python # repl", "bash # start", "pwsh 2>&1", "python 2>&1", "bash > out.txt", "bash >/dev/null",
    "powershell /NoExit /Command Get-Date", "powershell –NoExit –Command Get-Date", "pwsh -Command -",
    "powershell -File -", "pwsh -c pwsh", "bash -c bash", "sh -c 'exec bash'", "cmd /c cmd", "cmd /k dir /c",
    "python -ic \"print(1)\"", "python -m code", "python -m asyncio", "python -W ignore", "python -X utf8",
    "python3.12", "node -r ./x.js", "wsl", "wsl ~", "wsl -e bash", "iex pwsh", "Invoke-Expression 'pwsh'",
    "Enter-PSSession -ComputerName srv1", "Start-Process -NoNewWindow -Wait pwsh", "timeout 600 bash",
    "exec -a x bash", "eval bash", "busybox sh", "env -S 'bash -i'", "uv run python", "perl", "ruby", "php -a",
    "lua", "tmux", "docker run -it ubuntu", "docker compose exec web bash", "docker-compose exec web sh",
    "ssh host -- bash", "ssh host -t", "ssh host -p 22", 'ssh host ""', "bas\\h", "bash \\\n-i", "bash < /dev/tty",
    "bash <(cat)", "$host.EnterNestedPrompt()", "sudo bash",
    # review 12-06, second round
    "bash -", "sh -", "bash /dev/stdin", "bash /proc/self/fd/0", "bash 0</dev/tty", "script -c bash",
    "find . -maxdepth 0 -exec bash \\;", 'python -c "import code; code.interact()"',
    "node -e \"require('repl').start()\"", "Start-Process -nnw -Wait pwsh", "Start-Process -NoNewWi -Wait pwsh",
    "Start-Process -NoNewWindow:$true -Wait pwsh", "bash -v", "python -v",
    "sftp me@host", "telnet host 23", "psql", "psql mydb", "mysql -u root -p", "sqlite3 app.db", "redis-cli -h localhost",
    "mongosh", "rails console", "python manage.py shell", "npx tsx", "uvx python", "npm exec -- bash",
    "pipx run ipython", "nu", "vagrant ssh", "docker attach app", "docker start -ai app", "kubectl attach -it pod",
    "tmux", "tmux attach", "tmux send-keys -t 0 'rm -rf ~' Enter", "screen", "screen -r",
    "cmd /s/k", "cmd /d/k echo hi", "echo x 2>&1; bash", "cat > t <<'EOF'\nx\nEOF\nbash",
    "wsl sh -c 'cd /tmp && bash'", "env A=1 bash",
]
_NOT_OPENERS = [
    "bash script.sh", "bash -c 'echo hi'", "bash -lc 'make test'", "sh ./configure", "bash < run.sh",
    "bash <<'EOF'\necho hi\nEOF", "zsh -c 'ls'", "echo bash", "cat bash.txt",
    "powershell -Command Get-Date", "pwsh -c Get-Date", "pwsh -File build.ps1", "pwsh build.ps1",
    "powershell -NoProfile -ExecutionPolicy Bypass -File x.ps1", "powershell -EncodedCommand ZQBjAGgAbwA=",
    "cmd /c dir", "cmd.exe /C echo hi",
    "python -c 'print(1)'", "python -m pytest", "python manage.py runserver", "python3 setup.py build",
    "node app.js", "node -e 'console.log(1)'", "npm run dev", "npx vite",
    "script -c 'make' log.txt", "ssh example.com ls -la", "ssh -p 2222 me@host 'uptime'",
    "docker exec app ls", "docker run --rm alpine echo hi", "kubectl exec pod -- ls",
    "python -Wignore manage.py test", "python -X utf8 app.py", "wsl ls", "wsl -e ls -la", "perl script.pl",
    "perl -e 'print 1'", "php artisan serve", "uv run pytest", "poetry run python manage.py test",
    "docker compose exec web ls", "Start-Process pwsh", "timeout 600 make", "pwsh -File build.ps1 # build",
    "bash script.sh > log.txt 2>&1", "tools\\build.exe", "C:\\tools\\make.exe all",
    "psql -c 'select 1'", "mysql -e 'select 1'", "sqlite3 app.db 'select 1'", "redis-cli -h localhost ping",
    "sftp -b batch.txt me@host", "python manage.py migrate", "npx eslint .", "uvx ruff check", "tmux ls",
    "screen -ls", "node --version", "bash --version", "pwsh -v", "vagrant ssh -c 'ls'", "netsh interface show",
    "find . -name '*.pyc' -exec rm {} \\;", "python -c 'import code'", "node -e 'console.log(1)'",
    "Start-Process notepad", "docker start app",
    # this PC's own commands that the session check took for sessions (12-06)
    "python - 2>&1 <<'PY' | tail -1\nprint('first')\nPY", "python - > out.txt 2>&1 <<'EOF' &\nprint(1)\nEOF",
    "cmd /s/c echo hi", "cmd /d/q/c echo hi", "cmd //c echo hi", "cmd /Cecho hi",
    "wsl sh -c \"uname -sm; cd '$W' && sh check.sh ./a.sh\"", "wsl -l -q",
    "wsl.exe -d Ubuntu -e bash -lc 'command -v claude; command -v node'",
    "$cands = @('C:\\a\\python.exe','C:\\b\\python.exe'); foreach($p in $cands){ & $p -V }",
    "r() { echo \"$1\"; }\nr label claude -p x",
    "cat > t.txt <<'EOF'\nbash\npython\nEOF\necho done",
]


@pytest.mark.parametrize("line", _OPENERS)
def test_a_session_opened_for_typing_is_found(line):
    assert codex_hook._opens_session(line)


@pytest.mark.parametrize("line", _NOT_OPENERS)
def test_a_line_that_runs_something_is_not_a_session(line):
    assert codex_hook._opens_session(line) is None


def test_typing_down_a_pipe_is_not_a_session():
    # Its input is the pipe: nothing can be typed into it (the rules judge what is piped into a shell).
    assert codex_hook._opens_session("cat script | bash") is None


@pytest.mark.parametrize("mode", ["bypassPermissions", "dontAsk"])
@pytest.mark.parametrize("line", ["bash", "powershell", "python", "ssh example.com", "cd src && bash"])
def test_a_session_with_nobody_there_is_a_deny(tmp_path, line, mode):
    out = codex_hook.decide(_call(line, cwd=str(tmp_path), mode=mode))
    assert _decision(out) == "deny"
    assert out["hookSpecificOutput"]["permissionDecisionReason"].startswith("Boxdawn guard: ")


@pytest.mark.parametrize("line", ["bash", "powershell", "python", "ssh example.com"])
def test_a_session_with_someone_there_is_no_decision(tmp_path, line):
    # The person may want it; Codex's sandbox holds what is typed into it.
    assert codex_hook.decide(_call(line, cwd=str(tmp_path), mode="default")) is None


def test_the_session_reason_reads_in_korean(tmp_path, monkeypatch):
    monkeypatch.setenv("CLAUDE_PLUGIN_OPTION_LANGUAGE", "한국어")
    reason = codex_hook.decide(_call("bash", cwd=str(tmp_path), mode="bypassPermissions"))[
        "hookSpecificOutput"]["permissionDecisionReason"]
    assert "세션" in reason and "승인할 사람이 없습니다" in reason


def test_the_folder_codex_sends_is_the_one_judged(monkeypatch):
    seen = []
    monkeypatch.setattr(command_hook, "decide", lambda p: seen.append(p))
    codex_hook.decide(_call("echo hi", cwd="C:\\Users\\me\\한글폴더"))
    assert {p["cwd"] for p in seen} == {"C:\\Users\\me\\한글폴더"}


@pytest.mark.parametrize("tool", ["spawn_agent", "mcp__server__tool"])
def test_other_tools_get_no_decision(tool):
    assert codex_hook.decide(_call("rm -rf /", tool=tool)) is None


def test_another_event_gets_no_decision():
    assert codex_hook.decide({**_call("rm -rf /"), "hook_event_name": "PostToolUse"}) is None


def test_snapshots_on_unless_turned_off_and_no_record(monkeypatch, tmp_path):
    monkeypatch.setattr(command_hook, "decide", lambda p: None)
    monkeypatch.setenv("CLAUDE_PLUGIN_DATA", str(tmp_path))
    codex_hook.decide(_call("echo hi"))
    assert os.environ["CLAUDE_PLUGIN_OPTION_UNDO"] == "true"
    assert os.environ["CLAUDE_PLUGIN_OPTION_UNDO_INSTEAD_OF_GIT_ASKS"] == "false"
    assert os.environ["CLAUDE_PLUGIN_OPTION_JUDGMENT_LOG"] == "false"
    (tmp_path / "undo-off").write_text("off\n", encoding="utf-8")
    codex_hook.decide(_call("echo hi"))
    assert os.environ["CLAUDE_PLUGIN_OPTION_UNDO"] == "false"
    monkeypatch.delenv("CLAUDE_PLUGIN_DATA")  # no data folder: nowhere to keep one
    codex_hook.decide(_call("echo hi"))
    assert os.environ["CLAUDE_PLUGIN_OPTION_UNDO"] == "false"


def test_a_bom_is_read(monkeypatch, capsys):
    class Bytes:
        buffer = io.BytesIO(b"\xef\xbb\xbf" + json.dumps(_call("rm -rf /")).encode("utf-8"))

    monkeypatch.setattr("sys.stdin", Bytes)
    assert codex_hook.main() == 0
    assert _decision(json.loads(capsys.readouterr().out)) == "deny"


@pytest.mark.parametrize("stdin", ["not json", "[]", "", "{}"])
def test_an_input_that_cannot_be_read_is_refused(monkeypatch, capsys, stdin):
    # Only PreToolUse calls this and Codex always names the event.
    assert _decision(_run(monkeypatch, capsys, stdin)) == "deny"


def test_a_crash_in_the_rules_is_refused(monkeypatch, capsys):
    def broken(_):
        raise RuntimeError("boom")

    monkeypatch.setattr(command_hook, "decide", broken)
    assert _decision(_run(monkeypatch, capsys, json.dumps(_call("echo hi")))) == "deny"


@pytest.mark.parametrize("tool_input", [None, {}, {"command": None}, {"command": ["rm", "-rf", "/"]}])
def test_no_command_is_refused(tool_input):
    assert _decision(codex_hook.decide({**_call("x"), "tool_input": tool_input})) == "deny"


@pytest.mark.parametrize("cwd", [None, "", "  "])
def test_no_folder_is_refused(cwd):
    assert _decision(codex_hook.decide(_call("echo hi", cwd=cwd))) == "deny"


def test_the_codex_plugin_reads_its_own_manifest_and_hooks():
    with open(os.path.join(_CODEX, ".codex-plugin", "plugin.json"), encoding="utf-8") as f:
        manifest = json.load(f)
    assert manifest["name"] == "boxdawn-guard"
    with open(os.path.join(_CODEX, manifest["hooks"]), encoding="utf-8") as f:
        hooks = json.load(f)["hooks"]
    assert list(hooks) == ["SessionStart", "UserPromptSubmit", "PreToolUse", "PostToolUse"]
    for event, part in (("SessionStart", "codex-start"), ("UserPromptSubmit", "codex-prompt")):
        ((entry,),) = [g["hooks"] for g in hooks[event]]
        # No `onFailure`: a session or a prompt goes on when these fail.
        assert entry == {"type": "command", "command": f'sh "${{PLUGIN_ROOT}}/scripts/codex.sh" {part}',
                         "commandWindows": f'& "${{PLUGIN_ROOT}}\\dist\\windows-x64\\bdxguard.exe" {part}',
                         "timeout": 15}
    (group,) = hooks["PreToolUse"]
    # Codex 0.174.0 names its file tool `apply_patch` to a hook (`test_codex_patch`).
    assert group["matcher"] == "Bash|apply_patch"
    (entry,) = group["hooks"]
    # Without it Codex runs a command when the hook fails, times out or prints what it cannot read.
    assert entry["onFailure"] == "block"
    assert entry["command"] == 'sh "${PLUGIN_ROOT}/scripts/codex.sh"'
    # Codex runs a hook in the session's shell, PowerShell on Windows (measured with 0.174.0): a line
    # that starts with a quoted path is a syntax error there, and `call` is not a command.
    assert entry["commandWindows"] == '& "${PLUGIN_ROOT}\\dist\\windows-x64\\bdxguard.exe" codex-hook'
    # The call record: every tool (`call_log.CODEX_KINDS` picks), in the background, and no `onFailure`.
    assert hooks["PostToolUse"] == [{"hooks": [{
        "type": "command", "command": 'sh "${PLUGIN_ROOT}/scripts/codex.sh" codex-record',
        "commandWindows": '& "${PLUGIN_ROOT}\\dist\\windows-x64\\bdxguard.exe" codex-record',
        "async": True, "timeout": 20}]}]
    # Codex loads `skills/` when the manifest names none: only the undo skill, not Claude Code's.
    assert os.listdir(os.path.join(_CODEX, "skills")) == ["undo"]
    assert os.listdir(os.path.join(_CODEX, "skills", "undo")) == ["SKILL.md"]
    assert "skills" not in manifest


def test_the_codex_plugin_carries_the_same_version():
    with open(os.path.join(_CODEX, ".codex-plugin", "plugin.json"), encoding="utf-8") as f:
        codex = json.load(f)["version"]
    with open(os.path.join(_ROOT, "plugin", ".claude-plugin", "plugin.json"), encoding="utf-8") as f:
        claude = json.load(f)["version"]
    assert codex == claude


def test_the_launcher_runs_a_build_the_plugin_carries():
    with open(os.path.join(_CODEX, "scripts", "codex.sh"), "rb") as f:
        text = f.read()
    assert b"\r" not in text and max(text) < 128
    assert text.startswith(b"#!/bin/sh\n")
    assert b'exec "$r/dist/$b/bdxguard" "$s"' in text
    assert b"  codex-start|codex-prompt|codex-record) s=$1 ;;\n  *) s=codex-hook ;;\n" in text
    for build in (b"macos-arm64", b"macos-x64", b"linux-arm64", b"linux-x64"):
        assert b"b=" + build in text
