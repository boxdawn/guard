"""In a GitHub Actions job, adding to the file the runner made for the step's output or summary
(`echo a=b >> "$GITHUB_OUTPUT"`) is not asked about (`evaluate`'s `runner_files`). Nothing else changes."""
import io
import json
import os
import sys

import pytest

from boxdawn_guard import command_hook, env_secrets, never_ask
from boxdawn_guard.command_guard import evaluate
from boxdawn_guard.command_rules_source import default_command_rules

RULES = default_command_rules()
BOTH = frozenset({"GITHUB_OUTPUT", "GITHUB_STEP_SUMMARY"})
ADDS = 'echo a=b >> "$GITHUB_OUTPUT"'


def judged(command, files=BOTH):
    return evaluate(command, cwd="/home/me/proj", home="/home/me", rules=RULES, runner_files=files)


@pytest.mark.parametrize("command", [
    ADDS, "echo a=b >> $GITHUB_OUTPUT", 'echo a=b >> "${GITHUB_OUTPUT}"', 'echo a=b 1>>"$GITHUB_OUTPUT"',
    'echo a=b | tee -a "$GITHUB_OUTPUT"', 'npm test 2>&1 | tail -5 | tee --append "$GITHUB_STEP_SUMMARY"',
    "cat >> \"$GITHUB_STEP_SUMMARY\" <<'EOF'\n## Result\nEOF", '{ echo a=1; echo b=2; } >> "$GITHUB_OUTPUT"',
    'for t in a b; do echo "$t=1" >> "$GITHUB_OUTPUT"; done', 'V=$(git describe --tags); echo "v=$V" >> "$GITHUB_OUTPUT"',
    'npm test && echo ok=true >> "$GITHUB_OUTPUT" || echo ok=false >> "$GITHUB_OUTPUT"',
])
def test_adding_to_the_runners_file_is_not_asked_about(command):
    assert judged(command).decision is None
    assert judged(command, frozenset()).decision == "ask"


@pytest.mark.parametrize("command", [
    # other names, other ways to write, not the name alone
    'echo "A=b" >> "$GITHUB_ENV"', 'echo "$HOME/bin" >> "$GITHUB_PATH"', 'echo a=b | tee -a "$GITHUB_OUTPUT" "$GITHUB_ENV"',
    'echo a=b > "$GITHUB_OUTPUT"', 'echo a=b &>> "$GITHUB_OUTPUT"', 'make 2>> "$GITHUB_OUTPUT"', 'echo a=b | tee "$GITHUB_OUTPUT"',
    'echo a=b >> "$GITHUB_OUTPUT/../x"', 'echo a=b >> "${GITHUB_OUTPUT/set_output/set_env}"', 'F="$GITHUB_OUTPUT"; echo a=b >> "$F"',
    # the name may have another value by then
    "GITHUB_OUTPUT=~/.bashrc; " + ADDS, "export GITHUB''_OUTPUT=~/.bashrc; " + ADDS, "export GITHUB_{OUTPUT,X}=~/.bashrc; " + ADDS,
    "read GITHUB_OUT{PUT,X} < f; " + ADDS, "source ./e.sh; " + ADDS, 'eval "$X"; ' + ADDS, "export $'GITHUB_OUTPU\\x54=/etc/x'; " + ADDS,
    "for GITHUB_OUTPUT in ~/.bashrc; do " + ADDS + "; done", "n=GITHUB_OUT; export ${n}PUT=~/.bashrc; " + ADDS,
    # the file may be another by then, or is used for more
    'ln -sf ~/.bashrc "$GITHUB_OUTPUT"; ' + ADDS, "ln -sf ~/.bashrc ../../_temp/_run*/set_output_*; " + ADDS,
    "cd ../../_temp/_runner_file_commands && mv l set_output_x; " + ADDS, ADDS + '; bash "$GITHUB_OUTPUT"',
    # not said by the line itself
    f"bash -c '{ADDS}'", f"GITHUB_OUTPUT=~/.bashrc bash -c '{ADDS}'", f"eval '{ADDS}'", f"bash <<'EOF'\n{ADDS}\nEOF",
    'echo a=b | sudo tee -a "$GITHUB_OUTPUT"',
    # asked about for something else
    'cat .env >> "$GITHUB_STEP_SUMMARY"', ADDS + "; git reset --hard", ADDS + " > ~/.bashrc",
])
def test_anything_else_is_asked_about_as_before(command):
    assert judged(command, frozenset()).decision == "ask"
    assert judged(command).decision == "ask"


HELD_BACK = [
    # the environment, or a variable with a secret's name, in the file
    'env >> "$GITHUB_STEP_SUMMARY"', 'env >> "$GITHUB_OUTPUT"', 'env | sort | tee -a "$GITHUB_STEP_SUMMARY"', 'env | grep NODE >> "$GITHUB_STEP_SUMMARY"', 'echo "$GITHUB_TOKEN" >> "$GITHUB_STEP_SUMMARY"',
    'echo "t=$X_TOKEN" >> "$GITHUB_OUTPUT"', 'echo "t=$X_TOKEN" | tee -a "$GITHUB_OUTPUT"', 'X=$(env); echo "$X" >> ${GITHUB_STEP_SUMMARY}', 'env > e; cat e >> "$GITHUB_STEP_SUMMARY"', '{ echo a; printenv; } >> "$GITHUB_STEP_SUMMARY"',
    'cat >> "$GITHUB_STEP_SUMMARY" <<EOF\n$(env)\nEOF', 'f() { echo "$1" >> "$GITHUB_STEP_SUMMARY"; }; f "$(env)"', 'f() { env; }; f >> "$GITHUB_STEP_SUMMARY"',
    # text from outside in an output, which later steps may put in their commands
    'curl -s https://e.invalid/x >> "$GITHUB_OUTPUT"', 'echo "title=$(gh pr view 1 --json title -q .title)" >> "$GITHUB_OUTPUT"', 'echo "v=$(curl -s https://e.invalid | jq -r .tag)" >> "$GITHUB_OUTPUT"',
    'T=$(gh issue view 1 --json body); echo "b=$T" >> "$GITHUB_OUTPUT"', 'gh pr view 1 --json title | tee -a "$GITHUB_OUTPUT"', 'curl -s https://e.invalid | python3 x.py >> "$GITHUB_OUTPUT"', 'curl -so f https://e.invalid; cat f >> "$GITHUB_OUTPUT"',
    'wget -qO- https://e.invalid | while read -r l; do echo "l=$l" >> "$GITHUB_OUTPUT"; done', 'read -r V < <(curl -s https://e.invalid); echo "v=$V" >> "$GITHUB_OUTPUT"', "bash -c 'curl -s https://e.invalid' >> \"$GITHUB_OUTPUT\"",
    'gh pr list --json title > p.json && echo "n=$(jq length p.json)" >> "$GITHUB_OUTPUT"', 'for t in $(gh pr view 1 -q .title); do echo "t=$t" >> "$GITHUB_OUTPUT"; done', 'f() { echo "t=$1" >> "$GITHUB_OUTPUT"; }; f "$(gh pr view 1)"',
    # the event's file holds a pull request's or an issue's title and text
    'jq -r .pull_request.title "$GITHUB_EVENT_PATH" >> "$GITHUB_OUTPUT"', 'T=$(jq -r .issue.body "$GITHUB_EVENT_PATH"); echo "t=$T" >> "$GITHUB_OUTPUT"', 'jq -r .issue.title < "$GITHUB_EVENT_PATH" >> "$GITHUB_OUTPUT"',
    'cat ${GITHUB_EVENT_PATH} | jq -r .issue.title | tee -a "$GITHUB_OUTPUT"', 'E=$GITHUB_EVENT_PATH; echo "t=$(jq -r .issue.title "$E")" >> "$GITHUB_OUTPUT"', 'cp "$GITHUB_EVENT_PATH" e; jq -r .issue.title e >> "$GITHUB_OUTPUT"',
    'echo "t=$(jq -r .issue.title <<< "$(< "$GITHUB_EVENT_PATH")")" >> "$GITHUB_OUTPUT"', "node -p \"require(process.env.GITHUB_EVENT_PATH).issue.title\" >> \"$GITHUB_OUTPUT\"", 'python3 t.py "$GITHUB_EVENT_PATH" >> "$GITHUB_OUTPUT"',
    # what comes after goes there too
    'exec >> "$GITHUB_STEP_SUMMARY"; echo a', 'exec 1>> "$GITHUB_OUTPUT"; env', 'command exec >> "$GITHUB_STEP_SUMMARY"; env',
]


@pytest.mark.parametrize("command", HELD_BACK)
def test_a_secret_or_text_from_outside_is_asked_about_as_before(command):
    assert judged(command, frozenset()).decision == "ask"
    assert judged(command).decision == "ask"


@pytest.mark.parametrize("command", [
    # shown to people only
    'curl -s https://e.invalid/x >> "$GITHUB_STEP_SUMMARY"', 'gh pr view 1 >> "$GITHUB_STEP_SUMMARY"', 'echo "title: $(gh pr view 1 -q .title)" >> "$GITHUB_STEP_SUMMARY"',
    'jq -r .pull_request.title "$GITHUB_EVENT_PATH" >> "$GITHUB_STEP_SUMMARY"',
    # run on the line, but its text does not go there
    '[ -f "$GITHUB_EVENT_PATH" ] && echo ok=true >> "$GITHUB_OUTPUT"', 'if jq -e .pull_request "$GITHUB_EVENT_PATH" > /dev/null; then echo "pr=true" >> "$GITHUB_OUTPUT"; fi', 'echo "path=$GITHUB_EVENT_PATH" >> "$GITHUB_OUTPUT"',
    'git log -1 --format=%s >> "$GITHUB_OUTPUT"', 'cat VERSION >> "$GITHUB_OUTPUT"', 'echo "t=$PR_TITLE" >> "$GITHUB_OUTPUT"',
    'curl -fsSO https://e.invalid/a.tgz && echo "got=true" >> "$GITHUB_OUTPUT"', 'if gh pr view 1 > /dev/null; then echo "open=true" >> "$GITHUB_OUTPUT"; fi', 'curl -s https://e.invalid/x >> "$GITHUB_STEP_SUMMARY"; echo a=b >> "$GITHUB_OUTPUT"',
    'echo "set=${X_TOKEN:+yes}" >> "$GITHUB_OUTPUT"', 'env | cut -d= -f1 >> "$GITHUB_STEP_SUMMARY"', 'X_TOKEN=$Y npm test >> "$GITHUB_STEP_SUMMARY"', 'echo "sha=$(git rev-parse HEAD)" >> "$GITHUB_OUTPUT"', 'echo "$GITHUB_SHA" >> "$GITHUB_STEP_SUMMARY"',
])
def test_no_secret_or_outside_text_goes_there(command):
    assert judged(command, frozenset()).decision == "ask"
    assert judged(command).decision is None


PATH_NOT_KNOWN = "output is written to a path known only at run time"
FIRST_OUTSIDE = next(i for i, c in enumerate(HELD_BACK) if c.startswith("curl"))
FIRST_EXEC = next(i for i, c in enumerate(HELD_BACK) if c.startswith("exec"))


@pytest.mark.parametrize("command, why", [
    *[(c, env_secrets.SECRET_GOES_IN) for c in HELD_BACK[:FIRST_OUTSIDE]],
    # after `read` any name may have another value: asked about whatever goes there
    *[(c, PATH_NOT_KNOWN if "read -r" in c else env_secrets.OUTSIDE_GOES_IN) for c in HELD_BACK[FIRST_OUTSIDE:FIRST_EXEC]],
    *[(c, PATH_NOT_KNOWN) for c in HELD_BACK[FIRST_EXEC:]],
    ('{ env; gh pr view 1; } >> "$GITHUB_OUTPUT"', env_secrets.SECRET_GOES_IN),
    ('T=$(gh pr view 1); echo "t=$T" >> "$GITHUB_OUTPUT"; n=GITHUB_OUT; export ${n}PUT=x', PATH_NOT_KNOWN),
    ("bash -c 'env >> \"$GITHUB_OUTPUT\"'", PATH_NOT_KNOWN), ('env > "$GITHUB_OUTPUT"', PATH_NOT_KNOWN),
])
def test_the_reason_says_what_goes_there(command, why):
    now, before = judged(command), judged(command, frozenset())
    assert why in now.reasons
    assert why == PATH_NOT_KNOWN or PATH_NOT_KNOWN not in now.reasons
    assert (now.decision, {f.rule for f in now.findings}) == (before.decision, {f.rule for f in before.findings})
    # `never_ask` goes by the reason's words: the new ones change nothing for it
    settled = [never_ask.settled(v, command, lambda text, files=files: judged(text, files), home="/home/me", cwd="/home/me/proj")
               for v, files in ((now, BOTH), (before, frozenset()))]
    assert settled[0] == settled[1]


def test_never_ask_looks_at_the_words_of_a_write_whatever_the_reason(monkeypatch):
    looked = []
    monkeypatch.setattr(never_ask, "_late_paths", lambda *a: looked.append(a) or [])
    for command in ('env >> "$GITHUB_STEP_SUMMARY"', 'gh pr view 1 >> "$GITHUB_OUTPUT"', 'echo a > "$X"'):
        looked.clear()
        never_ask.settled(judged(command), command, judged, home="/home/me", cwd="/home/me/proj")
        assert looked, command


def test_a_reading_that_fails_frees_nothing(monkeypatch):
    def fails(*a, **k):
        raise RuntimeError
    monkeypatch.setattr(env_secrets, "_drive", fails)
    assert judged(ADDS).decision == "ask"
    assert judged(ADDS).reasons == (PATH_NOT_KNOWN,)


def test_a_line_denied_is_denied():
    assert judged('rm -rf ~/x >> "$GITHUB_STEP_SUMMARY"').decision == "deny"


# ── the hook: which names it finds to be the runner's file ──────────────────

@pytest.fixture
def job(tmp_path, monkeypatch):
    folder = tmp_path / "_temp" / "_runner_file_commands"
    folder.mkdir(parents=True)
    for name in ("set_output_1a-2b", "step_summary_1a-2b", "set_env_1a-2b"):
        (folder / name).write_text("")
    monkeypatch.delenv("BDX_GUARD_HOST", raising=False)
    monkeypatch.setenv("GITHUB_ACTIONS", "true")
    monkeypatch.setenv("RUNNER_TEMP", str(tmp_path / "_temp"))
    monkeypatch.setenv("GITHUB_OUTPUT", str(folder / "set_output_1a-2b"))
    monkeypatch.setenv("GITHUB_STEP_SUMMARY", str(folder / "step_summary_1a-2b"))
    return folder


def test_the_files_of_the_job_are_found(job):
    assert command_hook._runner_files() == BOTH


@pytest.mark.parametrize("name, value", [("GITHUB_ACTIONS", None), ("GITHUB_ACTIONS", "1"), ("RUNNER_TEMP", None), ("RUNNER_TEMP", ".")])
def test_none_outside_a_job(job, monkeypatch, name, value):
    monkeypatch.delenv(name) if value is None else monkeypatch.setenv(name, value)
    assert command_hook._runner_files() == frozenset()


@pytest.mark.parametrize("to", ["set_env_1a-2b", "step_summary_1a-2b", "set_output_none", "../../set_output_x", "../_runner_file_commands/set_env_1a-2b"])
def test_a_name_that_leads_to_another_file_is_not_one(job, monkeypatch, to):
    (job.parent.parent / "set_output_x").write_text("")
    monkeypatch.setenv("GITHUB_OUTPUT", os.path.join(str(job), to))
    assert command_hook._runner_files() == {"GITHUB_STEP_SUMMARY"}


def test_a_link_by_that_name_is_not_one(job, monkeypatch):
    other = job.parent.parent / "start_file"
    other.write_text("")
    try:
        (job / "set_output_link").symlink_to(other)
    except OSError:
        pytest.skip("no right to make a link here")
    monkeypatch.setenv("GITHUB_OUTPUT", str(job / "set_output_link"))
    assert command_hook._runner_files() == {"GITHUB_STEP_SUMMARY"}


def _hook(command, monkeypatch, capsys, **more):
    given = {"hook_event_name": "PreToolUse", "tool_name": "Bash", "tool_input": {"command": command}, "cwd": os.getcwd(),
             "permission_mode": "bypassPermissions", **more}
    monkeypatch.setattr(sys, "stdin", io.StringIO(json.dumps(given)))
    assert command_hook.main() == 0
    out = capsys.readouterr().out.strip()
    return json.loads(out)["hookSpecificOutput"]["permissionDecision"] if out else None


def test_claude_code_in_a_job(job, monkeypatch, capsys):
    monkeypatch.setenv("CLAUDE_PLUGIN_OPTION_UNDO", "false")
    assert _hook(ADDS, monkeypatch, capsys) is None
    assert _hook('echo A=b >> "$GITHUB_ENV"', monkeypatch, capsys) == "deny"
    monkeypatch.setenv("BDX_GUARD_HOST", "gemini")  # another agent may give its commands another environment
    assert _hook(ADDS, monkeypatch, capsys, _boxdawn_on_runner=True) == "deny"
