"""Gemini CLI `BeforeTool` hook around `command_hook.decide`.

Measured with Gemini CLI 0.73.0 on Windows (PowerShell 5.1) and Linux, a stand-in model (12-09, 12-10).

- An extension carries the hook (`gemini-extension.json` and `hooks/hooks.json`, `${extensionPath}`
  filled in when it loads). Its hooks run in a folder the person chose not to trust; hooks in a
  settings file do not.
- The input is `{session_id, transcript_path, cwd, hook_event_name: "BeforeTool", timestamp,
  tool_name, tool_input}`, `tool_input` the arguments as the model gave them. Nothing says whether
  anyone is there to approve. `run_shell_command` gives the line in `command` and may name the folder
  it runs in (`dir_path`, from the working folder): judged against the working folder, that folder
  is the `cd` it amounts to, as for OpenCode (`opencode_hook`). It runs in PowerShell on Windows
  (pwsh 7 when installed, else 5.1) and in bash elsewhere (`shell-utils.getShellConfiguration`), so
  on Windows the line is judged under both sets of rules, as for Antigravity (`agy_hook`). A
  subagent's calls come here too. `read_file`, `write_file` and `replace` name their file in
  `file_path`; `read_many_files` (not offered to the model in 0.73.0) reads the files its `include`
  patterns name, each judged as a `Read` of that pattern.
- The answer is `{"decision": "deny", "reason": ...}`; no answer leaves the call to Gemini CLI.
  Gemini CLI also takes `"ask"` (not in its documents), but that puts the call to the person even
  when a deny rule of the person's own Gemini CLI policy would have refused it, and with nobody
  there (`-p`) the run waits for an answer that never comes. So what the guard would ask is refused
  here, with how to do it by hand when someone is there: a line typed after `!` (Gemini CLI's shell
  mode) runs without this hook. Not for a secret file: what that line prints goes into the
  conversation too.
- Gemini CLI's policy judges the arguments a hook gives back in `hookSpecificOutput.tool_input`, not
  the model's: a grep given `--exclude` flags after its name could slip past a deny rule written for
  the line as the model sent it. So no search is changed here. A recursive `grep` in Bash that would
  read a secret file is refused instead, by a look at what it searches (`grep_walk`); another search,
  Gemini CLI's `grep_search` or PowerShell's `Select-String` over a folder, may show one.
- A hook that prints nothing, exits without a deny, cannot be started or runs past its timeout lets
  the call run: the launchers in the extension's `scripts/` print a deny when this program does not
  answer, and this program gives one when its time is up (`hook_time`).
- A settings file, or the file that says which extensions are on, can turn this hook off in the next
  session without a word. So a change to one, by a file tool or a shell line, or `gemini extensions
  disable`, is refused (`settings_paths.changes_gemini_off`, `command_guard`, for Gemini CLI only:
  `BDX_GUARD_HOST`). So is `GEMINI_CLI_HOME` put in a `.env`: from the `.env` of a trusted project, a
  folder above it or the home folder, Gemini CLI takes its home folder, and with it its extensions.
  Other changes to a `.env` are not looked at. `NODE_OPTIONS`, `BASH_ENV` and `SHELLOPTS` from a `.env`
  reach a hook too, and each could end it before it answered (measured): `hooks.json` empties them.

Nothing in Gemini CLI lists or puts back snapshots, nor shows the judgment record, so neither is
kept here (as for Copilot, Codex, Grok Build desktop, Antigravity and OpenCode).
"""
from __future__ import annotations

import json
import os
import re
import shlex
import sys

from boxdawn_guard import ancestors, grep_walk, hook_time

_SHELL_TOOL = "run_shell_command"
_FILE_TOOLS = {"read_file": "Read", "write_file": "Write", "replace": "Edit"}
_NEW_TEXT = {"write_file": "content", "replace": "new_string"}  # the argument holding what is written
_MANY_FILES = "read_many_files"
# Claude Code's mode in which nobody approves anything: an ask is judged again in it for the reason.
_UNATTENDED = "bypassPermissions"
# PowerShell's rules ask with these when its reader did not read the line (as in `agy_hook`).
_READER_FAILED = frozenset({"guard.crashed", "parse.too_deep"})
# Gemini CLI's flags for a run with nobody there (`-p`, `--prompt`), and the environment it takes
# for one (`utils/headless.isHeadlessMode`).
_PROMPT_FLAGS = frozenset({"-p", "--prompt"})
_CI_ENV = (("CI", "true"), ("GITHUB_ACTIONS", "true"))
_BY_HAND = ("Gemini CLI's own prompt would set aside the deny rules of your Gemini CLI policy, so the guard "
            "cannot ask you: type it yourself after `!` (Gemini CLI's shell mode) if you mean it")
_CHANGE_BY_HAND = ("Gemini CLI's own prompt would set aside the deny rules of your Gemini CLI policy, so the guard "
                   "cannot ask you: make the change yourself if you mean it")
# A secret file's contents: what a line after `!` prints goes into the conversation too
# (`addShellCommandToGeminiHistory`, 0.73.0), so not there.
_SECRET_BY_HAND = ("Gemini CLI's own prompt would set aside the deny rules of your Gemini CLI policy, so the guard "
                   "cannot ask you, and what a line after `!` prints goes to the model too: read it outside Gemini "
                   "CLI if you mean it")
_SECRET_RULES = frozenset({"secret.read", "secret.send"})
# The variable that moves Gemini CLI's home folder; any letter case, as Windows reads a variable's name.
_HOME_VAR = "gemini_cli_home"
_ENV_FILE = re.compile(r"(?i)(?<!\w)\.env(?![\w.-])")  # `.env` in a line; not `.env.example`, `process.env`
_MOVES_HOME = ("this puts `GEMINI_CLI_HOME` in a `.env` file: Gemini CLI would look for its extensions, this "
               "guard among them, in another folder")
_CANNOT_READ = "Boxdawn guard: Gemini CLI sent an input the guard cannot read; refusing"


def _deny(reason: str | None) -> dict:
    return {"decision": "deny", "reason": reason or "Boxdawn guard"}


def _said(out: dict | None) -> dict:
    return (out or {}).get("hookSpecificOutput", {})


def _is_gemini(argv: list[str]) -> bool:
    """A Gemini CLI process: its launcher (`gemini`, `gemini.cmd`) or node running its package."""
    for word in argv[:2]:
        text = word.replace("\\", "/").lower()
        if os.path.basename(text) in ("gemini", "gemini.exe", "gemini.cmd", "gemini.js") \
                or "/@google/gemini-cli/" in text:
            return True
    return False


def _gemini_command_line() -> list[str] | None:
    """The command line of the nearest Gemini CLI above this process."""
    for argv in ancestors.command_lines():
        if argv and _is_gemini(argv):
            return argv
    return None


def _nobody_there(argv: list[str] | None) -> bool:
    """Gemini CLI runs this call with nobody to approve: started with `-p`/`--prompt`, or in CI. A
    prompt piped in with no `-p` is not seen here. Unknown (no Gemini CLI found): True. Only the
    reason depends on it: what would be asked is refused either way."""
    if any(os.environ.get(name, "").lower() == value for name, value in _CI_ENV):
        return True
    if argv is None:
        return True
    words = argv[1:]
    if "--" in words:
        words = words[:words.index("--")]
    return any(w in _PROMPT_FLAGS or w.startswith("--prompt=") for w in words)


def _asked(reason: str | None, judge_unattended, rules: frozenset = frozenset()) -> dict:
    """What would be asked, refused: with someone there, saying how to do it by hand (for a secret
    file, not after `!`); with nobody, judged again for nobody being there, for its reason."""
    if not _nobody_there(_gemini_command_line()):
        from boxdawn_guard import command_hook
        by_hand = _SECRET_BY_HAND if rules & _SECRET_RULES else _BY_HAND
        return _deny((reason or "Boxdawn guard") + "; " + command_hook._said([by_hand], ()))
    again = judge_unattended() if judge_unattended else {}
    if again.get("permissionDecision") == "deny":
        return _deny(again.get("permissionDecisionReason"))
    return _deny((reason or "Boxdawn guard") + "; nobody is present to approve it")


def _refused(reason: str, by_hand: str) -> dict:
    """What this hook itself would ask, refused as `_asked` refuses an ask of the rules."""
    from boxdawn_guard import command_hook
    from boxdawn_guard.codex_hook import _NOBODY
    why = _NOBODY if _nobody_there(_gemini_command_line()) else by_hand
    return _deny("Boxdawn guard: " + command_hook._said([reason, why], ()))


def _gone_to(shell: str, folder: str) -> str:
    """Put in front of a command judged against the working folder: the `cd` to the folder it runs
    in (`opencode_hook._gone_to`)."""
    if shell == "PowerShell":
        return "Set-Location -LiteralPath '" + folder.replace("'", "''") + "'; "
    return f"OLDPWD= && cd -- {shlex.quote(folder)} && "


def _decide_shell(args: dict, cwd: str) -> dict | None:
    command = args.get("command")
    if not isinstance(command, str):
        return _deny("Boxdawn guard: Gemini CLI sent no command to judge; refusing")
    where = args.get("dir_path")
    if where is not None and not isinstance(where, str):
        return _deny(_CANNOT_READ)
    there = os.path.normpath(os.path.join(cwd, where)) if where and where.strip() else os.path.normpath(cwd)
    lead = {} if os.path.normcase(there) == os.path.normcase(os.path.normpath(cwd)) else \
        {shell: _gone_to(shell, there) for shell in ("PowerShell", "Bash")}
    from boxdawn_guard import command_hook
    from boxdawn_guard.codex_hook import _SHELLS, counted_asks

    def judge(shell: str, mode: str = "default") -> tuple[dict, frozenset]:
        out = command_hook.decide({"tool_name": shell, "tool_input": {"command": lead.get(shell, "") + command},
                                   "cwd": cwd, "permission_mode": mode})
        return _said(out), command_hook.last_rules()

    by_shell = []
    for shell in _SHELLS:
        said, rules = judge(shell)
        if said.get("permissionDecision") == "deny":
            return _deny(said.get("permissionDecisionReason"))
        by_shell.append((shell, said, rules))
    asks = counted_asks(by_shell, command) or [
        (command, shell, said, rules) for shell, said, rules in by_shell
        if shell == "PowerShell" and said.get("permissionDecision") == "ask" and rules & _READER_FAILED]
    if asks:
        _, shell, said, rules = asks[0]
        return _asked(said.get("permissionDecisionReason"), lambda: judge(shell, _UNATTENDED)[0], rules)
    if _HOME_VAR in command.lower() and _ENV_FILE.search(command):
        return _refused(_MOVES_HOME, _BY_HAND)
    return None


def _turns_hook_off(path: str, text: object, cwd: str) -> str | None:
    """Why a file tool writing `text` in `path` can turn this hook off in the next session, if it can."""
    from boxdawn_guard import settings_paths
    if settings_paths.changes_gemini_off(path, cwd=cwd, home=os.path.expanduser("~")):
        return (f"this changes `{path}`, a Gemini CLI settings or extension file: a change there can turn hooks, "
                "extensions and this guard off")
    if isinstance(text, str) and _HOME_VAR in text.lower() and \
            _ENV_FILE.fullmatch(os.path.basename(path.strip().replace("\\", "/"))):
        return _MOVES_HOME
    return None


def _decide_files(tool: str, paths: list[str], cwd: str) -> dict | None:
    from boxdawn_guard import command_hook

    def judge(path: str, mode: str = "default") -> dict:
        return _said(command_hook.decide({"tool_name": tool, "tool_input": {"file_path": path}, "cwd": cwd,
                                          "permission_mode": mode}))

    said_all = [(path, said, command_hook.last_rules()) for path in paths for said in [judge(path)]]
    for _, said, _ in said_all:
        if said.get("permissionDecision") == "deny":
            return _deny(said.get("permissionDecisionReason"))
    for path, said, rules in said_all:
        if said.get("permissionDecision") == "ask":
            return _asked(said.get("permissionDecisionReason"), lambda: judge(path, _UNATTENDED), rules)
    return None


def decide(payload: dict) -> dict | None:
    if payload.get("hook_event_name") != "BeforeTool":
        return None
    name, args = payload.get("tool_name"), payload.get("tool_input")
    if not isinstance(name, str):
        return _deny("Boxdawn guard: Gemini CLI sent no tool call to judge; refusing")
    if name != _SHELL_TOOL and name != _MANY_FILES and name not in _FILE_TOOLS:
        return None
    if not isinstance(args, dict):
        return _deny("Boxdawn guard: Gemini CLI sent no arguments to judge; refusing")
    cwd = payload.get("cwd")
    if not isinstance(cwd, str) or not cwd.strip():
        return _deny("Boxdawn guard: Gemini CLI did not say which folder this runs in; refusing")
    os.environ["CLAUDE_PLUGIN_OPTION_UNDO"] = "false"
    os.environ["CLAUDE_PLUGIN_OPTION_JUDGMENT_LOG"] = "false"
    os.environ["CLAUDE_PLUGIN_OPTION_KEEP_SECRETS_OUT_OF_GREP"] = "false"  # no search changed (above)
    os.environ["BDX_GUARD_HOST"] = "gemini"  # Gemini CLI's files are settings too (`command_guard._settings_change`)
    if name == _SHELL_TOOL:
        with grep_walk.one_line():
            return _decide_shell(args, cwd)
    if name == _MANY_FILES:
        include = args.get("include")
        if not isinstance(include, list) or not all(isinstance(p, str) for p in include):
            return _deny(_CANNOT_READ)
        return _decide_files("Read", [p for p in include if p.strip()], cwd)
    path = args.get("file_path")
    if not isinstance(path, str) or not path.strip():
        return None  # Gemini CLI refuses a call without one itself
    if name in _NEW_TEXT:
        why = _turns_hook_off(path, args.get(_NEW_TEXT[name]), cwd)
        if why is not None:
            return _refused(why, _CHANGE_BY_HAND)
    return _decide_files(_FILE_TOOLS[name], [path], cwd)


def main() -> int:
    # Not done in time (`hook_time.Answer`): a deny, as for a guard that fails.
    answer = hook_time.Answer(lambda: _deny("Boxdawn guard: the check took too long; refusing"))
    try:
        # Bytes: see `command_hook.main`. `-sig`: a shell that pipes the input on may put a BOM first.
        stdin = sys.stdin
        raw = stdin.buffer.read().decode("utf-8-sig") if hasattr(stdin, "buffer") else stdin.read()
        if not raw.strip():
            out = _deny("Boxdawn guard: Gemini CLI sent no input to judge; refusing")
        else:
            payload = json.loads(raw)
            out = decide(payload) if isinstance(payload, dict) else _deny(_CANNOT_READ)
    except Exception as exc:  # noqa: BLE001 - a broken guard must not wave a command through
        out = _deny(f"Boxdawn guard: failed ({type(exc).__name__}); refusing")
    answer.say(out or None)
    return 0
