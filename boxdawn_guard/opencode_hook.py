"""OpenCode hook around `command_hook.decide`, called by the guard's OpenCode plugin (`plugin-opencode/`).

OpenCode has no command hooks: a plugin is JavaScript in its own process. The plugin calls this
program once per command with `{"host": "opencode", "api": 1|2, "kind": "shell"|"automation",
"command": ..., "cwd": ..., "project": ...}` and does what the answer says: `{"decision": "deny",
"reason": ...}` stops the call, `{"decision": "ask", "reason": ...}` asks the person,
`{"decision": "allow", "command": ...}` runs the command rewritten, and no answer lets it run. Anything else, a failure
to start, an exit code other than 0 or 30 seconds without an answer stops the call (the plugin).

As read in OpenCode 2.4.5 (`@opencode/cli`, "api 2") and 1.19.6 (`opencode-ai`, "api 1"), and
measured with both on Windows and Linux against a stand-in model (12-07, 12-08):
- The shell tool (`shell` in 2, `bash` in 1, whatever shell runs the line) arrives before it runs.
  On Windows the line runs in PowerShell unless `SHELL` names another, so it is judged under both
  sets of rules and again with cmd's carets and `%VAR%` read, as for Codex (`codex_hook`).
- The model may name the folder a command runs in (`workdir`). Judged against the project, the
  folder is the `cd` it amounts to, as for Grok Build (`command_hook`): `rm -rf Documents` in the
  home folder is outside the project.
- 2 runs a stored shell command of an automation later, with nobody there and no second check
  (`core/src/automation/shell.ts`). OpenCode asks a permission for that command once, when the
  automation is made, by the tool or through its HTTP API; the plugin sends the command then
  ("automation"): an ask is a deny.
- 2 can ask: the plugin asks with its own permission request marked `required`, which
  `run --auto` and the app's auto-approval leave to a person, and a run with nobody there turns
  into a refusal. So an ask is an ask, even about a secret file.
- 1 cannot ask: its `permission.ask` hook is never called, and a permission the person set to ask
  is answered by `--auto` without them. So, as for Codex, an ask is no decision when someone is
  there (but for a secret file read or sent: a deny), and a deny when nobody is. Nothing in the
  input says which, so the command line of the OpenCode process above this one is read: `run`
  (its `--interactive` is read by nothing in 1.19.6 `cli/cmd/run.ts`: the interactive one is
  `opencode --mini`), any of `--auto`, `--yolo` and `--dangerously-skip-permissions` (one switch
  in `run.ts`, `tui.ts`), or `serve`, is nobody; so is an OpenCode not found above this one. Turning auto-approval on from the TUI's command palette
  while it runs is not seen.

Nothing in OpenCode lists or puts back snapshots, nor shows the judgment record, so neither is
kept here (as for Copilot, Codex, Grok Build desktop and Antigravity).
"""
from __future__ import annotations

import json
import os
import shlex
import sys

from boxdawn_guard import ancestors

# Claude Code's mode in which nobody approves anything: an ask is judged again in it for the reason.
_UNATTENDED = "bypassPermissions"
_OPENCODE = frozenset({"opencode", "opencode.exe"})
_AUTO_FLAGS = frozenset({"auto", "yolo", "dangerously-skip-permissions"})
# Subcommands with nobody known to be there to approve: `run`, a server.
_NOBODY_COMMANDS = frozenset({"run", "serve"})


def _answer(decision: str, reason: str | None) -> dict:
    return {"decision": decision, "reason": reason or "Boxdawn guard"}


def _deny(reason: str | None) -> dict:
    return _answer("deny", reason)


def _said(out: dict | None) -> dict:
    return (out or {}).get("hookSpecificOutput", {})


# --- who is there to approve (api 1) ------------------------------------------------------------

def _opencode_command_line() -> list[str] | None:
    """The command line of the nearest OpenCode above this process (the plugin runs inside it)."""
    for argv in ancestors.command_lines():
        if argv and os.path.basename(argv[0].replace("\\", "/")).lower() in _OPENCODE:
            return argv
    return None


def _nobody_there(argv: list[str] | None) -> bool:
    """OpenCode 1 runs this call with nobody to approve an ask. Flags count wherever they stand and
    so does a subcommand name: which word another flag takes as its value is not followed here, and
    a word read wrongly then asks nobody, the safe side. Unknown (no OpenCode found): True."""
    if argv is None:
        return True
    words = argv[1:]
    if "--" in words:
        words = words[:words.index("--")]
    flags = set()
    for word in words:
        if word.startswith("-"):
            name, eq, value = word.lstrip("-").partition("=")
            if not eq or value.lower() not in ("false", "0"):
                flags.add(name)
    if flags & _AUTO_FLAGS:
        return True
    return bool(_NOBODY_COMMANDS.intersection(w for w in words if not w.startswith("-")))


# --- the decision -------------------------------------------------------------------------------

def _gone_to(shell: str, folder: str) -> str:
    """Put in front of a command judged against the project: the `cd` to the folder it runs in.
    `OLDPWD=`: a `cd -` in the command is not taken for a way back to the project."""
    if shell == "PowerShell":
        return "Set-Location -LiteralPath '" + folder.replace("'", "''") + "'; "
    return f"OLDPWD= && cd -- {shlex.quote(folder)} && "


def decide(payload: dict) -> dict | None:
    if payload.get("host") != "opencode":
        return _deny("Boxdawn guard: OpenCode sent an input the guard cannot read; refusing")
    api, kind = payload.get("api"), payload.get("kind")
    if api not in (1, 2) or kind not in ("shell", "automation"):
        return _deny("Boxdawn guard: OpenCode sent an input the guard cannot read; refusing")
    command = payload.get("command")
    if not isinstance(command, str):
        return _deny("Boxdawn guard: OpenCode sent no command to judge; refusing")
    cwd, project = payload.get("cwd"), payload.get("project")
    if not isinstance(cwd, str) or not cwd.strip():
        return _deny("Boxdawn guard: OpenCode did not say which folder the command runs in; refusing")
    if not isinstance(project, str) or not project.strip():
        return _deny("Boxdawn guard: OpenCode did not say which project the command is for; refusing")
    there, project = os.path.normpath(cwd), os.path.normpath(project)
    lead = {} if os.path.normcase(there) == os.path.normcase(project) else \
        {shell: _gone_to(shell, there) for shell in ("PowerShell", "Bash")}
    os.environ["CLAUDE_PLUGIN_OPTION_UNDO"] = "false"
    os.environ["CLAUDE_PLUGIN_OPTION_JUDGMENT_LOG"] = "false"
    # Here, not at the top: `main` has to answer for a failure to load the rules code.
    from boxdawn_guard import command_hook
    from boxdawn_guard.codex_hook import _NOBODY, _SECRET_RULES, _SHELLS, _cmd_plain, _looks_like_powershell, counted_asks

    def judge(text: str, shell: str, mode: str = "default") -> tuple[dict, frozenset]:
        out = command_hook.decide({"tool_name": shell, "tool_input": {"command": lead.get(shell, "") + text},
                                   "cwd": project, "permission_mode": mode})
        return _said(out), command_hook.last_rules()

    texts, unread = [command], None
    if "PowerShell" in _SHELLS:
        plain = _cmd_plain(command)
        if plain != command:
            texts.append(plain)
    elif _looks_like_powershell(command):
        unread = "the PowerShell reader of this guard is missing"
    found = [(text, shell, *judge(text, shell)) for text in texts for shell in _SHELLS]
    for _, _, said, _ in found:
        if said.get("permissionDecision") == "deny":
            return _deny(said.get("permissionDecisionReason"))
    asked = [row for text in texts for row in counted_asks([r[1:] for r in found if r[0] == text], text)]
    nobody = kind == "automation" or (api == 1 and _nobody_there(_opencode_command_line()))
    if asked:
        text, shell, said, _ = asked[0]
        reason = said.get("permissionDecisionReason")
        if nobody:
            # Judged again in the mode for nobody being there, so the reason says so (as for Codex).
            again, _ = judge(text, shell, _UNATTENDED)
            return _deny(again.get("permissionDecisionReason") or reason)
        if api == 2:
            return _answer("ask", reason)
        for _, _, said, rules in asked:
            if rules & _SECRET_RULES:
                return _deny(said.get("permissionDecisionReason"))
        return None
    if unread:
        reason = "Boxdawn guard: " + command_hook._said([unread], ())
        if nobody:
            return _deny("Boxdawn guard: " + command_hook._said([unread, _NOBODY], ()))
        return _answer("ask", reason) if api == 2 else None
    for text, shell, said, _ in found:
        new = said.get("updatedInput")
        if text == command and isinstance(new, dict) and isinstance(new.get("command"), str):
            front = lead.get(shell, "")
            if not new["command"].startswith(front):
                return _deny("Boxdawn guard: this search would read secret files, "
                             "and they could not be left out; refusing")
            return {"decision": "allow", "command": new["command"][len(front):]}
    return None


def main() -> int:
    try:
        # Bytes: see `command_hook.main`. `-sig`: a shell that pipes the input on may put a BOM first.
        stdin = sys.stdin
        raw = stdin.buffer.read().decode("utf-8-sig") if hasattr(stdin, "buffer") else stdin.read()
        payload = json.loads(raw or "{}")
        out = decide(payload) if isinstance(payload, dict) else _deny(
            "Boxdawn guard: OpenCode sent an input the guard cannot read; refusing")
    except Exception as exc:  # noqa: BLE001 - a broken guard must not wave a command through
        out = _deny(f"Boxdawn guard: failed ({type(exc).__name__}); refusing")
    if out:
        sys.stdout.write(json.dumps(out))
        sys.stdout.flush()
    return 0
