"""OpenAI Codex CLI `PreToolUse` hook around `command_hook.decide`.

Codex reads a plugin's `.codex-plugin/plugin.json` before its `.claude-plugin/plugin.json`
(Codex 0.174.0, `core-plugins/src/manifest.rs`), so it runs `hooks/codex-hooks.json`, which
calls this, while Claude Code goes on with `hooks/hooks.json`.

As read in Codex 0.174.0 and measured with it on Windows: its shell tool arrives as `Bash`
with the command as the model wrote it in `tool_input.command`, also on Windows, where it runs
in PowerShell. So on Windows the command is judged under both sets of rules: one deny is a
deny, an ask needs both (one set alone asks about most commands written for the other).

Codex does not take an ask: it marks the hook as failed and runs the command, or, with the
hook's `onFailure: "block"`, refuses it without the guard's reason. So no ask is printed.
With nobody there to approve (`permission_mode` `bypassPermissions`, Codex's approval policy
`never`) the ask is a deny, as in Claude Code. With someone there it is no decision, and
Codex's own sandbox and approvals apply, but for a secret file read or sent: that is a deny,
as in Grok Build desktop, where a file read cannot ask either. What a command shows the model
cannot be taken back.

Codex runs the hook itself in the session's shell (PowerShell on Windows), hence the `&` in
`commandWindows`.

What Codex types into a session it started (`write_stdin`) reaches no hook (Codex 0.174.0,
`core/src/tools/handlers/unified_exec/write_stdin.rs`). So a line that starts a shell, an
interpreter or a remote shell with nothing given to run is a deny with nobody there: whatever
it would run comes later, out of the guard's sight. With someone there it is no decision, as
for an ask: the person may want that session, and Codex's sandbox holds what is typed into it.

Only the shell tool is judged. Nothing in Codex lists or puts back snapshots, nor shows the
judgment record, so neither is kept here (as for Copilot and Grok Build desktop).
"""
from __future__ import annotations

import json
import os
import sys

_SHELLS = ("PowerShell", "Bash") if os.name == "nt" else ("Bash",)
# Asks that are a deny here even with someone there: a secret file's contents read or sent.
_SECRET_RULES = frozenset({"secret.read", "secret.send"})

# Programs that read what is typed into them as commands, when nothing else is given to run.
_POSIX_SHELLS = frozenset({"bash", "sh", "zsh", "fish", "dash", "ksh", "mksh", "ash", "csh", "tcsh"})
_PS_SHELLS = frozenset({"powershell", "pwsh"})
_PYTHONS = frozenset({"python", "python3", "py", "ipython"})
_NODES = frozenset({"node", "nodejs"})
_SESSIONS = _POSIX_SHELLS | _PS_SHELLS | _PYTHONS | _NODES | {"cmd", "irb", "script"}
# Run what follows them; their own options are skipped (`nice -n 5`, `env A=1`).
_WRAPPERS = frozenset({"env", "exec", "nohup", "command", "builtin", "time", "nice", "setsid", "stdbuf"})
_WRAPPER_VALUED = {"nice": ("-n",), "env": ("-u", "-C", "-S"), "time": ("-o", "-f")}
_BASH_VALUED = ("-o", "+o", "-O", "+O", "--rcfile", "--init-file")
_SSH_VALUED = frozenset("bcDEeFIiJLlmOopQRSWw")
_PS_VALUED = ("executionpolicy", "windowstyle", "version", "outputformat", "inputformat", "workingdirectory",
              "configurationname", "settingsfile", "psconsolefile", "custompipename")
_CONTAINERS = frozenset({"docker", "podman", "nerdctl", "kubectl"})


def _segments(line: str) -> list[tuple[list[str], bool]]:
    """The simple commands of a line as words, each with whether its input comes down a pipe.
    Quotes group words; a backslash is kept as it is (Windows paths)."""
    segments, words, word, quote, piped = [], [], None, None, False
    i = 0

    def end_word():
        nonlocal word
        if word is not None:
            words.append(word)
        word = None

    while i < len(line):
        c = line[i]
        if quote:
            if c == quote:
                quote = None
            else:
                word += c
        elif c in "'\"":
            quote, word = c, (word or "")
        elif c in " \t\r":
            end_word()
        elif c in ";&|\n(){}":
            end_word()
            if words:
                segments.append((words, piped))
            words = []
            double = line[i:i + 2] in ("&&", "||")
            piped = c == "|" and not double
            i += 2 if double else 1
            continue
        else:
            word = (word or "") + c
        i += 1
    end_word()
    if words:
        segments.append((words, piped))
    return segments


def _name(word: str) -> str:
    base = word.replace("\\", "/").rsplit("/", 1)[-1].lower()
    return base[:-4] if base.endswith(".exe") else base


def _session(words: list[str]) -> str | None:
    """The program this command leaves open for typing, if it is given nothing else to run."""
    while words and "=" in words[0] and not words[0].startswith(("-", "=")):
        words = words[1:]  # A=1 bash
    while words and _name(words[0]) in _WRAPPERS:
        valued, words = _WRAPPER_VALUED.get(_name(words[0]), ()), words[1:]
        while words and (words[0].startswith("-") or "=" in words[0]):
            words = words[2:] if words[0] in valued else words[1:]
    if not words or any(w.startswith("<") for w in words):
        return None  # nothing, or input from a file or a here-document
    name, args = _name(words[0]), words[1:]
    low = [a.lower() for a in args]
    if name in _POSIX_SHELLS:
        flags, positional, skip = set(), False, False
        for a in args:
            if skip:
                skip = False
            elif a in _BASH_VALUED:
                skip = True
            elif a.startswith(("-", "+")) and not a.startswith("--"):
                flags.update(a[1:])
            elif not a.startswith("-"):
                positional = True
        return name if "s" in flags or ("c" not in flags and not positional) else None
    if name in _PS_SHELLS:
        runs, skip = False, False
        for a in low:
            if skip:
                skip = False
                continue
            if a.startswith("-noe"):
                return name
            if a in ("-c", "-f", "-e", "-ec") or (len(a) > 2 and ("-command".startswith(a) or "-file".startswith(a))) \
                    or (len(a) > 3 and "-encodedcommand".startswith(a)):
                runs = True
            elif a in ("-ep", "-wd", "-w", "-v") or (len(a) > 2 and any(v.startswith(a[1:]) for v in _PS_VALUED)):
                skip = True
            elif not a.startswith(("-", "/")):
                runs = True
        return None if runs else name
    if name == "cmd":
        return None if any(a.startswith(("/c", "/r")) for a in low) else name
    if name in _PYTHONS:
        if "-i" in args:
            return name
        return None if any(a.startswith(("-c", "-m")) or not a.startswith("-") for a in args) else name
    if name in _NODES:
        if "-i" in args or "--interactive" in args:
            return name
        return None if any(a in ("-e", "-p", "-pe", "--eval", "--print") or not a.startswith("-") for a in args) \
            else name
    if name == "irb":
        return name
    if name == "script":
        return None if any(a in ("-c", "--command") or a.startswith("--command=") for a in args) else name
    if name == "ssh":
        i = 0
        while i < len(args) and args[i].startswith("-"):
            i += 2 if args[i][-1:] in _SSH_VALUED and len(args[i]) == 2 else 1
        rest = args[i + 1:]  # after the host
        return name if not rest else _session(rest)
    if name in _CONTAINERS and any(a in ("exec", "run") for a in low):
        attached = any(a in ("-i", "--interactive", "--stdin") or (a.startswith("-") and not a.startswith("--")
                                                                   and "i" in a[1:]) for a in args)
        if attached and any(_name(a) in _SESSIONS for a in args):
            return name
    return None


def _unattended_modes() -> frozenset:
    from boxdawn_guard.rules_bundle import load_stored
    rules, _ = load_stored(os.environ.get("CLAUDE_PLUGIN_DATA"))
    return rules.unattended_modes


def _opens_session(line: str) -> str | None:
    for words, piped in _segments(line):
        if not piped:  # input down a pipe: nothing can be typed into it
            found = _session(words)
            if found:
                return found
    return None


def _deny(reason: str) -> dict:
    return {"hookSpecificOutput": {"hookEventName": "PreToolUse", "permissionDecision": "deny",
                                   "permissionDecisionReason": reason}}


def _verdict(out: dict | None) -> tuple[str | None, str | None]:
    said = (out or {}).get("hookSpecificOutput", {})
    return said.get("permissionDecision"), said.get("permissionDecisionReason")


def decide(payload: dict) -> dict | None:
    event = payload.get("hook_event_name")
    if event is None:
        # Only `PreToolUse` calls this, and Codex always names the event: this input was not read whole.
        return _deny("Boxdawn guard: Codex sent an input the guard cannot read; refusing")
    if event != "PreToolUse" or payload.get("tool_name") != "Bash":
        return None
    tool_input = payload.get("tool_input")
    command = tool_input.get("command") if isinstance(tool_input, dict) else None
    if not isinstance(command, str):
        return _deny("Boxdawn guard: Codex sent no command to judge; refusing")
    cwd = payload.get("cwd")
    if not isinstance(cwd, str) or not cwd.strip():
        return _deny("Boxdawn guard: Codex did not say which folder the command runs in; refusing")
    os.environ["CLAUDE_PLUGIN_OPTION_UNDO"] = "false"
    os.environ["CLAUDE_PLUGIN_OPTION_JUDGMENT_LOG"] = "false"
    # Here, not at the top: `main` has to answer for a failure to load the rules code.
    from boxdawn_guard import command_hook

    def judge(shell: str, mode) -> tuple[str | None, str | None]:
        return _verdict(command_hook.decide(
            {"tool_name": shell, "tool_input": {"command": command}, "cwd": cwd, "permission_mode": mode}))

    verdicts = []
    for shell in _SHELLS:
        decision, reason = judge(shell, "default")
        verdicts.append((decision, reason, command_hook.last_rules()))
    for decision, reason, _ in verdicts:
        if decision == "deny":
            return _deny(reason)
    opened = _opens_session(command)
    if opened and payload.get("permission_mode") in _unattended_modes():
        return _deny("Boxdawn guard: " + command_hook._said(
            [f"`{opened}` opens a session Codex can type into later, out of the guard's sight",
             "nobody is present to approve it"], ()))
    if not all(decision == "ask" for decision, _, _ in verdicts):
        return None
    for _, reason, rules in verdicts:
        if rules & _SECRET_RULES:
            return _deny(reason)
    # The rules ask. Judged again in the session's own mode, an ask with nobody to approve is a deny.
    decision, reason = judge(_SHELLS[0], payload.get("permission_mode"))
    return _deny(reason) if decision == "deny" else None


def main() -> int:
    try:
        # Bytes: see `command_hook.main`. `-sig`: a shell that pipes the input on may put a BOM first.
        stdin = sys.stdin
        raw = stdin.buffer.read().decode("utf-8-sig") if hasattr(stdin, "buffer") else stdin.read()
        payload = json.loads(raw or "{}")
        out = decide(payload) if isinstance(payload, dict) else _deny(
            "Boxdawn guard: Codex sent an input the guard cannot read; refusing")
    except Exception as exc:  # noqa: BLE001 - a broken guard must not wave a command through
        out = _deny(f"Boxdawn guard: failed ({type(exc).__name__}); refusing")
    if out:
        sys.stdout.write(json.dumps(out))
        sys.stdout.flush()
    return 0
