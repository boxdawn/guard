"""An organization's hook line for the rule files in Claude Code's managed settings: what `bdxguard policy`
says of it, and `bdxguard policy managed`, which prints the settings to put there. Nothing is written.

A line that names the program wrongly lets every call through and nobody is told (measured: `.exe` left
out), so what is looked at is whether the program is where the line says, and what happens when it is not.

By Claude Code's documentation (code.claude.com/docs/en/managed-settings, read 2026-12-28) the settings
file is read with the `*.json` files of `managed-settings.d` beside it, in the order of their names: a
later file's single value stands, `env` is put together name by name and lists are joined. Managed
settings also come from the admin console, MDM and the Windows registry; those are not looked at here, and
by default the highest of them stands alone. So a line found here is not said to be in force, and one not
found is not said to be missing.
"""
from __future__ import annotations

import json
import os
import re

from boxdawn_guard import policy_files

_FILE = "managed-settings.json"
_PLACES = {"win32": r"C:\Program Files\ClaudeCode", "darwin": "/Library/Application Support/ClaudeCode"}
_PLACE = "/etc/claude-code"
_EVERY_TOOL = (None, "", "*", ".*")
_COMMAND = ('"${CLAUDE_CONFIG_DIR:-$HOME/.claude}/plugins/data/boxdawn-guard-boxdawn/current/bdxguard.exe" '
            'policy-hook')
_NEAR = re.compile("bdxguard|boxdawn|policy-hook", re.IGNORECASE)
_LINE_END = re.compile(r"\s+policy-hook\s*$", re.IGNORECASE)
_NAMES = re.compile(r"\$\{(HOME|CLAUDE_CONFIG_DIR)(?::-([^{}]*))?\}|\$(HOME|CLAUDE_CONFIG_DIR)(?![A-Za-z0-9_])")
_ELSEWHERE = ("Managed settings that came another way (the claude.ai admin console, MDM, the Windows registry) are not "
              "looked at here, and one of those may stand in the place of a file: `/status` in Claude Code names the "
              "ones in force.")


def folder(platform: str) -> str:
    return _PLACES.get(platform, _PLACE)


def files(platform: str) -> tuple[list[str], str | None]:
    """The settings files that are there, in the order they are read, and what kept the folder beside the
    file from being looked through."""
    at = folder(platform)
    beside, wrong = os.path.join(at, "managed-settings.d"), None
    try:
        names = sorted(n for n in os.listdir(beside) if n.endswith(".json") and not n.startswith("."))
    except (FileNotFoundError, NotADirectoryError):
        names = []
    except OSError as e:
        names, wrong = [], f"{beside}: cannot be told (it could not be read ({type(e).__name__}))"
    first = os.path.join(at, _FILE)
    return ([first] if os.path.lexists(first) else []) + [os.path.join(beside, n) for n in names], wrong


def _strings(env) -> dict:
    return {k: v for k, v in env.items() if isinstance(v, str)} if isinstance(env, dict) else {}


def program(hook: dict, env, home: str, platform: str) -> str | None:
    """The file the line starts, or None when that cannot be told from here. Only the names a line for this
    program needs are filled in; a shell line with anything else in it is not guessed at."""
    command = hook["command"]
    if hook.get("args"):  # started as it is written, with no shell to fill anything in
        return command if ("/" in command or "\\" in command) and "${" not in command else None
    if hook.get("shell") == "powershell":
        return None
    word = _LINE_END.sub("", command).strip()
    quote = word[:1] if word[:1] in ("'", '"') else ""
    if quote:
        body = word[1:-1]
        if len(word) < 3 or word[-1] != quote or quote in body:
            return None
    else:
        body = word
        if re.search(r"[\s\"'\\;&|<>()*?]", body):
            return None
        if body.startswith("~/"):
            body = home + body[1:]
    if quote != "'":
        def fill(m):
            name = m.group(1) or m.group(3)
            value = home if name == "HOME" else env.get(name) or ""
            return value or (m.group(2) or "").replace("$HOME", home)
        body = _NAMES.sub(fill, _NAMES.sub(fill, body))  # twice: `${CLAUDE_CONFIG_DIR:-${HOME}/.claude}`
        if "$" in body or "`" in body:
            return None
    if platform == "win32" and body.startswith("/"):  # Git Bash's way of writing a drive
        return body[1].upper() + ":" + body[2:] if re.match(r"/[A-Za-z]/", body) else None
    return body if "/" in body or "\\" in body else None


class Found:
    """What the managed settings files hold about the rules. `lines`: (file, group, hook) for each hook line
    that asks the rule files; `near`: files with a line that names this guard and does not ask them;
    `wrong`: what could not be read; `read`: the files that were."""

    def __init__(self, platform: str):
        from boxdawn_guard import policy_hook
        self.lines, self.near, self.wrong, self.read, self.env, self.hooks_off = [], [], [], [], {}, False
        self.only = False
        there, unseen = files(platform)
        self.there = bool(there or unseen)
        if unseen:
            self.wrong.append(unseen)
        for path in there:
            value, wrong, _ = policy_hook._load_settings(path)
            if value is None:
                self.wrong.append(f"{path}: cannot be told ({wrong})")
                continue
            self.read.append(path)
            self.env.update(_strings(value.get("env")))
            if "disableAllHooks" in value:
                self.hooks_off = value["disableAllHooks"] not in (None, False)
            if "allowManagedHooksOnly" in value:
                self.only = value["allowManagedHooksOnly"] not in (None, False)
            for group in value.get("hooks", {}).get("PreToolUse", []):
                for hook in group.get("hooks", []):
                    if policy_hook._ours(hook):
                        self.lines.append((path, group, hook))
                    elif _NEAR.search(json.dumps(hook)):
                        self.near.append(path)

    def stops_own(self, platform: str) -> str | None:
        """Why the line in the person's own settings does nothing under these settings (measured, Claude Code
        2.1.337: a call the person's own rule denies went through), or None."""
        if not (self.hooks_off or self.only):
            return None
        why = "disableAllHooks" if self.hooks_off else "allowManagedHooksOnly"
        return (f"the managed settings in {folder(platform)} keep hooks of your own from running (`{why}`): where those are in "
                "force, this line does nothing"
                + ("; the organization's line there asks your rule file too" if self.lines and not self.hooks_off else ""))


def _line_says(group: dict, hook: dict, env, home: str, platform: str) -> list[str]:
    from boxdawn_guard.policy_hook import MATCHER, _plain
    blocks = hook.get("onFailure") == "block"
    at = program(hook, env, home, platform)
    if at is None:
        said = [f"where its program is cannot be told from here: `{_plain(hook['command'], 200)}`"]
    elif os.path.isfile(at):
        said = [f"its program is there: {at}"]
    else:
        said = [f"its program is NOT there: {at}. " + (
            "The calls it is about are blocked until it is" if blocks else
            "The calls it is about go on, and nothing says so")]
    if platform == "win32" and not hook.get("args") and hook.get("shell") != "powershell":
        said.append("it is a line for Git Bash: where that is not installed, Claude Code gives it to PowerShell")
    if not blocks:
        said.append("it has no `\"onFailure\": \"block\"`: when the program is not there, fails or takes too long, the "
                    "call goes on")
    if group.get("matcher") not in (*_EVERY_TOOL, MATCHER):
        said.append(f"its matcher is `{_plain(str(group.get('matcher')), 80)}`, not `{MATCHER}`: calls it does not "
                    "match are not asked about")
    return said


def say(found: Found, *, env, own_env, home: str, platform: str, org_there: bool, own_line: bool, out) -> None:
    """The lines `bdxguard policy` adds. `own_env`: the `env` of the person's own settings, which reaches a
    hook too (measured: `HOME`). `org_there`: an organization's rule file is there. `own_line`: the
    person's own settings have the line and nothing found keeps it from running."""
    where = os.path.join(folder(platform), _FILE)
    out.write("  Your organization's hook line, in Claude Code's managed settings:\n")
    if not found.there:
        out.write(f"    no file at {where}\n")
    for wrong in found.wrong:
        out.write(f"    {wrong}\n")
    seen = {**env, **_strings(own_env), **found.env}
    set_home = found.env.get("HOME") or _strings(own_env).get("HOME") or home
    for path, group, hook in found.lines:
        out.write(f"    {path}: there\n")
        for line in _line_says(group, hook, seen, set_home, platform):
            out.write(f"      {line}\n")
    if found.lines and found.hooks_off:
        out.write("      hooks are turned off there (`disableAllHooks`): the line does nothing\n")
    if found.lines and not found.env.get(policy_files.ORG_ENV, "").strip():
        out.write(f"      `{policy_files.ORG_ENV}` is not set there: when the organization's rule file goes missing, "
                  "nothing says so\n")
    if not found.lines:
        for path in found.read:
            out.write(f"    {path}: no hook line that asks the rule files"
                      + (" (a line there names this guard, but does not start `bdxguard.exe` with `policy-hook`)" if path in found.near else "")
                      + "\n")
        if org_there:
            out.write("    The organization's rule file is there, and no line found here has Claude Code ask it"
                      + (": your own line does, while it is on" if own_line else "") + ".\n")
    out.write(f"    {_ELSEWHERE}\n")


def settings(platform: str) -> dict:
    """The managed settings that install the guard and have it ask the organization's rule file."""
    (rule_file, _), = policy_files.org_paths({}, platform=platform)
    return {
        "extraKnownMarketplaces": {"boxdawn": {"source": {"source": "github", "repo": "boxdawn/guard"}}},
        "enabledPlugins": {"boxdawn-guard@boxdawn": True},
        "env": {"CLAUDE_CODE_SYNC_PLUGIN_INSTALL": "1", policy_files.ORG_ENV: rule_file},
        "hooks": {"PreToolUse": [{"matcher": "mcp__.*|WebFetch", "hooks": [
            {"type": "command", "command": _COMMAND, "timeout": 10, "onFailure": "block"}]}]},
    }


def show(platform: str, out, err) -> int:
    """`bdxguard policy managed`: the settings alone on `out`, so that they can be sent to a file."""
    value = settings(platform)
    out.write(json.dumps(value, indent=2) + "\n")
    err.write(f"Boxdawn guard: nothing was written. These go in {os.path.join(folder(platform), _FILE)}, as an administrator; "
              "where that file is there already, add these to what is in it.\n"
              f"The organization's rule file goes in {value['env'][policy_files.ORG_ENV]}.\n"
              + ("The hook line needs Git Bash on Windows.\n" if platform == "win32" else "")
              + "Then start a Claude Code session, run `bdxguard policy` to see what was found, and try a call the rules "
                "deny.\n")
    return 0
