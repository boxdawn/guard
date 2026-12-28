"""An organization's hook line for the rule files in Claude Code's managed settings: what `bdxguard policy`
says of it, and `bdxguard policy managed`, which prints the settings to put there. Nothing is written.

A line that names the program wrongly lets every call through and nobody is told (measured: `.exe` left
out), so what is looked at is whether the program is where the line says, and what happens when it is not.
And when one PreToolUse or PermissionRequest hook in a file is not valid, Claude Code loads none of that
file's hooks, this line with them. What is said of either was measured with Claude Code 2.1.337 on Linux;
what cannot be told from here is said to be that. Claude Code's own check of a settings file is not made again
here: only the plain mistakes are looked for, a line that is there is never said to run, and `claude doctor`
and `/hooks` are named for the rest.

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

_FILE, _BESIDE, _OURS = "managed-settings.json", "managed-settings.d", "50-boxdawn-rules.json"
_PLACES = {"win32": r"C:\Program Files\ClaudeCode", "darwin": "/Library/Application Support/ClaudeCode"}
_PLACE = "/etc/claude-code"
_EVERY_TOOL = ("", "*", ".*")
_COMMAND = ('"${CLAUDE_CONFIG_DIR:-$HOME/.claude}/plugins/data/boxdawn-guard-boxdawn/current/bdxguard.exe" '
            'policy-hook')
_NEAR = re.compile("bdxguard|boxdawn|policy-hook", re.IGNORECASE)
_LINE_END = re.compile(r"[ \t]+policy-hook[ \t\n]*$")
_ASKS = re.compile(r"(?i:bdxguard(?:\.exe)?)[\"']?(?:[ \t]|\\\n)+[\"']?policy-hook(?![\w-])")
_ONE_WORD = re.compile(r"\s*(?:\"[^\"]*\"|'[^']*'|[^\s\"'#])+")
_HOME = r"\$HOME(?![A-Za-z0-9_])|\$\{HOME\}"
_NAMES = re.compile(r"\$\{(HOME|CLAUDE_CONFIG_DIR)(?::-((?:[^{}$]|" + _HOME + r")*))?\}|\$(HOME|CLAUDE_CONFIG_DIR)(?![A-Za-z0-9_])")
_WHOLE = {"win32": re.compile(r"[A-Za-z]:[\\/]|[\\/]{2}")}
_ELSEWHERE = ("Managed settings that came another way (the claude.ai admin console, MDM, the Windows registry) are not "
              "looked at here, and one of those may stand in the place of a file: `/status` in Claude Code names the "
              "ones in force. A line that is there is not known to run: `claude doctor` lists what in a settings file Claude "
              "Code does not load, and `/hooks` in a session the hooks it has.")

# What a hook of each kind must have, and what each of its fields is (the documentation, and what Claude Code
# 2.1.337 refused). A field with another name changes nothing (measured).
_TEXT, _TRUTH = (lambda v: isinstance(v, str)), (lambda v: isinstance(v, bool))
_TEXTS = lambda v: isinstance(v, list) and all(isinstance(x, str) for x in v)  # noqa: E731
_EACH = {"if": _TEXT, "statusMessage": _TEXT, "once": _TRUTH,
         "timeout": lambda v: isinstance(v, (int, float)) and not isinstance(v, bool) and v > 0}
_FAILURE = {"onFailure": lambda v: v in ("continue", "block")}
_KINDS = {
    "command": (("command",), {"command": _TEXT, "args": _TEXTS, "async": _TRUTH, "asyncRewake": _TRUTH,
                               "shell": lambda v: v in ("bash", "powershell"), **_FAILURE}),
    "http": (("url",), {"url": lambda v: isinstance(v, str) and ":" in v, "headers": lambda v: isinstance(v, dict),
                        "allowedEnvVars": _TEXTS, **_FAILURE}),
    "mcp_tool": (("server", "tool"), {"server": _TEXT, "tool": _TEXT, "input": lambda v: isinstance(v, dict), **_FAILURE}),
    "prompt": (("prompt",), {"prompt": _TEXT, "model": _TEXT, "continueOnBlock": _TRUTH}),
    "agent": (("prompt",), {"prompt": _TEXT, "model": _TEXT}),
}
_ALL_OR_NONE = ("PreToolUse", "PermissionRequest")


def _wrong_hook(hook) -> str | None:
    if not isinstance(hook, dict):
        return "is not an object"
    if "type" not in hook:
        return "has no `type`"
    if not isinstance(hook["type"], str) or hook["type"] not in _KINDS:
        return "has a `type` that is none of Claude Code's"
    needs, fields = _KINDS[hook["type"]]
    for name in needs:
        if name not in hook:
            return f"has no `{name}`"
    for name, fits in {**_EACH, **fields}.items():
        if name in hook and not fits(hook[name]):
            return f"has a `{name}` that is not valid"
    return None


def not_loaded(value: dict) -> str | None:
    """What keeps every hook of this settings file from being loaded, or None when nothing seen here does."""
    from boxdawn_guard.policy_hook import _plain
    hooks = value.get("hooks")
    if "hooks" not in value:
        return None
    if not isinstance(hooks, dict):
        return "`hooks` is not an object"
    for name, held in hooks.items():
        if name not in _ALL_OR_NONE and isinstance(held, dict) and any(held.get(event) for event in _ALL_OR_NONE):
            return f"`hooks.{_plain(name, 60)}` holds hooks and is no event"
    for event in _ALL_OR_NONE:
        groups = hooks.get(event)
        if groups is None:
            continue
        if not isinstance(groups, list):
            return f"`hooks.{event}` is not a list"
        for i, group in enumerate(groups):
            at = f"hooks.{event}.{i}"
            if not isinstance(group, dict):
                return f"`{at}` is not an object"
            if not isinstance(group.get("matcher", ""), str):
                return f"`{at}` has a `matcher` that is not text"
            if not isinstance(group.get("hooks"), list):
                return f"`{at}` has no list of `hooks`"
            for j, hook in enumerate(group["hooks"]):
                wrong = _wrong_hook(hook)
                if wrong:
                    return f"`{at}.hooks.{j}` {wrong}"
    return None


def own_not_read(value: dict) -> str | None:
    """The same for the person's own settings file, which Claude Code then leaves out whole and says nothing of
    in a headless session (measured)."""
    if not isinstance(value.get("disableAllHooks", False), bool):
        return "`disableAllHooks` is neither true nor false"
    if not isinstance(value.get("hooks", {}), dict) and not (isinstance(value["hooks"], list) and value["hooks"]):
        return None  # a text, null or an empty list: the rest of the file is read (measured)
    return not_loaded(value)


def folder(platform: str) -> str:
    return _PLACES.get(platform, _PLACE)


def files(platform: str) -> tuple[list[str], str | None]:
    """The settings files that are there, in the order they are read, and what kept the folder beside the
    file from being looked through."""
    at = folder(platform)
    beside, wrong = os.path.join(at, _BESIDE), None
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


def _whole(path: str, platform: str) -> bool:
    return bool(_WHOLE[platform].match(path)) if platform in _WHOLE else path.startswith("/")


def program(hook: dict, env, home: str, platform: str) -> str | None:
    """The file the line starts, as a shell or Claude Code comes to it, or None when that cannot be told from
    here. Only the names a line for this program needs are filled in; a shell line with anything else in it is
    not guessed at. What comes back may not be a whole path."""
    command = hook["command"]
    if hook.get("args"):  # started as it is written, with no shell to fill anything in
        return None if "${" in command or not re.search(r"[/\\]", command) else command
    if hook.get("shell") == "powershell":
        return None
    word = _LINE_END.sub("", command).strip(" \t\n")
    quote = word[:1] if word[:1] in ("'", '"') else ""
    body = word[1:-1] if quote else word
    if quote and (len(word) < 3 or word[-1] != quote or quote in body):
        return None
    if quote != "'":
        rest = _NAMES.sub("\0", body)  # what stands around the names must be plain text
        if re.search(r"[$`]|\\[$`\"\\\0]", rest) or (not quote and re.search(r"[\s\"'\\;&|<>()*?\[\]{}!#=]", rest)):
            return None

        def fill(m):  # a value is put in as it stands: a shell does not read it again
            value = home if "HOME" in (m[1], m[3]) else env.get(m[1] or m[3]) or ""
            return value or re.sub(_HOME, lambda _: home, m[2] or "")
        filled = _NAMES.sub(fill, body)
        if not quote and (re.search(r"[\s*?\[]", filled) or any((m[2] or "").startswith("~") for m in _NAMES.finditer(body))):
            return None
        body = home + filled[1:] if not quote and body.startswith("~/") else filled
    if platform == "win32" and re.match(r"/[A-Za-z]/", body):  # Git Bash's way of writing a drive
        return body[1].upper() + ":" + body[2:]
    if platform == "win32" and body.startswith("/") and not body.startswith("//"):
        return None  # a folder of Git Bash's own
    return body if re.search(r"[/\\]", body) else None


class Found:
    """What the managed settings files hold about the rules. `lines`: (file, group, hook) for each hook line
    that asks the rule files; `unsure`: (file, group, hook) for one that starts the program for it with more
    around it or another way; `near`: files that name this guard among their hooks and have neither; `dead`: file -> what keeps its
    hooks from being loaded; `wrong`: what could not be read; `read`: the files that were."""

    def __init__(self, platform: str):
        from boxdawn_guard import policy_hook
        self.lines, self.unsure, self.near, self.dead, self.wrong, self.read, self.env = [], [], [], {}, [], [], {}
        self.hooks_off = self.only = False
        self.locked = None  # `strictPluginOnlyCustomization`
        there, unseen = files(platform)
        self.there = bool(there or unseen)
        if unseen:
            self.wrong.append(unseen)
        for path in there:
            value, wrong, _ = policy_hook._load_settings(
                path, lambda v: None if isinstance(v, dict) else "it is not a JSON object")
            if value is None:
                self.wrong.append(f"{path}: cannot be told ({wrong})")
                continue
            self.read.append(path)
            self.env.update(_strings(value.get("env")))
            if isinstance(value.get("disableAllHooks"), bool):  # any other value is left out (measured)
                self.hooks_off = value["disableAllHooks"]
            only = value.get("allowManagedHooksOnly")
            if only is not None:  # and here any other value but "false" is read as true (measured)
                self.only = not (only is False or only == "false")
            locked = value.get("strictPluginOnlyCustomization")
            if locked is not None:  # lists of two files are joined, any other value stands alone (measured)
                self.locked = self.locked + locked if isinstance(locked, list) and isinstance(self.locked, list) else locked
            wrong = not_loaded(value)
            if wrong:
                self.dead[path] = wrong
            seen = len(self.lines) + len(self.unsure)
            for group, hook in _pre_tool_use(value):
                if policy_hook._ours(hook) and (hook.get("args") or _ONE_WORD.fullmatch(_LINE_END.sub("", hook["command"]))):
                    self.lines.append((path, group, hook))
                elif isinstance(hook.get("command"), str) and _ASKS.search(_written(hook)):
                    self.unsure.append((path, group, hook))
            if len(self.lines) + len(self.unsure) == seen and _NEAR.search(json.dumps(
                    {k: v for k, v in value.items() if k not in ("env", "enabledPlugins", "extraKnownMarketplaces")})):
                self.near.append(path)

    def stops_own(self, platform: str) -> str | None:
        """Why the line in the person's own settings does nothing under these settings (measured, Claude Code
        2.1.337: a call the person's own rule denies went through), or None."""
        locked = "hooks" in self.locked if isinstance(self.locked, list) else self.locked not in (None, False)
        if not (self.hooks_off or self.only or locked):
            return None
        why = "disableAllHooks" if self.hooks_off else "allowManagedHooksOnly" if self.only else "strictPluginOnlyCustomization"
        by_org = not self.hooks_off and any(path not in self.dead for path, _, _ in self.lines)
        return (f"the managed settings in {folder(platform)} keep hooks of your own from running (`{why}`): where those are in "
                "force, this line does nothing"
                + ("; the organization's line there, where it works, asks your rule file too" if by_org else ""))


def _written(hook: dict) -> str:
    """The command and its arguments, as one line to look through and to show."""
    args = hook.get("args")
    return " ".join([hook["command"], *(a for a in args if isinstance(a, str))] if isinstance(args, list) else [hook["command"]])


def _pre_tool_use(value: dict):
    hooks = value.get("hooks")
    groups = hooks.get("PreToolUse") if isinstance(hooks, dict) else None
    for group in groups if isinstance(groups, list) else []:
        held = group.get("hooks") if isinstance(group, dict) else None
        for hook in held if isinstance(held, list) else []:
            if isinstance(hook, dict):
                yield group, hook


def _line_says(group: dict, hook: dict, env, home: str, platform: str) -> list[str]:
    from boxdawn_guard.policy_hook import _plain
    blocks = hook.get("onFailure") == "block"
    then = "The calls it is about are blocked until it is" if blocks else "The calls it is about go on, and nothing says so"
    at = program(hook, env, home, platform)
    if at is None:
        said = [f"where its program is cannot be told from here: `{_plain(hook['command'], 200)}`"]
    elif not _whole(at, platform):
        said = [f"where its program is cannot be told from here: `{_plain(at, 200)}` is looked for from the folder a session is in"
                + (", and nothing fills in the name it starts with" if at[0] in "$~" else "")]
    elif not os.path.isfile(at):
        said = [f"its program is NOT there: {at}. {then}"]
    elif not os.access(at, os.X_OK):
        said = [f"its program is there and may NOT be run (it is not marked as a program): {at}. {then}"]
    else:
        said = [f"its program is there: {at}"]
    if platform == "win32" and not hook.get("args") and hook.get("shell") != "powershell":
        said.append("it is a line for Git Bash: where that is not installed, Claude Code gives it to PowerShell")
    return said + _hook_says(group, hook)


def _hook_says(group: dict, hook: dict) -> list[str]:
    """What of the hook's other fields keeps it from asking, whatever its command does."""
    from boxdawn_guard.policy_hook import MATCHER, TIMEOUT, _plain
    blocks, said = hook.get("onFailure") == "block", []
    if hook.get("async") is True:
        said.append("it is run in the background (`async`): its answer is not waited for, and the calls go on")
    if "if" in hook:
        said.append(f"it has an `if` (`{_plain(str(hook['if']), 80)}`): calls that does not fit are not asked about")
    if not blocks:
        said.append("it has no `\"onFailure\": \"block\"`: when the program is not there, fails or takes too long, the "
                    "call goes on")
    limit = hook.get("timeout")
    if isinstance(limit, (int, float)) and limit < TIMEOUT:
        said.append(f"its time limit is {limit} seconds, not {TIMEOUT}: when that is too short, the call "
                    + ("is blocked" if blocks else "goes on"))
    if group.get("matcher", "") not in (*_EVERY_TOOL, MATCHER):
        said.append(f"its matcher is `{_plain(str(group.get('matcher')), 80)}`, not `{MATCHER}`: calls it does not "
                    "match are not asked about")
    return said


def say(found: Found, *, env, own_env, home: str, platform: str, org_there: bool, own_line: bool, out) -> None:
    """The lines `bdxguard policy` adds. `own_env`: the `env` of the person's own settings, which reaches a
    hook too (measured: `HOME`). `org_there`: an organization's rule file is there. `own_line`: the
    person's own settings have the line and nothing found keeps it from running."""
    from boxdawn_guard.policy_hook import _plain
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
        if path in found.dead:
            out.write(f"      but it does NOTHING: Claude Code loads no hook of this file, because {found.dead[path]}. The "
                      "calls it is about go on\n")
        for line in _line_says(group, hook, seen, set_home, platform):
            out.write(f"      {line}\n")
    for path, group, hook in found.unsure:
        out.write(f"    {path}: a line that names bdxguard's `policy-hook` with more around it, or written another way; what comes "
                  f"of it cannot be told from here: `{_plain(_written(hook), 200)}`\n")
        if path in found.dead:
            out.write(f"      and it does NOTHING: Claude Code loads no hook of this file, because {found.dead[path]}\n")
        for line in _hook_says(group, hook):
            out.write(f"      {line}\n")
    if (found.lines or found.unsure) and found.hooks_off:
        out.write("      hooks are turned off there (`disableAllHooks`): the line does nothing\n")
    if found.lines and not found.env.get(policy_files.ORG_ENV, "").strip():
        out.write(f"      `{policy_files.ORG_ENV}` is not set there: when the organization's rule file goes missing, "
                  "nothing says so\n")
    if not (found.lines or found.unsure):
        for path in found.read:
            out.write(f"    {path}: no hook line that asks the rule files"
                      + (" (this guard is named there, but not in a PreToolUse hook that starts `bdxguard.exe` with `policy-hook`)"
                         if path in found.near else "")
                      + (f"; Claude Code loads no hook of this file, because {found.dead[path]}" if path in found.dead else "")
                      + "\n")
        if org_there:
            out.write("    The organization's rule file is there, and no line found here has Claude Code ask it"
                      + (": your own line does, where Claude Code runs it" if own_line else "") + ".\n")
    out.write(f"    {_ELSEWHERE}\n")


def plugin_settings() -> dict:
    """What installs the guard for everyone: README's first block, for `managed-settings.json`."""
    return {
        "extraKnownMarketplaces": {"boxdawn": {"source": {"source": "github", "repo": "boxdawn/guard"}}},
        "enabledPlugins": {"boxdawn-guard@boxdawn": True},
        "env": {"CLAUDE_CODE_SYNC_PLUGIN_INSTALL": "1"},
    }


def rule_settings(platform: str) -> dict:
    """What has Claude Code ask the organization's rule file: README's second block, for a file of its own,
    so that a hook of somebody else's that is not valid does not keep this one from being loaded."""
    (rule_file, _), = policy_files.org_paths({}, platform=platform)
    return {
        "env": {policy_files.ORG_ENV: rule_file},
        "hooks": {"PreToolUse": [{"matcher": "mcp__.*|WebFetch", "hooks": [
            {"type": "command", "command": _COMMAND, "timeout": 10, "onFailure": "block"}]}]},
    }


def show(platform: str, out, err) -> int:
    """`bdxguard policy managed`: the rules' settings alone on `out`, so that they can be sent to a file."""
    value, at = rule_settings(platform), folder(platform)
    err.write("Boxdawn guard: nothing was written. An administrator puts two files in place.\n\n"
              f"1. {os.path.join(at, _FILE)}: the guard for everyone. Where that file is there already, add these to it:\n\n"
              + json.dumps(plugin_settings(), indent=2)
              + f"\n\n2. {os.path.join(at, _BESIDE, _OURS)}: the rules, in a file with nothing else in it. Claude Code loads none of "
                "a file's hooks when one of them is not valid:\n\n")
    err.flush()
    out.write(json.dumps(value, indent=2) + "\n")
    out.flush()
    err.write(f"\nThe organization's rule file goes in {value['env'][policy_files.ORG_ENV]}.\n"
              + ("The hook line needs Git Bash on Windows.\n" if platform == "win32" else "")
              + "Then start a Claude Code session, run `bdxguard policy` and `claude doctor`, and try a call the rules deny.\n")
    return 0
