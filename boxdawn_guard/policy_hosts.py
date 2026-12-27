"""`bdxguard policy on|off --host <agent>`: the rule files' hook line in an agent that is not Claude Code.

This plugin's own hook lines in those agents name no connected server's tool: a machine with no rule file
would pay a process at each such call. Whoever uses rules adds one line to the agent's own settings, and
this writes it: for Antigravity in `~/.gemini/config/hooks.json`, for Gemini CLI in
`~/.gemini/settings.json`.

Both agents run the call when a hook fails or takes too long. So the line does not name the guard's
program but the launcher the plugin (the extension) installed beside it, which prints a refusal when the
program gives no answer. With the plugin not installed there is no launcher: nothing is written. With
the plugin removed later the line is left naming nothing and the agent runs every call: turn the line
off first.

What is changed in a person's file is this guard's own line and nothing else; a file that is not what
the agent reads is not changed, and what is wrong with it is said.
"""
from __future__ import annotations

import os

NAME = "boxdawn-guard-rules"  # what the line is called in the file: how it is found again
HOSTS = ("antigravity", "gemini")
_DENY = "Boxdawn guard: the guard program did not answer; refusing"
# The environment the extension's own Gemini CLI hook line is given, less the place of the extension.
_GEMINI_ENV = {"NODE_OPTIONS": "", "BDX_PSPARSE": "", "BASH_ENV": "", "SHELLOPTS": "", "LD_PRELOAD": "", "LD_AUDIT": "",
               "LD_LIBRARY_PATH": "", "DYLD_INSERT_LIBRARIES": "", "NoDefaultCurrentDirectoryInExePath": "1"}
_GEMINI_COMMAND = ('set \\\' ; node "$BDX_GEMINI_EXT/scripts/gemini-hook.js" || echo "{\\"decision\\": \\"deny\\", '
                   '\\"reason\\": \\"' + _DENY + '\\"}" ; exit $? ; \\\' ; . "$env:BDX_GEMINI_EXT\\scripts\\gemini-hook.cmd"')


def places(host: str, env, home: str) -> tuple[str, str, str]:
    """(the settings file the line goes in, the folder the plugin is installed in, the launcher that must
    be there)."""
    if host == "antigravity":
        config = os.path.join(home, ".gemini", "config")
        root = os.path.join(config, "plugins", "boxdawn-guard")
        return os.path.join(config, "hooks.json"), root, os.path.join(root, "scripts", "agy-hook")
    base = os.path.join((env.get("GEMINI_CLI_HOME") or "").strip() or home, ".gemini")
    root = os.path.join(base, "extensions", "boxdawn-guard")
    return os.path.join(base, "settings.json"), root, os.path.join(root, "scripts", "gemini-hook.js")


def not_written(root: str) -> str | None:
    """Why no line is written for a plugin in `root`, or None. The place goes into a shell's line between
    double quotes (Antigravity: `sh` and `cmd`), or into a value Gemini CLI fills names of the environment
    into (`$NAME`). A place holding a character one of them reads as its own would be read as something
    else than the place; a blank, or a letter of any writing, is read as itself."""
    for ch in root:
        if ch in '"$`%' or ord(ch) < 0x20 or ord(ch) == 0x7f:
            return "the folder the plugin is in has a character in its name (%s) that a shell reads as its own" % (
                ch if ch in '"$`%' else "a control character")
    return None


def line(host: str, root: str) -> dict:
    """The line as it is written: for Antigravity what stands under `NAME`, for Gemini CLI one group of
    `hooks.BeforeTool`."""
    root = root.replace("\\", "/")
    if host == "antigravity":
        there = root.replace("/", "\\")
        return {"PreToolUse": [{"matcher": "call_mcp_tool|list_resources|read_resource|mcp_.*", "hooks": [
            {"type": "command", "command": f'sh "{root}/scripts/agy-hook" || "{there}\\scripts\\agy-hook.cmd"',
             "timeout": 30}]}]}
    return {"matcher": "^mcp_", "hooks": [{"name": NAME, "type": "command", "command": _GEMINI_COMMAND,
                                           "env": {"BDX_GEMINI_EXT": root, **_GEMINI_ENV}, "timeout": 30000}]}


def wrong_form(host: str, value) -> str | None:
    """Why `value` is not what the agent reads as this file, or None."""
    if not isinstance(value, dict):
        return "it is not a JSON object"
    if host == "antigravity":
        return None if all(isinstance(v, dict) for v in value.values()) else "its hooks are not in the form Antigravity reads"
    hooks = value.get("hooks", {})
    if not isinstance(hooks, dict) or not isinstance(hooks.get("BeforeTool", []), list) or not all(
            isinstance(g, dict) and isinstance(g.get("hooks", []), list) for g in hooks.get("BeforeTool", [])):
        return "its `hooks` are not in the form Gemini CLI reads"
    return None


def _ours(hook) -> bool:
    return isinstance(hook, dict) and hook.get("name") == NAME


def found(host: str, value: dict) -> list:
    """This guard's line in `value`, each time it is there, as `line` would give it."""
    if host == "antigravity":
        return [value[NAME]] if NAME in value else []
    return [{**group, "hooks": [h for h in group["hooks"] if _ours(h)]}
            for group in value.get("hooks", {}).get("BeforeTool", []) if any(_ours(h) for h in group.get("hooks", []))]


def differs(host: str, value: dict, root: str) -> bool:
    """Whether the line is there and is not the line `turn_on` writes."""
    there = found(host, value)
    return bool(there) and there != [line(host, root)]


def turn_on(host: str, value: dict, root: str) -> bool:
    """Add the line (once), or write it again when it is not as it should be; True when `value` changed."""
    if found(host, value) == [line(host, root)]:
        return False
    turn_off(host, value)
    if host == "antigravity":
        value[NAME] = line(host, root)
    else:
        value.setdefault("hooks", {}).setdefault("BeforeTool", []).append(line(host, root))
    return True


def turn_off(host: str, value: dict) -> bool:
    """Take this guard's line out of `value` and nothing else; True when `value` changed."""
    if not found(host, value):
        return False
    if host == "antigravity":
        del value[NAME]
        return True
    groups = []
    for group in value["hooks"]["BeforeTool"]:
        had = any(_ours(h) for h in group.get("hooks", []))
        if had:
            group = {**group, "hooks": [h for h in group["hooks"] if not _ours(h)]}
        if not had or group["hooks"]:
            groups.append(group)
    if groups:
        value["hooks"]["BeforeTool"] = groups
    else:
        del value["hooks"]["BeforeTool"]
        if not value["hooks"]:
            del value["hooks"]
    return True
