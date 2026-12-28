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
    if not (os.path.isabs(root) or root.startswith("/")):
        # `GEMINI_CLI_HOME=rel/home`: the line would name the launcher from wherever the agent is started
        return "the folder the plugin is in is not given from the root (`GEMINI_CLI_HOME` or the home folder)"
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


def _named(hook) -> bool:
    return isinstance(hook, dict) and hook.get("name") == NAME


def _ours(hook) -> bool:
    """This guard's line in Gemini CLI's settings: the name and the command `line` writes. A line of that
    name with another command is somebody's own."""
    return _named(hook) and hook.get("command") == _GEMINI_COMMAND


def _ours_agy(held) -> bool:
    """What stands under `NAME` in Antigravity's file is this guard's: one group of `PreToolUse` and nothing
    else, with one hook, whose command is the launcher's two names."""
    if not isinstance(held, dict) or list(held) != ["PreToolUse"]:
        return False
    groups = held["PreToolUse"]
    if not isinstance(groups, list) or len(groups) != 1 or not isinstance(groups[0], dict):
        return False
    hooks = groups[0].get("hooks")
    if not isinstance(hooks, list) or len(hooks) != 1 or not isinstance(hooks[0], dict):
        return False
    command = hooks[0].get("command")
    return isinstance(command, str) and command.startswith('sh "') and '/scripts/agy-hook" || "' in command \
        and command.endswith('\\scripts\\agy-hook.cmd"')


def taken(host: str, value: dict) -> bool:
    """Whether the name this guard's line goes by is there on a line that is not this guard's. Such a file
    is not changed: what is somebody's own is neither written over nor taken out."""
    if host == "antigravity":
        return NAME in value and not _ours_agy(value[NAME])
    return any(_named(h) and not _ours(h) for group in value.get("hooks", {}).get("BeforeTool", [])
               for h in group.get("hooks", []))


def found(host: str, value: dict) -> list:
    """This guard's line in `value`, each time it is there, as `line` would give it."""
    if host == "antigravity":
        return [value[NAME]] if _ours_agy(value.get(NAME)) else []
    return [{**group, "hooks": [h for h in group["hooks"] if _ours(h)]}
            for group in value.get("hooks", {}).get("BeforeTool", []) if any(_ours(h) for h in group.get("hooks", []))]


def hooks_off(host: str, value: dict) -> str | None:
    """The setting in `value` by which the agent runs no hook, or not this guard's line, or None. Gemini
    CLI alone has one in this file; another file of its settings may say the same and is not read here."""
    if host != "gemini":
        return None
    config = value.get("hooksConfig")
    if not isinstance(config, dict):
        return None
    # As Gemini CLI 0.73.0 was seen to take them, and no wider: `false`, `0`, `0.0`, `-0.0`, the empty
    # text and the text "false" (in either letter case) turn every hook off; `1`, the texts "true", "0",
    # "no", "off" and "false" with a blank beside it, a list, an object, `null` and nothing there do not.
    # A hook that has a name is turned off by its name, in a list or as the whole of a text, and not by
    # its command or by a text that holds the name among other letters.
    enabled = config.get("enabled")
    if enabled is False or type(enabled) in (int, float) and enabled == 0 \
            or isinstance(enabled, str) and (enabled == "" or enabled.lower() == "false"):
        return "hooksConfig.enabled"
    turned_off = config.get("disabled")
    if turned_off == NAME or isinstance(turned_off, list) and NAME in turned_off:
        return "hooksConfig.disabled"
    return None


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
