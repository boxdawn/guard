"""Claude Code PreToolUse hook around `command_guard.evaluate` (Bash) and
`powershell_guard.evaluate_powershell` (PowerShell).

Reads the hook input on stdin and prints a decision for Bash and PowerShell calls:
`deny` or `ask` with a reason, or nothing (the normal permission flow).
Never `allow`. A `Grep` over a folder gets no decision either: its input comes
back with the secret files left out. Register it with `"onFailure": "block"` (Claude Code
v2.1.295+): a command hook that times out does not block by default.

Rules: the signed server bundle stored by `fetch-rules` when it is there
and good (`rules_bundle`), else the fixed rules in `command_rules_source`.
A deny or ask judged on the bundle is also written to the local block
record (`block_log`); on the fixed rules nothing is written there. Every deny
or ask, on any rules, also goes to the record kept on this machine only
(`judgment_log`) unless the user turned it off.
"""
from __future__ import annotations

import json
import ntpath
import os
import posixpath
import re
import shlex
import shutil
import subprocess
import sys

from boxdawn_guard import block_log, copilot_hook, hook_time, judgment_log, secret_files, undo
from boxdawn_guard.command_guard import LOSES, Verdict, evaluate, evaluate_file_tool, wider_last
from boxdawn_guard.rules_bundle import load_stored
from boxdawn_guard.settings_paths import (NEVER_ASK_TOLD, WRITING_TOOLS, claude_dirs as _claude_dirs, never_ask_on,
                                          writes_copilot_off, writes_droid_off, writes_for_another, writes_guard_off,
                                          writes_own_folder, writes_policy_file, writes_runs_later)


class _Later:
    """One of the guard's modules, loaded when something of it is first read or set: most calls need
    few of these, and loading them is most of what is left of the hook's time."""

    def __init__(self, load):
        object.__setattr__(self, "_load", load)

    def __getattr__(self, name):
        return getattr(self._load(), name)

    def __setattr__(self, name, value):
        setattr(self._load(), name, value)

    def __delattr__(self, name):
        delattr(self._load(), name)


def _commit_secrets():
    from boxdawn_guard import commit_secrets as module
    return module


def _messages_ko():
    from boxdawn_guard import messages_ko as module
    return module


def _never_ask():
    from boxdawn_guard import never_ask as module
    return module


commit_secrets, messages_ko, never_ask = map(_Later, (_commit_secrets, _messages_ko, _never_ask))


def evaluate_powershell(*args, **kwargs):
    """`powershell_guard.evaluate_powershell`, loaded at the first PowerShell line."""
    from boxdawn_guard.powershell_guard import evaluate_powershell as judge
    return judge(*args, **kwargs)


# Reading with these is no less a read, but they get no `onFailure: block`: a
# broken guard must not stop a session from opening any file. Nor from changing one:
# the writing tools are asked about only for what turns this guard off.
_FILE_TOOLS = {"Read": ("file_path",), "Grep": ("path", "glob"),
               **{tool: ("file_path",) for tool in WRITING_TOOLS}}
# The guard's own `undo` command line, as it is usually typed. Not a wall: a line that hides it is not seen.
_UNDO = re.compile(r"(?i)bdxguard(?:\.exe)?[\"']?\s+undo\b")
_UNDO_RESTORE = re.compile(r"(?i)bdxguard(?:\.exe)?[\"']?\s+undo\s+restore\b")
# A line that is nothing but the guard's own `undo list` or `undo restore <n>`, with at most a
# folder after it and, for a restore, `--all` or `--` and names: only such a line goes without a
# snapshot. (No `$` or backquote in the words: inside double quotes the shell would run what they
# hold. Spaces and tabs only, never a line break, inside or around them: a second line is a second command.)
# The program is a plain path whose last part is `bdxguard`: no braces (a PowerShell script block,
# Bash brace words), no `=` (a Bash variable set before it, such as PATH), no wildcards.
_PLAIN = r"""[^\s"'$`;&|<>(){}=*?\[\]]"""            # outside quotes
_QUOTED = r"""[^"'$`;&|<>(){}=*?\[\]\r\n]"""          # inside quotes: spaces are part of the path
_BDX = r"""bdxguard(?:\.exe)?"""
_PROGRAM = (rf"""(?:"(?:{_QUOTED}*[\\/])?{_BDX}"|'(?:{_QUOTED}*[\\/])?{_BDX}'|(?:{_PLAIN}*[\\/])?{_BDX})""")
_WORD = rf"""(?:{copilot_hook.DOUBLE_WORD}|'[^{copilot_hook.PS_QUOTES}\r\n{{}}]*'|{copilot_hook.BARE_WORD})"""
_UNDO_ONLY = re.compile(rf"(?i)[ \t]*(?:&[ \t]*)?{_PROGRAM}[ \t]+undo[ \t]+(?:list(?:[ \t]+{_WORD})?|"
                        rf"restore[ \t]+p?[0-9]+(?:[ \t]+{_WORD})?(?:[ \t]+(?:--all|--(?:[ \t]+{_WORD})+))?)[ \t]*")


def _globs(pattern: str) -> list[str]:
    """Grep's `{.env,.env.local}`: one level of braces is enough for a name list."""
    m = re.fullmatch(r"(.*)\{([^{}]*)\}(.*)", pattern)
    return [m.group(1) + part + m.group(3) for part in m.group(2).split(",")] if m else [pattern]


def _system_is_korean() -> bool:
    """Whether the person at this machine reads Korean first: on Windows the
    display language or the first of the preferred languages, elsewhere the
    locale variables. Anything unexpected means no."""
    try:
        if os.name == "nt":
            import ctypes
            import winreg
            if ctypes.windll.kernel32.GetUserDefaultUILanguage() & 0x3FF == 0x12:  # LANG_KOREAN
                return True
            with winreg.OpenKey(winreg.HKEY_CURRENT_USER, r"Control Panel\International\User Profile") as key:
                preferred = winreg.QueryValueEx(key, "Languages")[0]
            return bool(preferred) and str(preferred[0]).lower().startswith("ko")
        for name in ("LC_ALL", "LC_MESSAGES", "LANG"):
            value = os.environ.get(name)
            if value:
                return value.lower().startswith("ko")
    except Exception:  # noqa: BLE001 - the language is never worth failing a decision for
        pass
    return False


def _korean() -> bool:
    """`language`: 한국어 or English as chosen; Auto, or no setting at all
    (the Copilot edition has none), follows the machine."""
    choice = os.environ.get("CLAUDE_PLUGIN_OPTION_LANGUAGE")
    if choice in (None, "", "Auto"):
        return _system_is_korean()
    return choice == messages_ko.KOREAN


def _search_roots(tool_input: dict, cwd: str | None) -> tuple[str, ...]:
    """Where a `Grep` starts, as written and on disk: which of the two Claude Code
    searches from differs by system. A network path stays text: looking it up
    contacts the host, and this runs before the person is asked."""
    path = tool_input.get("path")
    path = path.strip() if isinstance(path, str) else ""  # as Claude Code reads it
    path = os.path.expanduser(path) if path else "."
    if os.name == "nt":
        path = re.sub(r"^/([a-zA-Z])(?=/|$)", r"\1:", path)
    written = re.sub(r"^[\\/]{2}[?.][\\/](?=[a-zA-Z]:)", "", os.path.abspath(os.path.join(cwd or "", path)))
    if written.replace("\\", "/").startswith(("//", "/net/")):
        return (written,)
    return written, os.path.realpath(written)


def _one_file(roots: tuple[str, ...]) -> bool:
    return len(roots) > 1 and os.path.isfile(roots[-1])


def _with_secret_folder(paths: list[str], tool_input: dict, cwd: str | None) -> list[str]:
    """`.ssh` as the session folder, a folder under it, or a link to it names nothing.
    The folder takes the place of the path that led there: one reason, not two."""
    roots = _search_roots(tool_input, cwd)
    found = None if _one_file(roots) else next(filter(None, map(secret_files.secret_folder, roots)), None)
    if found is None:
        return paths
    path = tool_input.get("path")
    return [p for p in paths if not isinstance(path, str) or p != path.strip()] + [found]


def _search_without_secrets(tool: str, tool_input: dict, cwd: str | None, droid: bool = False) -> dict | None:
    """`Grep` over a folder reads `.env` without naming it, and a window on every
    such search would be too many. No decision: the normal permission flow stays.
    Droid's `Grep` takes its globs in `glob_pattern` (see `_DROID_TOOLS`)."""
    if tool != "Grep":
        return None
    roots = _search_roots(tool_input, cwd)
    if _one_file(roots):
        return None
    if droid:
        given = tool_input.get("glob_pattern")
        given = [given] if isinstance(given, str) and given else list(given) if isinstance(given, list) else []
        excludes = list(secret_files.search_excludes(*roots))
        if given[-len(excludes):] == excludes:  # sent back as we changed it; the last glob wins
            return None
        changed = {**tool_input, "glob_pattern": given + excludes}
    else:
        glob = tool_input.get("glob")
        excludes = " ".join(secret_files.search_excludes(*roots))
        if isinstance(glob, str) and glob.endswith(excludes):  # sent back as we changed it; the last glob wins
            return None
        changed = {**tool_input, "glob": f"{glob} {excludes}" if isinstance(glob, str) and glob else excludes}
    return {"hookSpecificOutput": {
        "hookEventName": "PreToolUse",
        "updatedInput": changed,
        "additionalContext": messages_ko.SEARCH_NOTE if _korean() else
                             "Boxdawn guard keeps secret files such as .env out of folder searches, "
                             "so a file may be missing here. Give a file's path to search it.",
    }}


# The settings files that can hold permission rules. Rules that reach Claude Code
# another way (`--settings`, an SDK caller, a policy from the registry, MDM or a
# server) are not in these files and cannot be seen here.
_MANAGED_SETTINGS = {"win32": r"C:\Program Files\ClaudeCode\managed-settings.json",
                     "darwin": "/Library/Application Support/ClaudeCode/managed-settings.json"}.get(
    sys.platform, "/etc/claude-code/managed-settings.json")


def _settings_files(cwd: str | None) -> dict[str, str]:
    config = os.environ.get("CLAUDE_CONFIG_DIR") or os.path.join(os.path.expanduser("~"), ".claude")
    project = os.environ.get("CLAUDE_PROJECT_DIR") or cwd or ""
    files = {"managed": _MANAGED_SETTINGS, "user": os.path.join(config, "settings.json")}
    if project:
        files["project"] = os.path.join(project, ".claude", "settings.json")
        files["local"] = os.path.join(project, ".claude", "settings.local.json")
    return files


def _deny_and_ask_rules(cwd: str | None) -> list[str]:
    """What is inside `Bash(...)` in deny and ask. A file Claude Code could not read
    either, or a part of it in the wrong shape, holds no rule."""
    found = []
    for path in _settings_files(cwd).values():
        try:
            with open(path, encoding="utf-8-sig") as f:
                permissions = json.load(f).get("permissions")
        except (OSError, ValueError, AttributeError, RecursionError):
            continue
        for kind in ("deny", "ask"):
            rules = permissions.get(kind) if isinstance(permissions, dict) else None
            for rule in rules if isinstance(rules, list) else []:
                m = re.fullmatch(r"\s*Bash\((.*)\)\s*", rule, re.S) if isinstance(rule, str) else None
                if m:
                    found.append(m.group(1))
    return found


# Where one command ends and the next starts, and what goes before a command's name.
_COMMAND_ENDS = re.compile(r"&&|\|\||\$\(|[;|&\n()`{}]")
_BEFORE_NAME = re.compile(r"^(?:(?:[A-Za-z_]\w*=\S*|!|if|then|elif|else|do|while|until|time)\s+)*")


def _commands(line: str) -> list[str]:
    """The line and each command in it, with the spaces Claude Code sees, measured:
    `if grep -rn`, `! grep -rn`, `FOO=1 grep -rn`, `(grep -rn)` and `grep  -rn` all meet
    a deny rule `Bash(grep -rn:*)`. More pieces than the shell has only cost the flags."""
    words = (" ".join(p.split()) for p in [line, *_COMMAND_ENDS.split(line)])
    return [w for w in (_BEFORE_NAME.sub("", w) for w in words) if w]


def _wildcard(rule: str, command: str) -> bool:
    """`*` for anything, without a pattern that can take minutes on many stars."""
    first, *middle, last = rule.split("*")
    if len(command) < len(first) + len(last) or not (command.startswith(first) and command.endswith(last)):
        return False
    at, stop = len(first), len(command) - len(last)
    for piece in middle:
        at = command.find(piece, at, stop)
        if at < 0:
            return False
        at += len(piece)
    return True


def _rule_matches(rule: str, line: str) -> bool:
    """Close to how Claude Code reads a rule: `x:*` is `x` and any words after it,
    `*` stands for anything, else the command is the rule. A miss here only means
    the flags go in."""
    rule = " ".join(rule.split())
    if rule.endswith(":*"):
        head = rule[:-2].rstrip()
        return any(c == head or c.startswith(head + " ") for c in _commands(line))
    if "*" in rule:
        return any(_wildcard(rule, c) for c in _commands(line))
    return rule in _commands(line)


def _breaks_a_rule(command: str, changed: str, cwd: str | None) -> bool:
    """Claude Code matches its rules to the command as changed: with the flags after
    the name, a deny or ask rule like `Bash(grep -rn:*)` would no longer catch it,
    and the person's own rule would stop working. Such a rule keeps the command as written."""
    return any(_rule_matches(r, command) and not _rule_matches(r, changed) for r in _deny_and_ask_rules(cwd))


def _busybox_grep() -> bool:
    """BusyBox `grep` may refuse these flags, and a search that fails is worse than one that reads."""
    found = shutil.which("grep")
    return found is not None and os.path.basename(os.path.realpath(found)).startswith("busybox")


def _grep_without_secrets(tool_input: dict, ends: tuple[int, ...], cwd: str | None) -> dict | None:
    """`grep -r` reads `.env` without naming it. The flags go right after the name:
    any later word may be the end of the options, and later commands keep their place."""
    flags = " " + " ".join(secret_files.GREP_EXCLUDES)
    command = tool_input["command"]
    turned_off = (os.environ.get("CLAUDE_PLUGIN_OPTION_KEEP_SECRETS_OUT_OF_GREP") or "").lower() in ("false", "0", "no")
    if not ends or turned_off or _busybox_grep():
        return None
    line = command.encode("utf-8")
    for end in reversed(ends):
        line = line[:end] + flags.encode() + line[end:]
    if _breaks_a_rule(command, line.decode("utf-8"), cwd):
        return None
    return {"hookSpecificOutput": {
        "hookEventName": "PreToolUse",
        "updatedInput": {**tool_input, "command": line.decode("utf-8")},
        "additionalContext": messages_ko.GREP_NOTE if _korean() else
                             "Boxdawn guard added --exclude flags to keep secret files such as .env "
                             "out of this grep, so a file may be missing here.",
    }}


# Grok Build reads Claude Code plugins and runs their hooks, with its own tool names and input
# keys (docs.grok.com/build/features/hooks; measured with grok 2.0.9 on Linux). Its shell runs
# commands under `sh` on Linux and macOS. On Windows it runs them in PowerShell or in Git Bash,
# and the input does not say which (measured with grok 2.0.25: Windows PowerShell when grok was
# started from PowerShell, Git Bash when started from Git Bash; a setting of the session can choose
# too), so there a shell call is judged under both sets of rules (`_both_shells`).
_GROK_TOOLS = {"run_terminal_command": "Bash", "read_file": "Read", "grep": "Grep",
               "search_replace": "Edit", "write": "Write",
               # named in Grok's docs, not measured: the hashline file tools and the Cursor preset's shell
               "hashline_read": "Read", "hashline_grep": "Grep", "Shell": "Bash",
               "Delete": "Delete"}  # deletes one file, given as `file_path`: no Claude Code tool stands for it
_GROK_DELETE = "Delete"
_FILE_URL = re.compile(r"(?i)^file://(?:localhost)?(?=/)")
_GROK_SHELL_READ = os.name != "nt"  # the shell is `sh`: judged as Bash; else as both (`_both_shells`)
_GROK_PATHS = ("file_path", "target_file", "path")
_GROK_CD = "_bdx_grok_cd"  # the `cd -- … && ` put in front for judging, taken off what goes back
_GROK_CUT = "_bdx_grok_cut"  # Grok cut a string in the input short (`toolInputTruncated`)
_GROK_BOTH = "_bdx_grok_both"  # Windows: each shell's name with what is put in front of the line for it
# The PowerShell reader did not read the line (as `agy_hook._READER_FAILED`): its ask counts on its own.
_READER_FAILED = frozenset({"guard.crashed", "parse.too_deep"})


# Factory Droid runs Claude Code plugins' hooks too, with its own names for two tools and the same
# keys for the paths and commands judged here (docs.factory.com/reference/hooks-reference; measured
# with droid 1.29.0 on Linux and Windows). Not the same: `Grep` takes its globs in `glob_pattern`, one
# glob or a list, each one ripgrep `--glob`, and does not read a `glob` key (measured 12-09); `Edit`
# says `old_str`/`new_str`, which nothing here reads. On Windows `Execute` runs the command in
# PowerShell: pwsh.exe where there is one, else Windows PowerShell (its build tries them in that
# order; measured 12-09: `$PSVersionTable` read, `%COMSPEC%` not, with Git Bash on the PATH). There
# it is judged as a `PowerShell` call.
_DROID_TOOLS = {"Execute": "Bash", "Create": "Write"}
_DROID_POWERSHELL = os.name == "nt"
_DROID_TOOL = "_bdx_droid_tool"  # the name Droid gave the tool, kept for the reason
# Droid's permission modes. In none of them does a hook's "ask" reach a person: Droid's own
# permissions decide whether to stop (the docs: "normal permissions apply"; measured: `droid exec`
# runs it), and those let read-only tools through unasked. So a Droid call's ask is a deny; one
# known by its tool name to come from Droid is one whatever its mode says.
_DROID_MODES = frozenset({"off", "spec", "auto-low", "auto-medium", "auto-high"})
_DROID_SAYS = ("at autonomy `{}`, Droid decides by itself whether to ask, so the guard cannot ask you: "
               "run it yourself if you mean it")
# Droid's `ApplyPatch`, which GPT-5 models get in place of Create and Edit: `{"input": <the patch>}`, with
# the files in its headers relative to the folder Droid runs in; a deny applies none of it (measured with
# droid 1.29.0 on Linux, 12-09). A file it adds, changes or moves to is judged as one `Write` writes, a
# file it deletes or moves away as one `rm` removes. Headers are read more loosely than a patch is.
_DROID_PATCH = "ApplyPatch"
# OpenAI Codex's `apply_patch`, handed on by `codex_hook` as `{"input": <the patch>}`: the same patch, judged
# the same, but not Droid's (an ask stays one, for `codex_hook` to settle) and named as Codex names it.
_CODEX_PATCH = "apply_patch"
_PATCH_TOOLS = (_DROID_PATCH, _CODEX_PATCH)
# Where the guard failing or being late is no answer, as for the host's own tools: see `_FILE_TOOLS`.
_OPEN_TOOLS = frozenset({*_FILE_TOOLS, _DROID_PATCH, _GROK_DELETE})
_PATCH_HEAD = re.compile(r"(?i)^\s*\*{3}\s*(?:(add|update|delete)\s*file|move\s*to)\s*:(.*)$")
# The names a Droid tool's reasons start with, said as Droid names it.
_DROID_SPOKEN = {**{named: (tool,) for named, tool in _DROID_TOOLS.items()}, "Execute": ("Bash", "PowerShell"),
                 _DROID_PATCH: ("Write", "rm")}


def _from_droid(payload: dict) -> bool:
    """A call from Droid, by its tool name or its mode."""
    mode = payload.get("permission_mode")
    return payload.get(_DROID_TOOL) is not None or (isinstance(mode, str) and mode in _DROID_MODES)


def _grok_deletes(path: str, payload: dict) -> tuple[str, str]:
    """The file Grok's `Delete` removes, read as Grok's guide says it reads a path (a `file:` address, `~`,
    from the session's folder), and the project it is judged against, as for a shell call."""
    paths = posixpath if _GROK_SHELL_READ else ntpath
    base = payload.get("cwd") or os.getcwd()
    root = payload.get("workspaceRoot")
    if _FILE_URL.match(path):
        import urllib.parse
        path = urllib.parse.unquote(_FILE_URL.sub("", path))
        if paths is ntpath and re.match(r"/[A-Za-z]:", path):
            path = path[1:]
    elif paths is ntpath and path.lower().startswith("file://"):
        path = path[5:]  # another machine's: `//server/share/…`
    path = paths.normpath(paths.join(base, paths.expanduser(path)))
    return path, paths.normpath(root if isinstance(root, str) and root.strip() else base)


def _as_claude(payload):
    """A Grok Build or Droid hook input as the Claude Code one it stands for; anything else as it is."""
    if isinstance(payload, dict) and payload.get("tool_name") == _DROID_PATCH:
        return {**payload, _DROID_TOOL: _DROID_PATCH}  # no Claude Code tool stands for it
    if isinstance(payload, dict) and payload.get("tool_name") in _DROID_TOOLS:
        tool = _DROID_TOOLS[payload["tool_name"]]
        if tool == "Bash" and _DROID_POWERSHELL:
            tool = "PowerShell"
        return {**payload, "tool_name": tool, _DROID_TOOL: payload["tool_name"]}
    if not isinstance(payload, dict) or payload.get(_GROK_CUT) is not None:
        return payload
    if payload.get("tool_name") == "Read" and not isinstance((payload.get("tool_input") or {}).get("file_path"), str):
        tool_input = dict(payload.get("tool_input") or {})  # `Read` with Grok's keys
        path = next((tool_input[k] for k in _GROK_PATHS if isinstance(tool_input.get(k), str)), None)
        if path is not None:
            return {**payload, "tool_input": {**tool_input, "file_path": path}}
        return payload
    if payload.get("tool_name") not in _GROK_TOOLS:
        return payload
    payload = {**payload, _GROK_CUT: payload.get("toolInputTruncated") is True}
    tool = _GROK_TOOLS[payload["tool_name"]]
    tool_input = payload.get("tool_input")
    tool_input = dict(tool_input) if isinstance(tool_input, dict) else {}
    if tool == "Bash":
        # Grok gives the folder the command runs in as `cwd` (measured: never `working_directory`)
        # and the project as `workspaceRoot`. Judged against the project, as the `cd` it amounts
        # to; absolute, so the line means the same where it runs.
        paths = posixpath if _GROK_SHELL_READ else ntpath
        base = payload.get("cwd") or os.getcwd()
        there = base
        folder, command = tool_input.get("working_directory"), tool_input.get("command")
        if isinstance(folder, str) and folder.strip():
            there = paths.join(base, paths.expanduser(folder.strip()))
        there = paths.normpath(there)
        root = payload.get("workspaceRoot")
        project = paths.normpath(root if isinstance(root, str) and root.strip() else base)
        if not _GROK_SHELL_READ:
            # The `cd` in each shell's own words; none where the line runs in the project itself.
            moved = paths.normcase(there) != paths.normcase(project)
            quoted = re.sub("(['‘’‚‛])", r"\1\1", there)  # PowerShell's single quotes
            prefixes = (("PowerShell", f"Set-Location -LiteralPath '{quoted}'; " if moved else ""),
                        ("Bash", f"OLDPWD= && cd -- {shlex.quote(there.replace(chr(92), '/'))} && " if moved else ""))
            return {**payload, "tool_name": tool, "tool_input": tool_input, "cwd": project, _GROK_BOTH: prefixes}
        if isinstance(command, str) and there != project:
            # `OLDPWD=` in front: a `cd -` in the command is not taken for a way back to the
            # project, where Grok's shell never was (the folder before is known only at run time).
            prefix = f"OLDPWD= && cd -- {shlex.quote(there)} && "
            tool_input["command"] = prefix + command
            return {**payload, "tool_name": tool, "tool_input": tool_input, "cwd": project, _GROK_CD: prefix}
        return {**payload, "tool_name": tool, "tool_input": tool_input, "cwd": project}
    elif tool in ("Read", "Edit", "Write", _GROK_DELETE):
        path = next((tool_input[k] for k in _GROK_PATHS if isinstance(tool_input.get(k), str)), None)
        if path is not None:
            tool_input["file_path"] = path
        if tool == _GROK_DELETE and path is not None and path.strip():
            tool_input["file_path"], payload["cwd"] = _grok_deletes(path, payload)
    return {**payload, "tool_name": tool, "tool_input": tool_input}


def _path_judged(payload: dict) -> bool:
    """A writing tool given a path: judged on that path only, which a cut in its content
    (Grok's `toolInputTruncated`, at 128 KiB) does not change. A path longer than any system
    takes (32,767 characters on Windows) may be the string that was cut: that one, or none,
    asks as before."""
    path = (payload.get("tool_input") or {}).get("file_path") if isinstance(payload.get("tool_input"), dict) else None
    return payload.get("tool_name") in WRITING_TOOLS and isinstance(path, str) and 0 < len(path.strip()) <= 32767


# The verdict of the last `decide` call, for an entry point that answers by the rule (`codex_hook`).
_last_verdict = None
# Whether nobody is present, once `decide` knows: the timer's answer (`_late`) is a deny until then.
_unattended = None
# `hook_time.cuts` when the last `decide` call started.
_cuts_before = 0


def last_rules() -> frozenset:
    """The rule ids the last `decide` call found, ask or deny; empty when it judged nothing. With
    them `hook_time.CUT_SHORT`, not a rule, when its line or its functions' reading ran out of
    time: the rest of the line was not read, so its ask counts wherever the line is judged under
    two shells (`codex_hook.counted_asks`)."""
    verdict = _last_verdict
    found = frozenset(f.rule for f in verdict.findings) if verdict is not None else frozenset()
    return found | {hook_time.CUT_SHORT} if hook_time.cuts > _cuts_before else found


# What the lines judged so far name to lose (`undo.LOSES`), for a tool whose hook judges one call as several
# (`copilot_hook.snapshot_in_time` takes it).
lost: list = []


def decide(payload: dict) -> dict | None:
    global _last_verdict, _cuts_before
    _last_verdict = None
    _cuts_before = hook_time.cuts
    payload = _as_claude(payload)
    if isinstance(payload, dict) and payload.get(_GROK_BOTH) and isinstance(
            (payload.get("tool_input") or {}).get("command"), str):
        out = _both_shells(payload)
    else:
        out = _decide(payload)
    if isinstance(payload, dict) and payload.get(_GROK_CUT) and not _path_judged(payload) and \
            (out or {}).get("hookSpecificOutput", {}).get("permissionDecision") != "deny":
        # Grok cut a string in this input short: what runs is not what was read.
        rules, _ = load_stored(os.environ.get("CLAUDE_PLUGIN_DATA"))
        unattended = payload.get("permission_mode") in rules.unattended_modes
        asked = (out or {}).get("hookSpecificOutput", {}).get("permissionDecisionReason")
        reason = "Grok Build cut this input short, so what would run cannot be read"
        reason = f"{asked}; {reason}" if asked else f"Boxdawn guard: {reason}"
        return {"hookSpecificOutput": {
            "hookEventName": "PreToolUse",
            "permissionDecision": "deny" if unattended else "ask",
            "permissionDecisionReason": reason + ("; nobody is present to approve it" if unattended else ""),
        }}
    prefix = payload.get(_GROK_CD) if isinstance(payload, dict) else None
    updated = (out or {}).get("hookSpecificOutput", {}).get("updatedInput")
    if prefix and isinstance(updated, dict) and isinstance(updated.get("command"), str) \
            and updated["command"].startswith(prefix):
        updated["command"] = updated["command"][len(prefix):]  # the line as Grok sent it, rewritten
    return out


def _decide(payload: dict, alone: bool = True) -> dict | None:
    """`alone`: this judging is the answer. Not so for one shell of two (`_both_shells`): then nothing is
    recorded and no snapshot stands in for an ask, as the answer is not known yet."""
    tool = payload.get("tool_name")
    tool_input = payload.get("tool_input") or {}
    if _from_droid(payload):
        os.environ["BDX_GUARD_HOST"] = "droid"  # its data folder is held (`settings_paths.data_host`)
        # Nothing in Droid shows the judgment record or turns it off, so none is kept (as in the other tools).
        os.environ["CLAUDE_PLUGIN_OPTION_JUDGMENT_LOG"] = "false"
    if tool in _PATCH_TOOLS:
        files = _patch_files(tool_input)
        if files is None:
            return {"hookSpecificOutput": {"hookEventName": "PreToolUse", "permissionDecision": "deny",
                                           "permissionDecisionReason": "Boxdawn guard: "
                                           f"{'Droid' if tool == _DROID_PATCH else 'Codex'} sent an `{tool}` "
                                           "the guard cannot read; refusing"}}
        written, deleted = files
        cwd = payload.get("cwd")
        cwd = cwd if isinstance(cwd, str) and cwd.strip() else os.getcwd()
        home = os.path.expanduser("~")
        if not deleted and not any(writes_guard_off(p, cwd=cwd, home=home, claude_dirs=_claude_dirs())
                                   or writes_droid_off(p, cwd=cwd, home=home)
                                   or writes_copilot_off(p, cwd=cwd, home=home)
                                   or writes_policy_file(p, cwd=cwd, home=home)
                                   or writes_own_folder(p, cwd=cwd, home=home)
                                   or writes_runs_later(p, cwd=cwd, home=home)
                                   or writes_for_another(p, cwd=cwd, home=home) for p in written):
            return None  # an ordinary change, as for `Write`
    elif tool == _GROK_DELETE:
        path = tool_input.get("file_path") if isinstance(tool_input, dict) else None
        if not isinstance(path, str) or not path.strip():
            return None  # no file to delete
        written, deleted = [], [path]
    elif tool in _FILE_TOOLS:
        if tool in WRITING_TOOLS and not isinstance(tool_input, dict):
            return None  # no path to judge
        paths = [tool_input.get(k) for k in _FILE_TOOLS[tool]]
        if tool in WRITING_TOOLS:
            # The path as written only (in Factory Droid also where it leads on this disk, for the guard's
            # data folder: `writes_own_folder`), nothing on the network, and an ordinary change ends here,
            # before the guard's own records or rules are read.
            paths = [p for p in paths if isinstance(p, str) and p.strip()]
            cwd = payload.get("cwd")
            cwd = cwd if isinstance(cwd, str) and cwd.strip() else os.getcwd()
            home = os.path.expanduser("~")
            if not any(writes_guard_off(p, cwd=cwd, home=home, claude_dirs=_claude_dirs())
                       or writes_droid_off(p, cwd=cwd, home=home) or writes_copilot_off(p, cwd=cwd, home=home)
                       or writes_policy_file(p, cwd=cwd, home=home)
                       or writes_own_folder(p, cwd=cwd, home=home)
                       or writes_runs_later(p, cwd=cwd, home=home)
                       or writes_for_another(p, cwd=cwd, home=home) for p in paths):
                return None
        else:
            paths = [g for p in paths if isinstance(p, str) for g in _globs(p.strip())]
        if tool == "Grep":
            paths = _with_secret_folder(paths, tool_input, payload.get("cwd"))
        if not paths:
            return _search_without_secrets(tool, tool_input, payload.get("cwd"), _from_droid(payload))
    elif tool not in ("Bash", "PowerShell"):
        return None
    elif not isinstance(tool_input.get("command"), str):
        return None
    elif _from_droid(payload) and copilot_hook.OWN_SWITCH.search(tool_input["command"]):
        words = ("/undo off", "/undo on")
        return {"hookSpecificOutput": {"hookEventName": "PreToolUse", "permissionDecision": "deny",
                                       "permissionDecisionReason": "Boxdawn guard: " + _said(
                                           [copilot_hook.SWITCH.format(*words),
                                            copilot_hook.SWITCH_BY_HAND.format(*words)], ())}}
    data_dir = os.environ.get("CLAUDE_PLUGIN_DATA")
    block_log.prune(data_dir)
    judgment_log.prune(data_dir)
    # The signed server bundle if one is stored and good, else the fixed rules.
    rules, bundle_exp = load_stored(data_dir)
    known_env = {k: os.environ[k] for k in ("TEMP", "TMP", "TMPDIR", "USERPROFILE", "APPDATA", "LOCALAPPDATA")
                 if os.environ.get(k)}
    mode = payload.get("permission_mode")
    droid = _from_droid(payload)
    where = {
        "cwd": payload.get("cwd") or os.getcwd(),
        "home": os.path.expanduser("~"),
        "rules": rules,
        "unattended": droid or mode in rules.unattended_modes,
    }
    global _last_verdict, _unattended
    _unattended = where["unattended"]
    if tool in _PATCH_TOOLS or tool == _GROK_DELETE:
        verdict = _last_verdict = _patch_verdict(written, deleted, known_env, where)
        if tool == _GROK_DELETE:
            payload[undo.LOSES] = [(os.path.join(where["cwd"], path), "gone", None, None) for path in deleted]
        if verdict is None:
            return None
    elif tool in _FILE_TOOLS:
        verdict = _last_verdict = evaluate_file_tool(tool, paths, claude_dirs=_claude_dirs(), **where)
    else:
        # A Bash line of Claude Code, where the session has moved into a folder of the one it was opened
        # in: the rest of that folder is in the project too (`command_guard.evaluate`'s `project`).
        opened = payload.get(_OPENED_IN) if tool == "Bash" else None
        if isinstance(opened, str) and opened:
            where["project"] = opened
        if tool == "Bash" and payload.get(_ON_RUNNER) is True:
            where["runner_files"] = _runner_files()
        loses: list = []
        noted = LOSES.set(loses)
        try:
            verdict = _last_verdict = (evaluate if tool == "Bash" else evaluate_powershell)(
                tool_input["command"], known_env=known_env, started=hook_time.started(), **where)
        finally:
            LOSES.reset(noted)
        payload[undo.LOSES] = list(dict.fromkeys(loses))
        if len(lost) <= 5000:
            lost.extend(loses)
        verdict = _last_verdict = _secret_kept_out(verdict, tool_input["command"])
        # Asked with undo off too while copies taken when it was on are still there to go back to.
        if _UNDO_RESTORE.search(tool_input["command"]) and _copies_to_go_back_to(payload, data_dir) and \
                (verdict is None or verdict.decision != "deny"):
            # Going back writes over the project's files: the person says so, the agent does not.
            # What else the line was asked about stays in front of the person, and in the record.
            asked = verdict is not None and verdict.decision is not None
            reasons = [*(verdict.reasons if asked else []), "this puts the project's files back from a snapshot"]
            if where["unattended"] and "nobody is present to approve it" not in reasons:
                reasons.append("nobody is present to approve it")
            if alone and asked and bundle_exp is not None:
                block_log.record(data_dir, verdict, tool=tool, exp=bundle_exp)
            if alone and asked:
                judgment_log.record(data_dir, verdict, tool=tool)
            # A line let through as it is would have had secret files kept out of its grep: so here too.
            kept_out = {} if asked or tool != "Bash" or verdict is None else \
                (_grep_without_secrets(tool_input, verdict.grep_ends, payload.get("cwd")) or {}).get(
                    "hookSpecificOutput", {})
            return {"hookSpecificOutput": {
                "hookEventName": "PreToolUse",
                "permissionDecision": "deny" if where["unattended"] else "ask",
                "permissionDecisionReason": "Boxdawn guard: " + _said(_for_droid(reasons, payload) if droid else reasons,
                                                                      verdict.places if asked else ()),
                **{k: v for k, v in kept_out.items() if k in ("updatedInput", "additionalContext")},
            }}
    if verdict is None or verdict.decision is None:
        if tool == "Bash":
            return _grep_without_secrets(tool_input, verdict.grep_ends, payload.get("cwd"))
        return _search_without_secrets(tool, tool_input, payload.get("cwd"), droid)
    never = None
    if alone and payload.get(_NEVER_ASK) is True and verdict.decision == "ask":
        judging = evaluate if tool == "Bash" else evaluate_powershell
        never = never_ask.settled(
            verdict, tool_input.get("command") or "",
            lambda text: judging(text, known_env=known_env, started=hook_time.started(), **where),
            home=where["home"], cwd=where["cwd"], project=undo.project_of(payload), powershell=tool == "PowerShell",
            holds=lambda folders: _snapshot_holds_it(payload, folders))
    if never == "goes on":
        judgment_log.record(data_dir, verdict, tool=tool, went_on=True)
        if tool == "Bash":
            return _grep_without_secrets(tool_input, verdict.grep_ends, payload.get("cwd"))
        return None
    if alone and not droid and (never == "snapshot" or _undo_can_take(payload, tool, verdict)):
        payload[_SNAPSHOT_TAKEN] = True  # one snapshot per call: `_snapshot_before` takes no second one
        try:
            row = undo.before_command(payload, data_dir)
        except Exception:  # noqa: BLE001 - a snapshot that fails leaves the ask as it was
            row = None
        if row is not None and not any(row.get(k) for k in ("too_large", "unreadable", "special")) \
                and _left_out_untracked(undo.project_of(payload), row) \
                and (never is None or not _stashes_a_folder_left_out(tool_input["command"], row)):
            if never is not None:
                judgment_log.record(data_dir, verdict, tool=tool, went_on=True)
            return None  # every file git would rewrite is in that snapshot: no need to ask
    if never in ("snapshot", "refused"):
        verdict = _last_verdict = never_ask.refusal(verdict)
    if alone and bundle_exp is not None:
        block_log.record(data_dir, verdict, tool=tool, exp=bundle_exp)
    if alone:
        judgment_log.record(data_dir, verdict, tool=tool)
    return {"hookSpecificOutput": {
        "hookEventName": "PreToolUse",
        "permissionDecision": verdict.decision,
        "permissionDecisionReason": "Boxdawn guard: " + _said(
            _for_droid(verdict.reasons, payload) if droid else
            _named_as(verdict.reasons, tool) if tool in (_CODEX_PATCH, _GROK_DELETE) else verdict.reasons, verdict.places),
    }}


def _secret_kept_out(verdict: Verdict | None, command: str) -> Verdict | None:
    """The verdict, or a deny where the line would put a real key into git (`commit_secrets`). A look
    that fails changes nothing: it is a help, and `git add` is not a danger by itself."""
    if verdict is None or not verdict.commits or verdict.decision == "deny":
        return verdict
    started = hook_time.started()
    try:
        why = commit_secrets.reason(verdict.commits, command,
                                    None if started is None else started + hook_time.LINE_SECONDS)
    except Exception:  # noqa: BLE001
        return verdict
    return verdict if why is None else verdict.with_secret_commit(why)


def _both_shells(payload: dict) -> dict | None:
    """A Grok shell call on Windows, where the input does not say whether PowerShell or Git Bash runs it:
    judged under both sets of rules, as in Grok Build desktop (`cursor_hook`) and agy. A deny from either
    is a deny. An ask is one `codex_hook.counted_asks` keeps, or PowerShell's when its reader did not read
    the line (as in agy); with nobody to approve it, it is judged again in the session's mode, as Codex
    does, and denied. Nothing is rewritten (no `grep` kept off the secret files: it may not be bash that
    runs it), no snapshot stands in for an ask, and the verdict given is the one recorded."""
    global _last_verdict, _cuts_before, _unattended
    from boxdawn_guard.codex_hook import counted_asks
    command = payload["tool_input"]["command"]
    data_dir = os.environ.get("CLAUDE_PLUGIN_DATA")
    rules, bundle_exp = load_stored(data_dir)
    mode = payload.get("permission_mode")
    unattended = mode in rules.unattended_modes
    cuts_before = _cuts_before  # `last_rules` after this call: a line cut short in either shell's reading

    def judge(shell: str, prefix: str, as_mode) -> tuple[dict, frozenset, Verdict | None]:
        global _last_verdict, _cuts_before, _unattended
        _last_verdict, _cuts_before = None, hook_time.cuts
        one = {k: v for k, v in payload.items() if k != _GROK_BOTH}
        one.update(tool_name=shell, permission_mode=as_mode,
                   tool_input={**payload["tool_input"], "command": prefix + command})
        out = _decide(one, alone=False)
        payload[undo.LOSES] = list(dict.fromkeys([*payload.get(undo.LOSES, ()), *one.get(undo.LOSES, ())]))
        _unattended = unattended  # for the timer's answer (`_late`), whatever mode this one was judged in
        return (out or {}).get("hookSpecificOutput", {}), last_rules(), _last_verdict

    _unattended = unattended
    by_shell, judged = [], {}
    for shell, prefix, said, found, verdict in wider_last(lambda: [
            (shell, prefix, *judge(shell, prefix, "default"))  # someone there: an ask stays an ask
            for shell, prefix in payload[_GROK_BOTH]]):
        by_shell.append((shell, said, found))
        judged[shell] = (prefix, said, verdict)
    chosen = next((shell for shell, said, _ in by_shell if said.get("permissionDecision") == "deny"), None)
    if chosen is None:
        asks = counted_asks(by_shell) or [
            (command, shell, said, found) for shell, said, found in by_shell
            if shell == "PowerShell" and said.get("permissionDecision") == "ask" and found & _READER_FAILED]
        chosen = asks[0][1] if asks else None
    if chosen is None:
        _last_verdict, _cuts_before = None, cuts_before
        return None
    prefix, said, verdict = judged[chosen]
    if unattended and said.get("permissionDecision") == "ask":
        again, _, again_verdict = judge(chosen, prefix, mode)
        if again.get("permissionDecision") == "deny":
            said, verdict = again, again_verdict
        else:
            said = {"permissionDecision": "deny", "permissionDecisionReason":
                    (said.get("permissionDecisionReason") or "Boxdawn guard") + "; nobody is present to approve it"}
    _last_verdict, _cuts_before = verdict, cuts_before
    if verdict is not None and verdict.decision is not None:
        if bundle_exp is not None:
            block_log.record(data_dir, verdict, tool=chosen, exp=bundle_exp)
        judgment_log.record(data_dir, verdict, tool=chosen)
    return {"hookSpecificOutput": {"hookEventName": "PreToolUse",
                                   "permissionDecision": said.get("permissionDecision"),
                                   "permissionDecisionReason": said.get("permissionDecisionReason")}}


def _named_as(reasons, named: str):
    """A patch's reasons with the tool named as the host names it, not as `Write` or `rm` (`_patch_verdict`)."""
    out = []
    for r in reasons:
        said = next((t for t in _DROID_SPOKEN[_DROID_PATCH] if r.startswith(f"`{t}` ")), None)
        out.append(f"`{named}` " + r[len(said) + 3:] if said else r)
    return out


def _for_droid(reasons, payload):
    """A Droid call's reasons in Droid's terms: the ask that became a deny says why, and the tool
    is named as Droid named it."""
    mode = payload.get("permission_mode")
    mode = mode if isinstance(mode, str) and mode else "unknown"
    named = payload.get(_DROID_TOOL)
    out = []
    for r in reasons:
        if r == "nobody is present to approve it":
            r = _DROID_SAYS.format(mode)
        elif named:
            said = next((t for t in _DROID_SPOKEN.get(named, ()) if r.startswith(f"`{t}` ")), None)
            r = f"`{named}` " + r[len(said) + 3:] if said else r
        out.append(r)
    return out


def _patch_files(tool_input) -> tuple[list[str], list[str]] | None:
    """The files a Droid `ApplyPatch` writes (added, changed, moved to) and those it deletes, by its
    headers. None: an input not of that form."""
    patch = tool_input.get("input") if isinstance(tool_input, dict) else None
    if not isinstance(patch, str):
        return None
    written, deleted = [], []
    # Lines as split at `\n` alone (as a patch is) and at every line break Python knows, both read.
    for lines in (patch.split("\n"), patch.splitlines()):
        updated = None
        for line in lines:
            head = _PATCH_HEAD.match(line)
            path = head.group(2).strip() if head else ""
            if not path:
                continue
            kind = (head.group(1) or "move").lower()
            (deleted if kind == "delete" else written).append(path)
            if kind == "move" and updated:
                deleted.append(updated)  # a file moved away is gone from where it was
            updated = path if kind == "update" else None
    return list(dict.fromkeys(written)), list(dict.fromkeys(deleted))


def _patch_verdict(written: list[str], deleted: list[str], known_env: dict, where: dict):
    """A Droid patch's verdict: its files written as by `Write`, those deleted as by `rm`, together."""
    parts = []
    if written:
        parts.append(evaluate_file_tool("Write", written, claude_dirs=_claude_dirs(), **where))
    if deleted:
        # A patch names each file as it is: `*`, `?` and `[`, which the shell rules read as a pattern
        # even quoted, stand in as a plain letter (no such name is a settings file either).
        line = "rm -f -- " + " ".join(shlex.quote(re.sub(r"[*?\[]", "_", p)) for p in deleted)
        parts.append(evaluate(line, known_env=known_env, started=hook_time.started(), **where))
    parts = [v for v in parts if v.decision is not None]
    if len(parts) < 2:
        return parts[0] if parts else None
    nobody = "nobody is present to approve it"
    reasons = [r for v in parts for r in v.reasons[:len(v.findings)]]
    own_deny = any(v.decision == "deny" and not v.escalated for v in parts)
    decision = "deny" if own_deny or any(v.decision == "deny" for v in parts) else "ask"
    if any(nobody in v.reasons[len(v.findings):] for v in parts):
        reasons.append(nobody)
    return Verdict(decision, tuple(reasons), tuple(f for v in parts for f in v.findings),
                   decision == "deny" and not own_deny)


def _copies_to_go_back_to(payload: dict, data_dir: str | None) -> bool:
    if undo.enabled():
        return True
    project = undo.project_of(payload)
    try:
        return bool(data_dir and project) and os.path.exists(undo.Store(project, data_dir).log)
    except (OSError, ValueError):
        return True  # not known: ask


def _said(reasons, places) -> str:
    """The reasons as the person reads them, each with the command of the line it is about
    when the line has more than one (`Verdict.places`). The same words are said once: a `for`
    loop is judged once for each value."""
    korean = _korean()
    out = []
    for reason, place in zip(reasons, [*places, *[None] * len(reasons)]):
        text = messages_ko.translate(reason) if korean else reason
        if place is not None:
            line, part = place[0], place[1].replace("`", "'")
            if korean:
                text += " " + (messages_ko.PLACE_LINE.format(line, part) if line else messages_ko.PLACE.format(part))
            else:
                text += f" (line {line}: `{part}`)" if line else f" (in `{part}`)"
        out.append(text)
    return "; ".join(dict.fromkeys(out))


# What only rewrites the files of the project's own repository, which a snapshot holds:
# with undo on, a snapshot taken in time stands in for the ask. Not here: what changes
# `.git` itself (stash drop, branch delete, history), `git clean` (it reaches files a
# snapshot leaves out: repositories inside the project, large files), anything outside.
_UNDO_COVERS = frozenset({"git.reset_hard", "git.discard_changes", "git.stash"})
_SNAPSHOT_TAKEN = "_boxdawn_snapshot_taken"
_NEVER_ASK = "_boxdawn_never_ask"  # set by `main` alone: Claude Code, with `never_ask` on
# Set by `main` alone, for Claude Code: `CLAUDE_PROJECT_DIR`, the folder the session was opened in, which stays
# that when the session moves (`cd`) while the input's `cwd` follows it. Other hosts give that name another
# meaning or none (Gemini CLI sets it for its hooks only; one that was started from a Claude Code shell has
# that session's), so theirs is not read.
_OPENED_IN = "_boxdawn_opened_in"
_ON_RUNNER = "_boxdawn_on_runner"  # set by `main` alone, for Claude Code: its commands get this hook's environment


def _runner_files() -> frozenset:
    """In a GitHub Actions job, which of `$GITHUB_OUTPUT` and `$GITHUB_STEP_SUMMARY` are the file its runner made
    for this step, going by the folder and the name the runner gives it. Not where the name leads to another
    file: a project's settings can set these names too. `$GITHUB_ENV` and `$GITHUB_PATH` change what later steps
    run, and are not among them."""
    temp = os.environ.get("RUNNER_TEMP")
    if os.environ.get("GITHUB_ACTIONS") != "true" or not temp or not os.path.isabs(temp):
        return frozenset()
    folder = os.path.join(os.path.realpath(temp), "_runner_file_commands")
    found = set()
    for name, start in (("GITHUB_OUTPUT", "set_output_"), ("GITHUB_STEP_SUMMARY", "step_summary_")):
        path = os.environ.get(name, "")
        file = os.path.basename(path)
        # No blank or glob in it: unquoted, the shell would make other words of it.
        if re.fullmatch(start + r"[\w-]+", file) and not re.search(r"[\s*?\[]", path) and os.path.isabs(path) \
                and os.path.isfile(path) and os.path.realpath(path) == os.path.join(folder, file):
            found.add(name)
    return frozenset(found)


# Variables that move git to another folder's files (not GIT_ASKPASS, GIT_EDITOR, ...: Claude Code sets those).
_GIT_PLACES = ("GIT_DIR", "GIT_WORK_TREE", "GIT_INDEX_FILE", "GIT_COMMON_DIR", "GIT_CONFIG",
               "GIT_CONFIG_GLOBAL", "GIT_CONFIG_SYSTEM", "GIT_CONFIG_COUNT", "GIT_CONFIG_PARAMETERS")


def _undo_can_take(payload: dict, tool: str, verdict) -> bool:
    """An ask that a snapshot can answer: undo turned on by the user (on by default is
    not enough: the ask, and the deny with nobody there, stay), every finding one of `_UNDO_COVERS`
    on the project's root (the guard marks only git run in the line's own folder),
    that folder the project, its own repository there, and no git variable in play."""
    if not undo.chosen() or tool not in ("Bash", "PowerShell") or not verdict.findings:
        return False
    if verdict.decision != "ask" and not verdict.escalated:
        return False
    if any(f.rule not in _UNDO_COVERS or f.level != "ask" or f.target != "project_root" for f in verdict.findings):
        return False
    command = (payload.get("tool_input") or {}).get("command") or ""
    if not _UNDO_LINE.fullmatch(command):
        # The whole line is one of these git commands and nothing else: anything put
        # beside it (`export GIT''_WORK_TREE=…;`, `ev''al 'c''d x';`, `git config …;`,
        # a hook written first, `find … -execdir git …`) may send git elsewhere unseen.
        return False
    if any(os.environ.get(k) for k in _GIT_PLACES):
        return False  # set before the session: another folder's files
    project, cwd = undo.project_of(payload), payload.get("cwd")
    if not project or not cwd or os.path.realpath(cwd) != project:
        return False
    if not os.path.exists(os.path.join(project, ".git")):
        return False  # a folder inside a larger repository
    if os.path.exists(os.path.join(project, ".gitmodules")):
        return False  # submodules: their files are repositories a snapshot leaves out
    return _plain_repository(project)


# The only lines a snapshot may answer: one git command, written out, toward HEAD and this
# folder's files. `-q`/`--quiet` may go anywhere after the subcommand. Not `git stash -u`: it
# also cleans untracked folders away, and a repository inside the project that git does not
# take for one (an emptied `HEAD`, as after a crash) loses its `.git`, which the snapshot leaves
# out as a repository; an untracked link is cleaned through to the folder it points at.
_Q = r"(?:[ \t]+(?:-q|--quiet))*"
_UNDO_LINE = re.compile(
    r"[ \t]*git[ \t]+(?:"
    rf"reset{_Q}[ \t]+--hard{_Q}(?:[ \t]+HEAD)?{_Q}"
    rf"|checkout{_Q}(?:[ \t]+--)?[ \t]+\.{_Q}"
    rf"|restore{_Q}(?:[ \t]+--)?[ \t]+\.{_Q}"
    rf"|stash(?:[ \t]+push)?{_Q}"
    rf"|stash[ \t]+(?:pop|apply){_Q}"
    r")[ \t]*")


def _snapshot_holds_it(payload: dict, folders: list[str]) -> bool:
    """`never_ask`, where git rewrites the project's files on a line that may do more (`git stash && npm test;
    git stash pop`), from `folders` of the project: none of them is in a repository inside it, git's top folder is
    the project, no git variable is in play, and nothing is staged that differs from the file on disk, which no
    snapshot has. Commits left behind stay in git's reflog."""
    project, git = undo.project_of(payload), undo._git_exe(undo.project_of(payload))
    if not undo.enabled() or not project or not git or any(os.environ.get(k) for k in _GIT_PLACES):
        return False
    for folder in folders:
        full = os.path.realpath(folder)
        while full.startswith(project + os.sep):
            if os.path.lexists(os.path.join(full, ".git")):
                return False
            full = os.path.dirname(full)

    def said(*words: str) -> tuple[int, str]:
        out = subprocess.run([git, "-C", project, *words], capture_output=True, timeout=2)
        return out.returncode, out.stdout.decode("utf-8", "replace").strip("\n")
    try:
        code, top = said("rev-parse", "--show-toplevel")
        if code or os.path.realpath(top) != project or said("config", "--type=bool", "submodule.recurse")[1] == "true":
            return False
        code, changed = said("status", "--porcelain", "--untracked-files=no", "--ignore-submodules=all")
        return code == 0 and not any(line[0] in "MARC" and line[1] != " " for line in changed.split("\n") if line)
    except (OSError, subprocess.SubprocessError):
        return False


def _stashes_a_folder_left_out(command: str, row: dict) -> bool:
    """`git stash -u` cleans a link through to the folder it points at, and takes a broken repository's `.git`."""
    return never_ask.in_one_command(command, never_ask.STASH, re.compile(r"\s(?:-(?=[a-z]*u)[a-z]|--include-untracked)")) \
        and any(f.endswith((" (link)", " (repository)")) for f in row.get("folders") or [])


def _left_out_untracked(project: str, row: dict) -> bool:
    """The folders the snapshot left out (`node_modules`, repositories inside, links) hold no
    file git tracks, so `reset`, `checkout` and `stash` do not reach them."""
    if row.get("folders_more"):
        return False  # not all of them are named
    folders = [f.rsplit(" (", 1)[0] for f in row.get("folders") or []]
    if not folders:
        return True
    git = undo._git_exe(project)
    if not git:
        return False
    try:
        # `:(icase)`: on Windows and macOS `Node_Modules` on disk is git's `node_modules`
        tracked = subprocess.run([git, "-C", project, "ls-files", "-z", "--",
                                  *(f":(icase){f}" for f in folders)], capture_output=True, timeout=2)
        return tracked.returncode == 0 and not tracked.stdout
    except (OSError, subprocess.SubprocessError):
        return False


def _plain_repository(project: str) -> bool:
    """No setting that sends git to files elsewhere or runs code on checkout (`core.worktree`,
    an included file, submodule recursion, hooks, filters), no hook in the repository, and
    nothing staged: `reset --hard` empties the index, and what was staged apart from the file
    on disk is in no snapshot."""
    git = undo._git_exe(project)
    if not git:
        return False
    try:
        settings = subprocess.run([git, "-C", project, "config", "--get-regexp",
                                   r"^(core\.worktree|core\.hookspath|submodule\.recurse|include\..*|includeif\..*"
                                   r"|filter\..*)$"],
                                  capture_output=True, timeout=2)
        if settings.returncode not in (0, 1):  # 1: no such setting; 0: found some; anything else: not known
            return False
        for line in settings.stdout.decode("utf-8", "replace").splitlines():
            key = line.split(" ", 1)[0].lower()
            if not key.startswith("filter.lfs."):  # Git for Windows sets git-lfs's for everyone
                return False
        hooks = os.path.join(project, ".git", "hooks")
        if not os.path.isdir(os.path.join(project, ".git")) or any(
                not name.endswith(".sample") for name in (os.listdir(hooks) if os.path.isdir(hooks) else [])):
            return False  # a worktree's `.git` file points elsewhere; a hook may run on checkout
        staged = subprocess.run([git, "-C", project, "diff", "--cached", "--quiet"], capture_output=True, timeout=2)
        return staged.returncode == 0
    except (OSError, subprocess.SubprocessError):
        return False


# To the person (`undo.NoRoom`).
NO_ROOM = ("Boxdawn guard: this disk has little room left, so commands now run without a snapshot of the project first: "
           "files they delete or change cannot be put back. Snapshots start again when there is room.")


def _snapshot_before(payload: dict, out: dict | None) -> None:
    """`undo` on: a snapshot of the project before a command that was not denied.
    The decision is already made and stays as it is, whatever happens here. Droid has no plugin
    settings: there undo is off while the data folder holds `copilot_hook.UNDO_OFF`, as in Copilot."""
    if not undo.enabled() or payload.get("tool_name") not in ("Bash", "PowerShell", _GROK_DELETE):
        return
    if _from_droid(payload) and not copilot_hook.undo_on(os.environ.get("CLAUDE_PLUGIN_DATA")):
        return
    if payload.get(_SNAPSHOT_TAKEN):
        return  # `decide` took it already, in place of an ask
    if out is not None and out.get("hookSpecificOutput", {}).get("permissionDecision") == "deny":
        return
    if payload["tool_name"] == _GROK_DELETE:  # named in `undo list` as a command is
        payload = {**payload, "tool_input": {"command": f"{_GROK_DELETE} {(payload.get('tool_input') or {}).get('file_path')}"}}
    command = (payload.get("tool_input") or {}).get("command")
    if isinstance(command, str) and _UNDO.search(command) and _UNDO_ONLY.fullmatch(command):
        return  # only the guard's own `undo list` or `undo restore`: restore takes its own snapshot first
    try:
        undo.before_command(payload, os.environ.get("CLAUDE_PLUGIN_DATA"))
    except Exception:  # noqa: BLE001 - a snapshot that fails must not stop or change a command
        pass


def _late(payload) -> dict | None:
    """The answer when the hook is not done in time (`hook_time.Answer`): for a shell command an
    ask, or a deny with nobody present or not yet known to be; for a file tool none, as when the
    guard fails."""
    tool = payload.get("tool_name") if isinstance(payload, dict) else None
    if isinstance(tool, str) and tool in _OPEN_TOOLS:
        return None
    never = isinstance(payload, dict) and payload.get(_NEVER_ASK) is True and _unattended is False
    reasons = ["this line takes too long to read"] + (
        ["nobody is present to approve it"] if _unattended else [NEVER_ASK_TOLD] if never else [])
    try:  # the Korean wording may be loaded only here (`messages_ko`): if that fails, the answer is in English
        said = _said(reasons, ())
    except Exception:  # noqa: BLE001 - the language is never worth the answer
        said = "; ".join(reasons)
    return {"hookSpecificOutput": {"hookEventName": "PreToolUse",
                                   "permissionDecision": "ask" if _unattended is False and not never else "deny",
                                   "permissionDecisionReason": "Boxdawn guard: " + said}}


def main() -> int:
    global _unattended
    payload, _unattended = None, None
    answer = hook_time.Answer(lambda: _late(payload))
    try:
        # Bytes: the default stdin encoding on a Korean Windows is cp949 and the
        # hook input is UTF-8, so a Korean file name would stop the read.
        stdin = sys.stdin
        raw = stdin.buffer.read().decode("utf-8") if hasattr(stdin, "buffer") else stdin.read()
        payload = _as_claude(json.loads(raw or "{}"))
        if isinstance(payload, dict) and payload.get("tool_name") in _OPEN_TOOLS:
            # No timer: its answer would be none, as when the guard fails, and the host gives that
            # itself at its own limit (no `onFailure` there). A search kept off the secret files
            # (`_search_without_secrets`) may take longer and still be in time.
            answer.stop()
        if isinstance(payload, dict):
            # Not Droid nor Grok Build, which run this hook too: what a call with no decision meets there is theirs.
            payload[_NEVER_ASK] = never_ask_on() and not _from_droid(payload) and payload.get(_GROK_CUT) is None
            payload[_OPENED_IN] = None if _from_droid(payload) or payload.get(_GROK_CUT) is not None \
                or os.environ.get("BDX_GUARD_HOST") else os.environ.get("CLAUDE_PROJECT_DIR")
            payload[_ON_RUNNER] = not (_from_droid(payload) or payload.get(_GROK_CUT) is not None
                                       or os.environ.get("BDX_GUARD_HOST"))
        out = decide(payload)
        answer.decided(out)
        answer.stop()  # a snapshot has its own time (`undo.HOOK_BUDGET`), and Claude Code waits for it
        _snapshot_before(payload, out)
        # Once in a session, and the decision stays as it is. Only in Claude Code: what the other hosts that run
        # this hook do with the field was not measured.
        if isinstance(payload, dict) and payload.get(undo.TELL) and payload[_ON_RUNNER]:
            out = {**(out or {}), "systemMessage": messages_ko.NO_ROOM if _korean() else NO_ROOM}
    except Exception as exc:  # noqa: BLE001 - a broken guard must not wave a call through
        tool = payload.get("tool_name") if isinstance(payload, dict) else None
        if isinstance(tool, str) and tool in _OPEN_TOOLS:
            answer.say(None)
            return 0
        out = {"hookSpecificOutput": {
            "hookEventName": "PreToolUse",
            "permissionDecision": "deny",
            "permissionDecisionReason": messages_ko.FAILED.format(type(exc).__name__) if _korean()
            else f"Boxdawn guard failed ({type(exc).__name__}); refusing",
        }}
    answer.say(out)
    return 0


if __name__ == "__main__":
    sys.exit(main())
