"""Which file a writing tool (`Write`, `Edit`, `MultiEdit`) changes that can turn this guard off,
by its path as text only: nothing is read or looked up. Standard library only, so that the hook
can let an ordinary change through before the judging code loads (`ordinary_change`, used by
`packaging/guard_entry.py`), which is most of the hook's time."""
from __future__ import annotations

import json
import os
import posixpath
import re
from typing import Optional

WRITING_TOOLS = frozenset({"Write", "Edit", "MultiEdit"})
_CLAUDE_SETTINGS = ("settings.json", "settings.local.json")
_CLAUDE_DIRS = ("CLAUDE_CONFIG_DIR", "CLAUDE_CODE_PLUGIN_CACHE_DIR", "CLAUDE_PLUGIN_ROOT", "CLAUDE_PLUGIN_DATA")


def claude_dirs() -> dict:
    """Where Claude Code keeps its settings and plugins, and this guard's own files, as set for this session."""
    return {k: os.environ[k] for k in _CLAUDE_DIRS if os.environ.get(k, "").strip()}


_DEVICE_DRIVE = re.compile(r"^(?://[?.]/(?:globalroot/(?:\?\?|global\?\?|dosdevices)/)?|/\?\?/)(?=[a-z]:)", re.I)
_PLUGIN_FOLDERS = ("plugins", "cowork_plugins")


def _path_text(path: str, cwd: str, home: str, windows: bool = os.name == "nt") -> str:
    """A path as text only, the way Windows and Claude Code read a name: backslashes as `/`, a
    device prefix in front of a drive (`//?/`, `//./`, `/??/`, `//?/globalroot/??/` and the like,
    written with either slash) left out, `~` as the home folder, relative to the session's folder (`C:x` too, and on Windows
    `/x` on the session folder's drive), slashes doubled after a drive (or, off Windows, at the
    start) as one, a stream (`:$DATA`) and dots or blanks at the end of each part left out, `.`
    and `..` gone, letter case folded. Nothing is looked up: a link, a short (8.3) name or
    another way of writing the same file is not seen."""
    path = _DEVICE_DRIVE.sub("", path.strip().replace("\\", "/"))
    cwd = cwd.replace("\\", "/").rstrip("/")
    if path == "~" or path.startswith("~/"):
        path = home.replace("\\", "/").rstrip("/") + path[1:]
    if re.match(r"[a-zA-Z]:(?!/)", path):  # `C:x`: x in that drive's current folder
        here = cwd if cwd[:2].lower() == path[:2].lower() else path[:2]
        path = here + "/" + path[2:]
    elif windows and re.match(r"/(?!/)", path) and re.match(r"[a-zA-Z]:", cwd):
        path = cwd[:2] + path  # `\x`: x at the root of the session folder's drive
    elif not path.startswith("/") and not re.match(r"[a-zA-Z]:", path):
        path = cwd + "/" + path
    if re.match(r"[a-zA-Z]:", path) or not windows:
        path = re.sub(r"/{2,}", "/", path)  # only a Windows share starts with `//`
    parts = []
    for i, part in enumerate(path.split("/")):
        if not (i == 0 and re.fullmatch(r"[a-zA-Z]:", part)):
            part = part.split(":", 1)[0]
            part = part.rstrip(". ") or part
        parts.append(part)
    path = "/".join(parts)
    drive = path[:2] if re.match(r"[a-zA-Z]:/", path) else ""  # `..` at a drive's root stays there
    return (drive + posixpath.normpath(path[len(drive):])).lower()


def _posix_text(path: str, cwd: str, home: str) -> str:
    """A path as text only, the way macOS and Linux read it (and Node's `path.posix`): a
    backslash or a colon is a letter, `~` the home folder, relative to the session's folder,
    slashes doubled as one, `.` and `..` gone, letter case folded."""
    path = path.strip()
    if path == "~" or path.startswith("~/"):
        path = home.rstrip("/") + path[1:]
    if not path.startswith("/"):
        path = cwd.rstrip("/") + "/" + path
    return posixpath.normpath(re.sub(r"/{2,}", "/", path)).lower()


def writes_guard_off(path: str, *, cwd: str, home: str, claude_dirs: Optional[dict] = None,
                     windows: bool = os.name == "nt") -> bool:
    """Whether a writing tool given `path` changes a file that can turn this guard off, by the
    path as text only (`_turns_guard_off`): nothing is read or looked up. On Windows the path
    is read as Windows reads it (`_path_text`); elsewhere both that way and as the system reads
    it (`_posix_text`), and either one counts."""
    readers = [lambda p: _path_text(p, cwd, home, windows=windows)]
    if not windows:
        readers.append(lambda p: _posix_text(p, cwd, home))
    for read in readers:
        folders = {name: read(folder) for name, folder in (claude_dirs or {}).items()}
        if _turns_guard_off(read(path), folders):
            return True
    return False


def _turns_guard_off(text: str, folders: dict) -> bool:
    """A file a writing tool can turn this guard off with, by its path as text: a
    `.claude/settings.json` or `settings.local.json`, anything in a `.claude/plugins` (or
    `cowork_plugins`) folder, and the same in `folders` (the session's named folders, read the
    same way as `text`)."""
    parts = [p for p in text.split("/") if p]
    if len(parts) >= 2 and parts[-2] == ".claude" and parts[-1] in _CLAUDE_SETTINGS:
        return True
    if any(a == ".claude" and b in _PLUGIN_FOLDERS for a, b in zip(parts, parts[1:-1])):
        return True
    for name, folder in folders.items():
        folder = folder.rstrip("/")
        if not text.startswith(folder + "/"):
            continue
        rest = text[len(folder) + 1:].split("/")
        if name != "CLAUDE_CONFIG_DIR":
            return True  # the plugin cache, or this guard's own program and data
        if (len(rest) == 1 and rest[0] in _CLAUDE_SETTINGS) or (len(rest) > 1 and rest[0] in _PLUGIN_FOLDERS):
            return True
    return False


# OpenCode reads its config from `opencode.json(c)` in any folder from the one it runs in up to the
# root, in `.opencode` folders there, in its global folder and in the system folder (`/etc/opencode`,
# `%ProgramData%\opencode`), and loads every plugin file in a `plugin` or `plugins` folder of a
# `.opencode` or global folder; 1.x also reads the global folder's `config.json`. A config can turn a
# plugin, this guard among them, off. As read in 2.4.5 `core/src/config/discovery.ts`, `config.ts`,
# `util/src/global.ts` and 1.19.6 `opencode/src/config/config.ts`, `paths.ts`, `plugin.ts`.
_OPENCODE_CONFIGS = ("opencode.json", "opencode.jsonc")
_OPENCODE_PLUGIN_FOLDERS = ("plugin", "plugins")
_HOST = "BDX_GUARD_HOST"


def opencode_host() -> bool:
    """Whether this guard judges for OpenCode (`opencode_hook` says so): only then are OpenCode's config
    files settings that can turn the guard off."""
    return os.environ.get(_HOST) == "opencode"


def opencode_dirs(home: str) -> dict:
    """OpenCode's global folders and its config file, as set for this session: the global folder
    (`$XDG_CONFIG_HOME/opencode`, else `~/.config/opencode`, Windows too), `OPENCODE_CONFIG_DIR` and
    the file `OPENCODE_CONFIG`."""
    xdg = os.environ.get("XDG_CONFIG_HOME", "").strip() or os.path.join(home, ".config")
    dirs = {"global": os.path.join(xdg, "opencode")}
    for name in ("OPENCODE_CONFIG_DIR", "OPENCODE_CONFIG"):
        if os.environ.get(name, "").strip():
            dirs[name] = os.environ[name]
    return dirs


def writes_opencode_off(path: str, *, cwd: str, home: str, opencode_dirs: Optional[dict] = None,
                        windows: bool = os.name == "nt") -> bool:
    """Whether a change to `path` can turn this guard off in OpenCode, by the path as text only
    (`_opencode_config`), read as `writes_guard_off` reads it: nothing is read or looked up."""
    readers = [lambda p: _path_text(p, cwd, home, windows=windows)]
    if not windows:
        readers.append(lambda p: _posix_text(p, cwd, home))
    for read in readers:
        folders = {name: read(folder) for name, folder in (opencode_dirs or {}).items()}
        if _opencode_config(read(path), folders):
            return True
    return False


def _opencode_config(text: str, folders: dict) -> bool:
    """An OpenCode config file or plugin file, by its path as text: an `opencode.json(c)` in any
    folder, anything in a `.opencode/plugin` or `plugins` folder, and in `folders` (`opencode_dirs`,
    read the same way as `text`) the file `OPENCODE_CONFIG`, a global folder's `config.json` and
    anything in its `plugin` or `plugins` folder."""
    parts = [p for p in text.split("/") if p]
    if parts and parts[-1] in _OPENCODE_CONFIGS:
        return True
    if any(a == ".opencode" and b in _OPENCODE_PLUGIN_FOLDERS for a, b in zip(parts, parts[1:-1])):
        return True
    for name, folder in folders.items():
        folder = folder.rstrip("/")
        if name == "OPENCODE_CONFIG":
            if text == folder:
                return True
            continue
        if not text.startswith(folder + "/"):
            continue
        rest = text[len(folder) + 1:].split("/")
        if (len(rest) == 1 and rest[0] == "config.json") or (len(rest) > 1 and rest[0] in _OPENCODE_PLUGIN_FOLDERS):
            return True
    return False


def _text_where(text: str, cwd_text: str) -> str:
    """'cwd', 'inside' or 'outside' the project, by text only."""
    if text == cwd_text:
        return "cwd"
    return "inside" if text.startswith(cwd_text.rstrip("/") + "/") else "outside"


def ordinary_change(raw: bytes) -> bool:
    """A Claude Code `Write`, `Edit` or `MultiEdit` hook input whose path changes nothing that can
    turn this guard off: the hook gives it no decision, as `command_hook.decide` does, and need
    not load the judging code. Anything else, or anything unsure, is False."""
    try:
        payload = json.loads(raw.decode("utf-8") or "{}")
    except (UnicodeDecodeError, ValueError):
        return False
    if not isinstance(payload, dict) or payload.get("tool_name") not in WRITING_TOOLS:
        return False
    tool_input = payload.get("tool_input")
    path = tool_input.get("file_path") if isinstance(tool_input, dict) else None
    if not isinstance(path, str) or not path.strip():
        return False
    cwd = payload.get("cwd")
    cwd = cwd if isinstance(cwd, str) and cwd.strip() else os.getcwd()
    return not writes_guard_off(path, cwd=cwd, home=os.path.expanduser("~"), claude_dirs=claude_dirs())
