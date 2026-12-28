"""Which file a writing tool (`Write`, `Edit`, `MultiEdit`) changes that can turn this guard off (a
Claude Code, Factory Droid or Copilot CLI settings or plugin file),
by its path as text only: nothing is read or looked up, but a Windows short (8.3) name (OpenCode's
files, `writes_opencode_off`, and the shell's, `writes_guard_off(on_disk=True)`, are also followed
on disk). Standard library only, so that the hook
can let an ordinary change through before the judging code loads (`ordinary_change`, used by
`packaging/guard_entry.py`), which is most of the hook's time."""
from __future__ import annotations

import fnmatch
import functools
import json
import os
import posixpath
import re
from typing import Optional

WRITING_TOOLS = frozenset({"Write", "Edit", "MultiEdit"})
# Every tool name `command_hook.decide` judges, under Claude Code's names and Grok Build's and Factory
# Droid's for them (a test holds this to `command_hook`'s own tables). A call of any other tool gets no
# decision there, so the hook need not load the judging code for it (`not_judged`).
JUDGED_TOOLS = frozenset({"Bash", "PowerShell", "Read", "Grep", *WRITING_TOOLS, "ApplyPatch", "apply_patch",
                          "run_terminal_command", "read_file", "grep", "search_replace", "write", "hashline_read",
                          "hashline_grep", "Shell", "Delete", "Execute", "Create"})
_CLAUDE_SETTINGS = ("settings.json", "settings.local.json")
_CLAUDE_DIRS = ("CLAUDE_CONFIG_DIR", "CLAUDE_CODE_PLUGIN_CACHE_DIR", "CLAUDE_PLUGIN_ROOT", "CLAUDE_PLUGIN_DATA")


def claude_dirs() -> dict:
    """Where Claude Code keeps its settings and plugins, and this guard's own files, as set for this session."""
    return {k: os.environ[k] for k in _CLAUDE_DIRS if os.environ.get(k, "").strip()}


_SHORT_NAME = re.compile(r"~\d")  # a part written as a short (8.3) name: `CLAUDE~1`, `SETTIN~1.JSO`
_DEVICE_DRIVE = re.compile(r"^(?://[?.]/(?:globalroot/(?:\?\?|global\?\?|dosdevices)/)?|/\?\?/)(?=[a-z]:)", re.I)
_PLUGIN_FOLDERS = ("plugins", "cowork_plugins")


@functools.lru_cache(maxsize=4096)  # the same few folders are read again for every path a line names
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


@functools.lru_cache(maxsize=4096)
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
    it (`_posix_text`), and either one counts. On Windows a path or folder written with a short
    (8.3) name (`CLAUDE~1`) is also read by where it leads on this disk (`_real_text`)."""
    for read in _readers(path, cwd, home, windows):
        folders = {name: read(folder) for name, folder in (claude_dirs or {}).items()}
        if _turns_guard_off(read(path), folders):
            return True
    return False


def writes_droid_off(path: str, *, cwd: str, home: str, windows: bool = os.name == "nt") -> bool:
    """Whether a writing tool given `path` changes a Factory Droid settings, hooks or plugin file
    (`_droid_config`), read as `writes_guard_off` reads a path."""
    return any(_droid_config(read(path)) for read in _readers(path, cwd, home, windows))


def _readers(path: str, cwd: str, home: str, windows: bool) -> list:
    """How `writes_guard_off` reads a path: as Windows reads it; elsewhere also as the system does; on
    Windows, given a short (8.3) name, also by where it leads on this disk."""
    readers = [lambda p: _path_text(p, cwd, home, windows=windows)]
    if not windows:
        readers.append(lambda p: _posix_text(p, cwd, home))
    if windows and os.name == "nt" and _SHORT_NAME.search(path + "/" + cwd):
        readers.append(lambda p: _real_text(p, cwd, home, windows))
    return readers


def changes_guard_off(path: str, *, cwd: str, home: str, windows: bool = os.name == "nt",
                      real_folders: Optional[dict] = None, looked: Optional[dict] = None,
                      real_dirs: Optional[dict] = None) -> bool:
    """For a shell command: whether writing, moving or removing `path`, or putting something in it
    (a folder), changes a file `_turns_guard_off` counts. Read as `writes_guard_off` reads a path,
    and by where it leads on this disk (`_real_text`). `real_folders`, for many paths in a few
    folders (what a glob matches): a folder looked up is kept there and only the folder is looked
    up, once; the last part is put after where it leads. `looked`: where a path leads, kept there
    for the next check of the same path (`changes_droid_off`). `real_dirs`: where folders lead, kept
    there for the next path with nothing at it in the same folder (`_realpath`). A text with no
    `claude` in it can be none of these, so it is not read further: most paths a command writes cost
    a look at their letters."""
    return _changes(path, cwd, home, windows, real_folders, looked, "claude", lambda t: _turns_guard_off(t, {}),
                    real_dirs)


def changes_droid_off(path: str, *, cwd: str, home: str, windows: bool = os.name == "nt",
                      real_folders: Optional[dict] = None, looked: Optional[dict] = None,
                      real_dirs: Optional[dict] = None) -> bool:
    """As `changes_guard_off`, for a Factory Droid settings, hooks or plugin file (`_droid_config`): a
    text with no `factory` in it is not read further."""
    return _changes(path, cwd, home, windows, real_folders, looked, "factory", _droid_config, real_dirs)


def _changes(path: str, cwd: str, home: str, windows: bool, real_folders: Optional[dict],
             looked: Optional[dict], word: str, counts, real_dirs: Optional[dict] = None) -> bool:
    # `looked` keeps each text read, by what it was read from, for the other check of the same path.
    looked = {} if looked is None else looked
    texts = []
    if word in (path + "\0" + cwd + ("\0" + home if path.lstrip().startswith("~") else "")).lower():
        if ("text", path, cwd) not in looked:
            looked[("text", path, cwd)] = [_path_text(path, cwd, home, windows=windows)] + \
                ([] if windows else [_posix_text(path, cwd, home)])
        texts += looked[("text", path, cwd)]
    if windows == (os.name == "nt"):
        if real_folders is None:
            if (path, cwd) not in looked:
                looked[(path, cwd)] = _real_path(path, cwd, home, real_dirs)
            real = looked[(path, cwd)]
            if real and word in real.lower():  # as for a glob's match below
                texts.append(_path_text(real, cwd, home, windows=True) if windows else _posix_text(real, cwd, home))
        else:
            folder, _, last = path.replace("\\", "/").rstrip("/").rpartition("/")
            if folder not in real_folders:
                real_folders[folder] = _real_text(folder or ".", cwd, home, windows)
            joined = real_folders[folder] + "/" + last
            if real_folders[folder] and word in joined.lower():
                if ("joined", joined, cwd) not in looked:
                    looked[("joined", joined, cwd)] = _path_text(joined, cwd, home, windows=True) if windows \
                        else _posix_text(joined, cwd, home)
                texts.append(looked[("joined", joined, cwd)])
    return any(t and (counts(t) or counts(t + "/-")) for t in texts)


def _turns_guard_off(text: str, folders: dict) -> bool:
    """A file a writing tool can turn this guard off with, by its path as text: a
    `.claude/settings.json` or `settings.local.json`, anything in a `.claude/plugins` (or
    `cowork_plugins`) folder, and the same in `folders` (the session's named folders, read the
    same way as `text`)."""
    if not folders and ".claude" not in text:
        return False  # most paths: no part named `.claude`, so none of these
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


# Factory Droid reads hooks, and settings that turn a plugin's hooks (this guard's among them) off
# (`hooksDisabled`, `enabledPlugins`), from `settings.json`, `settings.local.json` and `hooks.json`, and
# the older `hooks/hooks.json`, in each `.factory` folder from the one it runs in up to the git root and
# in `~/.factory`; it keeps its plugins in `~/.factory/plugins`. As in docs.factory.com
# reference/hooks-reference, cli/configuration/settings and plugins, and measured with droid 1.29.0 on
# Linux (12-08): each of these turned a plugin's hook off, the next session and the same one alike.
_DROID_FILES = ("settings.json", "settings.local.json", "hooks.json")


def _droid_config(text: str) -> bool:
    """A Factory Droid settings, hooks or plugin file, by its path as text: `settings.json`,
    `settings.local.json` or `hooks.json` in a `.factory` folder, its `hooks/hooks.json`, anything in a
    `.factory/plugins` folder, and the `.factory` and `.factory/hooks` folders themselves (for what can
    be put in them)."""
    if ".factory" not in text:
        return False  # most paths: no part named `.factory`, so none of these
    parts = [p for p in text.split("/") if p]
    if parts[-1:] == [".factory"] or parts[-2:] == [".factory", "hooks"] \
            or parts[-3:] == [".factory", "hooks", "hooks.json"]:
        return True
    if len(parts) >= 2 and parts[-2] == ".factory" and parts[-1] in _DROID_FILES:
        return True
    return any(a == ".factory" and b == "plugins" for a, b in zip(parts, parts[1:-1]))


# OpenCode reads its config from `opencode.json(c)` in any folder from the one it runs in up to the
# root, in `.opencode` folders there, in its global folder and in the system folder (`/etc/opencode`,
# `%ProgramData%\opencode`), and loads every plugin file in a `plugin` or `plugins` folder of a
# `.opencode`, global or system folder (and of a project's folder in the global one); 1.x also reads
# the global folder's `config.json` and `config`, and loads tools from `tool` or `tools` folders, which
# can take a built-in tool's name. A config can turn a plugin, this guard among them, off. As read in
# 2.4.5 `core/src/config/discovery.ts`, `config.ts`, `util/src/global.ts` and 1.19.6
# `opencode/src/config/config.ts`, `paths.ts`, `plugin.ts`, `tool/registry.ts`. This guard's own
# package is installed in a `node_modules/@boxdawn/oc` (and `oc-<os>-<cpu>`) folder.
_OPENCODE_CONFIGS = ("opencode.json", "opencode.jsonc")
_OPENCODE_CODE_FOLDERS = ("plugin", "plugins", "tool", "tools")
_OPENCODE_GLOBAL_FILES = ("config.json", "config")
_OWN_SCOPE, _OWN_NAME = "@boxdawn", "oc"
_HOST = "BDX_GUARD_HOST"


def opencode_host() -> bool:
    """Whether this guard judges for OpenCode (`opencode_hook` says so): only then are OpenCode's config
    files settings that can turn the guard off."""
    return os.environ.get(_HOST) == "opencode"


# The hosts whose hook cannot put a question to the person: Gemini CLI and Factory Droid refuse what would
# be asked, OpenAI Codex drops it or, with nobody there, refuses it (`gemini_hook`, `command_hook._from_droid`,
# `codex_hook`). Claude Code, Antigravity, Grok Build, Copilot CLI and OpenCode ask.
_NO_ASK_HOSTS = ("gemini", "droid", "codex")


def host_asks() -> bool:
    """Whether an ask of this guard's reaches the person in the host it judges for."""
    return os.environ.get(_HOST) not in _NO_ASK_HOSTS


def opencode_dirs(home: str) -> dict:
    """OpenCode's global and system folders and its config file, as set for this session: the global
    folder (`$XDG_CONFIG_HOME/opencode`, else `~/.config/opencode`, Windows too), the system folder
    (`%ProgramData%\\opencode`; `/etc/opencode` and `/Library/Application Support/opencode` elsewhere),
    `OPENCODE_CONFIG_DIR` and the file `OPENCODE_CONFIG`."""
    xdg = os.environ.get("XDG_CONFIG_HOME", "").strip() or os.path.join(home, ".config")
    dirs = {"global": os.path.join(xdg, "opencode")}
    if os.name == "nt":
        dirs["system"] = os.path.join(os.environ.get("ProgramData", "").strip() or r"C:\ProgramData", "opencode")
    else:
        dirs.update(system="/etc/opencode", system_mac="/Library/Application Support/opencode")
    for name in ("OPENCODE_CONFIG_DIR", "OPENCODE_CONFIG"):
        if os.environ.get(name, "").strip():
            dirs[name] = os.environ[name]
    return dirs


def writes_opencode_off(path: str, *, cwd: str, home: str, opencode_dirs: Optional[dict] = None,
                        windows: bool = os.name == "nt", real_paths: Optional[dict] = None) -> bool:
    """Whether a change to `path` can turn this guard off in OpenCode (`_opencode_config`), by the path
    as text, read as `writes_guard_off` reads it, and by where it leads on this disk: a link or a
    short (8.3) name of a file that is there is followed. `real_paths`: where paths lead, kept there
    for the next check (`_real_path`): a command that names a path from many folders, with OpenCode's
    folders read for each, looks each up once."""
    readers = [lambda p: _path_text(p, cwd, home, windows=windows)]
    if not windows:
        readers.append(lambda p: _posix_text(p, cwd, home))
    if windows == (os.name == "nt"):
        readers.append(lambda p: _real_text(p, cwd, home, windows, real_paths))
    for read in readers:
        folders = {name: read(folder) for name, folder in (opencode_dirs or {}).items()}
        if _opencode_config(read(path), folders):
            return True
    return False


def _real_text(path: str, cwd: str, home: str, windows: bool, real_paths: Optional[dict] = None) -> str:
    """Where `path` leads on this disk (`_real_path`), read as the other readers read a path."""
    real = _real_path(path, cwd, home, real_paths=real_paths)
    if not real:
        return ""
    return _path_text(real, cwd, home, windows=True) if windows else _posix_text(real, cwd, home)


def _real_path(path: str, cwd: str, home: str, real_dirs: Optional[dict] = None,
               real_paths: Optional[dict] = None) -> str:
    """Where `path` leads on this disk (`os.path.realpath`); "" for a path on another computer
    (`_remote`), which is not looked up. `real_dirs`: see `_realpath`. `real_paths`: what this
    gave for the same path from its drive (the path joined to `cwd`), kept there."""
    path = path.strip()
    if path == "~" or path.startswith(("~/", "~\\")):
        path = home + path[1:]
    full = os.path.join(cwd, path)
    if real_paths is not None and full in real_paths:
        return real_paths[full]
    real = ""
    if not _remote(full):
        try:
            real = _realpath(full, real_dirs)
        except (OSError, ValueError):
            pass
    if real_paths is not None:
        real_paths[full] = real
    return real


def _realpath(full: str, real_dirs: Optional[dict]) -> str:
    """`os.path.realpath(full)`. With `real_dirs`, a path with nothing at its last part (not even a
    broken link) is where its folder leads with that part put after, which is what realpath gives
    it: the folder is looked up once and kept there. A command naming many files that are not there
    in a few folders (`rm -rf build/d1 … build/d999`) then costs one look at each and one look up
    of each folder, not a look up of each (a handle opened on Windows for each part of the path)."""
    if real_dirs is not None:
        if os.name == "nt":
            full = os.path.normpath(full)  # as realpath and Windows read it there first
        folder, last = os.path.split(full)
        # Elsewhere `..` after a part that is not there is not there to the system, but realpath goes
        # on past it: such a path is looked up whole.
        if folder and last and last != "." and ".." not in full.replace("\\", "/").split("/"):
            try:
                os.lstat(full)
            except FileNotFoundError:
                if folder not in real_dirs:
                    real_dirs[folder] = os.path.realpath(folder)
                return os.path.join(real_dirs[folder], last)
            except (OSError, ValueError):
                pass  # looked up whole, as before
    return os.path.realpath(full)


_DRIVE_REMOTE = 4  # GetDriveTypeW


def _remote(path: str) -> bool:
    """On Windows, a path on another computer, where a look can take tens of seconds when it does not
    answer: a share (`//host/…`, `//?/UNC/…`) or a drive letter mapped to one. Elsewhere `//x` is `/x`."""
    if os.name != "nt":
        return False
    text = path.replace("\\", "/")
    if text.startswith("//") and not re.match(r"//[?.]/[a-zA-Z]:", text):
        return True
    drive = re.match(r"(?://[?.]/)?([a-zA-Z]):", text)
    if drive is None:
        return False
    try:
        import ctypes
        return ctypes.windll.kernel32.GetDriveTypeW(drive.group(1) + ":\\") == _DRIVE_REMOTE
    except (OSError, AttributeError, ValueError):
        return False


def _opencode_config(text: str, folders: dict) -> bool:
    """An OpenCode config file or file of code it loads, by its path as text: an `opencode.json(c)` in
    any folder, anything in a `.opencode/plugin(s)` or `tool(s)` folder, anything in this guard's own
    package folders, and in `folders` (`opencode_dirs`, read the same way as `text`) the file
    `OPENCODE_CONFIG`, a folder's `config.json` and `config`, and anything in a `plugin(s)`, `tool(s)`
    or `node_modules` folder in it."""
    parts = [p for p in text.split("/") if p]
    if parts and parts[-1] in _OPENCODE_CONFIGS:
        return True
    if any(a == ".opencode" and b in _OPENCODE_CODE_FOLDERS for a, b in zip(parts, parts[1:-1])):
        return True
    if any(a == "node_modules" and b == _OWN_SCOPE and (c == _OWN_NAME or c.startswith(_OWN_NAME + "-"))
           for a, b, c in zip(parts, parts[1:], parts[2:])):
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
        if (len(rest) == 1 and rest[0] in _OPENCODE_GLOBAL_FILES) \
                or any(p in _OPENCODE_CODE_FOLDERS + ("node_modules",) for p in rest[:-1]):
            return True
    return False


# Gemini CLI reads hooks, and settings that turn an extension's hooks (this guard's among them) off
# (`hooksConfig`), from `settings.json` in the `.gemini` folder of the home folder and of a project the
# person trusts (`trustedFolders.json`), and from the system's; it keeps its extensions, and which of
# them are on, in `~/.gemini/extensions`. Measured with 0.73.0 (12-09, 12-10): the settings of either
# folder and the file there that says which are on each turned an extension's hook off in the next
# session without a word, and a changed hook file was run as it was. Names in small letters, as a
# path's text is.
_GEMINI_FILES = ("settings.json", "trustedfolders.json")
# Folders in `.gemini` held with anything in them: the extensions, and this guard's snapshots and the
# file that turns them off (`gemini_hook.data_dir`).
_GEMINI_FOLDERS = ("extensions", "boxdawn-guard")
_GEMINI_SYSTEM = (r"C:\ProgramData\gemini-cli",) if os.name == "nt" else \
    ("/etc/gemini-cli", "/Library/Application Support/GeminiCli")
# This guard's own folder (the hook's `env` in `plugin-gemini/hooks/hooks.json`: an extension linked from
# elsewhere is not in `.gemini`), and files named for the session.
_GEMINI_NAMED = ("BDX_GEMINI_EXT", "GEMINI_CLI_SYSTEM_SETTINGS_PATH", "GEMINI_CLI_SYSTEM_DEFAULTS_PATH",
                 "GEMINI_CLI_TRUSTED_FOLDERS_PATH")


def gemini_host() -> bool:
    """Whether this guard judges for Gemini CLI (`gemini_hook` says so): only then are Gemini CLI's files
    settings that can turn the guard off."""
    return os.environ.get(_HOST) == "gemini"


def gemini_settings(path: str) -> bool:
    """A Gemini CLI settings or extension file (`_gemini_config`) or a glob that may name one, by its name."""
    parts = [p for p in path.lower().split("/") if p not in ("", ".")]
    return _gemini_config("/".join(parts), ()) or (parts[-2:-1] == [".gemini"] and any(
        fnmatch.fnmatchcase(n, parts[-1]) for n in _GEMINI_FILES + _GEMINI_FOLDERS))


def changes_gemini_off(path: str, *, cwd: str, home: str, windows: bool = os.name == "nt",
                       real_folders: Optional[dict] = None, looked: Optional[dict] = None,
                       real_dirs: Optional[dict] = None) -> bool:
    """As `changes_guard_off`, for a Gemini CLI settings or extension file (`_gemini_config`); for its
    file tools too (`gemini_hook`)."""
    places = _GEMINI_SYSTEM + tuple(os.environ[n] for n in _GEMINI_NAMED if os.environ.get(n, "").strip())
    named = tuple({read(p) for p in places for read in (
        lambda p: _path_text(p, cwd, home, windows=windows), lambda p: _posix_text(p, cwd, home))})
    # A text with no `gemini` in it is not read further, unless one of those places has none either.
    word = "gemini" if all("gemini" in p for p in named) else ""
    return _changes(path, cwd, home, windows, real_folders, looked, word, lambda t: _gemini_config(t, named), real_dirs)


def _gemini_config(text: str, named: tuple) -> bool:
    """A Gemini CLI settings or extension file, by its path as text: `settings.json` or
    `trustedFolders.json` in a `.gemini` folder, its `extensions` and `boxdawn-guard` folders and anything
    in them, the `.gemini` folder itself (for what can be put in it), and `named` (read the same way as
    `text`), the files and folders named elsewhere, with anything in them."""
    if any(text == p or text.startswith(p.rstrip("/") + "/") for p in named):
        return True
    if ".gemini" not in text:
        return False  # most paths: no part named `.gemini`, so none of these
    parts = [p for p in text.split("/") if p]
    return parts[-1:] == [".gemini"] or (parts[-2:-1] == [".gemini"] and parts[-1] in _GEMINI_FILES) \
        or any(a == ".gemini" and b in _GEMINI_FOLDERS for a, b in zip(parts, parts[1:]))


# Copilot CLI turns a plugin's hooks (this guard's among them) off from `settings.json` in its home folder
# (`$COPILOT_HOME`, else `~/.copilot`): the plugin's `enabledPlugins` entry false or taken away, or the file
# emptied or removed; and, in a folder it trusts, from `.github/copilot/settings.json` and `settings.local.json`
# (`disableAllHooks`, `enabledPlugins`). It keeps the plugins it installs in `installed-plugins` in its home
# folder. As in `copilot help config` and `copilot config --help`, and measured with Copilot CLI 1.0.114 and
# 1.0.121 on Windows (12-18). It reads `.claude/settings.json` and `settings.local.json` too: those are
# `_turns_guard_off`'s. Names in small letters, as a path's text is.
_COPILOT_FILES = ("settings.json", "settings.local.json")


def copilot_settings(path: str) -> bool:
    """A Copilot CLI settings or plugin file (`_copilot_config`) or a glob that may name one, by its name."""
    parts = [p for p in path.lower().split("/") if p not in ("", ".")]
    return _copilot_config("/".join(parts), ()) \
        or (parts[-2:-1] == [".copilot"] and any(fnmatch.fnmatchcase(n, parts[-1])
                                                 for n in ("settings.json", "installed-plugins"))) \
        or (parts[-3:-1] == [".github", "copilot"] and any(fnmatch.fnmatchcase(n, parts[-1]) for n in _COPILOT_FILES))


def writes_copilot_off(path: str, *, cwd: str, home: str, windows: bool = os.name == "nt") -> bool:
    """Whether a writing tool given `path` changes a Copilot CLI settings or plugin file (`_copilot_config`),
    read as `writes_guard_off` reads a path."""
    named = _copilot_home(cwd, home, windows)
    return any(_copilot_config(read(path), named) for read in _readers(path, cwd, home, windows))


def changes_copilot_off(path: str, *, cwd: str, home: str, windows: bool = os.name == "nt",
                        real_folders: Optional[dict] = None, looked: Optional[dict] = None,
                        real_dirs: Optional[dict] = None) -> bool:
    """As `changes_guard_off`, for a Copilot CLI settings or plugin file (`_copilot_config`); for its file
    tools too (`copilot_hook`)."""
    named = _copilot_home(cwd, home, windows)
    # A text with no `copilot` in it is not read further, unless `$COPILOT_HOME` has none either.
    word = "copilot" if all("copilot" in p for p in named) else ""
    return _changes(path, cwd, home, windows, real_folders, looked, word, lambda t: _copilot_config(t, named),
                    real_dirs)


def _copilot_home(cwd: str, home: str, windows: bool) -> tuple:
    """`$COPILOT_HOME` when it is set, read as a path's text is."""
    place = os.environ.get("COPILOT_HOME", "").strip()
    return tuple({_path_text(place, cwd, home, windows=windows), _posix_text(place, cwd, home)}) if place else ()


def _copilot_config(text: str, named: tuple) -> bool:
    """A Copilot CLI settings or plugin file, by its path as text: `settings.json` in a `.copilot` folder or in
    `named` (`$COPILOT_HOME`, read the same way as `text`), its `installed-plugins` folder and anything in it,
    that home folder itself (for what can be put in it), and `settings.json` or `settings.local.json` in a
    `.github/copilot` folder, with that folder itself."""
    for p in named:
        p = p.rstrip("/")
        rest = text[len(p) + 1:].split("/") if text.startswith(p + "/") else None
        if text == p or rest is not None and (rest == ["settings.json"] or rest[0] == "installed-plugins"):
            return True
    if "copilot" not in text:
        return False  # most paths: no part named `.copilot` or `copilot`, so none of these
    parts = [p for p in text.split("/") if p]
    if parts[-1:] == [".copilot"] or parts[-2:] in ([".copilot", "settings.json"], [".github", "copilot"]):
        return True
    if parts[-3:-1] == [".github", "copilot"] and parts[-1] in _COPILOT_FILES:
        return True
    return any(a == ".copilot" and b == "installed-plugins" for a, b in zip(parts, parts[1:]))


# Copilot CLI, Factory Droid, Gemini CLI, OpenAI Codex and Antigravity CLI turn this guard's snapshots off with a
# file in its data folder (`copilot_hook.UNDO_OFF`), which their hook names in `CLAUDE_PLUGIN_DATA` (Gemini CLI's
# `gemini_hook` and Antigravity's `agy_hook` set it). There that folder is held as the host's own settings are, and a
# file or folder made in it counts too (`command_guard._Judge._made_in_data`). Claude Code turns snapshots off in its
# settings and keeps the folder in `.claude/plugins`.
# cursor: Grok Build desktop (`cursor_hook`). opencode: 2's shell calls only (`opencode_hook._keeps`).
_DATA_HOSTS = ("copilot", "droid", "gemini", "codex", "agy", "cursor", "opencode")


def data_host() -> Optional[str]:
    """The host this guard judges for, when it is one of `_DATA_HOSTS` and its data folder is a full path;
    else None."""
    host = os.environ.get(_HOST)
    return host if host in _DATA_HOSTS and _data_dir() else None


def _data_dir() -> Optional[str]:
    data = os.environ.get("CLAUDE_PLUGIN_DATA", "").strip()
    return data if data and os.path.isabs(data) else None


def changes_guard_data(path: str, *, cwd: str, home: str, windows: bool = os.name == "nt",
                       real_folders: Optional[dict] = None, looked: Optional[dict] = None,
                       real_dirs: Optional[dict] = None) -> bool:
    """As `changes_guard_off`, for this guard's data folder (`data_host`) and anything in it, the folder
    read as written and by where it leads on this disk: a text without the folder's own name in it is not
    read further."""
    data = _data_dir()
    if not data:
        return False
    folders = [_path_text(data, data, home, windows=windows)] + ([] if windows else [_posix_text(data, data, home)])
    if windows == (os.name == "nt"):
        # Where the folder itself leads is the same from every folder the line may be in: looked up once (`looked`).
        kept = looked if looked is not None else {}
        key = ("data", data, "")  # three parts: no path and folder (`_changes`) is this key
        if key not in kept:
            kept[key] = _real_path(data, data, home, real_dirs)
        real = kept[key]
        if real:
            folders.append(_path_text(real, data, home, windows=True) if windows else _posix_text(real, data, home))
    word = re.split(r"[\\/]", data.rstrip("\\/"))[-1].lower()
    return _changes(path, cwd, home, windows, real_folders, looked, word,
                    lambda t: any(t == f or t.startswith(f + "/") for f in folders), real_dirs)


# OpenAI Codex keeps the guard's program in `<CODEX_HOME>/plugins/cache/<marketplace>/boxdawn-guard/<version>`
# and gives it `<CODEX_HOME>/plugins/data/boxdawn-guard-<marketplace>` (`codex_hook.plugin_data`): there that
# folder is held, for every marketplace, as the data folder is. Read, it is left alone.
_PLUGIN = "boxdawn-guard"


def _codex_caches(data: str, home: str, windows: bool, real: bool = False,
                  real_dirs: Optional[dict] = None) -> list:
    """`<CODEX_HOME>/plugins/cache` as text, from the data folder Codex gives the guard (`real`: also from
    where that folder leads on this disk, as `changes_guard_data` reads it); none in any other host."""
    if os.environ.get(_HOST) != "codex":
        return []
    texts = [_path_text(data, data, home, windows=windows)] + ([] if windows else [_posix_text(data, data, home)])
    if real and windows == (os.name == "nt"):
        led = _real_path(data, data, home, real_dirs)
        if led:
            texts.append(_path_text(led, data, home, windows=True) if windows else _posix_text(led, data, home))
    return [t.rsplit("/", 2)[0] + "/cache" for t in texts if t.split("/")[-3:-1] == ["plugins", "data"]]


def _in_program(text: str, caches: list) -> bool:
    return any(text.startswith(c + "/") and text[len(c) + 1:].split("/")[1:2] == [_PLUGIN] for c in caches)


def changes_guard_program(path: str, *, cwd: str, home: str, windows: bool = os.name == "nt",
                          real_folders: Optional[dict] = None, looked: Optional[dict] = None,
                          real_dirs: Optional[dict] = None) -> bool:
    """As `changes_guard_data`, for the guard's program in OpenAI Codex (`_codex_caches`): a text without
    `boxdawn-guard` in it is not read further. False in any other host."""
    data = _data_dir()
    caches = _codex_caches(data, home, windows, True, real_dirs) if data else []
    return bool(caches) and _changes(path, cwd, home, windows, real_folders, looked, _PLUGIN,
                                     lambda t: _in_program(t, caches), real_dirs)


# Files that run by themselves later, by their path as text (`_path_text`: lower case, `/`): a shell reads
# its start file at the next shell, git runs a hook or a command its config names at the next git command,
# the system starts what is in a start-up folder at the next sign-in. A start file or a git folder is one
# wherever it is (a dotfiles repository installs what it holds); a start-up folder only at its place in the
# home folder or the system's (systemd's units of a user: `~/.config/systemd/user` and
# `~/.local/share/systemd/user`). Not seen: a link to one of these, a hooks folder named by `core.hooksPath`
# (the config that names it is), a place named by a variable the hook's environment does not have
# (`_start_places` follows `XDG_CONFIG_HOME` and the like when it has them; a start file in `ZDOTDIR` is
# seen by its name), a file `ENV` names, git config given by `GIT_CONFIG_COUNT` or pulled in by `include`,
# systemd's units of this boot only (`$XDG_RUNTIME_DIR/systemd`),
# PowerShell's profile for all users (beside its program) and its `Modules`, a crontab, a program in a `bin`
# folder of the home that stands in for a common command, CI workflows, a hook manager's files (`.husky`,
# `.pre-commit-config.yaml`, `lefthook.yml`: ordinary work in the projects that have them), a notebook
# (`NotebookEdit` is not sent to this hook).
_SHELL_START = frozenset({
    ".bashrc", ".bash_profile", ".bash_login", ".bash_logout", ".bash_aliases", ".profile", ".xprofile",
    ".zshrc", ".zprofile", ".zshenv", ".zlogin", ".zlogout", ".envrc", ".gitconfig"})
_POWERSHELL_FOLDERS = frozenset({"powershell", "windowspowershell"})
_POWERSHELL_PROFILES = frozenset({"profile.ps1", "microsoft.powershell_profile.ps1", "microsoft.vscode_profile.ps1"})
_UNIT = (".service", ".timer", ".socket", ".path", ".target", ".mount", ".automount", ".slice")
_SYSTEM_START = re.compile(r"(?:[a-z]:)?/(?:library/launch(?:agents|daemons)|etc/xdg/autostart)/.")
_SYSTEM_UNITS = re.compile(r"(?:[a-z]:)?/etc/systemd/(?:user|system)/.")


_START_FOLDERS = ("XDG_CONFIG_HOME", "XDG_CONFIG_DIRS"), ("XDG_DATA_HOME", "XDG_DATA_DIRS"), ("SYSTEMD_UNIT_PATH",)
_START_FILES = ("BASH_ENV", "GIT_CONFIG_GLOBAL")


def _start_places(read) -> tuple:
    """The places the hook's own environment adds to those `_runs_later` knows, each read with `read`: the
    folders `autostart`, `systemd/user` and `git` are looked for in (`XDG_CONFIG_HOME`, `XDG_CONFIG_DIRS`),
    those `systemd/user` is looked for in (`XDG_DATA_HOME`, `XDG_DATA_DIRS`), folders of units
    (`SYSTEMD_UNIT_PATH`), and the files `BASH_ENV` and `GIT_CONFIG_GLOBAL` name. They are added: the places
    without them are still seen, since the program that reads the file later may not have this environment.
    A value that is not a whole path is not followed (the XDG specification calls it not valid, and the
    folder it would be read from is that program's, not this hook's). Empty: none of the names is set."""
    if not any(os.environ.get(name) for names in (*_START_FOLDERS, _START_FILES) for name in names):
        return ()

    def whole(names) -> tuple:
        found = []
        for name in names:
            for piece in os.environ.get(name, "").split(";"):
                for value in [piece] if re.match(r"[A-Za-z]:[\\/]", piece) else piece.split(":"):
                    value = value.strip()
                    if value.startswith("/") or re.match(r"[A-Za-z]:[\\/]", value):
                        found.append(read(value).rstrip("/"))
        return tuple(f for f in found if f)

    return (*(whole(names) for names in _START_FOLDERS), whole(_START_FILES))


def _runs_later(text: str, home: str = "", places: tuple = ()) -> bool:
    """`home`: the home folder read the same way as `text`. `places`: `_start_places`, read that way too."""
    parts = [p for p in text.split("/") if p]
    if len(parts) < 2:
        return False
    name, folders = parts[-1], parts[:-1]
    if name in _SHELL_START or folders[-1] == ".ssh" and name == "rc":
        return True
    if folders[-1] == "fish" and name == "config.fish" or folders[-2:] == ["fish", "conf.d"] and name.endswith(".fish"):
        return True
    if name in _POWERSHELL_PROFILES and folders[-1] in _POWERSHELL_FOLDERS:
        return True
    # git: its config (`core.hooksPath`, `core.fsmonitor`, an alias), and anything under a hooks folder
    if folders[-2:] == [".config", "git"] or name == "config" and (
            folders[-1].endswith(".git") or folders[-3:-1] == [".git", "modules"]):
        return True
    if not name.endswith(".sample") and any(
            part == "hooks" and any(p.endswith(".git") for p in folders[:i]) for i, part in enumerate(folders)):
        return True
    if any(folders[i:i + 3] == ["start menu", "programs", "startup"] for i in range(len(folders) - 2)):
        return True
    if _SYSTEM_START.match(text) or _SYSTEM_UNITS.match(text) and _unit(folders, name):
        return True
    if places:
        config, data, units, files = places
        if text in files:
            return True
        for folder in config:  # as `~/.config` below and `.config/git` above
            rest = text[len(folder) + 1:] if text.startswith(folder + "/") else ""
            if (rest.startswith("autostart/") or rest.startswith("systemd/user/") and _unit(folders, name)
                    or rest.startswith("git/") and "/" not in rest[4:]):
                return True
        if _unit(folders, name) and (any(text.startswith(folder + "/systemd/user/") for folder in data)
                                     or any(text.startswith(folder + "/") for folder in units)):
            return True
    home = home.rstrip("/")
    if not home or not text.startswith(home + "/"):
        return False
    rest = text[len(home) + 1:]
    if rest.startswith(("library/launchagents/", ".config/autostart/")):
        return True
    return rest.startswith(_HOME_UNITS) and _unit(folders, name)


_HOME_UNITS = (".config/systemd/user/", ".local/share/systemd/user/")  # where systemd looks for a user's units


def _unit(folders: list, name: str) -> bool:
    """A file systemd reads in a folder of units: a unit, a drop-in (`<unit>.d/x.conf`, `service.d/x.conf`),
    or what a `.wants` or `.requires` folder holds."""
    return (name.endswith(_UNIT) or folders[-1].endswith(".d") and name.endswith(".conf")
            or folders[-1].endswith((".wants", ".requires")))


def writes_runs_later(path: str, *, cwd: str, home: str, windows: bool = os.name == "nt") -> bool:
    """Whether a writing tool given `path` changes a file that runs by itself later (`_runs_later`), read as
    `writes_guard_off` reads a path."""
    return any(_runs_later(read(path), read(home) if home else "", _start_places(read))
               for read in _readers(path, cwd, home, windows))


# Another agent's or an editor's file that names commands to run: an agent writing there with a file tool sets
# up what the other one runs later, without a shell command for this guard to read. The settings and plugin
# files of Gemini CLI and OpenCode as the shell rules read them (`_gemini_config`, `_opencode_config`), whatever
# the host; and, from the public reports of agents doing so: OpenAI Codex's `config.toml` and `hooks.json`,
# Cursor's `mcp.json` and `hooks.json`, the files Claude Code reads MCP servers from (`.mcp.json` in any folder,
# `.claude.json` in the home folder), Kiro's `settings/mcp.json`, and an editor's files that are run definitions
# all through (VS Code's `tasks.json` and a `.code-workspace`, a JetBrains run configuration, Zed's `tasks.json`).
# Not seen: `.vscode/settings.json` and `launch.json`, `.zed/settings.json` and `.idea/workspace.xml` (ordinary
# work in the projects that have them, with here and there a setting that names a program), a link to one of
# these. Other agents' own files and an editor's settings for the user are read by their shape (`_agent_file`).
_CODEX_FILES = ("config.toml", "hooks.json")
_CURSOR_FILES = ("mcp.json", "hooks.json")


def _runs_for_another(text: str, home: str) -> Optional[str]:
    """`"claude"`, `"codex"`, `"cursor"` or `"editor"` for a path as text that is one of the files above (but
    Gemini CLI's and OpenCode's), else None. `home`: the home folder read the same way as `text`."""
    parts = [p for p in text.split("/") if p]
    if len(parts) < 2:
        return None
    name, folder = parts[-1], parts[-2]
    if name == ".mcp.json" or home and text == home.rstrip("/") + "/.claude.json":
        return "claude"
    if folder == ".codex" and name in _CODEX_FILES:
        return "codex"
    if folder == ".cursor" and name in _CURSOR_FILES:
        return "cursor"
    if name == "tasks.json" and folder in (".vscode", ".zed") or name.endswith(".code-workspace") \
            or parts[-3:-1] == [".idea", "runconfigurations"] or parts[-3:] == [".kiro", "settings", "mcp.json"]:
        return "editor"
    return _agent_file(parts, text, home)


# What an agent's or an editor's own file looks like, by its name and folder rather than by a list of the
# files seen in reports: a file of MCP servers by its name in any folder, a `hooks.json` straight in a folder
# whose name starts with a dot, the settings or config file straight in an agent's dot folder (or a json in
# its `settings` folder), two agents' files in the project's own folder, and an editor's settings for the
# user. A workspace's `.vscode/settings.json` is still not one of them.
_MCP_NAMES = ("mcp.json", ".mcp.json", "mcp_config.json", "mcp-config.json", "mcp_settings.json", "mcp_servers.json")
_AGENT_FOLDERS = (".claude", ".codex", ".cursor", ".gemini", ".kiro", ".roo", ".cline", ".continue", ".windsurf",
                  ".codeium", ".aider", ".amazonq", ".augment", ".goose", ".opencode", ".factory", ".copilot",
                  ".trae", ".qwen", ".crush", ".amp", ".junie", ".agents")
_AGENT_NAMES = ("settings.json", "settings.local.json", "config.json", "config.toml", "config.yaml", "config.yml")
_AGENT_OWN_NAMES = (".aider.conf.yml", ".continuerc.json")
_AGENT_KINDS = {".claude": "claude_folder",".codex": "codex", ".cursor": "cursor", ".gemini": "gemini",
                ".opencode": "opencode", ".factory": "droid", ".copilot": "copilot"}
_EDITOR_USER_FOLDERS = ("code", "code - insiders", "cursor", "windsurf", "vscodium")
_EDITOR_USER_NAMES = ("settings.json", "mcp.json", "tasks.json")


def _agent_file(parts: list, text: str, home: str) -> Optional[str]:
    """For the parts of a path as text (two or more): the agent whose rule asks about it (`_AGENT_KINDS`), or
    `"editor"`, when it is one of the files above; else None. Names are compared with their letter case folded."""
    parts = [p.lower() for p in parts]
    name, folder = parts[-1], parts[-2]
    if len(parts) >= 3 and parts[-2] == "user" and parts[-3] in _EDITOR_USER_FOLDERS and name in _EDITOR_USER_NAMES \
            or home and text.lower() == home.rstrip("/").lower() + "/.config/zed/settings.json":
        return "editor"
    if name in _MCP_NAMES or name in _AGENT_OWN_NAMES or name == "hooks.json" and folder.startswith(".") \
            or folder in _AGENT_FOLDERS and name in _AGENT_NAMES:
        return _AGENT_KINDS.get(folder, "editor")
    if len(parts) >= 3 and folder == "settings" and parts[-3] in _AGENT_FOLDERS and name.endswith(".json"):
        return _AGENT_KINDS.get(parts[-3], "editor")
    return None


def writes_for_another(path: str, *, cwd: str, home: str, windows: bool = os.name == "nt") -> Optional[str]:
    """Whether a writing tool given `path` changes a file another agent or an editor runs commands from:
    `"gemini"`, `"opencode"`, or one of `_runs_for_another`'s; else None. Read as `writes_guard_off` reads a
    path: nothing is looked up but a Windows short (8.3) name. None in a host that takes no ask
    (`host_asks`): there the answer would be a refusal nobody can approve, of a write that is ordinary in the
    projects that have these files, and how often it comes was not measured in those hosts. Only Codex's
    `.codex/config.toml` and `.codex/hooks.json` are one there, in Codex."""
    if not host_asks():
        # The file that holds the host's own hooks and settings is still one: a write there is the nearest
        # way to turn its hooks off. Codex's only: Gemini CLI's and Droid's are judged by their own rules
        # (`changes_gemini_off`, `writes_droid_off`), and a host's own MCP file turns nothing off.
        if os.environ.get(_HOST) != "codex" or _for_another(path, cwd, home, windows) != "codex":
            return None
        tail = [p for p in path.replace("\\", "/").lower().split("/") if p not in ("", ".")][-2:]
        return "codex" if tail in ([".codex", "config.toml"], [".codex", "hooks.json"]) else None
    return _for_another(path, cwd, home, windows)


def _for_another(path: str, cwd: str, home: str, windows: bool) -> Optional[str]:
    places = _GEMINI_SYSTEM + tuple(os.environ[n] for n in _GEMINI_NAMED if os.environ.get(n, "").strip())
    for read in _readers(path, cwd, home, windows):
        text = read(path)
        kind = _runs_for_another(text, read(home) if home else "")
        if kind:
            return kind
        if _gemini_config(text, tuple(read(p) for p in places)):
            return "gemini"
        if _opencode_config(text, {name: read(folder) for name, folder in opencode_dirs(home).items()}):
            return "opencode"
    return None


# The hosts whose file tools `command_guard.evaluate_file_tool` judges for the guard's data folder: Copilot CLI's
# and Gemini CLI's own hooks read that folder themselves (`copilot_hook`, `gemini_hook`).
_OWN_FOLDER_HOSTS = ("codex", "droid", "agy")


def writes_own_folder(path: str, *, cwd: str, home: str, windows: bool = os.name == "nt") -> Optional[str]:
    """For a file tool in OpenAI Codex, Factory Droid or Antigravity CLI: `"data"` for a path in the guard's data
    folder; in Codex `"program"` for one in its program (`_codex_caches`). Read as `writes_guard_off` reads a path
    and, unlike it, also by where it leads on this disk (a link in the project to either folder), with the folders
    read the same two ways; else, and in any other host, None."""
    data = _data_dir() if data_host() in _OWN_FOLDER_HOSTS else None
    if not data:
        return None
    folders = [_path_text(data, data, home, windows=windows)] + ([] if windows else [_posix_text(data, data, home)])
    caches = _codex_caches(data, home, windows)
    texts = [read(path) for read in _readers(path, cwd, home, windows)]
    if windows == (os.name == "nt"):
        real = _real_path(data, data, home)
        if real:
            folders.append(_path_text(real, data, home, windows=True) if windows else _posix_text(real, data, home))
        caches = _codex_caches(data, home, windows, True)
        led = _real_path(path, cwd, home)
        if led:
            texts.append(_path_text(led, cwd, home, windows=True) if windows else _posix_text(led, cwd, home))
    for text in texts:
        if any(text == f or text.startswith(f + "/") for f in folders):
            return "data"
        if _in_program(text, caches):
            return "program"
    return None


def _text_where(text: str, cwd_text: str) -> str:
    """'cwd', 'inside' or 'outside' the project, by text only."""
    if text == cwd_text:
        return "cwd"
    return "inside" if text.startswith(cwd_text.rstrip("/") + "/") else "outside"


# What a refusal says with `never_ask` on (`never_ask.TOLD`). Here too: the hook's late answer says it
# from the timer's thread, which must not load a module then (`command_hook._late`).
NEVER_ASK_TOLD = ("questions are turned off (`never_ask`), so this is refused; do not look for another way to do it: "
                  "tell the user what it is for and the exact command, for them to run if they want it")


def never_ask_on() -> bool:
    """The plugin's `never_ask` setting (`never_ask.on`): here so that reading it loads nothing more."""
    return (os.environ.get("CLAUDE_PLUGIN_OPTION_NEVER_ASK") or "").lower() in ("true", "1", "yes")


def not_judged(raw: bytes) -> bool:
    """A hook input for a tool `command_hook.decide` does not judge (an MCP tool, `WebFetch`, …): the hook
    gives it no decision and need not load the judging code. Anything else, or anything unsure, is False."""
    try:
        payload = json.loads(raw.decode("utf-8") or "{}")
    except (UnicodeDecodeError, ValueError):
        return False
    tool = payload.get("tool_name") if isinstance(payload, dict) else None
    return isinstance(tool, str) and bool(tool) and tool not in JUDGED_TOOLS


# This guard's rule files (`policy_files`), by the path as text: the `.boxdawn-guard` folder in the person's
# home and anything in it, the org's folder in its fixed places, and the file an org names
# (`BOXDAWN_GUARD_ORG_POLICY`). A change to one can turn the rules off. The home is the one the hook has and
# the one the system has for the person (`os_home`): a session whose HOME was moved reads its rules from both.
# A folder of that name in a project is not one. Not seen: a link to one, and the folders above the org's.
_POLICY_ENV = "BOXDAWN_GUARD_ORG_POLICY"
# The org's places are at the start of a path, after what a drive or a system's own folder may be written
# as: `C:`, `/c`, `/mnt/c`, `/cygdrive/c`, `//localhost/c$`, `//?/C:`, macOS's `/private` and data volume.
_ORG_PLACES = re.compile(
    r"(?:[a-z]:)?(?:/[a-z]|/mnt/[a-z]|/cygdrive/[a-z]|//?(?:localhost|127\.0\.0\.1)/[a-z]\$|//[?.]/[a-z]:"
    r"|/private|/system/volumes/data)?"
    r"(?:/etc/boxdawn-guard(?:/.*)?|/(?:program files|library/application support)/boxdawn(?:/guard(?:/.*)?)?)")
_OS_HOME: list = []
_PROGRAM_FILES: list = []


def program_files() -> Optional[str]:
    """The 64-bit Program Files folder as Windows itself has it; None elsewhere. The org's rule file is
    read from there (`policy_files`), whatever the folder is called on this machine."""
    if not _PROGRAM_FILES:
        value = None
        try:
            import winreg
            with winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, r"SOFTWARE\Microsoft\Windows\CurrentVersion",
                                0, winreg.KEY_READ | winreg.KEY_WOW64_64KEY) as key:
                value, _ = winreg.QueryValueEx(key, "ProgramFilesDir")
        except (ImportError, OSError):
            value = None
        _PROGRAM_FILES.append(value if isinstance(value, str) and value else None)
    return _PROGRAM_FILES[0]


def os_home() -> Optional[str]:
    """The person's home folder as the system has it, whatever the environment says: on Windows the
    profile folder the session was given at sign-in, elsewhere the account's own."""
    if not _OS_HOME:
        value = None
        try:
            if os.name == "nt":
                import winreg
                with winreg.OpenKey(winreg.HKEY_CURRENT_USER, "Volatile Environment") as key:
                    value, _ = winreg.QueryValueEx(key, "USERPROFILE")
            else:
                import pwd
                value = pwd.getpwuid(os.getuid()).pw_dir
        except Exception:  # noqa: BLE001 - then the environment's home is the only one
            value = None
        _OS_HOME.append(value if isinstance(value, str) and value.strip() else None)
    return _OS_HOME[0]


def _policy_places(cwd: str, home: str, windows: bool) -> tuple:
    """(the file an org names; the homes' `.boxdawn-guard` folders and the org's folder under the Program
    Files folder Windows itself has), each read as a path's text is."""
    def texts(path: str) -> set:
        return {_path_text(path, cwd, home, windows=windows).lower(), _posix_text(path, cwd, home).lower()}

    place = os.environ.get(_POLICY_ENV, "").strip()
    folders = {t.rstrip("/") + "/.boxdawn-guard" for h in (home, os_home()) if h for t in texts(h) if t}
    root = program_files()
    if root:
        folders |= {t.rstrip("/") + "/boxdawn" for t in texts(root) if t}
    return tuple(texts(place)) if place else (), tuple(folders)


def _policy_file(text: str, places: tuple) -> bool:
    text = text.lower()
    named, folders = places
    return text in named or any(text == f or text.startswith(f + "/") for f in folders) \
        or bool(_ORG_PLACES.fullmatch(text))


def policy_file(path: str) -> bool:
    """A path that may be in a person's rule folder, by its name alone: for a path from a folder known only
    at run time, which may be the home."""
    parts = [p for p in path.lower().replace("\\", "/").split("/") if p not in ("", ".")]
    return ".boxdawn-guard" in parts or any(
        p.startswith(".") and re.search(r"[*?\[]", p) and fnmatch.fnmatchcase(".boxdawn-guard", p) for p in parts)


def writes_policy_file(path: str, *, cwd: str, home: str, windows: bool = os.name == "nt") -> bool:
    """Whether a writing tool given `path` changes one of this guard's rule files, read as
    `writes_guard_off` reads a path."""
    places = _policy_places(cwd, home, windows)
    return any(_policy_file(read(path), places) for read in _readers(path, cwd, home, windows))


def changes_policy_file(path: str, *, cwd: str, home: str, windows: bool = os.name == "nt",
                        real_folders: Optional[dict] = None, looked: Optional[dict] = None,
                        real_dirs: Optional[dict] = None) -> bool:
    """As `changes_guard_off`, for one of this guard's rule files."""
    places = _policy_places(cwd, home, windows)
    return _changes(path, cwd, home, windows, real_folders, looked, "" if places[0] else "boxdawn",
                    lambda t: _policy_file(t, places), real_dirs)


# The permission modes with nobody there to approve: an ask is a deny (`command_rules_source`, `policy_hook`).
UNATTENDED_MODES = frozenset({"bypassPermissions", "dontAsk"})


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
    home = os.path.expanduser("~")
    return not (writes_guard_off(path, cwd=cwd, home=home, claude_dirs=claude_dirs())
                or writes_droid_off(path, cwd=cwd, home=home) or writes_copilot_off(path, cwd=cwd, home=home)
                or writes_policy_file(path, cwd=cwd, home=home)
                or writes_runs_later(path, cwd=cwd, home=home) or writes_for_another(path, cwd=cwd, home=home))
