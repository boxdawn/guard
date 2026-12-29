"""One line at the start of a session when what runs by itself changed since the last one here: the MCP
servers and the hooks that Claude Code's own files define, and the settings that turn hooks off or say
which of a project's MCP servers are approved.

Looked at: in the user's, the project's and the project's local settings, `hooks`, `disableAllHooks`,
`enableAllProjectMcpServers`, `enabledMcpjsonServers` and `disabledMcpjsonServers`; the servers of the
project's `.mcp.json`; and in Claude Code's config file the user's servers and, for this project, its
servers and the same approval settings.

Not looked at: a plugin's hooks and servers (a plugin's update is the person's own, this guard's too),
whether an instruction file or a skill changed (`instructions_seen` looks at them for characters a reader
does not see, and its line is said here, at a session's start), managed settings, `permissions` and `env` in a settings file, the `hooks` and
`mcpServers` in the head of an agent file (`.claude/agents/*.md`), what `--settings` or `--mcp-config`
name, and an entry of the config file that spells this project's folder another way (a link, a short
name, a device prefix).

It tells; it does not ask and it stops nothing. On unless `change_notice` is turned off. What was seen
last time is kept in the plugin's data folder as salted hashes only (`call_log.salt`): no name, path or
definition is written. What was kept for a folder goes once no session has started there for
`KEEP_DAYS` days, as a day of the call record does: the next session there is a first look again. With a
salt file that is not whole nothing is kept, and a session's start says so. The first look at a folder says
once what the folder's own files define, and that it will say when that changes: it is not called the
folder's first session, since after an update of this guard it is the first look at a folder long in use,
where nothing changed. The user's own files are taken as they are the first time. During a session a change to a settings file gets the same line
(`ConfigChange`) and is not kept: Claude Code 2.1.355 runs that hook and does not show what it says, so
only a session's start, whose line is shown, counts as said. The next session's start says the change
again. A change to `.mcp.json` is seen at the next session's start.

Each file is read by itself. One that is there and that this guard cannot read as Claude Code may (a
comment, a comma at an end, a value nested too deep, not an object) is compared whole, by its bytes: a
change in it is said, without what changed. One that cannot be opened this time keeps what was seen of
it and says nothing.

Not seen: who made the change (the agent or something else), a change that was made and undone between
two looks, a server whose program changed while its definition stayed the same, a script a hook's
command names.

Standard library only. Never raises: with anything it cannot do, it says nothing. It ends by itself
within `LIMIT_SECONDS`, saying nothing: at a session's start the line that puts the program in place
runs it afterwards, and that line has no time limit of its own (a first copy of the program may take
long), so a file that will not open would hold the session's start. The hook says its line first and
keeps what it saw afterwards: stopped in between (the limit, a session that ends), it says the same
line at the next start, and never keeps a change it did not say.

Gemini CLI's own files are read by `definitions_gemini`, with the rules and the words of this module.

The same hook says, once for a data folder, that the call record is kept (`call_log.notice`): to the
person only, at a session's start, and with the line above when there is one.
"""
from __future__ import annotations

import hashlib
import json
import os
import sys
import threading
import time
from pathlib import Path

from boxdawn_guard.call_log import KEEP_DAYS, SALT_FILE, from_grok, notice, salt, salt_spoiled

STATE_VERSION = 1
LIMIT_SECONDS = 9.0  # under the 10 the `ConfigChange` line gives it
STATE_DIR = "definitions"
EVENTS = ("SessionStart", "ConfigChange")
# What an item is: a server, a file's hooks, the setting that turns hooks off, the settings that say which
# of a project's servers are approved, and a whole file that could not be read in detail.
KINDS = ("mcp", "hooks", "off", "approved", "raw")
SCOPES = ("project", "local", "user")
# The files, and the scopes each one's items are in. The last three are Gemini CLI's (`definitions_gemini`).
FILES = {"mj": ("project",), "ps": ("project",), "ls": ("local",), "us": ("user",), "cf": ("user", "local"),
         "gp": ("project",), "gu": ("user",), "gx": ("user",)}
_APPROVAL = ("enableAllProjectMcpServers", "enabledMcpjsonServers", "disabledMcpjsonServers")
_UNSET = (None, False, [], {}, "")
KOREAN = "한국어"


def enabled() -> bool:
    return (os.environ.get("CLAUDE_PLUGIN_OPTION_CHANGE_NOTICE") or "").lower() not in ("false", "0", "no")


def _read(path: Path, plain=None) -> tuple[str, object, str]:
    """(`none`: no such file; `io`: it could not be opened; `raw`: it is not a JSON object this guard can
    read; `ok`), the object, and the hash of the file's bytes. `plain`: makes JSON of a text that is not."""
    try:
        raw = path.read_bytes()
    except (FileNotFoundError, NotADirectoryError):
        return "none", None, ""
    except OSError:
        return "io", None, ""
    digest = hashlib.sha256(raw).hexdigest()
    try:
        text = raw.decode("utf-8-sig")
        try:
            value = json.loads(text)
        except ValueError:
            if plain is None:
                raise
            value = json.loads(plain(text))
    except (ValueError, RecursionError):
        return "raw", None, digest
    return ("ok", value, digest) if isinstance(value, dict) else ("raw", None, digest)


def _text(value) -> str:
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=True, default=str)


def _same_folder(a: str, b: str) -> bool:
    def norm(p):
        return os.path.normcase(os.path.normpath(p)).replace("\\", "/").rstrip("/")
    return norm(a) == norm(b)


def _servers(value, scope: str, fid: str, items: dict) -> None:
    if isinstance(value, dict) and isinstance(value.get("mcpServers"), dict):
        for name, server in value["mcpServers"].items():
            items[("mcp", scope, fid, str(name))] = _text(server)


def _approved(value, scope: str, fid: str, items: dict) -> None:
    said = {name: value[name] for name in _APPROVAL if value.get(name) not in _UNSET}
    if said:
        items[("approved", scope, fid, "")] = _text(said)


def _settings(value: dict, scope: str, fid: str, items: dict) -> None:
    if value.get("hooks"):
        items[("hooks", scope, fid, "")] = _text(value["hooks"])
    if value.get("disableAllHooks") not in _UNSET:
        items[("off", scope, fid, "")] = _text(value["disableAllHooks"])
    _approved(value, scope, fid, items)


def _look_at(fid: str, path: Path, take, found: dict, unopened: set, plain=None) -> None:
    """Put in `found` what the file at `path` defines, as `take` reads it, or in `unopened` that it did not open.
    `plain`: see `_read`."""
    state, value, digest = _read(path, plain)
    if state == "none":
        return
    if state == "io":
        unopened.add(fid)
        return
    items: dict = {}
    if state == "ok":
        try:
            take(value, items)
        except (RecursionError, ValueError):  # a value this guard cannot write out again
            state = "raw"
    if state == "raw":
        items = {("raw", scope, fid, ""): digest for scope in FILES[fid]}
    found.update(items)


def definitions(project: str, config_dir: str, config_file: str) -> tuple[dict, set]:
    """What is defined now: (kind, scope, file, name) -> the definition as text; and the files that could
    not be opened this time. `config_dir`: Claude Code's folder (`~/.claude`); `config_file`: its config
    file (`~/.claude.json`)."""
    found: dict[tuple[str, str, str, str], str] = {}
    unopened: set[str] = set()

    def config(value: dict, items: dict) -> None:
        _servers(value, "user", "cf", items)
        if isinstance(value.get("projects"), dict):
            for folder, entry in value["projects"].items():
                if isinstance(folder, str) and isinstance(entry, dict) and _same_folder(folder, project):
                    _servers(entry, "local", "cf", items)
                    _approved(entry, "local", "cf", items)

    for fid, path, take in (
            ("us", Path(config_dir) / "settings.json", lambda v, items: _settings(v, "user", "us", items)),
            ("ps", Path(project) / ".claude" / "settings.json", lambda v, items: _settings(v, "project", "ps", items)),
            ("ls", Path(project) / ".claude" / "settings.local.json",
             lambda v, items: _settings(v, "local", "ls", items)),
            ("mj", Path(project) / ".mcp.json", lambda v, items: _servers(v, "project", "mj", items)),
            ("cf", Path(config_file), config)):
        _look_at(fid, path, take, found, unopened)
    return found, unopened


def _hash(salted: bytes, *parts: str) -> str:
    return hashlib.sha256(salted + "\0".join(parts).encode("utf-8", "replace")).hexdigest()[:32]


def _hashed(found: dict, salted: bytes, scopes: tuple[str, ...]) -> dict[str, dict]:
    hashed = {}
    for (kind, scope, fid, name), text in found.items():
        if scope in scopes:
            item = hashed[_hash(salted, kind, scope, fid, name)] = {"k": kind, "s": scope, "f": fid,
                                                                    "h": _hash(salted, text)}
            if fid == "gx":  # many files under one name: which one it is from
                item["x"] = _hash(salted, kind, name if kind == "raw" else name.split("/")[0])
    return hashed


def _read_state(path: Path, check: str) -> tuple[dict | None, bool]:
    """What was kept at `path`, None for nothing usable; and whether it was kept with another salt."""
    state, value, _ = _read(path)
    items = value.get("items") if state == "ok" and value.get("v") == STATE_VERSION else None
    if not isinstance(items, dict):
        return None, False
    if value.get("c") != check:
        return None, True
    return {key: item for key, item in items.items()
            if isinstance(item, dict) and item.get("k") in KINDS and item.get("s") in SCOPES
            and item.get("f") in FILES and isinstance(item.get("h"), str)}, False


def _write_state(path: Path, items: dict, check: str) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    made = path.with_name(f"{path.name}.{os.getpid()}.tmp")
    made.write_text(json.dumps({"v": STATE_VERSION, "c": check, "items": items}, separators=(",", ":")),
                    encoding="ascii")
    os.replace(made, path)


def _prune(folder: Path, now: float) -> None:
    """Delete what was kept for a folder no session looked at for KEEP_DAYS days (and a file left half
    written). Never raises."""
    try:
        for p in folder.iterdir():
            if p.suffix in (".json", ".tmp") and p.stat().st_mtime < now - KEEP_DAYS * 86400:
                p.unlink(missing_ok=True)
    except OSError:
        pass


def _differences(old: dict, new: dict) -> dict[tuple[str, str, str], dict[str, int]]:
    """(kind, scope, file) -> how many are new, changed and gone. A file that was or is compared whole
    has that one line only."""
    counts: dict[tuple[str, str, str], dict[str, int]] = {}

    def count(item, what):
        counts.setdefault((item["k"], item["s"], item["f"]), {"new": 0, "changed": 0, "gone": 0})[what] += 1

    for key, item in new.items():
        if key not in old:
            count(item, "new")
        elif old[key]["h"] != item["h"]:
            count(item, "changed")
    for key, item in old.items():
        if key not in new:
            count(item, "gone")
    whole = {key[1:] for key in counts if key[0] == "raw" and key[2] != "gx"}  # there it is one of many files
    return {key: value for key, value in counts.items() if key[0] == "raw" or key[1:] not in whole}


def look(data_dir: str, project: str, config_dir: str = "", config_file: str = "", *,
         keep: bool = True, later: list | None = None, read=None) -> tuple[dict, dict, bool] | None:
    """Compare what is defined now with what was kept, and with `keep` keep what is defined now: at once,
    or, given a list as `later`, when the caller runs the one function put in it (the hook, after its line
    is out). `read`: what gives the definitions in place of `definitions`. Returns (what the
    folder defines, seen here for the first time; what changed since the last look; whether what was kept
    was kept with another salt and so cannot be compared), the first two as `_differences` gives them;
    None when nothing can be kept (no salt)."""
    salted = salt(data_dir)
    if not salted:
        return None
    check = _hash(salted, "check")
    found, unopened = read() if read else definitions(project, config_dir, config_file)
    closed = {_hash(salted, *one) for one in unopened if isinstance(one, tuple)}  # one kind of one extension's
    folder = Path(data_dir) / STATE_DIR
    first: dict = {}
    changed: dict = {}
    resalted = False
    seen: list[tuple[Path, dict, bool]] = []
    for name, scopes in (("user", ("user",)), (_hash(salted, "project", os.path.normcase(os.path.normpath(project))),
                                               ("project", "local"))):
        path = folder / f"{name}.json"
        old, other_salt = _read_state(path, check)
        new = _hashed(found, salted, scopes)
        if old is not None:  # a file that could not be opened this time: as it was
            new = {**{k: v for k, v in new.items() if v["f"] not in unopened},
                   **{k: v for k, v in old.items() if v["f"] in unopened or v.get("x") in closed}}
        if other_salt:
            resalted = True
        elif old is None:
            # The person's own files are taken as they are the first time. After another salt the folder's
            # file has another name too: what it kept is not found, and this is no first session.
            if name != "user" and not resalted:
                first = _differences({}, new)
        else:
            changed.update(_differences(old, new))
        seen.append((path, new, old != new))

    def keep_it() -> None:
        for path, new, differs in seen:
            if differs:
                _write_state(path, new, check)
            else:
                try:
                    os.utime(path)  # looked at today
                except OSError:
                    pass
        _prune(folder, time.time())

    if keep and later is not None:
        later.append(keep_it)
    elif keep:
        keep_it()
    return first, changed, resalted


_PLACES = {
    ("mj", "project"): ("in the project's `.mcp.json`", "프로젝트의 `.mcp.json`"),
    ("cf", "local"): ("in your Claude Code config for this project", "이 프로젝트용 Claude Code 설정"),
    ("cf", "user"): ("in your Claude Code config", "내 Claude Code 설정"),
    ("ps", "project"): ("in the project's settings", "프로젝트 설정"),
    ("ls", "local"): ("in the project's local settings", "프로젝트의 로컬 설정"),
    ("us", "user"): ("in your settings", "내 설정"),
    ("gp", "project"): ("in the project's Gemini CLI settings", "프로젝트의 Gemini CLI 설정"),
    ("gu", "user"): ("in your Gemini CLI settings", "내 Gemini CLI 설정"),
    ("gx", "user"): ("in your Gemini CLI extensions", "내 Gemini CLI 확장"),
}
_WORDS = {"new": ("new", "새로 생김"), "changed": ("changed", "바뀜"), "gone": ("removed", "없어짐")}


def _part(key: tuple[str, str, str], counts: dict[str, int], korean: bool, first: bool) -> str:
    kind, place = key[0], _PLACES[(key[2], key[1])][korean]
    if kind == "raw":
        if korean:
            return f"{place} 파일" + ("" if first else " 바뀜") + " (이 차단기가 자세히 읽지 못한 파일)"
        return place[3:] + ("" if first else " changed") + " (this guard could not read it in detail)"
    if kind == "off":
        if korean:
            return f"{place}의 " + ("훅 꺼짐" if first else "훅을 끄는 설정")
        return ("hooks turned off " if first else "whether hooks are turned off ") + place
    if kind == "approved":
        return f"{place}의 승인된 MCP 서버 목록" if korean else "which MCP servers are approved " + place
    if kind == "hooks":
        if korean:
            return f"{place}의 훅" + ("" if first else " " + next(_WORDS[w][1] for w in _WORDS if counts[w]))
        return "hooks " + ("" if first else next(_WORDS[w][0] for w in _WORDS if counts[w]) + " ") + place
    if first:
        n = counts["new"]
        return f"{place}의 MCP 서버 {n} 개" if korean else f"{n} MCP server{'s' * (n != 1)} {place}"
    said = [f"{counts[w]} {_WORDS[w][korean]}" for w in _WORDS if counts[w]]
    if korean:
        return f"{place}의 MCP 서버: " + ", ".join(f"{_WORDS[w][1]} {counts[w]} 개" for w in _WORDS if counts[w])
    return "MCP servers " + place + ": " + ", ".join(said)


_ORDER = [(kind, scope, fid) for kind in KINDS for scope in SCOPES for fid in FILES if scope in FILES[fid]]


def message(first: dict, changed: dict, resalted: bool = False, *, korean: bool,
            in_session: bool = False) -> str | None:
    """The line to say, or None when there is nothing to say."""
    lines = []
    if changed:
        parts = "; ".join(_part(key, changed[key], korean, False) for key in _ORDER if key in changed)
        if korean:
            lines.append(("세션 중에 " if in_session else "이 폴더의 지난 세션 뒤로 ")
                         + f"저절로 실행되는 정의가 달라졌습니다: {parts}.")
        else:
            lines.append("what runs by itself changed " + ("during this session" if in_session else
                                                             "since the last session here") + f": {parts}.")
    if first:
        parts = "; ".join(_part(key, first[key], korean, True) for key in _ORDER if key in first)
        lines.append(f"이 폴더에서 저절로 실행되는 것을 이제부터 적어 둡니다: {parts}. 달라지면 알려 드립니다." if korean else
                     f"now keeping note of what runs by itself in this folder: {parts}. It will say when that "
                     "changes.")
    if resalted:
        lines.append("이 차단기의 소금 파일이 새로 만들어져, 지난번에 본 것과 견줄 수 없습니다: 그 사이에 MCP 서버나 훅 "
                     "정의가 달라졌는지는 이번에는 말할 수 없습니다." if korean else
                     "this guard's salt file was made again, so what it saw last time cannot be compared: whether "
                     "the MCP servers or hooks defined here changed in between cannot be said this once.")
    if not lines:
        return None
    if changed or resalted:
        end = ("막은 것은 없습니다. 직접 바꾼 것이 아니면 살펴보세요." if korean else
               "Nothing is blocked: look at them if the change is not yours.")
    else:  # a first look only: nothing changed
        end = "막은 것은 없습니다." if korean else "Nothing is blocked."
    return "Boxdawn guard: " + " ".join(lines) + " " + end


_SPOILED = (
    f"Boxdawn guard: this guard cannot keep what it saw (its salt file is not whole), so it cannot say when the MCP "
    f"servers or hooks defined here change. Remove the file `{SALT_FILE}` in this guard's data folder yourself and a "
    "new one is made.",
    f"Boxdawn guard: 이 차단기가 본 것을 간직할 수 없습니다 (소금 파일이 온전하지 않음). 그래서 여기 정의된 MCP 서버나 "
    f"훅이 달라져도 말할 수 없습니다. 이 차단기 데이터 폴더의 `{SALT_FILE}` 파일을 직접 지우면 새로 만들어집니다.")


def _korean() -> bool:
    choice = os.environ.get("CLAUDE_PLUGIN_OPTION_LANGUAGE")
    if choice in (None, "", "Auto"):
        try:
            import locale
            return (locale.getlocale()[0] or "").lower().startswith(("ko", "korean"))
        except Exception:  # noqa: BLE001 - the language is never worth failing for
            return False
    return choice == KOREAN


def answer(payload, data_dir: str | None, *, home: str | None = None, later: list | None = None) -> dict | None:
    """The hook's output for this input, or None for none. `later`: see `look`; what keeps that the call
    record's line was said goes the same way."""
    if not isinstance(payload, dict) or payload.get("hook_event_name") not in EVENTS or not data_dir:
        return None
    out = _changes(payload, data_dir, home, later) if enabled() else None
    if payload["hook_event_name"] != "SessionStart":
        return out
    if enabled():
        out = _with_hidden(out, payload, data_dir, home, later)
    told = notice(data_dir, _korean(), from_grok(payload))
    if told is None:
        return out
    line, keep_it = told
    if later is not None:
        later.append(keep_it)
    else:
        keep_it()
    # To the person only: `additionalContext`, what the agent is given, stays the change line alone.
    return {**(out or {}), "systemMessage": "\n".join(s for s in ((out or {}).get("systemMessage"), line) if s)}


def _with_hidden(out: dict | None, payload: dict, data_dir: str, home: str | None, later: list | None) -> dict | None:
    """`out` with the line of `instructions_seen` after its own, to the person and to the agent; `out` as it
    is when there is none, or when that look fails."""
    try:
        from boxdawn_guard import instructions_seen
        project = os.environ.get("CLAUDE_PROJECT_DIR") or payload.get("cwd")
        if not isinstance(project, str) or not project.strip():
            return out
        config_dir = os.environ.get("CLAUDE_CONFIG_DIR") or os.path.join(home or os.path.expanduser("~"), ".claude")
        line = instructions_seen.message(instructions_seen.look(data_dir, project, config_dir, later=later),
                                         korean=_korean())
    except Exception:  # noqa: BLE001 - the change line is never lost to this look
        return out
    if not line:
        return out
    was = out or {}
    context = (was.get("hookSpecificOutput") or {}).get("additionalContext")
    return {**was, "systemMessage": "\n".join(s for s in (was.get("systemMessage"), line) if s),
            "hookSpecificOutput": {"hookEventName": "SessionStart",
                                   "additionalContext": "\n".join(s for s in (context, line) if s)}}


def _changes(payload: dict, data_dir: str, home: str | None, later: list | None) -> dict | None:
    project = os.environ.get("CLAUDE_PROJECT_DIR") or payload.get("cwd")
    if not isinstance(project, str) or not project.strip():
        return None
    home = home or os.path.expanduser("~")
    config_dir = os.environ.get("CLAUDE_CONFIG_DIR")
    config_file = os.path.join(config_dir or home, ".claude.json")
    in_session = payload["hook_event_name"] == "ConfigChange"
    seen = look(data_dir, project, config_dir or os.path.join(home, ".claude"), config_file, keep=not in_session,
                later=later)
    if seen is None:
        # To the person only, and at a session's start only: it is theirs to mend.
        return {"systemMessage": _SPOILED[_korean()]} if not in_session and salt_spoiled(data_dir) else None
    said = message(*seen, korean=_korean(), in_session=in_session)
    if not said:
        return None
    if in_session:
        return {"systemMessage": said}
    return {"systemMessage": said, "hookSpecificOutput": {"hookEventName": "SessionStart", "additionalContext": said}}


def main() -> int:
    """The hook: exit 0 whatever happens, and no output unless there is something to say."""
    # What is kept is written whole or not at all (`_write_state`), so stopping at any point loses a look.
    limit = threading.Timer(LIMIT_SECONDS, _give_up)
    limit.daemon = True
    limit.start()
    try:
        data_dir = os.environ.get("CLAUDE_PLUGIN_DATA")
        if not data_dir and getattr(sys, "frozen", False):  # <data>/current/bdxguard.exe
            data_dir = os.path.dirname(os.path.dirname(os.path.abspath(sys.executable)))
        later: list = []
        out = answer(json.loads(sys.stdin.buffer.read().decode("utf-8-sig") or "{}"), data_dir, later=later)
        if out:
            sys.stdout.buffer.write(json.dumps(out, ensure_ascii=True).encode("ascii"))
            sys.stdout.buffer.flush()  # out before anything is kept: `_give_up` does not flush
        for keep_it in later:
            keep_it()
    except Exception:  # noqa: BLE001 - see the module docstring (a value nested too deep among them)
        pass
    limit.cancel()
    return 0


def _give_up() -> None:
    os._exit(0)  # from the timer's thread: `sys.exit` would end that thread only
