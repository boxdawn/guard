"""One line at the start of a session when what runs by itself changed since the last one here: the MCP
servers and the hooks that Claude Code's own files define.

Looked at: the `hooks` of the user's, the project's and the project's local settings, the servers of the
project's `.mcp.json`, and the servers in Claude Code's config file for the user and for this project.
A plugin's hooks and servers are not (a plugin's update is the person's own, this guard's too), nor are
instruction files, skills or managed settings.

It tells; it does not ask and it stops nothing. On unless `change_notice` is turned off. What was seen
last time is kept in the plugin's data folder as salted hashes only (`call_log.salt`): no name, path or
definition is written, and with no salt nothing is kept and nothing is said. The first session in a
folder says once what the folder's own files define; the user's own files are taken as they are the
first time. During a session a change to a settings file gets the same line (`ConfigChange`); a change
to `.mcp.json` is seen at the next session's start.

Not seen: who made the change (the agent or something else), a change that was made and undone between
two looks, a server whose program changed while its definition stayed the same.

Standard library only. Never raises: with anything unreadable it says nothing.
"""
from __future__ import annotations

import hashlib
import json
import os
import sys
from pathlib import Path

from boxdawn_guard.call_log import salt

STATE_VERSION = 1
STATE_DIR = "definitions"
EVENTS = ("SessionStart", "ConfigChange")
KINDS = ("mcp", "hooks")
SCOPES = ("project", "local", "user")
_UNREADABLE = "unreadable"  # a file that is there and is not a JSON object: a state of its own
KOREAN = "한국어"


def enabled() -> bool:
    return (os.environ.get("CLAUDE_PLUGIN_OPTION_CHANGE_NOTICE") or "").lower() not in ("false", "0", "no")


def _load(path: Path):
    """The JSON object in `path`; None when there is no file; `_UNREADABLE` for anything else."""
    try:
        raw = path.read_bytes()
    except FileNotFoundError:
        return None
    except OSError:
        return _UNREADABLE
    try:
        value = json.loads(raw.decode("utf-8-sig"))
    except ValueError:
        return _UNREADABLE
    return value if isinstance(value, dict) else _UNREADABLE


def _text(value) -> str:
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=True, default=str)


def _same_folder(a: str, b: str) -> bool:
    def norm(p):
        return os.path.normcase(os.path.normpath(p)).replace("\\", "/").rstrip("/")
    return norm(a) == norm(b)


def definitions(project: str, config_dir: str, config_file: str) -> dict[tuple[str, str, str], str]:
    """What is defined now: (kind, scope, name) -> the definition as text. `config_dir`: Claude Code's
    folder (`~/.claude`); `config_file`: its config file (`~/.claude.json`)."""
    found: dict[tuple[str, str, str], str] = {}

    def hooks(path: Path, scope: str) -> None:
        value = _load(path)
        if value == _UNREADABLE:
            found[("hooks", scope, "")] = _UNREADABLE
        elif value and value.get("hooks"):
            found[("hooks", scope, "")] = _text(value["hooks"])

    def servers(value, scope: str) -> None:
        if value == _UNREADABLE:
            found[("mcp", scope, "")] = _UNREADABLE
        elif isinstance(value, dict) and isinstance(value.get("mcpServers"), dict):
            for name, server in value["mcpServers"].items():
                found[("mcp", scope, str(name))] = _text(server)

    hooks(Path(config_dir) / "settings.json", "user")
    hooks(Path(project) / ".claude" / "settings.json", "project")
    hooks(Path(project) / ".claude" / "settings.local.json", "local")
    servers(_load(Path(project) / ".mcp.json"), "project")
    config = _load(Path(config_file))
    servers(config, "user")
    if isinstance(config, dict) and isinstance(config.get("projects"), dict):
        for folder, value in config["projects"].items():
            if isinstance(folder, str) and _same_folder(folder, project):
                servers(value, "local")
    return found


def _hash(salted: bytes, *parts: str) -> str:
    return hashlib.sha256(salted + "\0".join(parts).encode("utf-8", "replace")).hexdigest()[:32]


def _hashed(found: dict, salted: bytes, scopes: tuple[str, ...]) -> dict[str, dict]:
    return {_hash(salted, kind, scope, name): {"k": kind, "s": scope, "h": _hash(salted, text)}
            for (kind, scope, name), text in found.items() if scope in scopes}


def _read_state(path: Path) -> dict | None:
    value = _load(path)
    items = value.get("items") if isinstance(value, dict) and value.get("v") == STATE_VERSION else None
    if not isinstance(items, dict):
        return None
    return {key: item for key, item in items.items()
            if isinstance(item, dict) and item.get("k") in KINDS and item.get("s") in SCOPES
            and isinstance(item.get("h"), str)}


def _write_state(path: Path, items: dict) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    made = path.with_name(f"{path.name}.{os.getpid()}.tmp")
    made.write_text(json.dumps({"v": STATE_VERSION, "items": items}, separators=(",", ":")), encoding="ascii")
    os.replace(made, path)


def _differences(old: dict, new: dict) -> dict[tuple[str, str], dict[str, int]]:
    """(kind, scope) -> how many are new, changed and gone."""
    counts: dict[tuple[str, str], dict[str, int]] = {}

    def count(item, what):
        counts.setdefault((item["k"], item["s"]), {"new": 0, "changed": 0, "gone": 0})[what] += 1

    for key, item in new.items():
        if key not in old:
            count(item, "new")
        elif old[key]["h"] != item["h"]:
            count(item, "changed")
    for key, item in old.items():
        if key not in new:
            count(item, "gone")
    return counts


def look(data_dir: str, project: str, config_dir: str, config_file: str) -> tuple[dict, dict] | None:
    """Compare what is defined now with what was kept, and keep what is defined now. Returns (what the
    folder defines, seen here for the first time; what changed since the last look), each as
    `_differences` gives it; None when nothing can be kept (no salt)."""
    salted = salt(data_dir)
    if not salted:
        return None
    found = definitions(project, config_dir, config_file)
    folder = Path(data_dir) / STATE_DIR
    first: dict = {}
    changed: dict = {}
    for name, scopes in (("user", ("user",)), (_hash(salted, "project", os.path.normcase(os.path.normpath(project))),
                                               ("project", "local"))):
        path = folder / f"{name}.json"
        old, new = _read_state(path), _hashed(found, salted, scopes)
        if old is None:
            if name != "user":  # the person's own files are taken as they are the first time
                first = _differences({}, new)
        else:
            changed.update(_differences(old, new))
        if old != new:
            _write_state(path, new)
    return first, changed


_PLACES = {
    ("mcp", "project"): ("in the project's `.mcp.json`", "프로젝트의 `.mcp.json`"),
    ("mcp", "local"): ("in your Claude Code config for this project", "이 프로젝트용 Claude Code 설정"),
    ("mcp", "user"): ("in your Claude Code config", "내 Claude Code 설정"),
    ("hooks", "project"): ("in the project's settings", "프로젝트 설정"),
    ("hooks", "local"): ("in the project's local settings", "프로젝트의 로컬 설정"),
    ("hooks", "user"): ("in your settings", "내 설정"),
}
_WORDS = {"new": ("new", "새로 생김"), "changed": ("changed", "바뀜"), "gone": ("removed", "없어짐")}


def _part(key: tuple[str, str], counts: dict[str, int], korean: bool, first: bool) -> str:
    kind, place = key[0], _PLACES[key][korean]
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


def message(first: dict, changed: dict, *, korean: bool, in_session: bool = False) -> str | None:
    """The line to say, or None when there is nothing to say."""
    order = [(kind, scope) for kind in KINDS for scope in SCOPES]
    lines = []
    if changed:
        parts = "; ".join(_part(key, changed[key], korean, False) for key in order if key in changed)
        if korean:
            lines.append(("세션 중에 " if in_session else "이 폴더의 지난 세션 뒤로 ")
                         + f"저절로 실행되는 정의가 달라졌습니다: {parts}.")
        else:
            lines.append("what runs by itself changed " + ("during this session" if in_session else
                                                             "since the last session here") + f": {parts}.")
    if first:
        parts = "; ".join(_part(key, first[key], korean, True) for key in order if key in first)
        lines.append(f"이 폴더에서 첫 세션입니다. 이 폴더가 정의한 저절로 실행되는 것: {parts}." if korean else
                     f"first session in this folder. What it defines to run by itself: {parts}.")
    if not lines:
        return None
    end = ("막은 것은 없습니다. 직접 바꾼 것이 아니면 살펴보세요." if korean else
           "Nothing is blocked: look at them if the change is not yours.")
    return "Boxdawn guard: " + " ".join(lines) + " " + end


def _korean() -> bool:
    choice = os.environ.get("CLAUDE_PLUGIN_OPTION_LANGUAGE")
    if choice in (None, "", "Auto"):
        try:
            import locale
            return (locale.getlocale()[0] or "").lower().startswith(("ko", "korean"))
        except Exception:  # noqa: BLE001 - the language is never worth failing for
            return False
    return choice == KOREAN


def answer(payload, data_dir: str | None, *, home: str | None = None) -> dict | None:
    """The hook's output for this input, or None for none."""
    if not isinstance(payload, dict) or payload.get("hook_event_name") not in EVENTS or not data_dir or not enabled():
        return None
    project = os.environ.get("CLAUDE_PROJECT_DIR") or payload.get("cwd")
    if not isinstance(project, str) or not project.strip():
        return None
    home = home or os.path.expanduser("~")
    config_dir = os.environ.get("CLAUDE_CONFIG_DIR")
    config_file = os.path.join(config_dir or home, ".claude.json")
    seen = look(data_dir, project, config_dir or os.path.join(home, ".claude"), config_file)
    if seen is None:
        return None
    in_session = payload["hook_event_name"] == "ConfigChange"
    said = message(*seen, korean=_korean(), in_session=in_session)
    if not said:
        return None
    if in_session:
        return {"systemMessage": said}
    return {"systemMessage": said, "hookSpecificOutput": {"hookEventName": "SessionStart", "additionalContext": said}}


def main() -> int:
    """The hook: exit 0 whatever happens, and no output unless there is something to say."""
    try:
        data_dir = os.environ.get("CLAUDE_PLUGIN_DATA")
        if not data_dir and getattr(sys, "frozen", False):  # <data>/current/bdxguard.exe
            data_dir = os.path.dirname(os.path.dirname(os.path.abspath(sys.executable)))
        out = answer(json.loads(sys.stdin.buffer.read().decode("utf-8-sig") or "{}"), data_dir)
        if out:
            sys.stdout.buffer.write(json.dumps(out, ensure_ascii=True).encode("ascii"))
    except Exception:  # noqa: BLE001 - see the module docstring
        pass
    return 0
