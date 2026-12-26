"""A record of every tool call of the agent that stays on this machine: which kind of tool, its name,
when, and a few facts about the call. Not what it said.

On unless `call_log` is turned off in the plugin's settings. One JSON line per call that ran
(`PostToolUse`, `PostToolUseFailure`), written by a hook in the background that gives no decision.
No command, path, address, argument, prompt or result text has a place in a line: only names the
host gives (the tool, an MCP server), ids, values from closed sets, numbers, and a short hash of a
web address's host, salted with 32 random bytes kept beside the record (`calls/salt`): the same host
gives the same hash on this machine and no other, and with no salt to read there is no hash. Nothing here opens a connection, and nothing reads this folder to send it.
Deny and ask decisions are in `judgment_log`, which this does not replace.

Day files under `${CLAUDE_PLUGIN_DATA}/calls/`; files older than KEEP_DAYS go when a new day's file
starts. Writing never raises. `bdxguard calls` prints a summary. Standard library only: this hook
runs at every call and must not load the judging code.
"""
from __future__ import annotations

import json
import os
import re
import sys
import time
from collections import Counter
from pathlib import Path

LOG_VERSION = 1
LOG_DIR = "calls"
SALT_FILE, SALT_BYTES = "salt", 32
KEEP_DAYS = 30
DAY_FILE = re.compile(r"(\d{8})\.jsonl")
PHASES = {"PreToolUse": "pre", "PostToolUse": "post", "PostToolUseFailure": "post_failed"}
KINDS = {"Bash": "shell", "PowerShell": "shell", "Read": "file_read", "Grep": "search", "Glob": "search",
         "Write": "file_write", "Edit": "file_write", "MultiEdit": "file_write", "NotebookEdit": "file_write",
         "WebFetch": "web", "WebSearch": "web", "Agent": "agent", "Task": "agent", "Skill": "agent",
         "Workflow": "agent"}
EFFECTS = {"shell": "run", "file_read": "read", "search": "read", "file_write": "write", "web": "read",
           "agent": "run", "mcp": "unknown", "other": "unknown"}
_PATH_KEYS = ("file_path", "path", "notebook_path")
_NAME = re.compile(r"[A-Za-z0-9_.:-]{1,120}")  # a tool's or a server's name, an id, a mode: no free text
# Characters a reader does not see: Unicode tags, direction overrides and isolates, zero-width ones.
_HIDDEN = re.compile("[\U000E0000-\U000E007F\u202A-\u202E\u2066-\u2069\u200B-\u200D\u2060\uFEFF]")
_BUILD_ID = re.compile(r"[0-9a-f]{7,40}")


def enabled() -> bool:
    return (os.environ.get("CLAUDE_PLUGIN_OPTION_CALL_LOG") or "").lower() not in ("false", "0", "no")


def _name(value) -> str | None:
    return value if isinstance(value, str) and _NAME.fullmatch(value) else None


def _where(tool_input, cwd) -> str:
    """Inside the project or outside it, by the path as text: nothing is looked up on disk."""
    path = next((tool_input[k] for k in _PATH_KEYS if isinstance(tool_input.get(k), str) and tool_input[k].strip()),
                None) if isinstance(tool_input, dict) else None
    project = os.environ.get("CLAUDE_PROJECT_DIR") or (cwd if isinstance(cwd, str) else None)
    if path is None or not project:
        return "unknown"
    base = cwd if isinstance(cwd, str) and cwd.strip() else project
    full = os.path.normcase(os.path.normpath(os.path.join(base, os.path.expanduser(path))))
    root = os.path.normcase(os.path.normpath(project))
    return "inside" if full == root or full.startswith(root.rstrip("\\/") + os.sep) else "outside"


def salt(data_dir: str | None) -> bytes | None:
    """This machine's salt for host hashes, made at the first call for it; None when it cannot be read
    whole (then no hash is written: never an unsalted one)."""
    try:
        path = Path(data_dir) / LOG_DIR / SALT_FILE
        try:
            fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_BINARY", 0), 0o600)
        except FileExistsError:
            pass
        else:
            try:
                os.write(fd, os.urandom(SALT_BYTES))
            finally:
                os.close(fd)
        value = path.read_bytes()
    except Exception:  # noqa: BLE001 - see the module docstring
        return None
    return value if len(value) == SALT_BYTES else None


def host_hash(host: str, salted: bytes | None) -> str | None:
    """The hash a line keeps for this host name; a rule's host hashed the same way can be counted."""
    if not salted or len(salted) != SALT_BYTES or not isinstance(host, str) or not host:
        return None
    import hashlib
    return hashlib.sha256(salted + host.lower().encode("utf-8", "replace")).hexdigest()[:16]


def _host_hash(url, salted: bytes | None) -> str | None:
    if not isinstance(url, str) or not salted:
        return None
    from urllib.parse import urlsplit
    try:
        host = urlsplit(url).hostname
    except ValueError:
        return None
    return host_hash(host, salted) if host else None


def entry(payload, *, build: str | None = None, now: float, salted: bytes | None = None) -> dict | None:
    """The line for this hook input, or None when it is not a tool call's. `salted`: this machine's
    salt (`salt`); without it a web call's line has no `host`."""
    if not isinstance(payload, dict):
        return None
    phase, tool = PHASES.get(payload.get("hook_event_name")), _name(payload.get("tool_name"))
    if phase is None or tool is None:
        return None
    kind = "mcp" if tool.startswith("mcp__") else KINDS.get(tool, "other")
    tool_input = payload.get("tool_input")
    # `t` to the millisecond: the hooks of two calls run in the background and may write out of order.
    line = {"v": LOG_VERSION, "t": round(now, 3), "phase": phase, "kind": kind, "tool": tool, "effect": EFFECTS[kind]}
    if kind == "mcp":
        given = payload.get("mcp_server") if isinstance(payload.get("mcp_server"), dict) else {}
        parts = tool.split("__")
        server = _name(given.get("name")) or (parts[1] if len(parts) > 2 and parts[1] else None)
        if server:
            line["server"] = server
        if _name(given.get("source")):
            line["server_from"] = given["source"]
    if kind in ("file_read", "file_write", "search"):
        line["where"] = _where(tool_input, payload.get("cwd"))
    elif kind == "web":
        line["where"] = "remote"
        host = _host_hash(tool_input.get("url"), salted) if isinstance(tool_input, dict) else None
        if host:
            line["host"] = host
    # Text from outside the project comes into the conversation with this call.
    line["outside_in"] = kind in ("web", "mcp") or (kind in ("file_read", "search") and line["where"] == "outside")
    for key, name in (("session_id", "session"), ("prompt_id", "prompt"), ("tool_use_id", "call"),
                      ("agent_id", "agent"), ("agent_type", "agent_type"), ("permission_mode", "mode")):
        if _name(payload.get(key)):
            line[name] = payload[key]
    if phase != "pre":
        took = payload.get("duration_ms")
        if type(took) in (int, float) and 0 <= took < 2**32:
            line["took_ms"] = int(took)
        if phase == "post" and "tool_response" in payload:
            response = payload["tool_response"]
            text = response if isinstance(response, str) else json.dumps(response, ensure_ascii=False, default=str)
            line["chars"] = len(text)
            line["hidden"] = bool(_HIDDEN.search(text))
    if build:
        line["build"] = build
    return line


def _build_id(data_dir: str) -> str | None:
    try:
        text = (Path(data_dir) / "current" / "BUILD_ID").read_text(encoding="ascii").strip()
    except (OSError, UnicodeDecodeError):
        return None
    return text if _BUILD_ID.fullmatch(text) else None


def record(data_dir: str | None, payload, *, now: float | None = None) -> bool:
    """Append this call's line; True when one was written. Never raises."""
    try:
        if not data_dir or not enabled():
            return False
        now = time.time() if now is None else now
        if entry(payload, now=now) is None:
            return False
        folder = Path(data_dir) / LOG_DIR
        folder.mkdir(parents=True, exist_ok=True)
        line = entry(payload, build=_build_id(data_dir), now=now, salted=salt(data_dir))
        path = folder / f"{time.strftime('%Y%m%d', time.gmtime(now))}.jsonl"
        if not path.exists():
            prune(data_dir, now=now)
        raw = (json.dumps(line, separators=(",", ":")) + "\n").encode("ascii")
        from boxdawn_guard.append_only import open_append
        fd = open_append(path)
        try:
            return os.write(fd, raw) == len(raw)
        finally:
            os.close(fd)
    except Exception:  # noqa: BLE001 - see the module docstring
        return False


def prune(data_dir: str | None, *, now: float | None = None) -> None:
    """Delete day files older than KEEP_DAYS. Never raises."""
    try:
        folder = Path(data_dir) / LOG_DIR if data_dir else None
        if folder is None or not folder.is_dir():
            return
        now = time.time() if now is None else now
        cutoff = time.strftime("%Y%m%d", time.gmtime(now - KEEP_DAYS * 86400))
        for p in folder.iterdir():
            m = DAY_FILE.fullmatch(p.name)
            if m and m.group(1) < cutoff:
                p.unlink(missing_ok=True)
    except Exception:  # noqa: BLE001 - see the module docstring
        pass


def read(data_dir: str | None) -> list[dict]:
    """The lines kept, by day and then as written: within a day that is not the order the calls ran in
    (their hooks run in the background), so nothing here reads an order from it or from `t`. A line
    that is not one of this record's is left out."""
    lines: list[dict] = []
    folder = Path(data_dir) / LOG_DIR if data_dir else None
    if folder is None or not folder.is_dir():
        return lines
    for p in sorted(p for p in folder.iterdir() if DAY_FILE.fullmatch(p.name)):
        try:
            rows = p.read_text(encoding="ascii", errors="replace").splitlines()
        except OSError:
            continue
        for row in rows:
            try:
                line = json.loads(row)
            except ValueError:
                continue
            if isinstance(line, dict) and line.get("v") == LOG_VERSION and line.get("phase") in PHASES.values() \
                    and isinstance(line.get("kind"), str) and isinstance(line.get("tool"), str):
                lines.append(line)
    return lines


def show(data_dir: str | None) -> str:
    lines = [line for line in read(data_dir) if line["phase"] != "pre"]
    out = [f"Boxdawn guard: tool calls recorded on this machine, last {KEEP_DAYS} days.",
           "No command, path, address or result text is kept: only which tool, when, and a few facts about the call.",
           ""]
    if not lines:
        return "\n".join(out + ["Nothing recorded yet." if enabled() else "The record is turned off (`call_log`).", ""])
    kinds = Counter(line["kind"] for line in lines)
    out.append(f"{len(lines)} calls")
    for kind, n in kinds.most_common():
        failed = sum(1 for line in lines if line["kind"] == kind and line["phase"] == "post_failed")
        out.append(f"  {n:>7}  {kind:<10}" + (f"  ({failed} failed)" if failed else ""))
    brought = [line for line in lines if line.get("outside_in")]
    out += ["", f"{len(brought)} brought text in from outside the project (web, MCP, files outside it)",
            f"{sum(1 for line in lines if line.get('hidden'))} results held characters a reader does not see"]
    servers = Counter(line["server"] for line in lines if isinstance(line.get("server"), str))
    if servers:
        out += ["", "MCP servers"] + [f"  {n:>7}  {name}" for name, n in servers.most_common(20)]
    tools = Counter(line["tool"] for line in lines)
    out += ["", "Tools"] + [f"  {n:>7}  {name}" for name, n in tools.most_common(20)]
    return "\n".join(out + [""])


def _data_dir() -> str | None:
    data_dir = os.environ.get("CLAUDE_PLUGIN_DATA")
    if not data_dir and getattr(sys, "frozen", False):  # <data>/current/bdxguard.exe
        data_dir = os.path.dirname(os.path.dirname(os.path.abspath(sys.executable)))
    return data_dir


def _cli(argv: list[str]) -> int:
    if argv == ["record"]:
        # The hook: no decision, no output, and exit 0 whatever happens.
        try:
            record(_data_dir(), json.loads(sys.stdin.buffer.read().decode("utf-8-sig") or "{}"))
        except Exception:  # noqa: BLE001 - see the module docstring
            pass
        return 0
    if argv != ["calls"]:
        print("usage: bdxguard calls", file=sys.stderr)
        return 2
    sys.stdout.write(show(_data_dir()))
    return 0
