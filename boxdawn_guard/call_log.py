"""A record of the agent's tool calls that stays on this machine: which kind of tool, its name, when,
and a few facts about the call. Not what it said. The calls are those the plugin's hook names (see
`KINDS`, and every MCP tool): a tool with another name is not recorded.

On unless `call_log` is turned off in the plugin's settings. One JSON line per call that ran
(`PostToolUse`, `PostToolUseFailure`), written by a hook in the background that gives no decision.
No command, path, address, argument, prompt or result text has a place in a line: only names the
host gives (the tool, an MCP server), ids, values from closed sets, numbers, and a short hash of a
web address's host, salted with 32 random bytes kept outside the record's folder (`call_salt` in the
data folder, so that what copies the record does not take the salt with it): the same host gives the
same hash on this machine and no other, and with no salt to read there is no hash. Nothing here
opens a connection, and nothing reads this folder to send it.
Deny and ask decisions are in `judgment_log`, which this does not replace.

Day files under `${CLAUDE_PLUGIN_DATA}/calls/`; files older than KEEP_DAYS go when a new day's file
starts. Writing never raises. `bdxguard calls` prints a summary, and `bdxguard calls export` prints the
lines themselves, as JSON lines or as a table (`export`): to its output only, and only what a line may
hold (`EXPORT_COLUMNS`): a key added to a day file by hand does not come out, and of a value added by hand
only one of the shape its column has here (a name, a number, a kind of hidden character, a build's id).
Standard library only: this hook
runs at every call and must not load the judging code.

That the record is kept is said once for a data folder, at a session's start (`notice`, said by the
`definitions` hook): after an update that brings this record, or a first install, nothing else on the
screen says so. `TOLD_FILE` in the data folder keeps that it was said, written after the line is out.
Only Claude Code's manifest (`plugin/hooks/hooks.json`) has the line that says it, and the lines that
record: the manifests the other agents read (Factory Droid's, Antigravity's, the desktop's) have neither.
Grok Build's terminal runs Claude Code's plugin, so this record is written there too (`from_grok`).
In OpenCode 2 the plugin writes the same lines itself, with no process a call (`plugin-opencode/calls.js`):
a change to what a line holds here is one there too.

Only a hook is given the plugin's settings: `bdxguard calls`, run from a shell, is not. So the hooks
keep an empty `CALLS_OFF` file in the data folder while the record is turned off (`keep_off`: at a
session's start and at each call) and the summary reads that.
"""
from __future__ import annotations

import errno
import json
import os
import re
import sys
import time
from collections import Counter
from pathlib import Path

LOG_VERSION = 1
LOG_DIR = "calls"
SALT_FILE, SALT_BYTES = "call_salt", 32
TOLD_FILE = "call_log_told"  # empty: the line that says this record is kept was said
CALLS_OFF = "calls-off"  # empty: the record was turned off when a hook last ran
AGENT_HOST, GROK_HOST = "claude", "grok"  # the agent whose hook writes the line (`from_grok`)
CODEX_HOST = "codex"  # its hook names itself: `bdxguard codex-record`
HOST_MOST = 253
KEEP_DAYS = 30
DAY_FILE = re.compile(r"(\d{8})\.jsonl")
PHASES = {"PreToolUse": "pre", "PostToolUse": "post", "PostToolUseFailure": "post_failed"}
KINDS = {"Bash": "shell", "PowerShell": "shell", "Read": "file_read", "Grep": "search", "Glob": "search",
         "Write": "file_write", "Edit": "file_write", "MultiEdit": "file_write", "NotebookEdit": "file_write",
         "WebFetch": "web", "WebSearch": "web", "Agent": "agent", "Task": "agent", "Skill": "agent",
         "Workflow": "agent"}
# Grok Build's own names for the tools the manifest's matcher reaches there. The first two rows were seen in
# its hooks (grok 2.0.25, Windows); the others are from its guide, not seen.
GROK_KINDS = {"run_terminal_command": "shell", "read_file": "file_read", "grep": "search", "list_dir": "search",
              "write": "file_write", "search_replace": "file_write", "spawn_subagent": "agent",
              "hashline_read": "file_read", "hashline_grep": "search", "hashline_edit": "file_write",
              "web_search": "web", "web_fetch": "web",
              "Shell": "shell", "StrReplace": "file_write", "EditNotebook": "file_write",
              "Delete": "file_write"}
# OpenAI Codex CLI's names in its `PostToolUse` (0.174.0, Windows, 12-29), whose input has Claude Code's keys and
# `mcp__<server>__<tool>` for a server's tool. Its hook line takes every tool, so one that is not here gets no line.
# It has no event for a failure: a command that ends with another code than 0 comes as one that ran, and a patch
# that did not apply or a server's tool that gave an error does not come. It gives no time a call took.
CODEX_KINDS = {"Bash": "shell", "apply_patch": "file_write"}
_CODEX_PATCH_FILE = re.compile(r"^\*\*\* (?:(?:Add|Update|Delete) File|Move to): (.+?)\s*$", re.M)
EFFECTS = {"shell": "run", "file_read": "read", "search": "read", "file_write": "write", "web": "read",
           "agent": "run", "mcp": "unknown", "other": "unknown"}
_PATH_KEYS = ("file_path", "path", "notebook_path")
_GROK_PATH_KEYS = ("file_path", "target_file", "path", "target_directory", "target_notebook")
_NAME = re.compile(r"[A-Za-z0-9_.:-]{1,120}")  # a tool's or a server's name, an id, a mode: no free text
# Characters a reader does not see, by kind. Unicode tags, but not those that make the flag of England, Scotland or
# Wales out of a black flag (U+1F3F4, `gbeng`, `gbsct` or `gbwls` in tags, the end tag): the three that are drawn;
# direction overrides and isolates; zero-width characters only eight or more in a row: one alone is
# ordinary (a joiner in an emoji or in Persian, a mark at the start of a file).
_TAG = "[\U000E0000-\U000E007F]"
_FLAGS = "|".join("".join(chr(0xE0000 + ord(c)) for c in name) + "\U000E007F" for name in ("gbeng", "gbsct", "gbwls"))
_HIDDEN = (("tags", re.compile(f"(?<![\U0001F3F4\U000E0000-\U000E007F]){_TAG}|\U0001F3F4(?={_TAG})(?!(?:{_FLAGS})(?!{_TAG}))")),
           ("bidi", re.compile("[\u202A-\u202E\u2066-\u2069]")),
           ("zero_width_run", re.compile("[\u200B-\u200D\u2060-\u2064\uFEFF]{8,}")))
# What a fetcher may read another way than `urlsplit` does (`tool_policy.host_of` reads a URL the same way).
_ODD_IN_URL = re.compile(r"[\\\s\x00-\x1f\x7f]")
_BUILD_ID = re.compile(r"[0-9a-f]{7,40}")


def enabled() -> bool:
    return (os.environ.get("CLAUDE_PLUGIN_OPTION_CALL_LOG") or "").lower() not in ("false", "0", "no")


def keep_off(data_dir: str | None) -> None:
    """For the hooks: `CALLS_OFF` is in the data folder while the record is turned off, and is not
    while it is on. Never raises."""
    try:
        mark = Path(data_dir) / CALLS_OFF
        if enabled():
            if mark.exists():
                mark.unlink()
        elif mark.parent.is_dir() and not mark.exists():
            mark.write_bytes(b"")
    except Exception:  # noqa: BLE001 - see the module docstring
        pass


def is_off(data_dir: str | None) -> bool:
    """Whether the record is turned off, as far as can be told from here (see the module docstring)."""
    try:
        return not enabled() or (Path(data_dir) / CALLS_OFF).exists()
    except Exception:  # noqa: BLE001
        return not enabled()


def _off_by(data_dir: str | None) -> str:
    """What turned the record off: OpenCode and Codex have no settings for a plugin, so there the file does."""
    by_file = data_dir and (Path(data_dir).name == "opencode" or _codex_root())
    return f"the file `{CALLS_OFF}`" if by_file else "`call_log`"


def _name(value) -> str | None:
    return value if isinstance(value, str) and _NAME.fullmatch(value) else None


_NOTICE = (
    "Boxdawn guard: a record of the agent's tool calls is kept on this machine: which tool, when, and a few facts "
    "about the call (how long it took, whether it failed), not the command, path, address or result text; for a "
    "web fetch a salted hash of the host, for an MCP tool its server's and tool's name. It stays in the plugin's "
    f"data folder for {KEEP_DAYS} days and nothing sends it. `/boxdawn-guard:log` shows it; `call_log` in /plugin "
    "turns it off. This is said once.",
    "Boxdawn guard: 에이전트의 도구 호출을 이 PC 에 기록합니다: 어떤 도구를 언제 불렀는지와 호출에 관한 몇 가지 사실 "
    "(걸린 시간, 실패 여부) 만 적고, 명령·경로·주소·결과 글은 적지 않습니다. 웹 가져오기는 호스트의 소금 친 해시를, "
    "MCP 도구는 서버와 도구의 이름을 적습니다. 플러그인 데이터 폴더에 "
    f"{KEEP_DAYS} 일 동안 두며 어디에도 보내지 않습니다. `/boxdawn-guard:log` 로 볼 수 있고, /plugin 의 `call_log` 로 "
    "끕니다. 이 안내는 한 번만 나옵니다.")
# Grok Build does not hand the plugin's settings to its hooks: there `call_log` turns nothing off.
_GROK_NOTICE = (_NOTICE[0].replace("shows it; `call_log` in /plugin turns it off.", "shows it."),
                _NOTICE[1].replace("볼 수 있고, /plugin 의 `call_log` 로 끕니다.", "볼 수 있습니다."))


def notice(data_dir: str | None, korean: bool, grok: bool = False):
    """The line that says this record is kept, and the function that keeps that it was said (to run once
    the line is out: stopped before, the next session's start says it again). None when it was said, when
    the record is turned off, or with no data folder. Never raises."""
    if not data_dir:
        return None
    keep_off(data_dir)
    if not enabled():
        return None
    told = Path(data_dir) / TOLD_FILE
    try:
        if told.exists():
            return None
    except OSError:
        return None

    def keep_it() -> None:
        try:
            told.parent.mkdir(parents=True, exist_ok=True)
            told.write_bytes(b"")
        except OSError:
            pass

    return (_GROK_NOTICE if grok else _NOTICE)[bool(korean)], keep_it


def from_grok(payload: dict) -> bool:
    """A hook input from Grok Build: it sends the event under `hookEventName` too, in its own spelling."""
    event = payload.get("hookEventName")
    return isinstance(event, str) and event in ("session_start", "pre_tool_use", "post_tool_use", "post_tool_use_failure")


def _where(tool_input, cwd, keys=_PATH_KEYS) -> str:
    """Inside the project or outside it, by the path as text: nothing is looked up on disk."""
    path = next((tool_input[k] for k in keys if isinstance(tool_input.get(k), str) and tool_input[k].strip()),
                None) if isinstance(tool_input, dict) else None
    project = os.environ.get("CLAUDE_PROJECT_DIR") or (cwd if isinstance(cwd, str) else None)
    if path is None or not project or keys is _GROK_PATH_KEYS and path.strip().lower().startswith("file:"):
        return "unknown"
    base = cwd if isinstance(cwd, str) and cwd.strip() else project
    full = os.path.normcase(os.path.normpath(os.path.join(base, os.path.expanduser(path))))
    root = os.path.normcase(os.path.normpath(project))
    return "inside" if full == root or full.startswith(root.rstrip("\\/") + os.sep) else "outside"


def _where_patched(tool_input, cwd) -> str:
    """`_where` for the files Codex's `apply_patch` names: outside when one of them is."""
    patch = tool_input.get("command") if isinstance(tool_input, dict) else None
    places = {_where({"path": p}, cwd) for p in _CODEX_PATCH_FILE.findall(patch)} if isinstance(patch, str) else set()
    return next((place for place in ("outside", "unknown", "inside") if place in places), "unknown")


def salt(data_dir: str | None) -> bytes | None:
    """This machine's salt for host hashes, made at the first call for it; None when it cannot be read
    whole (then no hash is written: never an unsalted one)."""
    try:
        path = Path(data_dir) / SALT_FILE
        if not path.exists():
            _make_salt(path)
        value = path.read_bytes()
    except Exception:  # noqa: BLE001 - see the module docstring
        return None
    return value if len(value) == SALT_BYTES else None


def _make_salt(path: Path) -> None:
    """Put a whole salt at `path` or nothing: written beside it first, then given its name only if
    nothing has that name (another call may be making one at the same moment; the first stays)."""
    made = path.with_name(f"{path.name}.{os.getpid()}.{os.urandom(4).hex()}.tmp")
    fd = os.open(made, os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_BINARY", 0), 0o600)
    try:
        try:
            done = os.write(fd, os.urandom(SALT_BYTES)) == SALT_BYTES
        finally:
            os.close(fd)
        if done:
            try:
                os.link(made, path)  # fails where there is one already
            except FileExistsError:
                pass
            except OSError:
                if os.name == "nt":  # no links on this disk: on Windows a rename does not replace either
                    os.rename(made, path)
    finally:
        try:
            os.unlink(made)
        except OSError:
            pass


def salt_spoiled(data_dir: str | None) -> bool:
    """Whether there is a salt file that is not a whole salt: it is left as it is, and no host hash is kept."""
    try:
        return os.path.getsize(Path(data_dir) / SALT_FILE) != SALT_BYTES
    except (OSError, TypeError):
        return False


def host_hash(host: str, salted: bytes | None) -> str | None:
    """The hash a line keeps for this host name; a rule's host hashed the same way can be counted."""
    if not salted or len(salted) != SALT_BYTES or not isinstance(host, str) or not host:
        return None
    import hashlib
    return hashlib.sha256(salted + host.lower().rstrip(".").encode("utf-8", "replace")).hexdigest()[:16]


def web_host(url) -> str | None:
    """The host a fetch of `url` goes to, in lower case with no dot at its end; None when it cannot be
    told for sure: not http or https, or written in a way two readers may take differently (a
    backslash, a blank, a control character, `%` or a letter outside ASCII in the host, too long)."""
    if not isinstance(url, str) or _ODD_IN_URL.search(url):
        return None
    from urllib.parse import urlsplit
    try:
        parts = urlsplit(url)
        host = parts.hostname
    except ValueError:
        return None
    if parts.scheme.lower() not in ("http", "https") or not host or "%" in host:
        return None
    if not host.isascii() or len(host) > HOST_MOST:
        return None
    return host.lower().rstrip(".") or None


def _host_hash(url, salted: bytes | None) -> str | None:
    host = web_host(url) if salted else None
    return host_hash(host, salted) if host else None


def hidden(text: str) -> list[str]:
    """Which kinds of characters a reader does not see are in `text` (`_HIDDEN`), in a fixed order."""
    return [kind for kind, found in _HIDDEN if found.search(text)]


def entry(payload, *, build: str | None = None, now: float, salted: bytes | None = None,
          host: str = AGENT_HOST) -> dict | None:
    """The line for this hook input, or None when it is not a tool call's. `salted`: this machine's
    salt (`salt`); without it a web call's line has no `host`. `host`: the agent whose hook this is."""
    if not isinstance(payload, dict):
        return None
    phase, tool = PHASES.get(payload.get("hook_event_name")), _name(payload.get("tool_name"))
    if phase is None or tool is None:
        return None
    codex = host == CODEX_HOST
    kind = "mcp" if tool.startswith("mcp__") else (CODEX_KINDS if codex else KINDS).get(tool, "other")
    if codex and kind == "other":
        return None
    tool_input = payload.get("tool_input")
    grok, grok_server = from_grok(payload), None
    if grok:
        kind = GROK_KINDS.get(tool, kind)
        # An MCP call is named `<server>__<tool>`, with exactly one `__`, and its input holds that name again.
        if kind == "other" and tool.count("__") == 1 and isinstance(tool_input, dict) and tool_input.get("tool_name") == tool:
            kind, grok_server = "mcp", tool.split("__")[0]
    # `t` to the millisecond: the hooks of two calls run in the background and may write out of order.
    line = {"v": LOG_VERSION, "t": round(now, 3), "agent_host": GROK_HOST if grok else host, "phase": phase, "kind": kind,
            "tool": tool, "effect": EFFECTS[kind]}
    if kind == "mcp":
        given = payload.get("mcp_server") if isinstance(payload.get("mcp_server"), dict) else {}
        parts = tool.split("__")
        server = _name(given.get("name")) or grok_server or (parts[1] if len(parts) > 2 and parts[1] else None)
        if server:
            line["server"] = server
        if _name(given.get("source")):
            line["server_from"] = given["source"]
    if codex and kind == "file_write":
        line["where"] = _where_patched(tool_input, payload.get("cwd"))
    elif kind in ("file_read", "file_write", "search"):
        line["where"] = _where(tool_input, payload.get("cwd"), _GROK_PATH_KEYS if grok else _PATH_KEYS)
    elif kind == "web":
        line["where"] = "remote"
        hashed = _host_hash(tool_input.get("url"), salted) if isinstance(tool_input, dict) else None
        if hashed:
            line["host"] = hashed
    # Where text from outside the project comes into the conversation from, with this call.
    if kind in ("web", "mcp"):
        line["from"] = kind
    elif kind in ("file_read", "search") and line["where"] == "outside":
        line["from"] = "file_outside"
    # `agent_type` is not kept: a subagent's type may be a name its author wrote.
    for key, name in (("session_id", "session"), ("prompt_id", "prompt"), ("tool_use_id", "call"),
                      ("agent_id", "agent"), ("permission_mode", "mode")):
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
            kinds = hidden(text)
            if kinds:
                line["hidden"] = kinds
        elif phase == "post_failed" and isinstance(payload.get("error"), str) and hidden(payload["error"]):
            line["hidden"] = hidden(payload["error"])  # what a failed call said goes to the agent too
    if build:
        line["build"] = build
    return line


def _build_id(folder: Path) -> str | None:
    try:
        text = (folder / "BUILD_ID").read_text(encoding="ascii").strip()
    except (OSError, UnicodeDecodeError):
        return None
    return text if _BUILD_ID.fullmatch(text) else None


def record(data_dir: str | None, payload, *, now: float | None = None, host: str = AGENT_HOST) -> bool:
    """Append this call's line; True when one was written. Never raises."""
    try:
        if not data_dir:
            return False
        if host == CODEX_HOST:  # no settings there: the person makes the file, and this only reads it
            if (Path(data_dir) / CALLS_OFF).exists():
                return False
        else:
            keep_off(data_dir)
            if not enabled():
                return False
        now = time.time() if now is None else now
        if entry(payload, now=now, host=host) is None:
            return False
        folder = Path(data_dir) / LOG_DIR
        folder.mkdir(parents=True, exist_ok=True)
        program = Path(sys.executable).parent if host == CODEX_HOST else Path(data_dir) / "current"
        line = entry(payload, build=_build_id(program), now=now, salted=salt(data_dir), host=host)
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
    return list(each(data_dir))


def each(data_dir: str | None, first_day: str | None = None):
    """The lines `read` gives, one at a time and in its order: a day's file is in memory, not the record.
    `first_day` (`20261227`): the day files before it are not opened."""
    folder = Path(data_dir) / LOG_DIR if data_dir else None
    if folder is None or not folder.is_dir():
        return
    for p in sorted(p for p in folder.iterdir() if DAY_FILE.fullmatch(p.name)):
        if first_day and p.name[:8] < first_day:
            continue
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
                yield line


def show(data_dir: str | None) -> str:
    # Counted as the lines are read: the record of thirty days is not held at once.
    calls = with_hidden = in_codex = 0
    kinds, failed, brought, held, servers, tools = (Counter() for _ in range(6))
    for line in each(data_dir):
        if line["phase"] == "pre":
            continue
        calls += 1
        in_codex += line.get("agent_host") == CODEX_HOST
        kinds[line["kind"]] += 1
        if line["phase"] == "post_failed":
            failed[line["kind"]] += 1
        if isinstance(line.get("from"), str):
            brought[line["from"]] += 1
        if isinstance(line.get("hidden"), list):
            held.update(kind for kind in line["hidden"] if isinstance(kind, str))
        if line.get("hidden"):
            with_hidden += 1
        if isinstance(line.get("server"), str):
            servers[line["server"]] += 1
        tools[line["tool"]] += 1
    out = [f"Boxdawn guard: tool calls recorded on this machine, last {KEEP_DAYS} days.",
           "No command, path, address or result text is kept: only which tool, when, and a few facts about the call.",
           ""]
    off = is_off(data_dir)
    by = _off_by(data_dir)
    if not calls:
        return "\n".join(out + [f"The record is turned off ({by})." if off else "Nothing recorded yet.", ""])
    if off:
        out += [f"The record is turned off ({by}): nothing new is written. These were recorded before.", ""]
    out.append(f"{calls} calls")
    for kind, n in kinds.most_common():
        out.append(f"  {n:>7}  {kind:<10}" + (f"  ({failed[kind]} failed)" if failed[kind] else ""))
    if in_codex:
        out.append("Codex CLI does not say which calls failed: a command that failed is counted as one that ran, and "
                   "a patch that did not apply or an MCP call that failed is not here.")
    out += ["", f"{sum(brought.values())} brought text in from outside the project"
                + "".join(f", {brought[k]} {k}" for k in ("web", "mcp", "file_outside") if brought[k])]
    out.append(f"{with_hidden} results held characters a reader does not see"
               + "".join(f", {held[k]} {k}" for k, _ in _HIDDEN if held[k]))
    if salt_spoiled(data_dir):
        out += ["", f"The salt file (`{SALT_FILE}` in the data folder) is not whole: it is left as it is, and no "
                    "host hash is kept."]
    if servers:
        out += ["", "MCP servers"] + [f"  {n:>7}  {name}" for name, n in servers.most_common(20)]
    out += ["", "Tools"] + [f"  {n:>7}  {name}" for name, n in tools.most_common(20)]
    return "\n".join(out + [""])


def _codex_root() -> str | None:
    """Codex's plugin folder when this program runs from there (`<root>/dist/<build>/bdxguard`)."""
    root = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(sys.executable))))
    codex = getattr(sys, "frozen", False) and os.path.isfile(os.path.join(root, ".codex-plugin", "plugin.json"))
    return root if codex else None


def _data_dir() -> str | None:
    data_dir = os.environ.get("CLAUDE_PLUGIN_DATA")
    if not data_dir and _codex_root():
        from boxdawn_guard.codex_hook import plugin_data
        return plugin_data(_codex_root())
    if not data_dir and getattr(sys, "frozen", False):  # <data>/current/bdxguard.exe
        data_dir = os.path.dirname(os.path.dirname(os.path.abspath(sys.executable)))
        if os.path.basename(data_dir).startswith("oc-") and os.path.isfile(os.path.join(data_dir, "package.json")):
            # OpenCode's plugin has it in this OS's npm package (`@boxdawn/oc-<os>-<cpu>/bin/bdxguard`), and
            # writes the lines itself (`plugin-opencode/calls.js`).
            from boxdawn_guard.opencode_hook import data_dir as opencode_data
            data_dir = opencode_data()
    return data_dir


def _cli(argv: list[str]) -> int:
    if argv == ["record"]:
        # The hook: no decision, and exit 0 whatever happens. Its one output is a line to the agent about hidden
        # text in the result (`result_notice`), which has its own setting.
        try:
            payload, data_dir = json.loads(sys.stdin.buffer.read().decode("utf-8-sig") or "{}"), _data_dir()
            record(data_dir, payload)
            from boxdawn_guard.result_notice import notice as result_notice
            line = result_notice(payload, data_dir)
            if line:
                print(json.dumps({"hookSpecificOutput": {"hookEventName": payload["hook_event_name"], "additionalContext": line}}))
        except Exception:  # noqa: BLE001 - see the module docstring
            pass
        return 0
    if argv == ["codex-record"]:
        # The same from Codex. With no data folder named, nothing is written. The project is the input's `cwd`:
        # a Codex started inside Claude Code has that one's folder in its environment.
        try:
            os.environ.pop("CLAUDE_PROJECT_DIR", None)
            record(os.environ.get("CLAUDE_PLUGIN_DATA"), json.loads(sys.stdin.buffer.read().decode("utf-8-sig") or "{}"),
                   host=CODEX_HOST)
        except Exception:  # noqa: BLE001 - see the module docstring
            pass
        return 0
    if argv[:2] == ["calls", "export"]:
        return _export_cli(argv[2:])
    if argv != ["calls"]:
        print("usage: bdxguard calls", file=sys.stderr)
        return 2
    sys.stdout.write(show(_data_dir()))
    return 0


# What a line of the record may hold, in the order a row is written out: names (`_NAME`), numbers, and
# the kinds of `_HIDDEN`. Anything else in a day file (a key or a value someone added) is not written out.
EXPORT_NAMES = ("agent_host", "phase", "kind", "tool", "effect", "where", "from", "server", "server_from", "host",
                "session", "prompt", "call", "agent", "mode", "build")
EXPORT_NUMBERS = ("v", "t", "took_ms", "chars")
EXPORT_COLUMNS = ("v", "t", "agent_host", "phase", "kind", "tool", "effect", "where", "from", "server", "server_from",
                  "host", "session", "prompt", "call", "agent", "mode", "took_ms", "chars", "hidden", "build")
_EXPORT_USAGE = ("usage: bdxguard calls export [jsonl|csv] [--since YYYY-MM-DD]\n"
                 "    --since: the lines from that day on; the day is a day of UTC, as the day files are")
_NO_DAY_FILE = "99999999"  # the first day to open when `--since` is later than a day can be told here


def export_rows(data_dir: str | None, since: float | None = None):
    """The record's lines as they may be written out, one at a time: `EXPORT_COLUMNS` only, each value in
    the shape the record gives it. `since`: only the lines at or after this time, and a day's file is the
    day of UTC its lines were written on, so the files of the days before are not opened."""
    kinds = {kind for kind, _ in _HIDDEN}
    first_day = None
    if since is not None:
        try:
            first_day = time.strftime("%Y%m%d", time.gmtime(max(since, 0)))
        except (OverflowError, OSError, ValueError):  # Windows tells no day after the year 3000
            first_day = _NO_DAY_FILE
    for line in each(data_dir, first_day):
        row = {}
        for key in EXPORT_COLUMNS:
            value = line.get(key)
            if key in EXPORT_NUMBERS:
                if type(value) in (int, float) and value == value and abs(value) < 2**53:
                    row[key] = value
            elif key == "hidden":
                if isinstance(value, list):
                    held = [k for k in value if isinstance(k, str) and k in kinds]
                    if held:
                        row[key] = held
            elif key == "build":
                if isinstance(value, str) and _BUILD_ID.fullmatch(value):  # as it is written (`_build`)
                    row[key] = value
            elif _name(value):
                row[key] = value
        if since is not None and not row.get("t", -1) >= since:
            continue
        yield row


def export_texts(data_dir: str | None, how: str = "jsonl", since: float | None = None):
    """The record as `jsonl` or `csv`, a row's text at a time (the table's head row first): for the caller
    to print as it comes, so that the record is not held. Nothing is written or sent here."""
    rows = export_rows(data_dir, since)
    if how == "jsonl":
        for row in rows:
            yield json.dumps(row, separators=(",", ":")) + "\n"
        return
    import csv
    import io
    out = io.StringIO()
    table = csv.writer(out, lineterminator="\n")
    table.writerow(EXPORT_COLUMNS)
    yield out.getvalue()
    for row in rows:
        cells = []
        for key in EXPORT_COLUMNS:
            value = row.get(key, "")
            if isinstance(value, list):
                value = ";".join(value)
            elif isinstance(value, str) and value[:1] in ("=", "+", "-", "@"):
                value = "'" + value  # a table program would read it as a formula
            cells.append(value)
        out.seek(0)
        out.truncate()
        table.writerow(cells)
        yield out.getvalue()


def export(data_dir: str | None, how: str = "jsonl", since: float | None = None) -> str:
    """`export_texts` as one text."""
    return "".join(export_texts(data_dir, how, since))


def _reader_closed(e: OSError, out, windows: bool) -> bool:
    """Whether a failed write to `out` is its reader having closed. Windows says "invalid argument" of a
    pipe that is closed, and of other things too: it is taken for a closed reader only where `out` is a
    pipe, so that a file or a device that cannot be written to is not passed over in silence."""
    if isinstance(e, BrokenPipeError) or windows and e.errno == errno.EPIPE:
        return True
    if not windows or e.errno != errno.EINVAL:
        return False
    try:
        import stat
        return stat.S_ISFIFO(os.fstat(out.fileno()).st_mode)
    except (OSError, ValueError, AttributeError):
        return False


def _export_cli(args: list[str]) -> int:
    how, since = "jsonl", None
    try:
        if args[:1] and args[0] in ("jsonl", "csv"):
            how, args = args[0], args[1:]
        if args:
            flag, day = args
            if flag != "--since" or not re.fullmatch(r"\d{4}-\d{2}-\d{2}", day):
                raise ValueError(day)
            import calendar
            since = calendar.timegm(time.strptime(day, "%Y-%m-%d"))  # the day files are days of UTC
    except ValueError:
        print(_EXPORT_USAGE, file=sys.stderr)
        return 2
    data_dir = _data_dir()
    rows = -1 if how == "csv" else 0  # the table's head row is not one
    try:
        for text in export_texts(data_dir, how, since):
            sys.stdout.buffer.write(text.encode("ascii", "backslashreplace"))
            rows += 1
        sys.stdout.buffer.flush()
    except OSError as e:
        # The reader has what it wanted and closed (`… | head`): nothing failed, so nothing is said and it
        # ends with 0. Windows says "invalid argument" of a pipe that is closed. What is still held to be
        # written goes nowhere, so that the end of the program does not try the pipe again.
        if not _reader_closed(e, sys.stdout, os.name == "nt"):
            raise
        try:
            os.dup2(os.open(os.devnull, os.O_WRONLY), sys.stdout.fileno())
        except (OSError, ValueError):
            pass
        return 0
    if is_off(data_dir):
        print(f"The record is turned off ({_off_by(data_dir)}): nothing new is written.", file=sys.stderr)
    if not rows:
        print("Nothing recorded.", file=sys.stderr)
    return 0
