"""One line at the start of a session when an instruction file Claude Code reads here holds characters a
reader does not see.

Looked at: in the project, `CLAUDE.md`, `CLAUDE.local.md`, `AGENTS.md`, `.claude/CLAUDE.md`, the `.md`
files under `.claude/rules`, `.claude/agents` and `.claude/commands`, and each `SKILL.md` one folder
below `.claude/skills`; in Claude Code's own folder (`~/.claude`), `CLAUDE.md` and the same four folders.
The characters are those the call record names in a result (`call_log.hidden`): Unicode tags, direction
overrides and isolates, and eight or more zero-width characters in a row.

Not looked at: a `CLAUDE.md` in a folder above or below the project's, a file one of these pulls in with
`@`, a plugin's skills and agents, managed files, a file's bytes after the first `MOST_BYTES`, a file that
is not UTF-8, the files after the first `MOST_FILES`, and any instruction written in plain sight: this
finds a way of hiding text, not what a text asks for.

It tells; it does not ask and it stops nothing. On with `change_notice` (`definitions_seen`), and at a
session's start only. A file is said once: what was said is kept next to what `definitions_seen` keeps,
as salted hashes only (no name, path or text), and a file is said again when its bytes change and it
still holds such characters. With no whole salt nothing can be kept and nothing is said. The line names
a place and a number of files, never a file's name under a folder: a name is someone's text, and the
line is given to the agent too.

Standard library only. Never raises. It looks for `LOOK_SECONDS` at most and says what it found by then;
what it did not reach stays as it was kept.
"""
from __future__ import annotations

import hashlib
import json
import os
import time
from pathlib import Path

from boxdawn_guard.call_log import hidden, salt

STATE_VERSION = 1
STATE_DIR = "definitions"  # `definitions_seen.STATE_DIR`: its `_prune` clears what no session looked at
MOST_FILES = 300
MOST_BYTES = 1 << 20
LOOK_SECONDS = 2.0
DEPTH = 6
SCOPES = ("project", "user")
# id, whose, the path under the project or under Claude Code's folder, and how it is looked at: the one
# `file`, every `.md` below a folder, or each `SKILL.md` one folder below.
PLACES = (
    ("pc", "project", ("CLAUDE.md",), "file"),
    ("pl", "project", ("CLAUDE.local.md",), "file"),
    ("pa", "project", ("AGENTS.md",), "file"),
    ("pd", "project", (".claude", "CLAUDE.md"), "file"),
    ("pr", "project", (".claude", "rules"), "md"),
    ("ps", "project", (".claude", "skills"), "skill"),
    ("pg", "project", (".claude", "agents"), "md"),
    ("pm", "project", (".claude", "commands"), "md"),
    ("uc", "user", ("CLAUDE.md",), "file"),
    ("ur", "user", ("rules",), "md"),
    ("us", "user", ("skills",), "skill"),
    ("ug", "user", ("agents",), "md"),
    ("um", "user", ("commands",), "md"),
)
_WORDS = {
    "pc": ("the project's `CLAUDE.md`", "프로젝트의 `CLAUDE.md`"),
    "pl": ("the project's `CLAUDE.local.md`", "프로젝트의 `CLAUDE.local.md`"),
    "pa": ("the project's `AGENTS.md`", "프로젝트의 `AGENTS.md`"),
    "pd": ("the project's `.claude/CLAUDE.md`", "프로젝트의 `.claude/CLAUDE.md`"),
    "pr": ("the project's `.claude/rules`", "프로젝트의 `.claude/rules`"),
    "ps": ("the project's `.claude/skills`", "프로젝트의 `.claude/skills`"),
    "pg": ("the project's `.claude/agents`", "프로젝트의 `.claude/agents`"),
    "pm": ("the project's `.claude/commands`", "프로젝트의 `.claude/commands`"),
    "uc": ("your own `CLAUDE.md`", "내 `CLAUDE.md`"),
    "ur": ("your own `rules` folder", "내 `rules` 폴더"),
    "us": ("your own `skills` folder", "내 `skills` 폴더"),
    "ug": ("your own `agents` folder", "내 `agents` 폴더"),
    "um": ("your own `commands` folder", "내 `commands` 폴더"),
}
_KINDS = {"tags": ("Unicode tag characters", "Unicode 태그 글자"),
          "bidi": ("characters that turn the direction of text", "글 방향을 바꾸는 글자"),
          "zero_width_run": ("a run of zero-width characters", "폭 없는 글자가 길게 이어진 곳")}
_ONE_FILE = {pid for pid, _, _, how in PLACES if how == "file"}


def _hash(salted: bytes, *parts: str) -> str:
    return hashlib.sha256(salted + "\0".join(parts).encode("utf-8", "replace")).hexdigest()[:32]


def _files(root: str, how: str):
    """The files of one place, in a fixed order. Never raises: what cannot be listed is not there."""
    if how == "file":
        yield root
        return
    if how == "skill":
        try:
            names = sorted(os.listdir(root))
        except OSError:
            return
        for name in names:
            yield os.path.join(root, name, "SKILL.md")
        return
    base = root.rstrip("\\/").count(os.sep)
    for folder, folders, names in os.walk(root, onerror=lambda _: None):
        folders.sort()
        if folder.rstrip("\\/").count(os.sep) - base >= DEPTH:
            folders[:] = []
        for name in sorted(names):
            if name.lower().endswith(".md"):
                yield os.path.join(folder, name)


def _read_state(path: Path, check: str) -> dict:
    try:
        value = json.loads(path.read_bytes().decode("ascii"))
    except (OSError, ValueError, RecursionError):
        return {}
    items = value.get("items") if isinstance(value, dict) and value.get("v") == STATE_VERSION \
        and value.get("c") == check else None
    if not isinstance(items, dict):
        return {}
    return {key: item for key, item in items.items() if isinstance(item, str)}


def _write_state(path: Path, items: dict, check: str) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    made = path.with_name(f"{path.name}.{os.getpid()}.tmp")
    made.write_text(json.dumps({"v": STATE_VERSION, "c": check, "items": items}, separators=(",", ":")),
                    encoding="ascii")
    os.replace(made, path)


def look(data_dir: str, project: str, config_dir: str, *, later: list | None = None) -> dict:
    """The places holding a file with hidden characters that was not said as it is now: place id -> (how
    many files, the kinds of characters, in `call_log`'s order). What was found is kept: at once, or,
    given a list as `later`, when the caller runs the one function put in it (after its line is out)."""
    salted = salt(data_dir)
    if not salted:
        return {}
    check = _hash(salted, "check")
    end = time.monotonic() + LOOK_SECONDS
    found: dict[str, dict[str, tuple[str, str, list[str]]]] = {scope: {} for scope in SCOPES}
    reached: set[str] = set()
    whole = True
    for pid, scope, parts, how in PLACES:
        for path in _files(os.path.join(project if scope == "project" else config_dir, *parts), how):
            same = os.path.normcase(os.path.abspath(path))
            if same in reached:  # a project opened in the home folder: the same file by two ways
                continue
            if len(reached) >= MOST_FILES or time.monotonic() > end:
                whole = False
                break
            reached.add(same)
            try:
                with open(path, "rb") as file:
                    raw = file.read(MOST_BYTES)
            except OSError:
                continue
            kinds = hidden(raw.decode("utf-8", "replace"))
            if kinds:
                found[scope][_hash(salted, pid, same)] = (
                    pid, _hash(salted, hashlib.sha256(raw).hexdigest(), *kinds), kinds)
        if not whole:
            break
    folder = Path(data_dir) / STATE_DIR
    names = {"user": "hidden-user", "project": "hidden-" + _hash(
        salted, "project", os.path.normcase(os.path.normpath(project)))}
    told: dict[str, tuple[int, list[str]]] = {}
    seen: list[tuple[Path, dict, bool]] = []
    for scope in SCOPES:
        path = folder / f"{names[scope]}.json"
        old = _read_state(path, check)
        new = {key: value for key, (_, value, _) in found[scope].items()}
        for key, (pid, value, kinds) in found[scope].items():
            if old.get(key) != value:
                n, had = told.get(pid, (0, []))
                told[pid] = (n + 1, had + [k for k in kinds if k not in had])
        if not whole:  # what was not reached this time: as it was
            new = {**old, **new}
        seen.append((path, new, new != old))

    def keep_it() -> None:
        for path, new, differs in seen:
            try:
                if differs:
                    _write_state(path, new, check)
                elif new:
                    os.utime(path)  # looked at today
            except OSError:
                pass

    if not any(new or differs for _, new, differs in seen):
        return told  # nothing found and nothing kept: nothing to do afterwards
    if later is not None:
        later.append(keep_it)
    else:
        keep_it()
    return told


def message(told: dict, *, korean: bool) -> str | None:
    """The line to say, or None when there is nothing to say."""
    parts = []
    for pid, _, _, _ in PLACES:
        if pid not in told:
            continue
        n, kinds = told[pid]
        place = _WORDS[pid][korean]
        if pid not in _ONE_FILE:
            place = f"{place} 속 파일 {n} 개" if korean else f"{n} file{'s' * (n != 1)} in {place}"
        parts.append(place + " (" + ", ".join(_KINDS[k][korean] for k in _KINDS if k in kinds) + ")")
    if not parts:
        return None
    if korean:
        return ("Boxdawn guard: Claude Code 가 여기서 읽는 지시 파일에 읽는 사람 눈에 보이지 않는 글자가 있습니다: "
                + "; ".join(parts) + ". 막은 것은 없습니다. 직접 넣은 것이 아니면 그런 글자를 보여 주는 편집기로 "
                "살펴보세요.")
    return ("Boxdawn guard: instruction files Claude Code reads here hold characters a reader does not see: "
            + "; ".join(parts) + ". Nothing is blocked: look at them in an editor that shows such characters "
            "if they are not yours.")
