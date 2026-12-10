"""Whether a recursive `grep` would read a secret file: a look, on disk, at the folders it searches.

For a host whose hook cannot leave such files out of the search (`command_hook._grep_without_secrets`
does where it can). Only names are looked at, and only under what this search is given: the project
around it may hold a `.env` the search does not reach. What the line's own `--include`, `--exclude`
and `--exclude-dir` leave out does not count. Links under a searched folder are not followed.
"""
from __future__ import annotations

import contextvars
import fnmatch
import glob
import os
import re
import time
from collections import deque
from contextlib import contextmanager
from typing import Optional

from boxdawn_guard import secret_files

MOST = 20_000  # files and folders looked at for one line
SECONDS = 1.0  # spent on them, for one line
NOT_KNOWN = "?"  # more than that, or a place known only at run time
_NOT_WALKED = frozenset({".git", "node_modules"})
_LOOPS = frozenset({"for_statement", "c_style_for_statement", "while_statement"})
_IN_TURN = frozenset({"program", "subshell", "compound_statement", "do_group"})  # `cd x; grep …`, or a new line
# Secret in any folder: what may be among the files not looked at.
_ANYWHERE = tuple(n for n in secret_files._GLOB_TRIES if secret_files.is_secret(n))
_GLOB = re.compile(r"[*?\[]")
_DOUBTFUL = re.compile(r"[\\/]|\[[\^\[]")  # a glob `grep` may read otherwise than `fnmatch`


class _Line:
    def __init__(self) -> None:
        self.most, self.seconds, self.found = MOST, SECONDS, {}


_LINE: contextvars.ContextVar[Optional[_Line]] = contextvars.ContextVar("bdx_grep_walk", default=None)


@contextmanager
def one_line():
    """The limits are for all that is judged in here: every search of a line, each time the line is read.
    A search already looked at is not looked at again. Outside, each search has its own."""
    token = _LINE.set(_Line())
    try:
        yield
    finally:
        _LINE.reset(token)


def look(judge, node, name: str, args: list, depth: int) -> Optional[str]:
    """A secret file this command would read by searching folders, `NOT_KNOWN`, or None."""
    run, rest = judge._final(name, args)
    run = (run or "").rsplit("/", 1)[-1].lower()
    if run not in secret_files.GREPS:
        return None
    recursive, paths, _, filters = secret_files.grep_reads(rest)
    if not recursive and run != "rgrep":
        return None
    if name.rsplit("/", 1)[-1] == "xargs":
        paths = [*paths, None]  # the rest comes from its input
    targets, known = [], True
    for path in paths or ["."]:
        if path == "-":
            continue
        for base in [judge.cwd] if path and path.startswith(("/", "~")) else _starts(judge, node, depth):
            if path is None or base is None or re.match(r"~[^/]", path):  # `~user`, `~-`
                known = False
                continue
            # Not normalized: `link/..` is the parent of where the link points.
            targets.append((judge._native(judge._joined(path, base)), False))
            if _GLOB.search(path):  # beside the name as written: `app/[slug]` is a folder too
                targets.append((judge._native(judge._joined(path, glob.escape(base))), True))
    line = _LINE.get() or _Line()
    key = (tuple(dict.fromkeys(targets)), tuple(filters))
    if key not in line.found:
        line.found[key] = _walk(*key, line)
    found = line.found[key]
    if found is None and not known:
        found = NOT_KNOWN
    return None if found == NOT_KNOWN and not any(_read(n, filters) for n in _ANYWHERE) else found


def _walk(targets: tuple, filters: tuple, line: _Line) -> Optional[str]:
    start = time.monotonic()
    try:
        return _first_secret(targets, filters, line, start + line.seconds)
    finally:
        line.seconds -= time.monotonic() - start


def _first_secret(targets: tuple, filters: tuple, line: _Line, end: float) -> Optional[str]:
    folders: deque = deque()
    for target, globbed in targets:
        if os.name == "nt" and target.replace("\\", "/").startswith("//"):
            return NOT_KNOWN  # another machine: not asked from here
        for path in glob.iglob(target) if globbed else (target,):
            line.most -= 1
            if line.most < 0 or time.monotonic() > end:
                return NOT_KNOWN
            if os.path.isdir(path):
                folders.append(path)
            elif os.path.isfile(path) and secret_files.is_secret(path) and _read(os.path.basename(path), filters):
                return path
    left_out = [pattern for kind, pattern in filters if kind == "exclude-dir"]
    while folders:
        try:
            with os.scandir(folders.popleft()) as entries:
                for entry in entries:
                    line.most -= 1
                    if line.most < 0 or time.monotonic() > end:
                        return NOT_KNOWN
                    if entry.is_dir(follow_symlinks=False):
                        if entry.name not in _NOT_WALKED and not any(_fits(entry.name, p) for p in left_out):
                            folders.append(entry.path)
                    elif secret_files.is_secret(entry.path) and _read(entry.name, filters):
                        return entry.path
        except OSError:
            continue  # `grep` cannot read it either
    return None


def _fits(name: str, pattern: Optional[str]) -> Optional[bool]:
    """None: not sure."""
    if pattern is None or _DOUBTFUL.search(pattern):
        return None
    return fnmatch.fnmatchcase(name, pattern)


def _read(name: str, filters) -> bool:
    """GNU `grep`: the last `--include` or `--exclude` that fits decides; with none, the file is read
    unless the first of them is an `--include`. What macOS `grep` reads is read here too."""
    kinds = [(kind, pattern) for kind, pattern in filters if kind != "exclude-dir"]
    for kind, pattern in reversed(kinds):
        fits = _fits(name, pattern)
        if fits or (fits is None and kind == "include"):
            return kind == "include"
    return not kinds or kinds[0][0] != "include"


def _starts(judge, node, depth: int) -> list[Optional[str]]:
    """The folders a relative path of this command may start in. `_Judge.workdirs` is every folder the
    line may be in at any time: after `cd src &&`, this command is in `src` and nowhere else."""
    every = list(dict.fromkeys(judge.workdirs or [judge.cwd]))
    if len(every) == 1 or depth or judge.cdpaths:
        return every
    root, loop = node, None
    while root.parent is not None:
        root = root.parent
        if root.type == "function_definition":
            return every
        loop = root if root.type in _LOOPS else loop
    at = [judge.cwd]
    for cd in _in_order(root):
        if cd.type == "function_definition":
            called = cd.child_by_field_name("name")
            if called is not None and called.text in (b"cd", b"pushd"):
                return every
            continue
        in_loop = loop is not None and loop.start_byte <= cd.start_byte < loop.end_byte
        if cd.start_byte >= node.start_byte and not in_loop:
            break
        name, args = judge._final(*judge._name_args(cd))
        if name in ("popd", "alias"):
            return every
        if name not in ("cd", "pushd") or cd.start_byte <= node.start_byte and node.end_byte <= cd.end_byte:
            continue  # the second: `cd "$(grep …)"`, not gone yet
        if in_loop or any(a is None or re.fullmatch(r"-|[+-]\d+|~[^/].*", a) or _GLOB.search(a) for a in args):
            return every
        operands = [a for a in args if not a.startswith("-")]
        there = [judge._absolute(operands[-1] if operands else judge.home, base) for base in at]
        at = there if _went(cd, node, [judge._native(t) for t in there]) else at + there
    return list(dict.fromkeys(at))


def _in_order(root):
    """The commands and function definitions under `root`, as written."""
    stack = [root]
    while stack:
        node = stack.pop()
        if node.type in ("command", "function_definition"):
            yield node
        stack.extend(reversed(node.children))


def _went(cd, node, there: list[str]) -> bool:
    """`node` runs in the folder this `cd` names: it runs only if the `cd` did (`cd x && …`), or after
    it (`cd x; …`) with that folder there to go to."""
    part, first = cd, True
    while part.parent is not None:
        parent = part.parent
        if part.next_sibling is not None and part.next_sibling.type == "&":
            return False  # in the background: a shell of its own
        chain = parent.type == "list" and {c.type for c in parent.children if not c.is_named} == {"&&"}
        if parent.start_byte <= node.start_byte and node.end_byte <= parent.end_byte:
            return chain or (parent.type in _IN_TURN and first and all(os.path.isdir(t) for t in there))
        if chain:
            first = first and (parent.children[0] == part or parent.children[0].type == "variable_assignment")
        elif parent.type != "redirected_statement":
            return False
        part = parent
    return False
