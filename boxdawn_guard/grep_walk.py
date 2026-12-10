"""Whether a recursive `grep` would read a secret file: a look, on disk, at the folders it searches.

For a host whose hook cannot leave such files out of the search (`command_hook._grep_without_secrets`
does where it can). Only names are looked at, and only under what this search is given: the project
around it may hold a `.env` the search does not reach. What the line's own `--include`, `--exclude`
and `--exclude-dir` leave out does not count. Links under a searched folder are not followed.
A place that is not there shows nothing, so one the line itself makes first (`cp -r a b`) is not seen.
"""
from __future__ import annotations

import contextvars
import fnmatch
import glob
import os
import re
import sys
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
_DOUBTFUL = re.compile(r"[\\/\s]|\[[\^\[]")  # a glob `grep` may read otherwise than `fnmatch`, or two of them
_NOT_A_PATH = re.compile(r"~[^/]|.*(\{\}|\[[\^\[])", re.S)  # `~user`, `~-`; `xargs -I{} sh -c '… {}'`; `[^a]*`
_FOLDERS_MOST = 64  # a line may be in: more, and every folder it names counts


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
            if path is None or base is None or _NOT_A_PATH.match(path):
                known = False
                continue
            places = _places(judge, path, base)
            if places == []:  # `D='src lib'; grep -r x $D`
                each = [_places(judge, word, base) for word in path.split()]
                places = None if None in each else [place for some in each for place in some]
            known = known and places is not None
            targets += places or []
    line = _LINE.get() or _Line()
    key = (tuple(dict.fromkeys(targets)), tuple(filters))
    if key not in line.found:
        line.found[key] = _at_home(judge, *key) or _walk(*key, line)
    found = line.found[key]
    if found is None and not known:
        found = NOT_KNOWN
    # `.env.prod*` among what it reads: a secret file by any name that fits.
    named = [re.sub(r"[*?]", "x", pattern) for kind, pattern in filters if kind == "include" and pattern]
    maybe = (*_ANYWHERE, *(n for n in named if secret_files.is_secret(n)))
    return None if found == NOT_KNOWN and not any(_read(n, filters) for n in maybe) else found


def _places(judge, path: str, base: str) -> Optional[list]:
    """Where `path` is: (on disk, as written), or (a glob, None). Empty: not there. None: not to be looked at.
    On disk first: `.claude/.` is `.claude`, and `link/..` is the parent of where the link points."""
    written = judge._joined(path, base)
    if os.name == "nt" and written.startswith("//"):
        return None  # another machine: not asked from here
    real = judge._native(judge._real(written))
    places: list = [(real, os.path.normpath(judge._native(written)))] if os.path.exists(real) else []
    if _GLOB.search(path):  # beside the name as written: `app/[slug]` is a folder too
        pattern = judge._native(judge._joined(path, glob.escape(base)))
        places += [(pattern, None)] if next(glob.iglob(pattern), None) else []
    return places


def _at_home(judge, targets: tuple, filters: tuple) -> Optional[str]:
    """A login kept at a fixed place in the home folder (`.config/gh/hosts.yml`), when the search covers it:
    a home folder may well hold more than is looked through."""
    home = os.path.normpath(judge._native(judge._real(judge.home)))
    for target, written in targets:
        top = os.path.normpath(target)
        if written is None or not os.path.normcase(home + os.sep).startswith(os.path.normcase(top.rstrip(os.sep) + os.sep)):
            continue
        for end in secret_files._ENDINGS:
            for path in (os.path.join(home, *end.split("/")), os.path.join(home, ".config", *end.split("/"))):
                folders = path[len(top):].strip(os.sep).split(os.sep)[:-1]
                if os.path.isfile(path) and _read(path, filters) and not any(
                        _fits(f, p) for f in folders for kind, p in filters if kind == "exclude-dir"):
                    return path
    return None


def _walk(targets: tuple, filters: tuple, line: _Line) -> Optional[str]:
    start = time.monotonic()
    try:
        return _first_secret(targets, filters, line, start + line.seconds)
    finally:
        line.seconds -= time.monotonic() - start


def _first_secret(targets: tuple, filters: tuple, line: _Line, end: float) -> Optional[str]:
    folders: deque = deque()  # (on disk, as written): a file may be secret by the name of a link to its folder
    for target, written in targets:
        for path in (target,) if written else glob.iglob(target):
            line.most -= 1
            if line.most < 0 or time.monotonic() > end:
                return NOT_KNOWN
            names = (path, written) if written else (os.path.realpath(path), os.path.normpath(path))
            if os.path.isdir(path):
                folders.append(names)
            elif os.path.isfile(path) and any(map(secret_files.is_secret, names)) and _read(names[1], filters):
                return names[0]
    left_out = [pattern for kind, pattern in filters if kind == "exclude-dir"]
    while folders:
        folder, written = folders.popleft()
        try:
            with os.scandir(folder) as entries:
                for entry in entries:
                    line.most -= 1
                    if line.most < 0 or time.monotonic() > end:
                        return NOT_KNOWN
                    names = (entry.path, os.path.join(written, entry.name))
                    if entry.is_dir(follow_symlinks=False):
                        if entry.name not in _NOT_WALKED and not any(_fits(entry.name, p) for p in left_out):
                            folders.append(names)
                    elif any(map(secret_files.is_secret, names)) and _read(names[1], filters):
                        return entry.path
        except OSError:
            continue  # `grep` cannot read it either
    return None


def _fits(name: str, pattern: Optional[str]) -> Optional[bool]:
    """None: not sure."""
    if pattern is None or _DOUBTFUL.search(pattern):
        return None
    return fnmatch.fnmatchcase(name, pattern)


def _read(path: str, filters) -> bool:
    """GNU `grep`: the last `--include` or `--exclude` that fits decides; with none, the file is read
    unless the first of them is an `--include`. What macOS `grep` reads is read here too: there an
    `--include` may fit the path and not the name (`*conf*`, `conf/.env`)."""
    kinds = [(kind, pattern) for kind, pattern in filters if kind != "exclude-dir"]
    for kind, pattern in reversed(kinds):
        fits = _fits(os.path.basename(path), pattern)
        if fits is False and kind == "include" and sys.platform == "darwin":
            fits = any(_fits(path[at.end():], pattern) for at in re.finditer("/", path))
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
        if name in ("popd", "alias", "eval") or name == "pushd" and (not args or (args[0] or "-").startswith("-")):
            return every
        if name not in ("cd", "pushd") or cd.start_byte <= node.start_byte and node.end_byte <= cd.end_byte:
            continue  # the second: `cd "$(grep …)"`, not gone yet
        if in_loop or any(a is None or re.fullmatch(r"-|[+-]\d+|~[^/].*", a) or _GLOB.search(a) for a in args):
            return every
        operands = [a for a in args if not a.startswith("-")]
        there = [judge._absolute(operands[-1] if operands else judge.home, base) for base in at]
        at = there if _went(cd, node, [judge._native(t) for t in there]) else list(dict.fromkeys(at + there))
        if len(at) > _FOLDERS_MOST:
            return every
    return at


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
            before = parent.children[0]
            first = first and (before == part or before.type == "variable_assignment" and not re.search(rb"[$<>]\(|`", before.text))
        elif parent.type != "redirected_statement":
            return False
        part = parent
    return False
