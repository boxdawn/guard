"""What one command is about to delete or write over, held just before it, where no snapshot of the whole
project may be ready in time (`undo`): one is being taken, there is none yet, or the last one was slow.

It is not a snapshot. The record's row still says that the command had none, and names what is held (`p3`);
nothing that asks whether there is a snapshot takes it for one. `undo restore p3` puts back those files only.

Held are the files the line names, as the judge read it (`command_guard.LOSES`), in the project and not in
what a snapshot leaves out. A program whose work the judge does not see (a script) can lose others.

How: each file gets a second name (a hard link) in a folder of the store, which takes no time and no room and
outlives a delete. It does not outlive a write into the file itself (`>`, `cp`, an editor), which changes what
both names hold. So in the time left the bytes are read too, the files written into first; and where only the
second name is there, a restore takes it only if its size and time are still those of the moment it was made.
Once its bytes are read a file needs no second name, and has none.
Wrong bytes are never put back as if they were right: the file is named instead.

Known limits:
- A program that writes into a file and then sets its size and time back is not seen.
- While a file has the second name, a program that looks may treat it another way (an editor may write into
  it in place). The name goes with the next snapshot of the whole project that began later (`tidy`).
- A second name needs the store on the same disk as the project. Elsewhere, and for a read-only file on Windows
  (removing its second name would first have to change the file), only what can be read in time is held.
- A deleted file gives its room back only when what is held of it goes: with the clean-up (`undo.KEEP_SECONDS`), for
  a later command's files (`MOST_HELD`), or when the disk is low (`free_room`). With the disk low nothing is held.
- On Linux and macOS it changes the inode's change time: git and the next snapshot read the file once more.
"""
from __future__ import annotations

import concurrent.futures
import contextlib
import fnmatch
import functools
import glob
import hashlib
import json
import os
import re
import shutil
import stat
import sys
import time
import unicodedata

from boxdawn_guard import undo

SECONDS = 1.0  # what holding them may take, out of the command's wait (`undo.HOOK_BUDGET`)
SHORT = 0.3    # the same where the snapshot itself may yet be ready
SLOW = 2.0     # the last snapshot took longer than this: the next may not be in time
MOST_BYTES = 1024 ** 3        # of one command's files: a deleted file with a second name gives no room back
MOST_HELD = 1024 ** 3         # of all commands' together: the oldest go for the next one's
MOST_READ = 256 * 1024 ** 2   # and what is read of them
AT_ONCE = 64 * 1024 ** 2      # and of that at one time, between two looks at the time
TIDY_SECONDS = 0.2
HALF_MADE = 600  # seconds after which a folder without its list is one whose hook was stopped
GONE = {"room": "the disk had too little room", "later": "its room went to the files of later commands",
        "old": f"it was over {undo.KEEP_SECONDS // 86400} days old", "size": "the copies of this project took too much room",
        "there": "all of it was still in place when the next snapshot was taken"}  # why what was held is not any more
_ORDER = {"written": 0, "replaced": 1, "gone": 2, "into": 3}  # read in this order: a second name helps the later ones


def folder(store) -> str:
    return store.shadow[:-len(".git")] + ".first"


# -- which files -------------------------------------------------------------------------------
def _parts(path: str) -> list[str]:
    parts = os.path.normpath(path).split(os.sep)
    return parts if parts[-1] else parts[:-1]


def _same_text(parts: list[str]) -> list[str]:
    return [unicodedata.normalize("NFC", part).casefold() for part in parts]


@functools.cache
def _windows_names():
    """Gives the last name of a path as its folder has it, or None."""
    import ctypes
    from ctypes import wintypes
    kernel32, none = ctypes.WinDLL("kernel32"), wintypes.HANDLE(-1).value
    kernel32.FindFirstFileW.restype = wintypes.HANDLE
    kernel32.FindFirstFileW.argtypes = wintypes.LPCWSTR, ctypes.POINTER(wintypes.WIN32_FIND_DATAW)
    kernel32.FindClose.argtypes = (wintypes.HANDLE,)

    def name(path: str) -> str | None:
        found = wintypes.WIN32_FIND_DATAW()
        handle = kernel32.FindFirstFileW(undo._long(path), ctypes.byref(found))
        if handle == none:
            return None
        kernel32.FindClose(handle)
        return found.cFileName
    return name


class _Finder:
    def __init__(self, store, end: float, folders=()):
        """`folders`: other names of the project, or of folders in it, that the line's paths may begin with."""
        self.store, self.end = store, end
        self.roots = [_parts(one) for one in (store.project, *folders) if isinstance(one, str) and os.path.isabs(one)]
        self.files: dict[str, tuple[os.stat_result, str]] = {}
        self.missed: list[str] = []
        self.apart: list[str] = []  # what no snapshot holds either
        self.cut = False  # out of time before all were found
        self.near = 0  # how many of `files` were found without going deeper for `**`
        self.outside = self.unknown = False
        self.none: list[str] = []  # patterns of what it deletes, where nothing was found for them
        self.bytes = 0
        self.above: dict[str, bool] = {}
        self.listed: dict[str, set[str]] = {}
        self.alike: dict[str, dict[str, list[str]]] = {}
        self.asked: set[str] = set()
        self.real: dict[str, str] = {}

    def late(self) -> bool:
        self.cut = self.cut or time.perf_counter() > self.end
        return self.cut

    def left(self) -> float:
        return max(0.05, self.end - time.perf_counter())

    def look(self, lost) -> None:
        deep = []
        for path, how, named, dots in sorted(set(lost), key=lambda one: (_ORDER[one[1]], str(one[0]))):
            if path is None or self.late():
                continue
            parts, n = _parts(path), self._inside(path)
            if not n:
                self.outside = True
                continue
            some = self._named(parts, n, dots)
            if dots is not None and "**" in parts[n:]:
                deep.append((parts, n, how, named, dots))
            elif not some and how == "gone" and not self.cut:
                self.none.append("/".join(parts[n:]))
            self._each(some, how, named, dots)
        self.near = len(self.files)
        # `**` is one folder to bash, and any depth to zsh and with bash's `globstar`, which may have been set anywhere
        # before. So what is deeper comes last, in half of the time left: the other half is for holding what was found.
        end, self.end = self.end, self.end - max(0.0, self.end - time.perf_counter()) / 2
        for parts, n, how, named, dots in deep:
            before = len(self.files)
            self._each(self._deeper(parts, n, how == "gone", dots), how, named, dots)
            if len(self.files) == before and how == "gone" and not self.cut:
                self.none.append("/".join(parts[n:]))
        self.end = end

    def _each(self, some, how: str, named: str | None, dots: bool | None) -> None:
        for one in some:
            if self.late():
                break
            with contextlib.suppress(OSError, ValueError):
                if how == "into":
                    self._into(one, named, dots)
                else:
                    self._one(one, how, named)

    def _inside(self, path: str) -> int:
        """How many of the path's parts are the project's, or those of another of `roots`; 0: it is outside by its
        letters. The disk is not asked: a path outside may be on a server that does not answer."""
        parts = _same_text(_parts(path))
        return max((len(root) for root in self.roots if parts[:len(root)] == _same_text(root)), default=0)

    def _named(self, parts: list[str], n: int, dots: bool | None) -> list[str]:
        """The path, or what is there that it names as a pattern; its first `n` parts are none. A part that is there
        as it is written counts besides: a folder may be called `[id]`, and the shell may have read it in quotes."""
        found = [os.sep.join(parts[:n]) + os.sep]
        for part in parts[n:]:
            if dots is None or not glob.has_magic(part):
                found = [os.path.join(one, part) for one in found]
                continue
            more = []
            for one in found:
                if self.late():
                    return []
                if os.path.lexists(undo._long(os.path.join(one, part))):
                    more.append(os.path.join(one, part))
                with contextlib.suppress(OSError):
                    more += [os.path.join(one, name) for name in fnmatch.filter(os.listdir(undo._long(one)), part)
                             if name != part and (dots or part[0] == "." or name[0] != ".")]
            found = more
        return found

    def _deeper(self, parts: list[str], n: int, gone: bool, dots: bool):
        """As `_named`, one at a time, with `**` as any depth."""
        at = parts.index("**", n)
        rest = parts[at + 1:]
        for base in self._named(parts[:at], n, dots):
            if gone and not rest:
                if at > n:
                    yield base  # `notes/**` names `notes/` too
                continue
            for folder in self._deep(base, dots):
                there = _parts(folder)
                if "**" in rest:
                    yield from self._deeper(there + rest, len(there), gone, dots)
                else:
                    yield from self._named(there + (rest or ["*"]), len(there), dots)

    def _deep(self, top: str, dots: bool):
        """`top` and the folders in it, the nearest first."""
        found, real = [top], os.path.realpath(top)
        for one in found:  # it grows
            if self.late():
                break
            yield one
            with contextlib.suppress(OSError):
                for entry in os.scandir(undo._long(one)):
                    if (dots or entry.name[0] != ".") and entry.is_dir(follow_symlinks=False) and not undo._is_link(entry.path):
                        path = os.path.join(one, entry.name)
                        rel = undo._below(os.path.join(real, os.path.relpath(path, top)), self.store.project)
                        if rel and self._left_out(rel):
                            self.apart.append(rel)
                        else:
                            found.append(path)

    def _as_listed(self, rel: str) -> str:
        """`rel` with each name as its folder lists it: where letter case is not told apart, a line may say `NOTES`
        of `notes`, and what comes back is to have the name it had."""
        at, parts = self.store.project, []
        for part in rel.split("/") if rel else ():
            if os.name == "nt" and at not in self.asked:  # one name is asked for; for a second one the folder is listed
                self.asked.add(at)
                parts.append(_windows_names()(os.path.join(at, part)) or part)
                at = os.path.join(at, parts[-1])
                continue
            if at not in self.listed:
                self.listed[at] = set(_listed(undo._long(at)))
            names, path = self.listed[at], os.path.join(at, part)
            if part not in names:
                if at not in self.alike:  # once: a line may name thousands in a large folder
                    self.alike[at] = {}
                    for name in names:
                        self.alike[at].setdefault(_same_text([name])[0], []).append(name)
                alike = self.alike[at].get(_same_text([part])[0], [])
                if not alike and os.name == "nt":  # `NOTES~1`, `notes.`
                    alike = [_windows_names()(path)]
                part = next((name for name in alike if name in names and undo._same_folder(os.path.join(at, name), path)), part)
            parts.append(part)
            at = os.path.join(at, part)
        return "/".join(parts)

    def _into(self, there: str, source: str, dots: bool | None) -> None:
        """The files under `there` that a copy of the folder `source` writes over."""
        n = self._inside(source)
        if not n and source.replace("\\", "/").startswith("//"):
            self.unknown = True  # on a server, which may not answer
            return
        for top in self._named(_parts(source), n or 1, dots):
            top = os.path.normpath(top)
            stack = [""]
            while stack and not self.late():
                rel = stack.pop()
                try:
                    entries = list(os.scandir(undo._long(os.path.join(top, rel))))
                except OSError:
                    continue  # not a folder, or not one to look into: nothing is known to be copied from it
                for entry in entries:
                    if self.late():
                        return
                    child = os.path.join(rel, entry.name)
                    if entry.is_dir(follow_symlinks=False) and not undo._is_link(entry.path):
                        if entry.name.casefold() not in undo.HEAVY and entry.name != ".git":
                            stack.append(child)
                        continue
                    for base in (there, os.path.join(there, os.path.basename(top))):
                        self._one(os.path.join(base, child), "written", None)

    def _one(self, path: str, how: str, named: str | None) -> None:
        path = os.path.normpath(path)
        if not os.path.lexists(undo._long(path)):
            return
        project = self.store.project
        # Where it lies in truth: a link above it may lead out of the project.
        above, name = os.path.split(path)
        real = path if os.path.normcase(path) == os.path.normcase(project) else os.path.join(self._place(above), name)
        if (rel := undo._below(real, project)) is None:
            self.outside = True
            return
        rel = self._as_listed(rel)
        if how == "written" and undo._is_link(real):  # what changes is the file it leads to
            link, real = rel, os.path.realpath(real)
            if not (rel := undo._below(real, project)):
                if os.path.isfile(real):
                    self.missed.append(link)
                return
            rel = self._as_listed(rel)
        if rel and self._left_out(rel):
            return self.apart.append(rel)
        st = undo._lstat(real)
        if st is None:
            return
        if stat.S_ISDIR(st.st_mode) and not undo._is_link(real):
            if how == "gone":
                self._walk(rel, named)
        else:
            self._add(rel, st, how)

    def _place(self, folder: str) -> str:
        """`os.path.realpath`, which takes its time, once, and in the project for links only: a line may name thousands.
        Outside it by its letters, a folder may still be the project's under another name (`C:\\LONGNA~1`)."""
        if folder not in self.real:
            above, name = os.path.split(folder)
            inside = os.path.normcase(folder).startswith(os.path.normcase(os.path.join(self.store.project, "")))
            self.real[folder] = os.path.join(self._place(above), name) if inside and not undo._is_link(folder) \
                else os.path.realpath(folder)
        return self.real[folder]

    def _left_out(self, rel: str) -> bool:
        """In (or itself) a folder no snapshot goes into."""
        parts = rel.split("/")
        for i in range(1, len(parts) + 1):
            one = "/".join(parts[:i])
            if one not in self.above:
                full = os.path.join(self.store.project, one)
                name = parts[i - 1].casefold()
                is_folder = i < len(parts) or undo._is_folder(full) and not undo._is_link(full)
                self.above[one] = is_folder and (
                    name in undo.HEAVY or name == ".git" or os.path.lexists(os.path.join(full, ".git"))
                    or name in undo.BUILD and bool(self.store._ignored_by_project([one], self.left)))
            if self.above[one]:
                return True
        return False

    def _walk(self, top: str, named: str | None) -> None:
        stack = [top]
        while stack and not self.late():
            rel = stack.pop()
            try:
                entries = list(os.scandir(undo._long(os.path.join(self.store.project, rel))))
            except OSError:
                self.missed.append(rel)
                continue
            if rel and undo._virtual_environment(entries):
                self.apart.append(rel)
                continue
            for i, entry in enumerate(entries):
                if i % 64 == 63 and self.late():
                    return
                child = f"{rel}/{entry.name}" if rel else entry.name
                try:
                    st = entry.stat(follow_symlinks=False)
                    if stat.S_ISDIR(st.st_mode) and not undo._is_link(entry.path):
                        (self.apart if self._left_out(child) else stack).append(child)
                    elif named is None or fnmatch.fnmatchcase(entry.name, named):
                        # Windows: a listing says nothing of the second names a file has, nor its number.
                        self._add(child, os.lstat(entry.path) if os.name == "nt" else st, "gone")
                except OSError:
                    self.missed.append(child)

    def _add(self, rel: str, st: os.stat_result, how: str) -> None:
        if rel in self.files:
            return
        if stat.S_ISLNK(st.st_mode):
            if os.name == "nt":
                return self.missed.append(rel)
        elif not stat.S_ISREG(st.st_mode):
            return self.apart.append(rel)  # a pipe, a socket, a folder that is a link
        elif st.st_size > undo.MAX_FILE_BYTES or self.bytes + st.st_size > MOST_BYTES \
                or getattr(st, "st_file_attributes", 0) & undo._AWAY:
            return self.missed.append(rel)
        self.bytes += st.st_size
        self.files[rel] = (st, how)


# -- holding them ------------------------------------------------------------------------------
def _new_folder(store) -> tuple[int, str]:
    """A folder of its own for each command, made in one step: two hooks at once need no lock. Its number is none
    that an earlier version gave either: what that one holds comes here under its own (`move`), maybe just now."""
    root = folder(store)
    os.makedirs(root, mode=0o700, exist_ok=True)
    earlier = [undo.Store(store.project, one) for one in undo._other_versions(os.path.dirname(store.root))]
    n = max((n for one in (*earlier, store) for n in _numbers(one)), default=0)
    while True:
        n += 1
        with contextlib.suppress(FileExistsError):
            os.mkdir(os.path.join(root, str(n)), 0o700)
            return n, os.path.join(root, str(n))


def _numbers(store) -> list[int]:
    try:
        return sorted(int(name) for name in os.listdir(folder(store)) if re.fullmatch(r"[1-9][0-9]{0,8}", name))
    except OSError:
        return []


def move(old, new, names: list[str] | None = None) -> list[str]:
    """What the store `old` holds (or `names` of it) goes to `new`, under the same numbers; those that went."""
    moved = []
    for name in _listed(folder(old)) if names is None else names:
        with contextlib.suppress(OSError):
            os.makedirs(folder(new), mode=0o700, exist_ok=True)
            if not os.path.lexists(os.path.join(folder(new), name)):
                os.rename(os.path.join(folder(old), name), os.path.join(folder(new), name))
                moved.append(name)
    return moved


def _read(full: str, st: os.stat_result) -> bytes | None:
    try:
        with open(undo._long(full), "rb") as f:
            now = os.fstat(f.fileno())
            data = f.read(st.st_size + 1)
        return data if (now.st_size, now.st_mtime_ns, len(data)) == (st.st_size, st.st_mtime_ns, st.st_size) else None
    except OSError:
        return None


def _batches(files: dict, rels: list[str]):
    some, size = [], 0
    for rel in rels:
        if some and (len(some) == 32 or size + files[rel][0].st_size > AT_ONCE):
            yield some
            some, size = [], 0
        some.append(rel)
        size += files[rel][0].st_size
    if some:
        yield some


def hold(store, files: dict, seconds: float | None, link: bool = True,
         say=lambda not_held: {}, near: int | None = None) -> tuple[int | None, dict, list[str]]:
    """(the number, what is held by its path, what is not). `seconds` None: as long as it takes. `say`: what
    the list of the held keeps with them of those that are not. `near`: so many of `files` come before the rest."""
    end = None if seconds is None else time.perf_counter() + seconds

    def late() -> bool:
        return end is not None and time.perf_counter() > end
    n, at = _new_folder(store)
    held: dict[str, dict] = {}
    disk = os.stat(at).st_dev
    first = set(list(files)[:near])
    order = sorted(files, key=lambda rel: (rel not in first, _ORDER[files[rel][1]], files[rel][0].st_size))
    for i, rel in enumerate(order):
        st = files[rel][0]
        full = undo._long(os.path.join(store.project, rel))
        about = {"size": st.st_size, "time": st.st_mtime_ns, "mode": stat.S_IMODE(st.st_mode)}
        if stat.S_ISLNK(st.st_mode):
            with contextlib.suppress(OSError):
                held[rel] = {**about, "to": os.readlink(full)}
        elif link and st.st_dev == disk and not late() and (os.name != "nt" or st.st_mode & stat.S_IWRITE):
            try:
                os.link(full, os.path.join(at, str(i)))
                held[rel] = {**about, "name": str(i)}
            except OSError:
                pass  # no second name there, or of someone else's file: read below
    to_read, size = [], 0
    for rel in order:
        if not stat.S_ISLNK(files[rel][0].st_mode) and (end is None or size + files[rel][0].st_size <= MOST_READ):
            to_read.append(rel)
            size += files[rel][0].st_size
    try:
        store._room_for(min(MOST_READ, sum(files[rel][0].st_size for rel in to_read)), seconds is None)
    except undo.NoRoom:
        to_read = []
    if to_read and not late():
        put = 0
        with open(os.path.join(at, "data"), "xb") as data, concurrent.futures.ThreadPoolExecutor(8) as pool:
            for some in _batches(files, to_read):
                if late():
                    break
                reads = [pool.submit(lambda rel=rel: None if late() else
                                     _read(os.path.join(store.project, rel), files[rel][0])) for rel in some]
                for rel, read in zip(some, reads):
                    if (got := read.result()) is not None and not late():
                        data.write(got)
                        st = files[rel][0]
                        held.setdefault(rel, {"size": st.st_size, "time": st.st_mtime_ns,
                                              "mode": stat.S_IMODE(st.st_mode)}).update(
                            at=put, hash=hashlib.sha256(got).hexdigest())
                        put += len(got)
        put = os.path.getsize(os.path.join(at, "data"))
        for about in held.values():  # its bytes are there: a second name would only take the same room again
            if "hash" in about and "name" in about and not late():
                with contextlib.suppress(OSError):
                    os.remove(os.path.join(at, about["name"]))
                    del about["name"]
    else:
        put = 0
    not_held = [rel for rel in order if rel not in held]
    if not held:
        drop(store, n)
        return None, {}, not_held
    _set_bytes(at, put + sum(about["size"] for about in held.values() if "name" in about))
    # Last, and in one step: a folder without it was left half made, and holds nothing.
    with open(os.path.join(at, "names.new"), "w", encoding="utf-8", errors="surrogatepass") as f:
        json.dump({"made": time.time(), "files": held, **say(not_held)}, f)
    os.replace(os.path.join(at, "names.new"), os.path.join(at, "names.json"))
    return n, held, not_held


def take(store, lost, seconds: float = SECONDS, folders=()) -> dict | None:
    """Holds what `lost` (`command_guard.LOSES`) names; what the record's row says of it, or None. `folders`: `_Finder`'s."""
    end = time.perf_counter() + seconds
    found = _Finder(store, end, folders)
    found.look(lost)
    if found.files:
        try:
            store._room_for(0, False)
        except undo.NoRoom:
            return {"full": True}
        _make_way(store, found.bytes, end)

    def rest(not_held: list[str]) -> dict:
        said: dict = {}
        # Only where nothing at all was found: a line is read in more than one way, and one of them may name nothing.
        none = [] if found.files or found.missed or found.apart else list(dict.fromkeys(found.none))
        for key, names in (("missed", found.missed + not_held), ("apart", list(dict.fromkeys(found.apart))), ("none", none)):
            if names:
                said[key] = names[:undo.NAMED]
                if len(names) > undo.NAMED:
                    said[key + "_more"] = len(names) - undo.NAMED
        if found.cut:
            said["cut"] = True
        if found.unknown or any(one[0] is None for one in lost):
            said["unknown"] = True
        if found.outside:
            said["outside"] = True
        return said
    n, held, not_held = hold(store, found.files, max(0.0, end - time.perf_counter()), say=rest, near=found.near) if found.files else (None, {}, [])
    return {**({} if n is None else {"p": n, "held": len(held)}), **rest(not_held)} or None


def time_for(store, free: bool) -> float:
    """The seconds holding may take before the snapshot is tried; 0: that one should be ready. `free`: no other
    snapshot is being taken now."""
    if not free:
        return SECONDS
    try:
        last = store._numbered(store.rows(read=store._read_last_rows))[-1:]
    except OSError:
        return SECONDS
    if not last:
        return SECONDS
    return 0 if (last[0].get("seconds") or 0) <= SLOW else SHORT  # what is spent here, the snapshot does not have


# -- keeping it small --------------------------------------------------------------------------
def _names(store, n: int) -> dict | None:
    try:
        with open(os.path.join(folder(store), str(n), "names.json"), encoding="utf-8", errors="surrogatepass") as f:
            names = json.load(f)
        return names if isinstance(names.get("files"), dict) else None
    except (OSError, ValueError, AttributeError):
        return None


def _set_bytes(at: str, size: int) -> None:
    with open(os.path.join(at, "bytes"), "w") as f:
        f.write(str(size))


def _bytes(store, n: int) -> int:
    """What the disk would get back without it, were its files gone from the project."""
    try:
        with open(os.path.join(folder(store), str(n), "bytes")) as f:
            return int(f.read())
    except (OSError, ValueError):
        return 0


def _make_way(store, size: int, end: float) -> None:
    """Drops the oldest until `size` more is within `MOST_HELD`, or the time is up: the next one goes on from there."""
    held = {n: _bytes(store, n) for n in _numbers(store)}
    total = sum(held.values()) + size
    for n in held:
        if total <= MOST_HELD or time.perf_counter() > end:
            return
        drop(store, n, end, "later")
        total -= held[n]


def free_room(store, seconds: float = TIDY_SECONDS) -> None:
    """Drops the oldest while the disk has less room than a snapshot leaves free."""
    end = time.perf_counter() + seconds
    for n in _numbers(store):
        try:
            return store._room_for(0, False)
        except undo.NoRoom:
            drop(store, n, end, "room")
        if time.perf_counter() > end:
            return


def drop(store, n: int, end: float | None = None, why: str | None = None) -> None:
    """`why`: of `GONE`, for the list and a restore, in the name of an empty file beside the folder."""
    at = os.path.join(folder(store), str(n))
    if why and os.path.lexists(os.path.join(at, "names.json")):
        with contextlib.suppress(OSError):
            open(f"{at}.{why}", "w").close()
    # The list first: what is left of a folder without one holds nothing. Its size last: until then it counts.
    rest = sorted(_listed(at), key=lambda name: (name != "names.json", name == "bytes"))
    for name in rest:
        if end is not None and time.perf_counter() > end:
            return
        with contextlib.suppress(OSError):
            os.remove(os.path.join(at, name))
    if n != max(_numbers(store), default=0):  # the last number stays taken: a row may name it
        with contextlib.suppress(OSError):
            os.rmdir(at)


def _why_gone(store, n: int) -> str:
    return next((said for why, said in GONE.items() if os.path.lexists(os.path.join(folder(store), f"{n}.{why}"))),
                "why is not known")


def _listed(at: str) -> list[str]:
    try:
        return os.listdir(at)
    except OSError:
        return []


def tidy(store, began: float, seconds: float = TIDY_SECONDS) -> None:
    """After a snapshot of the whole project that began at `began`: what was held before it and is still in
    the project is in that snapshot too, so its second name goes; so does one whose bytes were read. (Not
    sooner: a command that was held for may still wait for its answer, or for its turn.)"""
    end = time.perf_counter() + seconds
    _drop_half_made(store, end)
    for n in reversed(_numbers(store)):
        at = os.path.join(folder(store), str(n))
        if time.perf_counter() > end or os.path.lexists(os.path.join(at, "tidy")):
            return  # those before it were seen to when it was
        names = _names(store, n)
        if names is None or not names.get("made", 0) < began:
            continue
        lost, still = False, 0
        for rel, about in names["files"].items():
            if time.perf_counter() > end:
                return
            try:
                now = undo._lstat(os.path.join(store.project, rel))
            except OSError:
                now = None
            there = now is not None and (now.st_size, now.st_mtime_ns) == (about["size"], about["time"])
            lost = lost or not there
            if "name" in about and (there or "hash" in about):
                with contextlib.suppress(OSError):
                    os.remove(os.path.join(at, about["name"]))
            elif "name" in about:
                still += about["size"]
        if not lost:
            drop(store, n, why="there")
        else:
            with contextlib.suppress(OSError):
                data = os.path.join(at, "data")
                _set_bytes(at, still + (os.path.getsize(data) if os.path.exists(data) else 0))
                open(os.path.join(at, "tidy"), "w").close()


def _drop_half_made(store, end: float) -> None:
    for n in _numbers(store):
        at = os.path.join(folder(store), str(n))
        with contextlib.suppress(OSError):
            if not os.path.lexists(os.path.join(at, "names.json")) and time.time() - os.path.getmtime(at) > HALF_MADE:
                drop(store, n, end)
        if time.perf_counter() > end:
            return


def drop_old(store, now: float, most: int | None = None) -> None:
    """Those older than `undo.KEEP_SECONDS`; with `most`, the oldest too until the store is no larger."""
    for n in _numbers(store):
        at = os.path.join(folder(store), str(n))
        try:
            made = (_names(store, n) or {}).get("made") or os.path.getmtime(at)
        except OSError:
            continue
        if now - made > undo.KEEP_SECONDS:
            drop(store, n, why="old")
        elif most is not None and store.size() > most:
            drop(store, n, why="size")
    for name in _listed(folder(store)):
        if "." in name:  # why one went: for as long as the record may name it
            with contextlib.suppress(OSError):
                at = os.path.join(folder(store), name)
                if now - os.path.getmtime(at) > 2 * undo.KEEP_SECONDS:
                    os.remove(at)


def drop_all(store) -> None:
    if os.path.isdir(folder(store)) and not undo._is_link(folder(store)):
        shutil.rmtree(folder(store), ignore_errors=True)


# -- putting them back -------------------------------------------------------------------------
def _content(store, n: int, about: dict) -> bytes | None:
    """The bytes as they were, or None where that is not certain."""
    at = os.path.join(folder(store), str(n))
    try:
        if "hash" in about:
            with open(os.path.join(at, "data"), "rb") as f:
                f.seek(about["at"])
                data = f.read(about["size"])
            return data if hashlib.sha256(data).hexdigest() == about["hash"] else None
        with open(os.path.join(at, about["name"]), "rb") as f:
            now, data = os.fstat(f.fileno()), f.read()
        return data if (now.st_size, now.st_mtime_ns, len(data)) == (about["size"], about["time"], about["size"]) else None
    except (OSError, KeyError):
        return None


def _write(full: str, about: dict, data: bytes | None) -> None:
    """A new file in the place of what is there: never into it, as it may have a second name."""
    os.makedirs(undo._long(os.path.dirname(full)), exist_ok=True)
    new = undo._long(os.path.join(os.path.dirname(full), f".bdx{os.getpid()}-{hashlib.sha256(os.fsencode(full)).hexdigest()[:8]}"))
    try:
        if data is None:
            os.symlink(about["to"], new)
        else:
            with open(os.open(new, os.O_CREAT | os.O_EXCL | os.O_WRONLY | getattr(os, "O_BINARY", 0), 0o600), "wb") as f:
                f.write(data)
            os.chmod(new, about["mode"] & 0o777)
        os.replace(new, undo._long(full))
    except BaseException:
        with contextlib.suppress(OSError):
            os.remove(new)
        raise


def restore(store, n: int, everything: bool, only: list[str] | None) -> tuple[list[str], list[str], dict[str, str], int | None]:
    """(put back, already as they were, left as they are and why, the number what was there is held under)."""
    names = _names(store, n)
    if names is None:
        raise LookupError(n)
    files = names["files"]
    if only is not None:
        asked = store.among(files, only, f"held as p{n}")
        files = {rel: about for rel, about in files.items() if rel in asked}
    links: dict[str, bool] = {}
    write, same, left, over = {}, [], {}, {}
    for rel, about in files.items():
        full = os.path.join(store.project, rel)
        data = None if "to" in about else _content(store, n, about)
        # `tidy` took its second name: it was as it had been when the next snapshot was taken.
        tidied = data is None and "name" in about and "hash" not in about and not os.path.lexists(
            os.path.join(folder(store), str(n), about["name"]))
        parts = rel.split("/")
        above = [os.path.join(store.project, *parts[:i]) for i in range(1, len(parts))]
        try:
            now = undo._lstat(full)
            if now is not None and data is not None and stat.S_ISREG(now.st_mode) and now.st_size == len(data) \
                    and _read(full, now) == data or now is not None and "to" in about \
                    and stat.S_ISLNK(now.st_mode) and os.readlink(full) == about["to"] \
                    or now is not None and tidied and (now.st_size, now.st_mtime_ns) == (about["size"], about["time"]):
                same.append(rel)
                continue
        except OSError:
            left[rel] = "it cannot be looked at"
            continue
        if store._link_above(rel, links):
            left[rel] = "a link stands above it"
        elif any(os.path.lexists(undo._long(one)) and not undo._is_folder(one) for one in above):
            left[rel] = "a file now stands where its folder was"
        elif now is not None and stat.S_ISDIR(now.st_mode):
            left[rel] = "it is a folder now"
        elif tidied:
            left[rel] = "it was still there when the next snapshot was taken: that one has it"
        elif data is None and "to" not in about:
            left[rel] = "what was held of it was written into since, so its old content is not certain"
        elif now is not None and not everything and only is None:
            left[rel] = undo.LATER
        else:
            write[rel] = (full, about, data)
            if now is not None:
                over[rel] = (now, "written")
    present = None
    if over:  # what is there now, read whole, before anything goes over it
        present, held, _ = hold(store, over, None, link=False)
        for rel in over:
            if rel not in held:
                left[rel] = "what is there now could not be saved first"
                del write[rel]
    back = []
    for rel, (full, about, data) in write.items():
        try:
            _write(full, about, data)
            back.append(rel)
        except OSError as exc:
            left[rel] = f"it could not be written: {type(exc).__name__}"
    return back, same, left, present


def _not_held(row: dict) -> list[str]:
    """What the line named and is not held, from the record's row or the list of the held."""
    more = []
    for key, what in (("missed", "could not be held"), ("apart", "in no snapshot either"), ("none", "nothing found for")):
        if names := row.get(key):
            rest = len(names) - undo.SHOWN + (row.get(key + "_more") or 0)
            more.append(f"{what}: {', '.join(map(undo._shown, names[:undo.SHOWN]))}" + (f" and {rest} more" if rest > 0 else ""))
    more += ["there was no time to look for all of them"] if row.get("cut") else []
    more += ["the disk has too little room"] if row.get("full") else []
    more += ["some are known only when it runs"] if row.get("unknown") else []
    more += ["some are outside the project"] if row.get("outside") else []
    return more


def said_in_list(store, row: dict) -> str:
    """What the list says of the row after its reason."""
    more = _not_held(row)
    if not isinstance(row.get("p"), int):
        return f"; of what this line names to delete or write over nothing is held: {'; '.join(more)}" if more else ""
    one = row["held"] == 1
    still = os.path.lexists(os.path.join(folder(store), str(row["p"]), "names.json"))
    if not still:
        more = [_why_gone(store, row["p"]), *more]
    return (f"; {row['held']} file{'' if one else 's'} this line names to delete or write over "
            f"{'is' if one else 'are'} {'' if still else 'no longer '}held" + (f" ({'; '.join(more)})" if more else ""))


def cli(store, n: int, everything: bool, only: list[str] | None) -> int:
    """`undo restore p<n>`."""
    try:
        back, same, left, present = restore(store, n, everything, only)
    except LookupError as exc:
        if type(exc) is LookupError and _names(store, n) is not None:  # a name given is not among them
            print(f"boxdawn guard undo: {exc}", file=sys.stderr)
            return 1
        if os.path.lexists(os.path.join(folder(store), str(n), "names.json")):
            print(f"boxdawn guard undo: the list of what is held as p{n} is damaged, so it is not known which file is which. "
                  "Nothing was written.", file=sys.stderr)
            return 1
        print(f"boxdawn guard undo: nothing is held as p{n} of {undo._shown(store.project)}. If something was, it is no "
              f"longer: {_why_gone(store, n)}. Nothing was written.", file=sys.stderr)
        return 1
    except Exception as exc:  # noqa: BLE001 - say where things stand instead of a traceback
        print(f"boxdawn guard undo: stopped ({type(exc).__name__}: {undo._shown(exc)}). Nothing was written.", file=sys.stderr)
        return 1
    total = len(back) + len(same) + len(left)
    if back or same:
        print(f"{len(back) + len(same)} of the {total} files held as p{n} are as they were before that command. "
              "Every other file stays as it is.")
        if back:
            print(f"  came back: {undo._first(back)}")
        if present is not None:
            print(f"  What stood in their place is held as p{present}.")
    else:
        print(f"Nothing was put back: p{n} holds {total} {'of the files named' if only else 'files'}.", file=sys.stderr)
    later = [rel for rel, why in left.items() if why == undo.LATER]
    if later:
        print(f"  left as it is, something else is there now: {undo._first(later, undo.NAMED)}. To put these back too, "
              "add --all to the same line.")
    others = [(rel, why) for rel, why in left.items() if why != undo.LATER]
    for rel, why in others[:undo.NAMED]:
        print(f"  left as it is: {undo._shown(rel)} ({why})")
    if len(others) > undo.NAMED:
        print(f"  left as it is: and {len(others) - undo.NAMED} more")
    print("  Held is only what the command's line names: what a program it ran deleted or changed by itself is not.")
    if more := _not_held(_names(store, n) or {}):
        print(f"  Of what that command named, not held here: {'; '.join(more)}")
    return 0 if back or same else 1
