"""Snapshots of the project before each Bash or PowerShell command, and the way back.

On unless the plugin setting `undo` is turned off, and only on the systems in
`SUPPORTED`. A snapshot is a commit in a "shadow" git repository kept in the
plugin's data folder, outside the project (`--git-dir=<shadow>
--work-tree=<project>`). Taking one only reads the project: its own `.git`,
index and files are not written. Needs git 2.25 or later.

In a snapshot: every file under the project folder, ignored ones too.
Not in it, and named in the record: folders in `HEAVY`, a Python virtual
environment whatever its name (`_virtual_environment`: a file `pyvenv.cfg`, a `bin` or
`Scripts` folder and nothing else of its own) where the project's own git tracks no
file, folders in `BUILD` that the project's own git ignores, nested repositories,
a folder that cannot be listed, on Windows a folder that is a link or
junction, a file over `MAX_FILE_BYTES`, a file that could not be saved (one
another program holds open, or a name git does not take, such as `nul` or
`aux.txt`), a pipe, a socket or a device (they are not files). While a pipe, a
socket or a device stands under the name `.gitattributes`, `.gitignore` or
`.gitmodules` where the walk goes, no snapshot is taken at all, and the record
says so for each command. (Measured with git 2.43 made to ignore
`GIT_ATTR_SOURCE`, standing in for an older git: it opens a pipe named
`.gitattributes` and waits for ever; the other names and git 2.43 as it is did
not wait. The check is wider than that: any of the three names, in any case of
letters, a socket and a link to one too, whatever the git.)
Never in it, and not named: any `.git` (the project's commits, stashes and
branches do not come back), empty folders.

A restore writes a file only where what was on disk when it looked is in the
snapshot it takes first, so going back can itself be undone; anything else is
skipped and named. A file made by the first restore stays when that restore is
undone.

`undo restore <n>` also leaves, and names, a file that changed again after the
command snapshot `n` was taken before: one that is there now and is neither as
in `n` nor as in the snapshot after it. `--all` puts those back too, and
`-- <file or folder> ...` puts back what it names and nothing else.

Nothing here may change the guard's decision or stop a command: the hook calls
`before_command` after the decision is made and ignores whatever it raises.

Known limits:
- Another program that changes a file, or turns a folder into a link, in the
  moment between the restore's look and its write is not seen: that change is
  overwritten, or the write follows the link and lands outside the project
  (on every system; measured on Linux: 16 of 250 restores raced on purpose).
  A link that stands there before the restore looks is never written through.
- git 2.41 and later is told to read no `.gitattributes` from the project
  (`GIT_ATTR_SOURCE`). An older git opens that file in each folder holding a
  file it saves or writes: files under a folder that is left out, or under a
  link, leave the index before git looks; a pipe under that name where the walk
  goes stops the snapshot at once. What is left for an older git is a pipe put
  there while a snapshot or a restore runs: that git is ended after
  `BACKGROUND_BUDGET`, and until then it holds the lock.
- With any git, a restore does not write a file while a pipe, a socket or a
  device (or a link to one) named `.gitattributes` stands in its folder or one
  above it, also in a folder that is left out: the file is named as left as it
  is. (A git that knows `GIT_ATTR_SOURCE` would have put it back.)
- Every git this starts has a time limit (`BACKGROUND_BUDGET` at most), the
  ones of a restore and of the clean-up too.
- A project so large that its first snapshot takes longer than
  `BACKGROUND_BUDGET` gets no snapshot at all: every attempt starts from
  nothing, and the list says each time that it was stopped. Measured on Linux
  with small files: 160,000 files took 316 s, and the time grew about fourfold
  with each doubling.
- A file rewritten with the same size and the same modified time may not be
  seen as changed, and the snapshot then holds its earlier bytes. (On Windows
  git looks at no other time that a write moves; elsewhere at the inode's
  change time, in whole seconds: a file made unreadable in the same second as
  an earlier change of its mode stays in the snapshot, with its right bytes,
  and is not named as one that could not be saved.)
- On Windows the files known already are looked at while the folders are walked,
  so a change made to one during that second or so is in the next snapshot only.
- A file changed by an edit tool is in the snapshot taken before the next Bash
  or PowerShell command, not before. So a restore takes such a change for the
  command's own, and undoes it; and while no snapshot was taken after `n`, every
  change since `n`. The restore names the files, and what they held is in the
  snapshot it takes first.
- Two snapshots at once: the second command waits for the first up to
  `HOOK_BUDGET`, then goes on without one, and the list says so.
- What comes back is the bytes of each file: not its read-only or hidden
  attribute, its modified time, its alternate data streams, or a hard link
  (it comes back as a file of its own). Off Windows, a file that its group or
  everyone else could not read, as they could a new one (0600), comes back with
  its permissions, where the snapshot's row says that it holds them; of any other only
  whether it can be run comes back, and it gets the permissions of a new file
  (0644 with the usual umask), a folder that had to be made again likewise;
  extended attributes and the owner are not kept. "As they were then" in what
  a restore prints is about the bytes.
- With less than `KEEP_FREE_BYTES` free on the store's disk (or less than that
  left once the new files are in) no snapshot is taken. The list says so for
  each command, and Claude Code tells the person once in a session; the other
  hosts are not told. The store may already hold more than fits: only what no
  snapshot holds, and what is too old, is removed then.
- A file renamed only in case (`Readme.md` to `README.md`) keeps its old name
  in the snapshots, and comes back under it.
- On Windows the store's git processes end with the process that runs them (a
  job). Elsewhere a git is handed the open lock file and so keeps the lock
  taken until it, and anything it started, has ended: a hook that is killed
  mid-snapshot leaves its git running to its end on macOS (on Linux the system
  ends it, though not what it started), and until then later commands go on
  without a snapshot and the list says another one was still being taken. The
  next holder of the lock clears every lock file git left behind
  in the store. A git that someone else runs on the store at the same time is
  not seen, and its locks are cleared under it. On Windows, a process killed while it is
  starting a git (a few milliseconds each time; measured: about 1 in 10 hooks
  killed mid-run) leaves that git behind, stopped before its first instruction:
  it does nothing and holds only its own program file (git cannot be updated
  or removed while one stands), and stays until it is ended or the machine
  restarts.
- A hook that Claude Code itself stops (over the hook's time limit) leaves no
  row for its command. The plugin's own hook has no time limit and blocks the
  command when it fails.
- While another program holds the record so that it cannot be read or written
  (a backup or scanning tool, for moments), a snapshot waits briefly, then
  fails; if the record cannot be written at all, the command has no row, and
  a snapshot that was taken just then is in the store without being listed
  (the next clean-up drops it).
- A symbolic link: on Linux it is saved as the link it is, whatever it points
  to, and comes back as that link (checked on Linux; on macOS only by the
  suite). On Windows: not checked (most likely it comes back as a plain file
  holding the target).
- A command can wait for the record up to `LOG_WAIT` seconds more than
  `HOOK_BUDGET`, when another process is writing or holding it at that moment.
- Snapshots older than `KEEP_SECONDS` are dropped once a day, per project: when
  a session starts, or, where none has for two days, after a snapshot finished in
  the background. So one can stay for a day or two more. The oldest ones go
  while the store takes more than `MAX_STORE_BYTES` (measured as it lies on
  disk, before git packs it), looked at after each snapshot taken in the
  background; the newest always stays. While the clean-up runs (measured: 11 to
  19 s in a store of 900 MB) commands go on without a snapshot, and the list
  says so.
- A project too large for `HOOK_BUDGET` (measured on Windows: 20,000 files took
  1.2 s in 2,000 folders, 2.6 s in 8,000): commands there are covered by the
  snapshots taken in the background only, and the list says so.
- A large project at the start of a session: until the first snapshot is
  done, commands go on without one, and the list says so.
- This is for an agent's mistakes, not for an agent that works against it.
  The store is not kept from the agent: a command that writes into it can stop
  snapshots, make them wrong or make git run a program of its choice (a filter
  in the store's config), without a trace in the record, and a command can
  read the copies of ignored files such as `.env` in it with git. The only
  thing the hook does about it is ask before a line that plainly runs the
  guard's own `undo restore`.
"""
from __future__ import annotations

import concurrent.futures
import contextlib
import hashlib
import json
import math
import os
import re
import shutil
import signal
import stat
import subprocess
import sys
import time

HEAVY = frozenset({"node_modules", ".venv", "venv", "__pycache__", ".next", ".tox", ".mypy_cache",
                   ".pytest_cache", ".ruff_cache", ".cache", ".gradle", ".turbo"})
# Build output, left out only where the project's own git ignores it: a build rewrites these
# while a late snapshot is still reading them, and on Windows those writes fail (measured
# 11-23: 26 of 15,274 rewrites of 300 1 MB files). Elsewhere a folder of these names may be source.
BUILD = frozenset({"target", "build", "dist", "out", "bin", "obj"})
# What `python -m venv`, virtualenv and uv put at the top of a virtual environment. A folder that
# holds anything else (a project made into its own environment) is not one.
_VENV_TOP = frozenset({"pyvenv.cfg", "bin", "scripts", "lib", "lib64", "include", "share", "etc",
                       ".gitignore", "cachedir.tag"})


def _virtual_environment(entries) -> bool:
    """A Python virtual environment: a file `pyvenv.cfg` (PEP 405), a `bin` or `Scripts` folder,
    and nothing at the top but what an environment holds."""
    names = {e.name.casefold(): e for e in entries}
    try:
        cfg = names.get("pyvenv.cfg")
        return cfg is not None and cfg.is_file(follow_symlinks=False) and any(
            n in names and names[n].is_dir(follow_symlinks=False) for n in ("bin", "scripts")) and \
            all(n in _VENV_TOP for n in names)
    except OSError:
        return False
MAX_FILE_BYTES = 50 * 1024 * 1024
KEEP_SECONDS = 7 * 24 * 3600
MAX_STORE_BYTES = 2 * 1024 ** 3
CLOCKS_APART = 300       # a disk's clock may be this far ahead of this system's (WSL's `/mnt/c`: 3 s)
CLEAN_SECONDS = 24 * 3600  # between two clean-ups of a store: each can hold its lock for 10 to 20 seconds
HOOK_BUDGET = 3.0        # seconds the snapshot itself may take; the hook around it adds up to a second
BACKGROUND_BUDGET = 1800.0  # seconds a snapshot in the background, or one git of a restore or the clean-up, may take
LOG_WAIT = 2.0           # seconds a row waits for another writer of the record
SUPPORTED = ("win32", "darwin", "linux")  # where this was measured; elsewhere it stays off and says so
NAMED = 50               # how many left-out paths one row of the record names
SHOWN = 10               # how many of the files it wrote a restore names
LATER = "changed later"  # why a restore left a file that changed again after the command it goes back before
UNSURE = "not in the next snapshot"  # why it left one of which that cannot be told: it could not be saved then
QUIET = "changed with its size and time as they were"  # the same: no snapshot since saw that change
READ_SECONDS = 60.0      # how long a restore reads files it was not asked for by name and has no reason to write
# A snapshot leaves this much of the disk free, or a twentieth of a smaller disk; a restore's own does not.
KEEP_FREE_BYTES = 1024 ** 3
LOSES = "_boxdawn_undo_loses"  # the same: what the command names to delete or write over (`command_guard.LOSES`)
TELL = "_boxdawn_undo_tell"  # set in the hook's payload when the person is to hear that there was no room
_ATTRIBUTES = "* -text -filter -ident -working-tree-encoding\n"  # files go in and come out byte for byte
_EMPTY_TREE = "4b825dc642cb6eb9a060e54bf8d69288fbee4904"  # git's id for a tree with nothing in it
_REPARSE = 0x400         # FILE_ATTRIBUTE_REPARSE_POINT: a Windows symlink or junction
_AWAY = 0x1000 | 0x40000 | 0x400000  # Windows: the bytes are not on this disk (OneDrive), and reading fetches them
_GIT_READS = frozenset({".gitattributes", ".gitignore", ".gitmodules"})  # opened by git wherever it finds them


def enabled() -> bool:
    """On unless the user turned it off. Claude Code gives a hook no variable for an
    option the user never set (2.1.318, measured 11-23), so a missing one is the default."""
    return (os.environ.get("CLAUDE_PLUGIN_OPTION_UNDO") or "").lower() not in ("false", "0", "no")


def chosen() -> bool:
    """A snapshot may stand in for an ask only when the user turned on a setting of its own,
    off by default: telling "on by default" from "turned on" by the value of `undo` alone
    would hang on whether Claude Code ever saves a default the user did not pick."""
    return enabled() and (os.environ.get("CLAUDE_PLUGIN_OPTION_UNDO_INSTEAD_OF_GIT_ASKS") or "").lower() in (
        "true", "1", "yes")


def project_of(payload: dict) -> str | None:
    project = os.environ.get("CLAUDE_PROJECT_DIR") or payload.get("cwd")
    return os.path.realpath(project) if project else None


def _on_path(project: str | None, names: tuple = ("git.exe",) if os.name == "nt" else ("git",)) -> str | None:
    """`git` (or `names`) from the folders on PATH that are written in full and are not in the
    project. Never the current folder: a `git.bat` in a project must not run."""
    for folder in os.environ.get("PATH", "").split(os.pathsep):
        folder = folder.strip('"')
        if not os.path.isabs(folder) or folder.replace("\\", "/").startswith("//") \
                or (project and _inside(os.path.realpath(folder), project)):
            continue
        for name in names:
            full = os.path.join(folder, name)
            if os.path.isfile(full) and os.access(full, os.X_OK):
                return full
    return None


def _git_exe(project: str | None = None) -> str | None:
    """Git for Windows puts a launcher on PATH (`cmd\\git.exe`); stopping it leaves
    the real git running. The real one sits next to it."""
    found = _on_path(project)
    if found and os.name == "nt":
        folder = os.path.dirname(os.path.abspath(found))
        if os.path.basename(folder).lower() == "cmd":
            for build in ("mingw64", "clangarm64", "mingw32"):
                real = os.path.join(os.path.dirname(folder), build, "bin", "git.exe")
                if os.path.isfile(real):
                    return real
    return found


_JOB: int | None = None  # this process's Windows job for its git processes; 0 when none could be made


def _job() -> int:
    """A Windows job that ends every process in it when this process ends, however it ends:
    a git must not go on writing the store after the one that holds the lock is gone."""
    global _JOB
    if _JOB is None:
        _JOB = 0
        import ctypes
        from ctypes import wintypes

        class Basic(ctypes.Structure):
            _fields_ = [("PerProcessUserTimeLimit", ctypes.c_int64), ("PerJobUserTimeLimit", ctypes.c_int64),
                        ("LimitFlags", wintypes.DWORD), ("MinimumWorkingSetSize", ctypes.c_size_t),
                        ("MaximumWorkingSetSize", ctypes.c_size_t), ("ActiveProcessLimit", wintypes.DWORD),
                        ("Affinity", ctypes.c_size_t), ("PriorityClass", wintypes.DWORD),
                        ("SchedulingClass", wintypes.DWORD)]

        class Extended(ctypes.Structure):
            _fields_ = [("BasicLimitInformation", Basic), ("IoInfo", ctypes.c_uint64 * 6),
                        ("ProcessMemoryLimit", ctypes.c_size_t), ("JobMemoryLimit", ctypes.c_size_t),
                        ("PeakProcessMemoryUsed", ctypes.c_size_t), ("PeakJobMemoryUsed", ctypes.c_size_t)]
        kernel = ctypes.WinDLL("kernel32", use_last_error=True)
        kernel.CreateJobObjectW.restype = wintypes.HANDLE
        kernel.CreateJobObjectW.argtypes = [ctypes.c_void_p, wintypes.LPCWSTR]
        kernel.SetInformationJobObject.argtypes = [wintypes.HANDLE, ctypes.c_int, ctypes.c_void_p, wintypes.DWORD]
        job = kernel.CreateJobObjectW(None, None)  # not inheritable: only this process holds it
        if job:
            info = Extended()
            info.BasicLimitInformation.LimitFlags = 0x2000  # JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE
            if kernel.SetInformationJobObject(job, 9, ctypes.byref(info), ctypes.sizeof(info)):  # extended limits
                _JOB = job
            else:
                kernel.CloseHandle(wintypes.HANDLE(job))
    return _JOB


def _start_in_job(proc: subprocess.Popen) -> None:
    """The process was made suspended: into the job before it runs a single instruction (so
    whatever it starts is in the job too), then on its way."""
    import ctypes
    from ctypes import wintypes
    try:
        job = _job()
        if job:
            kernel = ctypes.WinDLL("kernel32", use_last_error=True)
            kernel.AssignProcessToJobObject.argtypes = [wintypes.HANDLE, wintypes.HANDLE]
            kernel.AssignProcessToJobObject(job, int(proc._handle))
    finally:  # whatever happened above, the process must not stay suspended
        ntdll = ctypes.WinDLL("ntdll")
        ntdll.NtResumeProcess.argtypes = [wintypes.HANDLE]
        ntdll.NtResumeProcess(int(proc._handle))


def _ends_with_parent(parent: int):
    """For the new process, before it becomes git (Linux): the system ends it when the process
    that started it ends, however that ends. macOS has no such call; see `_run`."""
    def setup() -> None:
        try:
            import ctypes
            ctypes.CDLL(None, use_errno=True).prctl(1, int(signal.SIGKILL), 0, 0, 0)  # PR_SET_PDEATHSIG
        except Exception:  # noqa: BLE001 - the lock it holds (see `_run`) is what keeps the store whole
            return
        if os.getppid() != parent:  # it ended before the call above was made
            os._exit(1)
    return setup


def _run(cmd: list[str], *, cwd: str, env: dict, stdin: bytes | None, timeout: float | None,
         lock: int | None = None, umask: int = -1):
    """Like `subprocess.run`, but a process over its time is stopped with its children, and a
    git must not go on writing the store next to another holder of the lock after the one that
    started it is gone (a hook that Claude Code stops, say):
    - Windows: it ends when this process ends (see `_job`).
    - Elsewhere: it is handed the open lock file (`lock`), so the lock stays taken for as long as
      it or anything it started runs, and the next snapshot waits for it or goes on without one.
      On Linux the system also ends it when this process ends. On macOS it runs to its end."""
    flags = subprocess.CREATE_NEW_PROCESS_GROUP | 0x4 if os.name == "nt" else 0  # 0x4: CREATE_SUSPENDED
    more: dict = {}
    if os.name == "nt":
        _job()  # made before the process is: the time it stands suspended and outside the job stays short
    else:
        more["umask"] = umask
        if lock is not None:
            more["pass_fds"] = (lock,)
        if sys.platform.startswith("linux"):
            more["preexec_fn"] = _ends_with_parent(os.getpid())
    proc = subprocess.Popen(cmd, cwd=cwd, env=env, stdin=subprocess.PIPE if stdin is not None else subprocess.DEVNULL,
                            stdout=subprocess.PIPE, stderr=subprocess.PIPE, creationflags=flags,
                            start_new_session=os.name != "nt", **more)
    if os.name == "nt":
        _start_in_job(proc)
    try:
        out, err = proc.communicate(stdin, timeout=timeout)
    except subprocess.TimeoutExpired:
        if os.name == "nt":
            # By its full path: a `taskkill.exe` in the project (the working folder) must not run.
            root = os.environ.get("SystemRoot") or ""
            taskkill = os.path.join(root if os.path.isabs(root) else r"C:\Windows", "System32", "taskkill.exe")
            subprocess.run([taskkill, "/T", "/F", "/PID", str(proc.pid)], capture_output=True)
        else:
            try:
                os.killpg(proc.pid, signal.SIGKILL)
            except OSError:
                pass
        proc.kill()
        try:
            proc.communicate(timeout=2)
        except subprocess.TimeoutExpired:
            pass
        raise
    except BaseException:  # Ctrl+C, say: the caller lets the lock go next, and no git may outlive that
        proc.kill()
        raise
    return proc.returncode, out, err


def _take(fd: int) -> bool:
    """A lock the system holds on byte 0 of an open file, not waiting. Each open file is its
    own holder, in one process or several; it goes when the file is closed or its process ends."""
    try:
        os.lseek(fd, 0, os.SEEK_SET)  # Windows locks from where the file stands
        if os.name == "nt":
            import msvcrt
            msvcrt.locking(fd, msvcrt.LK_NBLCK, 1)
        else:
            import fcntl
            fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        return True
    except OSError:
        return False


def _give(fd: int) -> None:
    """Every caller closes the file next, and that lets the lock go. Off Windows nothing else
    is done here: unlocking would also take the lock from a git that was handed this open file
    and is still running (after Ctrl+C in its holder, say), while closing leaves it with that git."""
    if os.name != "nt":
        return
    try:
        os.lseek(fd, 0, os.SEEK_SET)
        import msvcrt
        msvcrt.locking(fd, msvcrt.LK_UNLCK, 1)
    except OSError:
        pass  # closing the file lets it go in any case


def _append(path: str, data: bytes) -> None:
    """One write at the end of the file that the system keeps whole next to another process's.
    `O_APPEND` is that everywhere but on Windows, where the C library seeks to the end and then
    writes: two processes that did so at once wrote over each other, and a row was lost (a writer
    that had waited `LOG_WAIT` for its turn writes without it). A handle opened for appending
    only is the system's own append there. The file is made with mode 0600 if it is not there."""
    if os.name != "nt":
        fd = os.open(path, os.O_CREAT | os.O_WRONLY | os.O_APPEND, 0o600)
        try:
            os.write(fd, data)
        finally:
            os.close(fd)
        return
    import ctypes
    from ctypes import wintypes
    kernel = ctypes.WinDLL("kernel32", use_last_error=True)
    kernel.CreateFileW.restype = wintypes.HANDLE
    kernel.CreateFileW.argtypes = [wintypes.LPCWSTR, wintypes.DWORD, wintypes.DWORD, ctypes.c_void_p,
                                   wintypes.DWORD, wintypes.DWORD, wintypes.HANDLE]
    kernel.WriteFile.argtypes = [wintypes.HANDLE, ctypes.c_char_p, wintypes.DWORD,
                                 ctypes.POINTER(wintypes.DWORD), ctypes.c_void_p]
    kernel.CloseHandle.argtypes = [wintypes.HANDLE]
    # FILE_APPEND_DATA | SYNCHRONIZE; shared for reading, writing and deleting; OPEN_ALWAYS.
    handle = kernel.CreateFileW(_long(path), 0x0004 | 0x00100000, 0x1 | 0x2 | 0x4, None, 4, 0x80, None)
    if handle is None or handle == wintypes.HANDLE(-1).value:
        code = ctypes.get_last_error()
        # A sharing violation or no access is what `open` raises PermissionError for: the callers wait on that.
        raise PermissionError(code, ctypes.FormatError(code), path) if code in (5, 32, 33) else ctypes.WinError(code)
    try:
        written = wintypes.DWORD(0)
        if not kernel.WriteFile(handle, data, len(data), ctypes.byref(written), None) or written.value != len(data):
            code = ctypes.get_last_error()
            raise PermissionError(code, ctypes.FormatError(code), path) if code in (5, 32, 33) else ctypes.WinError(code)
    finally:
        kernel.CloseHandle(handle)


def _size(n: int) -> str:
    return f"{n / 1024 ** 3:.1f} GB" if n >= 1024 ** 3 else f"{n // 1024 ** 2} MB" if n >= 1024 ** 2 else f"{n // 1024} KB"


def _long(path: str) -> str:
    """Windows calls stop at 260 characters unless the path is written this way; git does not stop."""
    if os.name == "nt" and not path.startswith("\\\\"):
        return "\\\\?\\" + os.path.abspath(path)
    return path


def _changed_at(full: str) -> float | None:
    """Windows' own time of a file's last change: one its content, name or marks get, that putting the modified time
    back does not. None where it is not known."""
    try:
        import ctypes
        import msvcrt
        import struct
        said = ctypes.create_string_buffer(40)  # FILE_BASIC_INFO: made, read, modified, changed, marks
        with open(_long(full), "rb") as f:
            if not ctypes.windll.kernel32.GetFileInformationByHandleEx(  # type: ignore[attr-defined]
                    ctypes.c_void_p(msvcrt.get_osfhandle(f.fileno())), 0, said, 40):
                return None
        ticks = struct.unpack_from("<q", said, 24)[0]
        return ticks / 1e7 - 11_644_473_600 if ticks > 0 else None  # counted from 1601
    except (ImportError, OSError, AttributeError):
        return None


def _lstat(path: str):
    try:
        return os.lstat(_long(path))
    except FileNotFoundError:
        return None
    except NotADirectoryError:
        return None


def _is_link(path: str) -> bool:
    try:
        st = _lstat(path)
    except OSError:
        return True  # cannot be looked at: never walk or write through it
    return st is not None and (stat.S_ISLNK(st.st_mode) or bool(getattr(st, "st_file_attributes", 0) & _REPARSE))


def _umask() -> int:
    now = os.umask(0o077)
    os.umask(now)
    return now


def _closed(mode: int, umask: int) -> bool:
    """A file its group or everyone else may not read, though they may read a new one (a `.env` of 0600). Off Windows."""
    return bool(0o044 & ~umask & ~mode)


def _is_folder(path: str) -> bool:
    try:
        st = _lstat(path)
    except OSError:
        return False
    return st is not None and stat.S_ISDIR(st.st_mode)


def _same_folder(one: str, other: str) -> bool:
    """Whether two paths whose names differ in letter case are one folder. The disk is asked, not the system's name:
    a Mac has disks of both kinds, and on Windows one folder can be set to tell case apart."""
    try:
        a, b = _lstat(one), _lstat(other)
    except OSError:
        return True  # cannot be looked at: taken for the one that is left out
    return a is not None and b is not None and os.path.samestat(a, b)


def _git_would_wait(path: str) -> bool:
    """A pipe, a socket or a device at `path`, or a link to one (an older git follows the link)."""
    try:
        mode = os.stat(path).st_mode
    except OSError:
        return False  # not there, or not to be reached: git cannot open it either
    return not (stat.S_ISREG(mode) or stat.S_ISDIR(mode))


def _shown(text) -> str:
    """Command text goes to a terminal: a newline, a carriage return or an escape in it
    must not draw a line of its own."""
    return "".join(c if c.isprintable() else c.encode("unicode_escape").decode() for c in str(text))


def _alike(one: str, other: str) -> bool:
    """One folder under both paths, which are the same or differ in letter case only."""
    return one == other or one.casefold() == other.casefold() and _same_folder(one, other)


def _below(path: str, folder: str) -> str | None:
    """`path` as named from `folder` ("" for that itself), or None where it is not in it."""
    path, top = os.path.normpath(path), os.path.normpath(folder).rstrip("\\/")
    parts, deep = path.split(os.sep), top.count(os.sep) + 1
    return "/".join(parts[deep:]) if _alike(os.sep.join(parts[:deep]), top) else None


def _inside(path: str, folder: str) -> bool:
    return _below(path, folder) is not None


def _tells_case(folder: str) -> bool:
    """Whether two names in `folder` that differ in letter case only are two files: asked with a name it has."""
    try:
        for name in os.listdir(folder):
            if name.isascii() and name.swapcase() != name:
                return not _same_folder(os.path.join(folder, name), os.path.join(folder, name.swapcase()))
    except OSError:
        pass
    return os.name != "nt"


_SHARED = ("Desktop", "Documents", "Downloads")
# Windows Known Folder ids: Desktop, Documents, Downloads. Where Windows keeps them is asked,
# not guessed from names: OneDrive moves them and gives them the system's language ("바탕 화면").
_KNOWN_FOLDERS = ("{B4BFCC3A-DB2C-424C-B029-7FE99A87C641}", "{FDD39AD0-238F-46AF-ADB4-6C85480369C7}",
                  "{374DE290-123F-4565-9164-39C4925E467B}")


def _windows_known_folders() -> list[str]:
    if os.name != "nt":
        return []
    import ctypes
    from ctypes import wintypes
    found = []
    for text in _KNOWN_FOLDERS:
        guid = (ctypes.c_byte * 16)()
        path = ctypes.c_wchar_p()
        try:
            if ctypes.windll.ole32.CLSIDFromString(ctypes.c_wchar_p(text), ctypes.byref(guid)) != 0:
                continue
            # KF_FLAG_DONT_VERIFY: the path only; a folder redirected to a share is not reached for.
            if ctypes.windll.shell32.SHGetKnownFolderPath(ctypes.byref(guid), wintypes.DWORD(0x4000), None,
                                                          ctypes.byref(path)) == 0 and path.value:
                found.append(path.value)
        except (OSError, AttributeError):
            continue
        finally:
            if path:
                ctypes.windll.ole32.CoTaskMemFree(path)
    return found


def _shared_folder(project: str, homes: list[str]) -> bool:
    """The project is itself Desktop, Documents or Downloads (where Windows keeps them, or
    under the home's own names), or a OneDrive root: a session opened there would copy all
    the person's files. A project folder inside them is a project."""
    folders = [os.path.join(h, name) for h in homes if h for name in _SHARED]
    folders += [os.environ.get(k) or "" for k in ("OneDrive", "OneDriveConsumer", "OneDriveCommercial")]
    folders += _windows_known_folders()
    here = os.path.normpath(project).rstrip("\\/")
    for folder in folders:
        # A share is never the project (network projects are refused before this), and
        # resolving one that cannot be reached takes many seconds on every command.
        if not folder or folder.replace("\\", "/").startswith("//"):
            continue
        try:
            if _alike(os.path.realpath(folder).rstrip("\\/"), here):
                return True
        except (OSError, ValueError):
            continue
    return False


def _refused(project: str, data_dir: str) -> str | None:
    """A project that is the home folder, above it, a drive, on the network, or
    around the store would put far more than a project in the snapshot."""
    if not os.path.isdir(project):
        return "not a folder"
    if project.replace("\\", "/").startswith("//"):
        return "a network path"
    if os.path.dirname(project) == project:
        return "a whole drive"
    homes = [os.path.expanduser("~")]
    try:  # the account's own home too: `HOME` may have been pointed somewhere else
        import pwd
        homes.append(pwd.getpwuid(os.getuid()).pw_dir)
    except (ImportError, KeyError, OSError):
        pass
    if any(home and _inside(os.path.realpath(home), project) for home in homes):
        return "the home folder or above it"
    if _shared_folder(project, homes):
        return "a folder of the home that holds everything else (Desktop, Documents, Downloads, OneDrive)"
    if _inside(os.path.realpath(data_dir), project):
        return "around the snapshot store"
    return None


class PartialRestore(RuntimeError):
    """The write stopped part way. `done` is None when which files were written is not known. `broken`: the ones
    of `rest` that are not as they were before this restore either (written in part, or taken away). `half`: the
    ones of `rest` written in part that were not there before it, so `present` does not hold them."""

    def __init__(self, message: str, present: dict, done: list[str] | None, rest: list[str],
                 skipped: dict[str, str], broken: list[str], half: list[str]):
        super().__init__(message)
        self.present, self.done, self.rest, self.skipped = present, done, rest, skipped
        self.broken, self.half = broken, half


class NoRoom(RuntimeError):
    """The disk that holds the store has too little room for a snapshot."""


def _other_versions(data_dir: str) -> list[str]:
    """Grok names a plugin's data folder after its install folder, which is new with every version Claude Code
    installs: `<grok home>/plugin-data/<scope>/<name of the folder>/boxdawn-guard`. The ones beside `data_dir`
    are what earlier versions left; none under another host."""
    data_dir = os.path.realpath(data_dir)
    scope, name = os.path.dirname(os.path.dirname(data_dir)), os.path.basename(data_dir)
    if name != "boxdawn-guard" or os.path.basename(os.path.dirname(scope)) != "plugin-data":
        return []
    try:
        found = [os.path.join(e.path, name) for e in os.scandir(scope) if e.is_dir(follow_symlinks=False)]
    except OSError:
        return []
    return [d for d in found if d != data_dir and os.path.isdir(d) and not _is_link(d)]


class Store:
    def __init__(self, project: str, data_dir: str):
        self.project = project
        key = hashlib.sha256(os.path.normcase(project).encode("utf-8", "surrogatepass")).hexdigest()[:16]
        self.root = os.path.join(os.path.realpath(data_dir), "undo")
        self.shadow = os.path.join(self.root, key + ".git")
        self.log = os.path.join(self.root, key + ".jsonl")
        self.lock = os.path.join(self.root, key + ".lock")
        self._held: int | None = None  # the open lock file while this holds the lock
        self._special: list[str] = []  # pipes, sockets and devices the last walk of the project met
        self._known: set[str] = set()  # the files in the store's index when the last snapshot began
        self._closed: dict[str, int] = {}  # the files it met that others may not read (`_closed`)
        self.by_time: list[str] = []  # what the last restore compared by size and time only (`_read_anew`)
        self.record_by: float | None = None  # `time.monotonic()` after which no row waits for the record

    # -- git ---------------------------------------------------------------
    @staticmethod
    def _env() -> dict:
        env = {k: v for k, v in os.environ.items() if not k.upper().startswith("GIT_")}
        # GIT_ATTR_SOURCE (git 2.41 and later; an older git does not know it): attributes are read
        # from an empty tree, so no `.gitattributes` in the project is opened at all. The files go in
        # and come out byte for byte whatever such a file says (`_ATTRIBUTES`); opening one is only
        # a way to be stopped by a pipe under that name.
        env.update(GIT_CONFIG_GLOBAL=os.devnull, GIT_CONFIG_SYSTEM=os.devnull, GIT_CONFIG_NOSYSTEM="1",
                   GIT_ATTR_NOSYSTEM="1", GIT_TERMINAL_PROMPT="0", GIT_ATTR_SOURCE=_EMPTY_TREE,
                   LC_ALL="C")  # git translates its messages, and `_add` reads them; paths are bytes to it either way
        return env

    def _exe(self) -> str:
        exe = _git_exe(self.project)
        if not exe:
            raise RuntimeError("git is not installed")
        return exe

    def git(self, *args: str, timeout: float | None = None, stdin: bytes | None = None, check: bool = True,
            umask: int = -1):
        env = self._env()
        # Set on every call: the shadow's own config file must not be able to change how files are compared,
        # converted or hooked.
        fixed = ["core.autocrlf=false", "core.safecrlf=false", "core.longpaths=true", "core.fsmonitor=false",
                 "core.ignoreStat=false", "core.trustctime=true", "core.checkStat=default",
                 f"core.fileMode={'false' if os.name == 'nt' else 'true'}", f"core.hooksPath={os.devnull}",
                 # Else the account's own attributes and ignore files are read (a pipe there: no end).
                 f"core.attributesFile={os.devnull}", f"core.excludesFile={os.devnull}",
                 "index.skipHash=false",  # `_drop_broken_index` goes by the hash
                 "gc.auto=0", "advice.addIgnoredFile=false",
                 "advice.addEmbeddedRepo=false"]
        code, out, err = _run(
            [self._exe(), *[part for item in fixed for part in ("-c", item)],
             f"--git-dir={self.shadow}", f"--work-tree={self.project}", *args],
            cwd=self.project, env=env, stdin=stdin, timeout=timeout, lock=self._held, umask=umask)
        if check and code != 0:
            name = next((a for a in args if not a.startswith("-") and "=" not in a), args[0])  # not the value of a `-c`
            raise RuntimeError(f"git {name}: {err.decode('utf-8', 'replace')[-300:]}")
        return out if check else (code, out, err)

    def _init(self, timeout: float | None = None) -> None:
        info = os.path.join(self.shadow, "info")
        if os.path.isfile(os.path.join(self.shadow, "HEAD")) and os.path.isfile(os.path.join(info, "attributes")):
            return
        os.makedirs(self.root, mode=0o700, exist_ok=True)
        code, _, err = _run([self._exe(), "init", "-q", "--bare", self.shadow], cwd=self.root, env=self._env(),
                            stdin=None, timeout=timeout, lock=self._held)
        if code != 0:
            raise RuntimeError(f"git init: {err.decode('utf-8', 'replace')[-300:]}")
        os.makedirs(info, exist_ok=True)
        with open(os.path.join(info, "attributes"), "w", encoding="utf-8") as f:
            f.write(_ATTRIBUTES)

    def _drop_broken_index(self) -> None:
        """An index that is not as git wrote it (the power went before the disk had it: zeros, or a part) made every
        later snapshot fail, or be listed though it could not be read: git looks at the hash at its end only in
        `fsck`. Without it the next one reads every file again; the snapshots there are do not need it. The caller
        holds the lock. (Measured: 5 ms for 20,000 files.)"""
        index = os.path.join(self.shadow, "index")
        try:
            with open(index, "rb") as f:
                data = memoryview(f.read())
        except FileNotFoundError:
            return
        if not any(len(data) > size and kind(data[:-size]).digest() == data[-size:]
                   for kind, size in ((hashlib.sha1, 20), (hashlib.sha256, 32))):
            os.remove(index)

    def _names(self, commit: str) -> set[str]:
        out = self.git("ls-tree", "-r", "-z", "--name-only", commit, timeout=BACKGROUND_BUDGET)
        return {os.fsdecode(p) for p in out.split(b"\0") if p}

    # -- one writer at a time ---------------------------------------------
    def acquire(self) -> bool:
        """A lock the system holds on the lock file's first byte: one holder at a time, and it
        goes when its process does, so one that died leaves nothing to clear. The file stays."""
        if self._held is not None:
            return False
        os.makedirs(self.root, mode=0o700, exist_ok=True)
        try:
            fd = os.open(self.lock, os.O_CREAT | os.O_RDWR, 0o600)
        except OSError:
            try:  # not a plain file (a folder, say): nothing of ours
                st = os.lstat(self.lock)
                os.rmdir(self.lock) if stat.S_ISDIR(st.st_mode) and not _is_link(self.lock) else os.remove(self.lock)
                fd = os.open(self.lock, os.O_CREAT | os.O_RDWR, 0o600)
            except OSError as exc:  # not "being taken": say what is in the way
                raise OSError(f"the store's lock file cannot be opened: {_shown(self.lock)} "
                              f"({type(exc).__name__})") from exc
        if not _take(fd):
            os.close(fd)
            return False
        self._held = fd
        if not os.path.lexists(self.log):
            self._from_an_earlier_version()
        self._clear_git_locks()
        return True

    def _from_an_earlier_version(self) -> None:
        """The copies an earlier version kept of this project in a data folder of its own (`_other_versions`)
        become this store's: the one with the latest row. One in use stays; once this store has a record of its
        own it stays for good, and `undo list` says where it is (`_elsewhere`)."""
        from boxdawn_guard import undo_first

        def there(folder: str) -> bool:
            return os.path.isdir(folder) and not _is_link(folder)
        cut = os.path.lexists(self.shadow)  # by a move that stopped before its last rename: the record is still there
        found = []
        for data_dir in _other_versions(os.path.dirname(self.root)):
            old = Store(self.project, data_dir)
            with contextlib.suppress(OSError):
                # With no snapshot at all, what it held for single commands (`undo_first`) is still to come along.
                if not os.path.lexists(old.shadow) if cut else there(old.shadow) or there(undo_first.folder(old)):
                    found.append((there(old.shadow), os.path.getmtime(old.log), old))
        for has, _, old in sorted(found, key=lambda one: one[:2], reverse=True)[:1]:
            try:
                if not old.acquire():
                    return
            except OSError:
                return
            try:
                if has:
                    os.rename(old.shadow, self.shadow)
                moved = undo_first.move(old, self)
                try:
                    os.rename(old.log, self.log)
                except OSError:  # all or nothing: a record without its copies would list what is not there
                    if not cut:
                        undo_first.move(self, old, moved)
                    if has:
                        os.rename(self.shadow, old.shadow)
            except OSError:
                pass
            finally:
                old.release()

    def _clear_git_locks(self) -> None:
        """Every git of the store ends with its holder (Windows, `_job`) or holds the lock itself
        until it ends (elsewhere, `_run`): with the lock
        ours, no git of the store is running, and a lock file git left behind (its holder was
        stopped mid-way, by Claude Code ending a hook, say) is only in the way. Not the index's
        alone: one left under `refs/` stopped every later snapshot and restore, one on
        `packed-refs` the clean-up. Loose objects are not looked at: git puts no lock there."""
        folders = [self.shadow, os.path.join(self.shadow, "objects", "info"),
                   os.path.join(self.shadow, "objects", "pack")]
        try:
            folders += [folder for folder, _, _ in os.walk(os.path.join(self.shadow, "refs"))]
        except OSError:
            pass
        for folder in folders:
            try:
                names = [e.name for e in os.scandir(folder) if e.name.endswith(".lock") or e.name == "gc.pid"]
            except OSError:
                continue
            for name in names:
                try:
                    os.remove(os.path.join(folder, name))
                except OSError:
                    pass  # a folder under that name, say: git will give its own reason

    def release(self) -> None:
        fd, self._held = self._held, None
        if fd is not None:
            _give(fd)
            os.close(fd)

    # -- the record --------------------------------------------------------
    def rows(self, wait: float = 0.25, read=None) -> list[dict]:
        """The record, or what `read` gives of it. No record yet is no rows; a record that is there and cannot be read
        (another program holds it) is tried again for `wait` seconds and then raises: taking it
        for empty had the clean-up write an empty record and the numbers start again at 1."""
        deadline = time.monotonic() + wait
        while True:
            try:
                return (read or self._read_rows)()
            except FileNotFoundError:
                return []
            except OSError:
                if time.monotonic() >= deadline:
                    raise
                time.sleep(0.02)

    def _read_rows(self) -> list[dict]:
        with open(self.log, encoding="utf-8", errors="replace") as f:
            return self._rows_in(f)

    def _read_last_rows(self) -> list[dict]:
        """The end of the record, as much of it as holds a snapshot. A record of a week can be 50 MB, and
        reading all of it took each command 0.8 s."""
        with open(self.log, "rb") as f:
            end, block = f.seek(0, os.SEEK_END), 1 << 16
            while True:
                f.seek(max(0, end - block))
                lines = f.read().decode("utf-8", "replace").split("\n")
                rows = self._rows_in(lines if block >= end else lines[1:])  # the first one is cut
                if block >= end or self._numbered(rows):
                    return rows
                block *= 4

    @staticmethod
    def _rows_in(lines) -> list[dict]:
        found = []
        for line in lines:
            try:
                row = json.loads(line)
            except (ValueError, RecursionError):
                continue  # a line cut short by a crash, or one nested too deep, must not end the record
            at = row.get("at") if isinstance(row, dict) else None
            # A time the clock can show; anything else was not written by this code.
            if isinstance(at, (int, float)) and not isinstance(at, bool) \
                    and (isinstance(at, int) or math.isfinite(at)) and 0 < at < 4_000_000_000:
                found.append(row)
        return found

    def _write_new(self, path: str, lines: list[str], append: bool) -> None:
        """Mode 0600, and never through a link someone put at that path."""
        if os.path.islink(path) or (not append and os.path.lexists(path)):
            os.remove(path)
        if append:
            _append(path, "".join(lines).encode("utf-8"))
            return
        with os.fdopen(os.open(path, os.O_CREAT | os.O_WRONLY | os.O_EXCL, 0o600), "w", encoding="utf-8") as f:
            f.writelines(lines)

    @contextlib.contextmanager
    def _log_turn(self, deadline: float | None = None):
        """One writer of the record at a time. Appends from several processes are not whole on
        Windows: rows were lost. Held only for a write; after `LOG_WAIT` the write goes ahead."""
        os.makedirs(self.root, mode=0o700, exist_ok=True)
        try:
            fd = os.open(self.log + ".turn", os.O_CREAT | os.O_RDWR, 0o600)
        except OSError:
            yield  # no way to take turns: write anyway
            return
        # Like the store's lock (`acquire`): a writer that died leaves nothing to clear.
        deadline, mine = time.monotonic() + LOG_WAIT if deadline is None else deadline, False
        try:
            while not mine:
                mine = _take(fd)
                if not mine:
                    if time.monotonic() > deadline:
                        break
                    time.sleep(0.005)
            yield
        finally:
            if mine:
                _give(fd)
            os.close(fd)

    def note(self, row: dict) -> None:
        deadline = time.monotonic() + LOG_WAIT  # the wait for the turn and the tries share it
        if self.record_by is not None:  # a command's rows, one after a failed other, share one wait
            deadline = min(deadline, self.record_by)
        with self._log_turn(deadline):
            while True:
                try:
                    # A row cut short by a crash has no line end: this one must not be joined to it.
                    lead = ""
                    try:
                        with open(self.log, "rb") as f:
                            f.seek(-1, os.SEEK_END)
                            lead = "" if f.read(1) == b"\n" else "\n"
                    except OSError:
                        pass  # no record yet, or an empty one
                    self._write_new(self.log, [lead + json.dumps({"at": round(time.time(), 1), **row}) + "\n"],
                                    append=True)
                    return
                except PermissionError:  # Windows: another program holds the record for a moment
                    if time.monotonic() >= deadline:
                        raise
                    time.sleep(0.02)

    def note_once(self, reason: str, why: dict) -> None:
        """For a cause that every command would repeat (no git, a refused project)."""
        try:
            last = self.rows()[-1:]
        except OSError:
            last = []  # not known: say it again rather than not at all
        if not last or last[0].get("unprotected") != reason:
            self.note({"unprotected": reason, **why})

    def snapshots(self, wait: float = 0.25) -> list[dict]:
        return self._numbered(self.rows(wait))

    @staticmethod
    def _numbered(rows: list[dict]) -> list[dict]:
        # A commit is used as a git argument: nothing but an object id may pass.
        return [r for r in rows if isinstance(r.get("n"), int) and not isinstance(r["n"], bool)
                and 0 < r["n"] < 10 ** 9
                and isinstance(r.get("commit"), str) and re.fullmatch(r"[0-9a-f]{40}([0-9a-f]{24})?", r["commit"])]

    # -- what stays out ----------------------------------------------------
    def _folders_left_out(self, left) -> dict[str, str]:
        """Folders the snapshot does not go into, found without following a link."""
        out: dict[str, str] = {}
        self._special, self._closed = [], {}
        umask = _umask() if os.name != "nt" else 0
        stack, build, venvs, kept = [""], [], [], set()
        while stack or build or venvs:
            if not stack:
                ignored = self._ignored_by_project(build, left)
                for child in build:
                    if child in ignored:
                        out[child] = "build output"
                    else:
                        stack.append(child)
                build = []
                holding = self._holding_tracked(left) if venvs else set()
                for child in venvs:
                    if holding is None or child.casefold() in holding:
                        kept.add(child)  # git tracks a file there: source, walked into as any folder
                        stack.append(child)
                    else:
                        out[child] = "virtual environment"
                venvs = []
                continue
            left()
            rel = stack.pop()
            try:
                entries = list(os.scandir(_long(os.path.join(self.project, rel))))
            except OSError:
                if rel:
                    out[rel] = "cannot be listed"
                continue
            if rel and any(e.name.lower() == ".git" for e in entries) \
                    and os.path.lexists(_long(os.path.join(self.project, rel, ".git"))):
                out[rel] = "repository"
                continue
            if rel and rel not in kept and _virtual_environment(entries):
                # A Python virtual environment, whatever its name (`env`, `.tts-venv`): tens of
                # thousands of files, read again by every snapshot (measured 12-03: 4.2 s, 0.27 s
                # without). Left out unless the project's git tracks a file in it.
                venvs.append(rel)
                continue
            for i, entry in enumerate(entries):
                if i % 256 == 255:
                    left()  # one folder can hold hundreds of thousands
                child = f"{rel}/{entry.name}" if rel else entry.name
                try:
                    link = entry.is_symlink() or bool(
                        getattr(entry.stat(follow_symlinks=False), "st_file_attributes", 0) & _REPARSE)
                    if os.name != "nt" and entry.name.lower() in _GIT_READS:
                        # git opens these in every folder it goes through, and waits for ever on a pipe.
                        plain = entry.is_file(follow_symlinks=False) or entry.is_dir(follow_symlinks=False)
                        if link:  # an older git follows the link
                            try:
                                plain = not os.path.lexists(os.path.realpath(entry.path)) \
                                    or stat.S_ISREG(os.stat(entry.path).st_mode) or os.path.isdir(entry.path)
                            except OSError:
                                plain = True  # cannot be reached: git cannot open it either
                        if not plain:
                            raise RuntimeError(f"`{child}` is a pipe or a device, and git would wait on it")
                    if link:
                        # Elsewhere git keeps a link as a link. Git for Windows walks into it.
                        if os.name == "nt" and entry.is_dir():
                            out[child] = "link"
                        continue
                    if os.name != "nt" and not entry.is_dir(follow_symlinks=False):
                        if not entry.is_file(follow_symlinks=False):
                            self._special.append(child)  # a pipe, a socket, a device: git saves no such thing
                        elif _closed(mode := entry.stat(follow_symlinks=False).st_mode, umask):
                            self._closed[child] = mode & 0o777  # no set-user bit: other bytes may come under it
                    if not entry.is_dir(follow_symlinks=False) or entry.name == ".git":
                        continue
                except OSError:
                    out[child] = "cannot be listed"
                    continue
                if entry.name.casefold() in HEAVY:
                    out[child] = "heavy"
                elif entry.name.casefold() in BUILD:
                    if os.path.lexists(os.path.join(entry.path, ".git")):
                        out[child] = "repository"
                        continue
                    build.append(child)  # asked about all at once, then walked into if not ignored
                else:
                    stack.append(child)
        return out

    def _holding_tracked(self, left) -> set[str] | None:
        """Every folder (letter case folded) above a file the project's own repository tracks;
        empty when the project has no repository of its own, None when git cannot tell."""
        git = _git_exe(self.project)
        if not os.path.isdir(os.path.join(self.project, ".git")):
            return set()
        if not git:
            return None
        remaining = left()
        timeout = 2.0 if remaining is None else min(remaining, 2.0)
        base = [git, "-c", "core.fsmonitor=false", "-C", self.project]
        try:
            tracked = subprocess.run([*base, "ls-files", "-z"], capture_output=True, timeout=timeout, env=Store._env())
        except (OSError, subprocess.SubprocessError):
            return None
        if tracked.returncode != 0:
            return None
        holding = set()
        for p in tracked.stdout.split(b"\0"):
            parts = os.fsdecode(p).casefold().split("/")[:-1]
            for i in range(1, len(parts) + 1):
                holding.add("/".join(parts[:i]))
        return holding

    def _ignored_by_project(self, folders: list[str], left) -> set[str]:
        """Which of `folders` the project's own repository (its `.git` in the project folder)
        ignores and holds no tracked file in. Not the account's global ignore file, not a
        repository around the project. No git, no such repository, or anything going wrong:
        none (they go in the snapshot)."""
        git = _git_exe(self.project)
        if not git or not os.path.isdir(os.path.join(self.project, ".git")):
            return set()
        remaining = left()  # out of time: raises, as everywhere else in the walk
        timeout = 2.0 if remaining is None else min(remaining, 2.0)
        base = [git, "-c", "core.fsmonitor=false", "-c", f"core.excludesFile={os.devnull}", "-C", self.project]
        env = Store._env()  # no GIT_* from the session, no global or system config
        try:
            # --no-index: the patterns only (.gitignore files, .git/info/exclude).
            done = subprocess.run([*base, "check-ignore", "--no-index", "-z", "--stdin"],
                                  input=b"\0".join(os.fsencode(f + "/") for f in folders),
                                  capture_output=True, timeout=timeout, env=env)
            if done.returncode not in (0, 1):  # 1: none ignored
                return set()
            ignored = {os.fsdecode(p).rstrip("/") for p in done.stdout.split(b"\0") if p}
            if not ignored:
                return set()
            # A file git tracks there anyway (`git add -f bin/rails`) is source: the folder stays in.
            # Every tracked file, not one pathspec per folder: a thousand folders would pass
            # the Windows command-line limit.
            tracked = subprocess.run([*base, "ls-files", "-z"], capture_output=True, timeout=timeout, env=env)
            if tracked.returncode != 0:
                return set()
        except (OSError, subprocess.SubprocessError):
            return set()
        fold = str.casefold
        holding = set()  # every folder above a tracked file
        for p in tracked.stdout.split(b"\0"):
            parts = fold(os.fsdecode(p)).split("/")[:-1]
            for i in range(1, len(parts) + 1):
                holding.add("/".join(parts[:i]))
        return {f for f in ignored if fold(f) not in holding}

    def _pipe_above(self, rel: str, seen: dict[str, bool]) -> bool:
        """A pipe or a device named `.gitattributes` in the project folder or a folder on the
        way to `rel`: a git that does not know `GIT_ATTR_SOURCE` opens it to write `rel`."""
        parts = rel.split("/")[:-1]
        for i in range(len(parts) + 1):
            key = "/".join(parts[:i])
            if key not in seen:
                seen[key] = _git_would_wait(os.path.join(self.project, *parts[:i], ".gitattributes"))
            if seen[key]:
                return True
        return False

    def _link_above(self, rel: str, seen: dict[str, bool]) -> bool:
        parts = rel.split("/")[:-1]
        for i in range(1, len(parts) + 1):
            key = "/".join(parts[:i])
            if key not in seen:
                seen[key] = _is_link(os.path.join(self.project, *parts[:i]))
            if seen[key]:
                return True
        return False

    def _left_out_above(self, rel: str, folders: dict[str, str], alike: dict[str, list[str]], seen: dict[str, bool]) -> bool:
        """One of `folders` stands above `rel`, by its name or by one that differs in letter case and is the same
        folder on this disk. `alike`: `folders` by their names in folded case."""
        parts = rel.split("/")[:-1]
        for i in range(1, len(parts) + 1):
            key = "/".join(parts[:i])
            if key not in seen:
                seen[key] = key in folders or any(
                    _same_folder(os.path.join(self.project, key), os.path.join(self.project, other))
                    for other in alike.get(key.casefold(), ()))
            if seen[key]:
                return True
        return False

    # -- taking one --------------------------------------------------------
    def _room_for(self, size: int, going_back: bool) -> None:
        """Raises `NoRoom` when `size` more bytes would leave the store's disk with less than is kept free
        (`KEEP_FREE_BYTES`). `going_back`: a restore needs its snapshot, so only what does not fit is refused.
        Git writes less than `size` where files compress: this errs on the side of the disk."""
        try:
            total, _, free = shutil.disk_usage(self.root)
        except OSError:
            return  # not known: as if there were room
        keep = 0 if going_back else min(KEEP_FREE_BYTES, total // 20)
        if free - size < keep:
            needs = f", and this one may take {_size(size)}" if size else ""
            raise NoRoom(f"too little room on the disk for a snapshot: {_size(free)} free{needs}")

    def _changed(self, exclude_file: str, left, known: bytes | None = None, new: bytes | None = None) -> list[str]:
        """The files that are new, gone, or whose size or a time of theirs is not what the index holds.
        One whose time alone changed is among them, and staging it puts its new time in the index: git's
        `ls-files -m` reads such a file to leave it out, and did so again before every command (measured:
        2,591 files, 1.2 s)."""
        new = self._untracked(exclude_file, left()) if new is None else new
        known = self._differing(left()) if known is None else known
        return sorted({os.fsdecode(p) for listed in (new, known) for p in listed.split(b"\0") if p})

    def _untracked(self, exclude_file: str, timeout: float | None) -> bytes:
        return self.git("ls-files", "-z", "-o", "-X", exclude_file, "--", ".", timeout=timeout)

    def _differing(self, timeout: float | None) -> bytes:
        # Not from what a folder's listing says of its files (`core.fscache`): Windows can be late there.
        return self.git("-c", "core.preloadIndex=true", "-c", "core.fscache=false", "diff-files", "-z", "--name-only",
                        timeout=timeout)

    def _add(self, paths: list[str], exclude_file: str, left) -> list[str]:
        """Stages `paths`; returns the ones git could not take. One path git cannot even
        look at ends the whole `add`. Files that went away since they were listed do that (a
        command that removes a folder while the first snapshot is taken): they are taken out all
        at once. Only for what is left is the list halved until the path is found."""
        if not paths:
            return []
        code, _, err = self.git("--literal-pathspecs", "add", "-A", "-f", "--ignore-errors",
                                "--pathspec-from-file=-", "--pathspec-file-nul", check=False,
                                stdin=b"\0".join(map(os.fsencode, paths)), timeout=left())
        if code == 0:
            return []
        if b"pathspec-from-file" in err or b"pathspec-file-nul" in err:
            raise RuntimeError("this git is too old: 2.25 or later is needed")
        self._room_for(1024 ** 2, True)  # a full disk stops every `add` that would follow
        gone = set()
        for i, rel in enumerate(paths):
            if i % 256 == 255:
                left()
            if rel not in self._known and not os.path.lexists(_long(os.path.join(self.project, rel))):
                gone.add(rel)
        if b"fatal:" in err:
            if gone:
                return sorted(gone) + self._add([rel for rel in paths if rel not in gone], exclude_file, left)
            if len(paths) == 1:
                return paths
            half = len(paths) // 2
            return self._add(paths[:half], exclude_file, left) + self._add(paths[half:], exclude_file, left)
        if len(paths) == 1:
            return paths
        still = set(self._changed(exclude_file, left))  # these were skipped one by one
        return [rel for rel in paths if rel in still or rel in gone]

    def snapshot(self, why: dict, budget: float | None = None, empty_ok: bool = False) -> dict:
        """The caller holds the lock. Raises `subprocess.TimeoutExpired` over budget.
        `empty_ok`: numbered even when no file could be saved (a restore must record the present
        to go back, and after a wipe that may hold nothing; what it could not save is named)."""
        try:
            return self._take_snapshot(why, budget, empty_ok)
        except subprocess.TimeoutExpired:
            # The git stopped over budget may have left its own lock. The store's lock is still
            # held, so no other git runs here, and the next snapshot must not find it.
            try:
                os.remove(os.path.join(self.shadow, "index.lock"))
            except OSError:
                pass
            raise

    def _take_snapshot(self, why: dict, budget: float | None, empty_ok: bool) -> dict:
        started = time.perf_counter()

        def left() -> float | None:
            if budget is None:
                return None
            remaining = budget - (time.perf_counter() - started)
            if remaining <= 0:
                raise subprocess.TimeoutExpired("snapshot", budget)
            return remaining

        os.makedirs(self.root, mode=0o700, exist_ok=True)
        self._room_for(0, empty_ok)
        self._init(left())
        self._drop_broken_index()
        if os.name != "nt":
            return self._take_with(self._folders_left_out(left), None, None, started, left, why, empty_ok)
        # git's look at the files the index holds needs nothing of the walk, so both run at once. Not
        # elsewhere: a pipe can stand in a folder the walk leaves out, and git must not come to it first.
        with concurrent.futures.ThreadPoolExecutor(1) as beside:  # its end waits for that git's
            differing = beside.submit(self._differing, left())
            folders = self._folders_left_out(left)
            return self._take_with(folders, differing.result(), beside, started, left, why, empty_ok)

    def _take_with(self, folders: dict[str, str], differing: bytes | None, beside, started: float, left, why: dict,
                   empty_ok: bool) -> dict:
        exclude_file = os.path.join(self.shadow, "info", "exclude")
        with open(exclude_file, "w", encoding="utf-8", errors="surrogateescape", newline="\n") as f:
            for rel in folders:
                if "\n" not in rel:
                    f.write("/" + "".join("\\" + c if c in "\\*?[]" else c for c in rel) + "/\n")
        new = beside.submit(self._untracked, exclude_file, left()) if beside else None  # while the known ones are gone through
        links: dict[str, bool] = {}
        add, drop, too_big, unreadable = [], [], [], []
        # Files saved before their folder was left out (it became a repository, cannot be listed
        # any more, ...) or before a link came to stand above them: the record names the folder
        # as not in the snapshot, so its files go too. They leave the index BEFORE git looks at
        # the project: git opens `.gitattributes` in every folder that holds a file it knows,
        # and a pipe under that name in a folder the walk above did not enter made it wait for ever.
        alike: dict[str, list[str]] = {}
        for rel in folders:
            alike.setdefault(rel.casefold(), []).append(rel)
        under = tuple(rel + "/" for rel in alike)  # few files pass this; only those are looked at one by one
        left_out: dict[str, bool] = {}
        self._known = {os.fsdecode(x) for x in self.git("ls-files", "-z", timeout=left()).split(b"\0") if x}
        for i, rel in enumerate(sorted(self._known)):
            if i % 256 == 255:
                left()
            if (under and rel.casefold().startswith(under) and self._left_out_above(rel, folders, alike, left_out)) \
                    or self._link_above(rel, links):
                drop.append(rel)
        if drop:
            self.git("update-index", "--force-remove", "-z", "--stdin",
                     stdin=b"\0".join(map(os.fsencode, drop)), timeout=left())
        changed = self._changed(exclude_file, left, differing, new and new.result())
        if drop:  # both were looked for while they may still have been in the index
            dropped = set(drop)
            changed = [rel for rel in changed if rel not in dropped]
        sizes = {}  # what the files to be saved can take: each its own and a block
        for i, rel in enumerate(changed):
            if i % 256 == 255:
                left()
            full = os.path.join(self.project, rel)
            parts = rel.split("/")
            if self._link_above(rel, links) or any("/".join(parts[:i]) in folders for i in range(1, len(parts))):
                drop.append(rel)  # was saved as a file; a link or a left-out folder stands above it now
                continue
            try:
                st = _lstat(full)
            except OSError:
                unreadable.append(rel)  # there, but not to be looked at
                continue
            if st is None:
                # Deleted: `add -A` records that. Or never saved, and gone since the list was made.
                (add if rel in self._known else unreadable).append(rel)
            elif stat.S_ISDIR(st.st_mode) or (os.name == "nt" and getattr(st, "st_file_attributes", 0) & _REPARSE
                                              and os.path.isdir(full)):
                drop.append(rel)  # a saved file that is a folder now; its files are listed on their own
            elif st.st_size > MAX_FILE_BYTES:
                too_big.append(rel)
            else:
                add.append(rel)
                sizes[rel] = st.st_size + 4096
        if add:
            try:
                self._room_for(sum(sizes.values()), empty_ok)
            except NoRoom:  # without those whose time alone changed, which take none
                really = {os.fsdecode(p) for p in self.git("ls-files", "-z", "-m", "-d", timeout=left()).split(b"\0")}
                self._room_for(sum(size for rel, size in sizes.items() if rel in really or rel not in self._known), empty_ok)
            # Files git could not take are named; the rest of the project is still in the snapshot.
            # (Files another program holds open, as in `.vs/`, are refused on every snapshot.)
            unreadable += self._add(add, exclude_file, left)
        gone = drop + too_big + unreadable
        if set(gone) - (set(too_big) - self._known):  # an older version in the index must not stand in for what is there now
            self.git("update-index", "--force-remove", "-z", "--stdin",
                     stdin=b"\0".join(map(os.fsencode, gone)), timeout=left())
        # The index, not the list of changes, says whether this is the same state as the last
        # snapshot: a restore changes the index without taking one.
        looked = round(time.time(), 3)  # every file was looked at by now: `restore` asks which changed after that
        tree = self.git("write-tree", timeout=left()).decode().strip()
        if tree == _EMPTY_TREE and gone and not empty_ok:
            # Not a snapshot: do not number it. What stood in the way is named here, as a row would.
            more = f" and {len(gone) - 3} more" if len(gone) > 3 else ""
            raise RuntimeError(f"no file could be saved: {', '.join(gone[:3])}{more} left out")
        previous = self._numbered(self.rows(read=self._read_last_rows))
        # Git keeps of a file's permissions only whether it can be run: those of the closed files are in the
        # commit's message, and the row says that they are there (`_modes_of`).
        message = json.dumps({"modes": self._closed}, sort_keys=True).encode() if self._closed else b"snapshot"
        modes = hashlib.sha256(message).hexdigest()[:16] if self._closed else None
        if previous and previous[-1].get("tree") == tree and previous[-1].get("modes") == modes:
            commit = previous[-1]["commit"]
        else:
            commit = self.git("-c", "user.name=boxdawn", "-c", "user.email=guard@localhost", "commit-tree", tree,
                              "-F", "-", stdin=message, timeout=left()).decode().strip()
        n = max((r["n"] for r in previous), default=0) + 1
        # Made only where there is none of that number: one there is a higher number further up in the
        # record, or was left by a clean-up that was stopped.
        if n >= 10 ** 9 or self.git("update-ref", f"refs/snap/{n}", commit, "0" * len(commit), check=False,
                                    timeout=left())[0] != 0:
            n = max((r["n"] for r in self.snapshots()), default=0) + 1
            if n >= 10 ** 9:
                raise RuntimeError("the record of snapshots is damaged")  # a row past this would not be listed
            self.git("update-ref", f"refs/snap/{n}", commit, timeout=left())
        row = {"n": n, "commit": commit, "tree": tree, "seconds": round(time.perf_counter() - started, 3), "looked": looked, **why}
        if modes:
            row["modes"] = modes
        for name, paths in (("too_large", too_big), ("unreadable", unreadable), ("special", sorted(self._special)),
                            ("folders", [f"{rel} ({kind})" for rel, kind in sorted(folders.items())])):
            if paths:
                row[name] = paths[:NAMED]
                if len(paths) > NAMED:
                    row[name + "_more"] = len(paths) - NAMED
        self.note(row)
        return row

    # -- coming back -------------------------------------------------------
    def _modes_of(self, row: dict) -> dict[str, int]:
        """The permissions of the snapshot's closed files (`_closed`)."""
        if os.name == "nt" or not row.get("modes"):
            return {}
        said = self.git("cat-file", "commit", row["commit"], timeout=BACKGROUND_BUDGET).split(b"\n\n", 1)[-1]
        try:
            modes = json.loads(said)["modes"]
            return {rel: mode & 0o777 for rel, mode in modes.items() if isinstance(mode, int)}
        except (ValueError, KeyError, TypeError, AttributeError):
            return {}

    def _is_as_in(self, commit: str, paths: list[str]) -> set[str]:
        """The ones of `paths` that are on disk now just as `commit` holds them, missing in both included. Read here
        and not asked of git: what its index says after a checkout that failed is not known."""
        held = {}
        for line in self.git("ls-tree", "-r", "-z", commit, timeout=BACKGROUND_BUDGET).split(b"\0"):
            if line:
                about, _, rel = line.partition(b"\t")
                held[os.fsdecode(rel)] = about.split()[2].decode()
        same = set()
        for rel in paths:
            full = _long(os.path.join(self.project, rel))
            try:
                if not os.path.lexists(full):
                    now = None
                else:
                    if os.path.islink(full):
                        data = os.fsencode(os.readlink(full))
                    else:
                        with open(full, "rb") as f:
                            data = f.read()
                    kind = hashlib.sha256 if len(held.get(rel, "")) == 64 else hashlib.sha1
                    now = kind(b"blob %d\0" % len(data) + data).hexdigest()
            except OSError:
                continue  # not to be read: not known to be as it was
            if now == held.get(rel):
                same.add(rel)
        return same

    def differing(self, present: dict, target: dict, but: dict[str, str]) -> tuple[list[str], list[str]]:
        """Of what a restore of `target` wrote: the files that were not there in `present`, and the ones that held
        something else. `but`: the files it left as they are."""
        said = self.git("diff-tree", "-r", "-z", "--no-renames", "--name-status", present["commit"], target["commit"],
                        timeout=BACKGROUND_BUDGET).split(b"\0")
        new, older = [], []
        for how, rel in zip(said[::2], map(os.fsdecode, said[1::2])):
            if how != b"D" and rel not in but:  # `D`: not in the target, so it stays
                (new if how == b"A" else older).append(rel)
        return new, older

    def _differ(self, one: dict, other: dict) -> set[str]:
        """The files that are not the same in the two snapshots, or are in one of them only."""
        said = self.git("diff-tree", "-r", "-z", "--no-renames", "--name-only", one["commit"], other["commit"],
                        timeout=BACKGROUND_BUDGET)
        return {os.fsdecode(p) for p in said.split(b"\0") if p}

    def named(self, target: dict, asked: list[str]) -> set[str]:
        """The files of snapshot `target` that `asked` names (`among`)."""
        return self.among(self._names(target["commit"]), asked, f"in snapshot {target['n']}")

    def among(self, held, asked: list[str], where: str) -> set[str]:
        """Those of `held` that `asked` names, files and folders, by their path from the project folder or their
        whole path. Raises `LookupError` with every name that is not `where`."""
        import unicodedata  # here: every command loads this file
        fold = (lambda rel: rel) if _tells_case(self.project) else str.lower

        def alike(rel: str) -> str:  # as file names compare on this disk; macOS may hand over a name decomposed
            return fold(unicodedata.normalize("NFC", rel))
        found, missing = set(), []
        for word in asked:
            paths = [word] if word.strip() else []  # an empty word is a variable that was not set, not the project
            if os.path.isabs(word):  # the project's own path has its links followed
                paths.append(os.path.join(os.path.realpath(os.path.dirname(word)), os.path.basename(word)))
            hit: set[str] = set()
            for path in paths:
                if (rel := _below(os.path.join(self.project, path), self.project)) is None:
                    continue
                for form in (str, alike):
                    want = form(rel)
                    hit = hit or {h for h in held if not rel or form(h) == want or form(h).startswith(want + "/")}
            found |= hit
            if not hit:
                missing.append(word)
        if missing:
            raise LookupError(f"not {where}: {', '.join(_shown(w) if w.strip() else repr(w) for w in missing)}. "
                              "Nothing was written.")
        return found

    def _read_anew(self, target: dict, names: set[str], asked: bool) -> tuple[set[str], list[str]]:
        """Before the snapshot of the present: a file whose content is not what the index says, though its size and
        times are, is one git would not read. Its entry goes in again without them, so git does. `names`: the files
        of `target` a restore is about. All are read when they were `asked` for by name, and always the ones that
        would be written over; the others for `READ_SECONDS`. Returns (the ones found, the ones not read). Which ones git
        sees by itself is asked on Windows only: elsewhere a pipe named .gitattributes could hold it here, and a file's
        third time (`ctime`) shows such a change anyway, so there the first is empty.
        (Measured, 20,000 files, Windows: a restore took 16 s, 11 without this; of one named file 3.0, without 2.4.)"""
        self._drop_broken_index()

        def entries(*args: str) -> dict[str, tuple[str, str]]:
            out = {}
            for line in self.git(*args, timeout=BACKGROUND_BUDGET).split(b"\0"):
                about, _, rel = line.partition(b"\t")
                if rel:
                    words = about.decode().split()
                    out[os.fsdecode(rel)] = (words[0], words[2] if args[0] == "ls-tree" else words[1])
            return out
        index, then = entries("ls-files", "-s", "-z"), entries("ls-tree", "-r", "-z", target["commit"])
        seen = {os.fsdecode(p) for p in self._differing(BACKGROUND_BUDGET).split(b"\0")} if os.name == "nt" else set()
        by = time.monotonic() + READ_SECONDS
        links: dict[str, bool] = {}

        def same(rel: str) -> bool | None:
            mode, held = index[rel]
            must = asked or index[rel] != then[rel]
            if not must and time.monotonic() > by:
                return None
            full = os.path.join(self.project, rel)
            if mode == "120000":
                return False  # a link costs nothing to look at again
            try:
                # Elsewhere a pipe may stand there now, and opening it would wait. On Windows each look opens the file.
                if os.name != "nt" and ((st := _lstat(full)) is None or not stat.S_ISREG(st.st_mode)):
                    return True  # git sees that by itself
                with open(_long(full), "rb") as f:
                    st = os.fstat(f.fileno())
                    if st.st_size > MAX_FILE_BYTES:
                        return True  # as above
                    if not must and getattr(st, "st_file_attributes", 0) & _AWAY:
                        return None
                    now = (hashlib.sha256 if len(held) == 64 else hashlib.sha1)(b"blob %d\0" % st.st_size)
                    while block := f.read(min(1 << 20, st.st_size + 1)):  # 1 MB for each small one took twice the time
                        now.update(block)
                return now.hexdigest() == held
            except OSError:
                return False if must else None  # `False`: git says whether it can be saved
        # What is behind a link is not the project's, and the snapshot takes it out of the index.
        look = sorted((rel for rel in names if rel in index and rel not in seen and not self._link_above(rel, links)),
                      key=lambda rel: index[rel] == then[rel])
        with concurrent.futures.ThreadPoolExecutor(16) as pool:
            parts = [look[i:i + 64] for i in range(0, len(look), 64)]
            found = {rel: as_held for part, said in zip(parts, pool.map(lambda part: [same(rel) for rel in part], parts))
                     for rel, as_held in zip(part, said)}
        quiet = {rel for rel, as_held in found.items() if as_held is False}
        if quiet:
            self.git("update-index", "-z", "--index-info", timeout=BACKGROUND_BUDGET, stdin=b"".join(
                b"%s %s\t%s\0" % (index[rel][0].encode(), index[rel][1].encode(), os.fsencode(rel)) for rel in sorted(quiet)))
        return ({rel for rel in quiet if index[rel][0] != "120000"} if os.name == "nt" else set(),
                [rel for rel, as_held in found.items() if as_held is None])

    def restore(self, n: int, everything: bool = True, only: list[str] | None = None) -> tuple[dict, dict, dict[str, str]]:
        """Files as they were in snapshot `n`. The present goes into a snapshot
        first, and a file is written only where that snapshot holds what is on
        disk now. Files that are not in `n` stay; one deleted and made anew since is
        in `n`, and goes back to what it was. Not `everything`: a file that changed again after the
        next snapshot is left (`LATER`, `UNSURE`, `QUIET`). `only`: just what these name (`named`), changed later or not.
        Returns (target, present, skipped)."""
        rows = self.snapshots()
        target = next((r for r in rows if r["n"] == n), None)
        if target is None:
            raise LookupError(f"no snapshot {n}")
        after = min((r for r in rows if r["n"] > n), key=lambda r: r["n"], default=None)
        names = self._names(target["commit"]) if only is None else self.named(target, only)
        # Every git here has a time limit: one that waits on something holds the lock.
        quiet, self.by_time = self._read_anew(target, names, only is not None)
        present = self.snapshot({"note": f"before going back to {n}"}, budget=BACKGROUND_BUDGET, empty_ok=True)
        saved_now = self._names(present["commit"])
        differs = self.git("diff", "--name-only", "-z", present["commit"], timeout=BACKGROUND_BUDGET)
        differs = {os.fsdecode(p) for p in differs.split(b"\0") if p}
        later: set[str] = set()
        unsure: set[str] = set()
        if after is not None and not everything and only is None:
            later = saved_now & self._differ(present, target) & self._differ(present, after)
            left_out = {rel for key in ("too_large", "unreadable") for rel in after.get(key) or []}
            more = any(after.get(key + "_more") for key in ("too_large", "unreadable"))  # not all are named
            unsure = (later - self._names(after["commit"]) if more else later & left_out) if left_out else set()
        elif quiet and not everything and only is None:
            # The target was taken without a look at these: whether they had changed by then only that other time says.
            looked = target.get("looked") or target["at"] + 0.05  # `at` is in tenths
            later = {rel for rel in quiet & self._differ(present, target)
                     if not (_changed_at(os.path.join(self.project, rel)) or 0) > looked}
        links: dict[str, bool] = {}
        pipes: dict[str, bool] = {}
        write, skipped = [], {}
        for rel in sorted(names):
            full = os.path.join(self.project, rel)
            parts = rel.split("/")
            above = ["/".join(parts[:i]) for i in range(1, len(parts))]
            if self._link_above(rel, links):
                skipped[rel] = "a link stands above it"
            elif _is_folder(full) and not _is_link(full):
                skipped[rel] = "it is a folder now"
            elif rel in differs or (os.path.lexists(_long(full)) and rel not in saved_now):
                skipped[rel] = "what is there now could not be saved first"
            elif any(os.path.lexists(_long(os.path.join(self.project, a)))
                     and not _is_folder(os.path.join(self.project, a)) for a in above):
                # Writing it would delete that file, which "files made since stay" says does not happen.
                skipped[rel] = "a file now stands where its folder was"
            elif os.name != "nt" and self._pipe_above(rel, pipes):
                skipped[rel] = "a pipe, a socket or a device named .gitattributes stands in its folder or one above"
            elif rel in later:
                skipped[rel] = UNSURE if rel in unsure else QUIET if rel in quiet else LATER
            else:
                write.append(rel)
        # Files that were closed to others then, or are now: written so that nobody else can read them meanwhile.
        modes = {**self._closed, **self._modes_of(target)}  # `_closed`: as the snapshot of the present met them
        closed = [rel for rel in write if rel in modes]
        if write:
            try:
                for names, umask in ((closed, 0o077), ([rel for rel in write if rel not in modes], -1)):
                    if names:
                        self.git("--literal-pathspecs", "checkout", target["commit"], "--pathspec-from-file=-",
                                 "--pathspec-file-nul", stdin=b"\0".join(map(os.fsencode, names)),
                                 timeout=BACKGROUND_BUDGET, umask=umask)
            except (RuntimeError, subprocess.TimeoutExpired) as exc:  # some files may be written: say which
                if isinstance(exc, subprocess.TimeoutExpired):
                    exc = RuntimeError(f"git did not finish in {BACKGROUND_BUDGET:g} s and was stopped")
                    try:  # the git that was stopped left its lock; the store's lock is still held
                        os.remove(os.path.join(self.shadow, "index.lock"))
                    except OSError:
                        pass
                try:
                    still = self.git("diff", "--name-only", "-z", target["commit"], timeout=60)
                    still = {os.fsdecode(p) for p in still.split(b"\0") if p}
                    done = [rel for rel in write if rel not in still and not _is_folder(os.path.join(self.project, rel))]
                except Exception:  # noqa: BLE001 - the first error is the one to report
                    done = None
                rest = [rel for rel in write if done is None or rel not in done]
                try:
                    as_before = self._is_as_in(present["commit"], rest) | self._is_as_in(target["commit"], rest)
                    held = self._names(present["commit"])
                    broken = [rel for rel in rest if rel not in as_before and rel in held]
                    half = [rel for rel in rest if rel not in as_before and rel not in held]
                except Exception:  # noqa: BLE001 - as above
                    broken = half = []
                raise PartialRestore(str(exc), present, done, rest, skipped, broken, half)
            finally:
                for rel in closed:
                    full = os.path.join(self.project, rel)
                    try:
                        if not _is_link(full) and os.path.isfile(full):
                            os.chmod(full, modes[rel])
                    except OSError:
                        pass  # it stays as it was written: closed to others
        return target, present, skipped

    # -- keeping it small --------------------------------------------------
    def size(self) -> int:
        from boxdawn_guard import undo_first
        total, folders = 0, [self.shadow, undo_first.folder(self)]
        while folders:
            try:
                for entry in os.scandir(folders.pop()):  # on Windows a listing holds the sizes: 10,000 files need no look each
                    if entry.is_dir(follow_symlinks=False):
                        folders.append(entry.path)
                    else:
                        with contextlib.suppress(OSError):
                            total += entry.stat(follow_symlinks=False).st_size
            except OSError:
                pass
        return total

    def drop_unlisted(self) -> None:
        """Removes what no snapshot holds (a snapshot that was stopped part way leaves files), which needs no room."""
        if os.path.isdir(self.shadow):
            self.git("prune", "--expire=now", timeout=BACKGROUND_BUDGET)

    def clean(self, late: bool) -> str:
        """`prune`, where it is due. `late`: a command has just gone on and others follow it, so the start
        of a session, when mostly none does, is left the first chance."""
        stamp = os.path.join(self.shadow, "cleaned")
        try:
            since = time.time() - os.path.getmtime(stamp)
        except OSError:
            since = math.inf
        due = CLEAN_SECONDS * (2 if late else 1)
        if -CLOCKS_APART <= since < due and self.size() <= MAX_STORE_BYTES:
            return "not cleaned up again yet"
        with open(stamp, "w"):
            pass
        again = time.time() - due + 3600  # one that fails or is stopped: in an hour, not after the next snapshot
        os.utime(stamp, (again, again))
        dropped = self.prune()
        os.utime(stamp)
        return f"{dropped} old dropped"

    def prune(self, now: float | None = None) -> int:
        """Drops what is older than `KEEP_SECONDS`, then until the store fits `MAX_STORE_BYTES` the oldest of what is
        held for commands (`undo_first`) and the oldest snapshots. The newest one always stays. The caller holds the lock.
        The record says what is a snapshot: whatever the store holds that the record does not
        list goes too (left by a clean-up that was stopped after it rewrote the record)."""
        now = time.time() if now is None else now
        kept = self.snapshots(wait=0.5)
        dropped = 0

        def sweep() -> None:
            listed = {r["n"] for r in self.snapshots(wait=0.5)}
            refs = self.git("for-each-ref", "--format=%(refname)", "refs/snap/",
                            timeout=BACKGROUND_BUDGET).decode().split()
            gone = [ref for ref in refs
                    if not (re.fullmatch(r"refs/snap/[0-9]{1,9}", ref) and int(ref[10:]) in listed)]
            if gone:
                self.git("update-ref", "--stdin", stdin="".join(f"delete {ref}\n" for ref in gone).encode(),
                         timeout=BACKGROUND_BUDGET)
                self.git("gc", "--prune=now", "-q", timeout=BACKGROUND_BUDGET)

        def drop(rows: list[dict]) -> None:
            """The record first, then the snapshots: a record that could not be rewritten
            (someone is reading it) leaves everything as it was, to be tried next time."""
            nonlocal dropped
            gone = {r["n"] for r in rows}
            with self._log_turn():  # a row noted while this rewrites would be lost
                # Snapshot rows that are left, and the "unprotected" notes that are not old yet.
                left = [r for r in self.rows(wait=0.5)
                        if (r.get("n") not in gone if isinstance(r.get("commit"), str) else now - r["at"] <= KEEP_SECONDS)]
                self._write_new(self.log + ".tmp", [json.dumps(r) + "\n" for r in left], append=False)
                # Well under `LOG_WAIT`: a writer waiting for its turn must not give up and append
                # to the file that is about to be replaced.
                for attempt in range(15):
                    try:
                        os.replace(self.log + ".tmp", self.log)
                        break
                    except PermissionError:  # Windows: a reader has it open for a moment
                        if attempt == 14:
                            os.remove(self.log + ".tmp")
                            raise
                        time.sleep(0.05)
            sweep()
            dropped += len(rows)

        from boxdawn_guard import undo_first
        undo_first.drop_old(self, now)
        old = [r for r in kept[:-1] if now - r["at"] > KEEP_SECONDS]
        if old:
            drop(old)
            kept = [r for r in kept if r not in old]
        else:
            sweep()
        undo_first.drop_old(self, now, MAX_STORE_BYTES)  # only now: what was too old may have been all there was too much of
        while len(kept) > 1 and self.size() > MAX_STORE_BYTES:
            oldest = kept[:max(1, len(kept) // 4)]
            drop(oldest)
            kept = kept[len(oldest):]
        return dropped


FORGET_SECONDS = 30 * 24 * 3600  # a project with no new row for this long loses all its copies


def clean_stale(data_dir: str, now: float | None = None) -> int:
    """Removes the whole store of each project whose record has not changed for
    `FORGET_SECONDS`: `prune` runs only for the project a session opens, so without this
    a project never opened again, or every project once undo is off, would keep its
    copies for ever. A store someone holds the lock of is left alone."""
    now = time.time() if now is None else now
    root = os.path.join(os.path.realpath(data_dir), "undo")
    try:
        names = os.listdir(root)
    except OSError:
        return 0
    from boxdawn_guard import undo_first
    removed = 0
    keys = {os.path.splitext(n)[0] for n in names if re.fullmatch(r"[0-9a-f]{16}\.(jsonl|git|first)", n)}
    for key in sorted(keys):
        store = Store.__new__(Store)  # the project's path is not kept: the key is enough here
        store.project, store.root, store._held, store._special, store.record_by = "", root, None, [], None
        store._closed, store._known = {}, set()
        store.shadow, store.log, store.lock = (os.path.join(root, key + e) for e in (".git", ".jsonl", ".lock"))

        def last_used() -> float:  # the record; a store left without one (cut short): its folder
            return os.path.getmtime(next((p for p in (store.log, store.shadow) if os.path.lexists(p)),
                                         undo_first.folder(store)))

        try:
            if now - last_used() <= FORGET_SECONDS or not store.acquire():
                continue
            try:
                if now - last_used() > FORGET_SECONDS:  # no row came while it waited
                    # The record first: one that cannot go (Windows: someone has it open) leaves the
                    # copies too, never a record that lists copies no longer there.
                    if os.path.lexists(store.log):
                        os.remove(store.log)
                    undo_first.drop_all(store)
                    if os.path.isdir(store.shadow) and not _is_link(store.shadow):
                        shutil.rmtree(store.shadow, onerror=_writable_and_again)  # git's objects are read-only
                    elif os.path.lexists(store.shadow):  # a link (or junction) of no making of ours: it alone goes
                        try:
                            os.unlink(store.shadow)
                        except OSError:
                            os.rmdir(store.shadow)  # Windows: a junction to a folder
                    removed += 1
            finally:
                store.release()
        except OSError:
            continue  # tried again next session
    return removed


def _writable_and_again(func, path, _exc) -> None:
    os.chmod(path, stat.S_IWRITE)
    func(path)


def _own_command(*args: str) -> list[str]:
    if getattr(sys, "frozen", False):
        return [sys.executable, *args]
    return [sys.executable, "-m", "boxdawn_guard.undo", *args]


def start_in_background(project: str, command: str = "") -> None:
    """A snapshot that did not fit the budget is finished here; the command has gone on.
    Its row names that command: rows written in between may stand between them in the list."""
    in_background("undo-start", project, "late", command[:200].replace("\0", ""))


def in_background(*args: str) -> None:
    """This program run with `args` on its own, not waited for: nothing of this process's held open."""
    flags = 0
    if os.name == "nt":
        # A console of its own with no window, which each git it starts shares. With no console
        # at all (DETACHED_PROCESS, which also voids CREATE_NO_WINDOW) every git it started
        # opened a console window of its own on the desktop.
        flags = subprocess.CREATE_NO_WINDOW | subprocess.CREATE_NEW_PROCESS_GROUP
    subprocess.Popen(_own_command(*args),
                     stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL,
                     stderr=subprocess.DEVNULL, creationflags=flags, start_new_session=os.name != "nt",
                     close_fds=True)


def before_command(payload: dict, data_dir: str | None) -> dict | None:
    """Called by the hook for a Bash or PowerShell call it did not deny. A command
    that goes on without a snapshot gets an "unprotected" row in the record; a cause
    that every command would repeat (system not supported, project refused, no git)
    gets one row, written again only after another row.
    While another snapshot is being taken (the one at session start, say), this waits
    for it within `HOOK_BUDGET`, then takes its own in what is left of it.
    Returns the snapshot's row when one was taken in time, else None."""
    project = project_of(payload)
    if not (enabled() and data_dir and project):
        return None
    store = Store(project, data_dir)
    command = payload.get("tool_input", {}).get("command")
    why = {"before": command[:200] if isinstance(command, str) else "", "session": payload.get("session_id")}
    refused = _refused(project, data_dir)
    if sys.platform not in SUPPORTED or refused or not _git_exe(project):
        store.note_once("no snapshots: this system is not supported yet" if sys.platform not in SUPPORTED else
                        f"no snapshots here: the project is {refused}" if refused else
                        "no snapshots: git is not installed", why)
        return None
    finish_later = False
    row = None
    began, started = time.time(), time.perf_counter()
    store.record_by = time.monotonic() + HOOK_BUDGET + LOG_WAIT
    held: dict = {}  # what `undo_first` holds for this command: said in its row where it has no snapshot
    from boxdawn_guard import undo_first
    with contextlib.suppress(Exception):
        undo_first.free_room(store)
    try:
        free = store.acquire()
        try:
            if payload.get(LOSES) and (seconds := undo_first.time_for(store, free)):
                with contextlib.suppress(Exception):  # it only adds: the snapshot is what counts
                    held = undo_first.take(store, payload[LOSES], seconds,
                                           (payload.get("cwd"), os.environ.get("CLAUDE_PROJECT_DIR"))) or {}
        except BaseException:
            store.release()
            raise
        while not free and not store.acquire():
            if time.perf_counter() - started + 0.05 >= HOOK_BUDGET:
                store.note({"unprotected": "another snapshot was still being taken", **why, **held})
                return None
            time.sleep(0.05)
        try:
            row = store.snapshot(why, budget=HOOK_BUDGET - (time.perf_counter() - started))
        finally:
            store.release()
    except subprocess.TimeoutExpired:
        finish_later = True
    except NoRoom as exc:
        try:
            told = any(r.get("no_room") and r.get("session") == why["session"] for r in store.rows())
        except OSError:
            told = False
        if not told:
            payload[TELL] = True  # before the row: a disk with no room for the row either must not keep it from them
        store.note({"unprotected": str(exc), "no_room": True, **why, **held})
    except Exception as exc:  # noqa: BLE001 - whatever it was, the record must say this command had no snapshot
        store.note({"unprotected": f"the snapshot failed ({type(exc).__name__}: {str(exc)[:200]})", **why, **held})
        row = None
    if finish_later:
        # Started before the row is written: a record that cannot be written must not cost the snapshot too.
        start_in_background(project, why["before"])
        store.note({"unprotected": f"the snapshot took over {HOOK_BUDGET:g}s (waiting included); "
                                   "finishing in the background", **why, **held})
        return None
    if row is not None:
        with contextlib.suppress(Exception):  # the snapshot is taken; this is tried again after the next
            if "p" in held:
                undo_first.drop(store, held["p"])
            undo_first.tidy(store, began)
    return row


def start(project: str, data_dir: str, note: str = "session start", late_for: str | None = None) -> str:
    """In the background: a snapshot that may take `BACKGROUND_BUDGET`, then the clean-up. `late_for`: the
    command whose snapshot did not fit its budget; if this one cannot be taken either, the
    record says so."""
    project = os.path.realpath(project)
    if sys.platform not in SUPPORTED:
        return "not taken: snapshots are not supported on this system yet"
    refused = _refused(project, data_dir)
    if refused:
        return f"not taken: the project is {refused}"
    if not _git_exe(project):
        return "not taken: git is not installed"
    store = Store(project, data_dir)
    try:
        if not store.acquire():
            if late_for is not None:
                store.note({"unprotected": "the snapshot left for later was not taken: another snapshot was "
                                           "being taken", "before": late_for})
            return "another snapshot is being taken"
        try:
            began = time.time()
            from boxdawn_guard import undo_first
            with contextlib.suppress(Exception):
                undo_first.free_room(store, 60)
            try:
                row = store.snapshot({"note": note}, budget=BACKGROUND_BUDGET)
            except NoRoom:
                with contextlib.suppress(Exception):  # the reason below is the one to report
                    store.drop_unlisted()
                    store.prune()
                raise
            with contextlib.suppress(Exception):
                undo_first.tidy(store, began, 60)
            try:
                cleaned = store.clean(late_for is not None)
            except Exception as exc:  # noqa: BLE001 - the snapshot is taken; the clean-up is tried next time
                cleaned = f"clean-up left for next time ({type(exc).__name__})"
            return f"snapshot {row['n']} in {row['seconds']}s, {cleaned}"
        finally:
            store.release()
    except Exception as exc:  # noqa: BLE001 - runs unattended; say what happened and leave
        what = "the snapshot left for later" if late_for is not None else "the snapshot at session start"
        said = str(exc) if isinstance(exc, NoRoom) else f"{type(exc).__name__}: {str(exc)[:200]}"
        if isinstance(exc, subprocess.TimeoutExpired):  # its own text is git's whole command line
            said = f"it took over {BACKGROUND_BUDGET:g} s and was stopped"
        try:
            store.note({"unprotected": f"{what} failed ({said})",
                        **({"before": late_for} if late_for is not None else {})})
        except Exception:  # noqa: BLE001 - the record cannot be written either: the answer below still says it
            return f"failed: {said} (and the record could not be written)"
        return f"failed: {said}"


def _first(names: list[str], most: int = SHOWN) -> str:
    more = f" and {len(names) - most} more" if len(names) > most else ""
    return ", ".join(map(_shown, names[:most])) + more


def _left_out(row: dict) -> str:
    parts = []
    for key, label in (("too_large", "too large"), ("unreadable", "could not be saved"),
                       ("special", "not files (pipes, sockets, devices)"), ("folders", "folders")):
        names = row.get(key)
        if isinstance(names, list) and names and all(isinstance(x, str) for x in names):
            more = row.get(key + "_more")
            more = f" and {more} more" if isinstance(more, int) and more > 0 else ""
            parts.append(f"{label}: {', '.join(map(_shown, names))}{more}")
    return f"\n        not in it - {'; '.join(parts)}" if parts else ""


def _restore_words(argv: list[str]) -> tuple[int | str, str, bool, list[str] | None] | None:
    """The number (`p3`: what `undo_first` holds), the project, `--all` and the names after `--` of an `undo
    restore` line; None if it is not one."""
    if argv[:2] != ["undo", "restore"] or not re.fullmatch(r"[0-9]+|[pP][0-9]{1,9}", "".join(argv[2:3])):
        return None
    number = argv[2].lower() if argv[2][0] in "pP" else int(argv[2])
    rest = argv[3:]
    project = rest.pop(0) if rest and rest[0] not in ("--all", "--") else os.getcwd()
    if not rest or rest == ["--all"]:
        return number, project, bool(rest), None
    return (number, project, False, rest[1:]) if rest[0] == "--" and len(rest) > 1 else None


def _elsewhere(project: str, data_dir: str) -> None:
    """For the list: the snapshots of this project that another version has in a data folder of its own."""
    for other in _other_versions(data_dir):
        with contextlib.suppress(OSError):
            if some := len(Store(project, other).snapshots()):
                program = os.path.join(other, "current", "bdxguard.exe")
                print(f"Another version of this guard has {some} more snapshot{'s' if some > 1 else ''} of this project. To list "
                      f"them (in PowerShell with & in front):\n  \"{_shown(program)}\" undo list \"{_shown(project)}\"")


def _cli(argv: list[str]) -> int:
    """`undo-start <project>` · `undo list [project]` · `undo restore <n> [project] [--all | -- <file or folder> ...]`
    The project is the folder Claude Code was started in; without it, the current folder.
    A restore leaves a file that changed again after that command, and names it. `--all` puts those back too;
    `--` puts back only what is named after it, by its path in the project. `p<n>` for <n>: a command that had no
    snapshot, but whose own files were held (`undo_first`)."""
    from boxdawn_guard import undo_first
    for stream in (sys.stdout, sys.stderr):  # a console that cannot show a character must not end the list
        if hasattr(stream, "reconfigure"):
            stream.reconfigure(errors="backslashreplace")
    data_dir = os.environ.get("CLAUDE_PLUGIN_DATA")
    if not data_dir and getattr(sys, "frozen", False):
        program = os.path.abspath(sys.executable)
        root = os.path.dirname(os.path.dirname(os.path.dirname(program)))
        # Gemini CLI's extension and Codex's and Antigravity's plugins run it where they were unpacked
        # (`<root>/dist/<build>/bdxguard`) and keep no data there: the restore line typed after `!` comes here
        # with no variable set.
        if os.path.isfile(os.path.join(root, "gemini-extension.json")):
            from boxdawn_guard.gemini_hook import data_dir as gemini_data
            data_dir = gemini_data()
        elif os.path.isfile(os.path.join(root, ".codex-plugin", "plugin.json")):
            from boxdawn_guard.codex_hook import plugin_data
            data_dir = plugin_data(root)
        elif os.path.isfile(os.path.join(root, ".antigravity-plugin", "plugin.json")):
            from boxdawn_guard.agy_hook import data_dir as agy_data
            data_dir = agy_data()
        elif os.path.basename(os.path.dirname(os.path.dirname(program))).startswith("oc-") and \
                os.path.isfile(os.path.join(os.path.dirname(os.path.dirname(program)), "package.json")):
            # OpenCode's plugin runs it from this OS's npm package (`@boxdawn/oc-<os>-<cpu>/bin/bdxguard`).
            from boxdawn_guard.opencode_hook import data_dir as opencode_data
            data_dir = opencode_data()
        else:  # <data>/current/bdxguard.exe
            data_dir = os.path.dirname(os.path.dirname(program))
    if not data_dir:
        print("boxdawn guard undo: CLAUDE_PLUGIN_DATA is not set", file=sys.stderr)
        return 1
    if argv == ["undo-clean"]:  # every session start, undo on or off
        removed = sum(clean_stale(d) for d in (data_dir, *_other_versions(data_dir)))
        print(f"boxdawn guard undo: {removed} projects not used for "
              f"{FORGET_SECONDS // 86400} days removed", file=sys.stderr)
        return 0
    if argv[:1] == ["undo-start"] and (len(argv) == 2 or (argv[2:3] == ["late"] and len(argv) in (3, 4))):
        late_for = argv[3] if len(argv) == 4 else "" if len(argv) == 3 else None
        note = ("session start" if late_for is None else
                f"finished late, after this command had started: {late_for}" if late_for else
                "finished late, after the command above had started")
        result = start(argv[1], data_dir, note, late_for)
        print(f"boxdawn guard undo: {result}", file=sys.stderr)
        return 1 if result.startswith("failed") else 0
    if argv[:2] == ["undo", "list"]:
        store = Store(os.path.realpath(argv[2] if len(argv) > 2 else os.getcwd()), data_dir)
        try:
            if _other_versions(data_dir) and store.acquire():  # after an update, before any command took a copy
                store.release()
            rows = store.rows(wait=1.0)
        except OSError as exc:
            print(f"boxdawn guard undo: the record cannot be read right now ({type(exc).__name__}): "
                  f"{_shown(store.log)}", file=sys.stderr)
            return 1
        numbered = {id(r) for r in store._numbered(rows)}  # one pass: the list is read whole every time
        if not rows:
            print(f"No snapshots of {_shown(store.project)} in {_shown(store.root)}. "
                  "Give the folder Claude Code was started in.")
            _elsewhere(store.project, data_dir)
            return 0
        for r in rows:
            when = time.strftime("%m-%d %H:%M:%S", time.localtime(r["at"]))
            # "before:" a command; a snapshot taken for another reason shows its note as it is.
            what = f"before: {_shown(r['before'])}" if r.get("before") else _shown(r.get("note", ""))
            if id(r) in numbered:
                print(f"{r['n']:4d}  {when}  {what}{_left_out(r)}")
            elif "unprotected" in r:
                first = r if isinstance(r.get("p"), int) and isinstance(r.get("held"), int) else None
                print(f"{'p' + str(r['p']) if first else '-':>4}  {when}  NO SNAPSHOT ({_shown(r['unprotected'])}"
                      f"{undo_first.said_in_list(store, r)}) {what}")
        _elsewhere(store.project, data_dir)
        return 0
    asked = _restore_words(argv)
    if asked:
        number, folder, everything, only = asked
        store = Store(os.path.realpath(folder), data_dir)
        if sys.platform not in SUPPORTED:
            print("boxdawn guard undo: not supported on this system yet", file=sys.stderr)
            return 1
        if isinstance(number, str):
            return undo_first.cli(store, int(number[1:]), everything, only)
        try:
            known = store.snapshots(wait=1.0)
        except OSError as exc:
            print(f"boxdawn guard undo: the record cannot be read right now ({type(exc).__name__}): "
                  f"{_shown(store.log)}. Nothing was written.", file=sys.stderr)
            return 1
        if not known:
            print(f"boxdawn guard undo: no snapshots of {_shown(store.project)}", file=sys.stderr)
            return 1
        if not any(r["n"] == number for r in known):
            print(f"boxdawn guard undo: no snapshot {number}", file=sys.stderr)
            return 1
        if not os.path.lexists(store.project):
            os.makedirs(store.project)  # the whole folder was removed: its files go back into a new one
        try:
            free = store.acquire()
        except OSError as exc:
            print(f"boxdawn guard undo: {_shown(exc)}. Nothing was written.", file=sys.stderr)
            return 1
        if not free:
            print("boxdawn guard undo: a snapshot is being taken; try again in a moment", file=sys.stderr)
            return 1
        try:  # read again with the lock held: a snapshot may have been taken since the look above
            highest = max((r["n"] for r in store.snapshots()), default=0)
        except OSError:
            highest = max(r["n"] for r in known)

        def where_now() -> str:
            try:
                taken = [r for r in store.snapshots() if r["n"] > highest]  # the present, if this call got that far
            except OSError:
                return " Whether the state before this attempt was saved is not known: see `undo list`."
            return f" The state before this attempt is snapshot {taken[-1]['n']}" if taken else ""
        try:
            target, present, skipped = store.restore(number, everything, only)
        except LookupError as exc:
            print(f"boxdawn guard undo: {exc}", file=sys.stderr)
            return 1
        except PartialRestore as exc:
            print(f"boxdawn guard undo: stopped part way ({_shown(exc)}). The state before this attempt is "
                  f"snapshot {exc.present['n']}.", file=sys.stderr)
            if exc.done is None:
                print("  which files were written is not known; these were to be:", file=sys.stderr)
            if exc.broken:
                print(f"  written in part or gone: {_first(exc.broken)}. What they held before is in snapshot "
                      f"{exc.present['n']}: `undo restore {exc.present['n']}` puts it back.", file=sys.stderr)
            if exc.half:
                # Without `--` or `--all` the next try would take it for a file that changed later, and leave it.
                again = "the same line again" if everything or only else \
                    f"`undo restore {number}` with -- and what is named here at the end of the line"
                print(f"  written in part, and not there before: {_first(exc.half)}. When what stopped this is "
                      f"mended, {again} writes the whole of it.", file=sys.stderr)
            whole = [rel for rel in exc.rest if rel not in exc.broken and rel not in exc.half]
            for label, names in (("put back", exc.done or []), ("not put back", whole),
                                 ("left as it is", [f"{rel} ({why})" for rel, why in exc.skipped.items()])):
                for rel in names[:NAMED]:
                    print(f"  {label}: {_shown(rel)}", file=sys.stderr)
                if len(names) > NAMED:
                    print(f"  {label}: and {len(names) - NAMED} more", file=sys.stderr)
            return 1
        except KeyboardInterrupt:
            where = where_now()
            print("boxdawn guard undo: interrupted. Some files may have been put back and others not."
                  f"{where + '.' if where.startswith(' The') else where}", file=sys.stderr)
            return 1
        except Exception as exc:  # noqa: BLE001 - say where things stand instead of a traceback
            # Files are written in one place only, and a stop there is the case above.
            if isinstance(exc, subprocess.TimeoutExpired):  # its own text is git's whole command line
                exc = RuntimeError(f"git did not finish in {BACKGROUND_BUDGET:g} s and was stopped")
            where = where_now()
            where = f"{where}; nothing was written." if where.startswith(" The") else where or " Nothing was written."
            what = _shown(exc) if isinstance(exc, NoRoom) else f"{type(exc).__name__}: {_shown(exc)}"
            print(f"boxdawn guard undo: stopped ({what}).{where}", file=sys.stderr)
            return 1
        finally:
            store.release()
        names = store._names(target["commit"]) if only is None else store.named(target, only)
        total = len(names)
        back = total - len(skipped)
        kept = [rel for rel, why in skipped.items() if why == LATER]
        unsure = [rel for rel, why in skipped.items() if why == UNSURE]
        quiet = [rel for rel, why in skipped.items() if why == QUIET]
        try:
            new, older = ([rel for rel in some if rel in names] for some in store.differing(present, target, skipped))
        except Exception:  # noqa: BLE001 - the files are back; only their names are missing
            new = older = None
        by_time = [rel for rel in store.by_time if rel not in {*skipped, *(new or []), *(older or [])}]
        if back:
            before = f"The state just before this is snapshot {present['n']}."
            if only:
                print(f"{back} of the {total} files named are as they were in snapshot {target['n']}. {before} "
                      "Every other file stays as it is.")
            else:
                print(f"{back} of the {total} files in snapshot {target['n']} are as they were then. {before} "
                      f"Files that are not in snapshot {target['n']} stay in place.")
            if target.get("before"):
                print(f"  Snapshot {target['n']} was taken before: {_shown(target['before'])}")
            if new is None:
                print("  Which files were different is not known.")
            elif not new and not older and not by_time:
                print("  No other file was different." if kept or unsure or quiet else "  No file was different.")
            if new:
                print(f"  came back: {_first(new)}")
            if older:
                print(f"  changed after snapshot {target['n']}, and now as they were then: {_first(older)}. "
                      f"What they held just before this is in snapshot {present['n']}.")
            if by_time:
                print(f"  {len(by_time)} of them were compared by size and modified time only, not by what they hold: "
                      f"{_first(by_time)}. To have one read, name it after -- at the end of the line.")
        else:
            print(f"Nothing was put back: snapshot {target['n']} holds {total} {'of the files named' if only else 'files'}"
                  + (" and each was left as it is." if total else "."), file=sys.stderr)
        command = target.get("before")
        for left, why in ((kept, f"changed {'after that command' if command else 'later'}"),
                          (unsure, (f"could not be saved in the snapshot after {'that command' if command else 'it'}, so "
                                    "whether it changed later is not known")),
                          (quiet, "changed with their size and modified time as they were, so when is not known")):
            if left:  # the list to look at before `--all`: longer than the others
                print(f"  left as it is, {why}: {_first(left, NAMED)}. To put these back too, add --all to the same line.")
        others = [(rel, why) for rel, why in skipped.items() if why not in (LATER, UNSURE, QUIET)]
        for rel, reason in others[:NAMED]:
            print(f"  left as it is: {_shown(rel)} ({reason})")
        if len(others) > NAMED:  # a snapshot from before a folder was left out holds all its files
            print(f"  left as it is: and {len(others) - NAMED} more")
        return 0 if back else 1
    print(_cli.__doc__, file=sys.stderr)
    return 1


if __name__ == "__main__":
    sys.exit(_cli(sys.argv[1:]))
