"""The command lines of the processes above this one, read from the system: a host that does not
say in its hook input whether anyone approves a call (Antigravity CLI, OpenCode) says it in the
flags it was started with. Linux reads /proc, macOS `proc_pidinfo` and `KERN_PROCARGS2`, Windows
`NtQueryInformationProcess`. A process that cannot be read ends the walk: callers take that as
not knowing."""
from __future__ import annotations

import os
import sys


def _linux_process(pid: int) -> tuple[int, list[str]] | None:
    with open(f"/proc/{pid}/stat", "rb") as f:
        stat = f.read()
    ppid = int(stat[stat.rindex(b")") + 2:].split()[1])  # after the name, which may hold `)`
    with open(f"/proc/{pid}/cmdline", "rb") as f:
        argv = [a.decode("utf-8", "replace") for a in f.read().split(b"\0") if a]
    return ppid, argv


def _mac_process(pid: int) -> tuple[int, list[str]] | None:
    import ctypes
    import ctypes.util
    libc = ctypes.CDLL(ctypes.util.find_library("c") or "libc.dylib")
    libc.proc_pidinfo.argtypes = (ctypes.c_int, ctypes.c_int, ctypes.c_uint64, ctypes.c_void_p, ctypes.c_int)
    libc.sysctl.argtypes = (ctypes.POINTER(ctypes.c_int), ctypes.c_uint, ctypes.c_void_p,
                            ctypes.POINTER(ctypes.c_size_t), ctypes.c_void_p, ctypes.c_size_t)
    info = ctypes.create_string_buffer(136)  # struct proc_bsdinfo (PROC_PIDTBSDINFO)
    if libc.proc_pidinfo(pid, 3, 0, info, 136) != 136:
        return None
    ppid = int.from_bytes(info.raw[16:20], sys.byteorder)  # pbi_ppid
    mib = (ctypes.c_int * 3)(1, 49, pid)  # CTL_KERN, KERN_PROCARGS2
    size = ctypes.c_size_t(0)
    if libc.sysctl(mib, 3, None, ctypes.byref(size), None, 0) != 0 or not size.value:
        return ppid, []
    raw = ctypes.create_string_buffer(size.value)
    if libc.sysctl(mib, 3, raw, ctypes.byref(size), None, 0) != 0:
        return ppid, []
    data = raw.raw[:size.value]
    argc = int.from_bytes(data[:4], sys.byteorder)
    rest = data[4:]
    rest = rest[rest.find(b"\0"):].lstrip(b"\0")  # past the executable's path
    return ppid, [a.decode("utf-8", "replace") for a in rest.split(b"\0")[:argc]]


def _windows_process(pid: int) -> tuple[int, list[str]] | None:
    import ctypes
    from ctypes import wintypes
    k32 = ctypes.WinDLL("kernel32")
    nt = ctypes.WinDLL("ntdll")
    shell32 = ctypes.WinDLL("shell32")
    k32.OpenProcess.restype = wintypes.HANDLE
    k32.OpenProcess.argtypes = (wintypes.DWORD, wintypes.BOOL, wintypes.DWORD)
    k32.CloseHandle.argtypes = (wintypes.HANDLE,)
    k32.LocalFree.argtypes = (ctypes.c_void_p,)
    nt.NtQueryInformationProcess.restype = ctypes.c_long
    nt.NtQueryInformationProcess.argtypes = (wintypes.HANDLE, ctypes.c_ulong, ctypes.c_void_p, ctypes.c_ulong,
                                             ctypes.POINTER(ctypes.c_ulong))
    shell32.CommandLineToArgvW.restype = ctypes.POINTER(wintypes.LPWSTR)
    shell32.CommandLineToArgvW.argtypes = (wintypes.LPCWSTR, ctypes.POINTER(ctypes.c_int))

    class _Basic(ctypes.Structure):  # PROCESS_BASIC_INFORMATION: pointer-sized fields
        _fields_ = [("exit_status", ctypes.c_void_p), ("peb", ctypes.c_void_p), ("affinity", ctypes.c_void_p),
                    ("priority", ctypes.c_void_p), ("pid", ctypes.c_void_p), ("ppid", ctypes.c_void_p)]

    class _Text(ctypes.Structure):  # UNICODE_STRING
        _fields_ = [("length", ctypes.c_ushort), ("maximum", ctypes.c_ushort), ("buffer", ctypes.c_void_p)]

    handle = k32.OpenProcess(0x1000, False, pid)  # PROCESS_QUERY_LIMITED_INFORMATION
    if not handle:
        return None
    try:
        basic = _Basic()
        if nt.NtQueryInformationProcess(handle, 0, ctypes.byref(basic), ctypes.sizeof(basic), None) != 0:
            return None
        ppid = basic.ppid or 0
        size = ctypes.c_ulong(0)
        nt.NtQueryInformationProcess(handle, 60, None, 0, ctypes.byref(size))  # ProcessCommandLineInformation
        if not size.value:
            return ppid, []
        buf = ctypes.create_string_buffer(size.value)
        if nt.NtQueryInformationProcess(handle, 60, buf, size.value, ctypes.byref(size)) != 0:
            return ppid, []
        text = _Text.from_buffer(buf)
        line = ctypes.wstring_at(text.buffer, text.length // 2) if text.buffer else ""
    finally:
        k32.CloseHandle(handle)
    count = ctypes.c_int(0)
    words = shell32.CommandLineToArgvW(line, ctypes.byref(count)) if line else None
    if not words:
        return ppid, line.split()
    try:
        return ppid, [words[i] for i in range(count.value)]
    finally:
        k32.LocalFree(words)


def process(pid: int) -> tuple[int, list[str]] | None:
    """(parent id, command line) of a process, or None when it cannot be read."""
    try:
        if os.name == "nt":
            return _windows_process(pid)
        if sys.platform == "darwin":
            return _mac_process(pid)
        return _linux_process(pid)
    except Exception:  # noqa: BLE001 - unread: the caller takes the safe side
        return None


def command_lines(limit: int = 10) -> list[list[str]]:
    """The command lines of the processes above this one, nearest first, as far as they read."""
    lines, pid = [], os.getppid()
    for _ in range(limit):
        if pid <= 1:
            break
        got = process(pid)
        if got is None:
            break
        pid, argv = got
        lines.append(argv)
    return lines
