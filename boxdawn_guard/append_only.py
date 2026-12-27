"""Opening one of the guard's record files so that every write lands at its end. Standard library
only: the records that load no judging code (`call_log`) use it too."""
from __future__ import annotations

import os
from pathlib import Path


def open_append(path: Path) -> int:
    """A descriptor every write of which lands at the end of the file, even
    with other processes writing too. POSIX O_APPEND does that; on Windows
    O_APPEND is a seek then a write, and 20 writers lost about 40% of their
    lines (2026-11-01). A handle with append access only is appended to by
    the system itself."""
    if os.name != "nt":
        # O_NONBLOCK: a FIFO put where the day's file goes fails at once instead of
        # holding the hook until it times out. A regular file does not notice it.
        return os.open(path, os.O_WRONLY | os.O_APPEND | os.O_CREAT | os.O_NONBLOCK, 0o600)
    import ctypes
    import msvcrt
    from ctypes import wintypes

    k32 = ctypes.WinDLL("kernel32", use_last_error=True)
    k32.CreateFileW.restype = wintypes.HANDLE
    k32.CreateFileW.argtypes = [wintypes.LPCWSTR, wintypes.DWORD, wintypes.DWORD, wintypes.LPVOID,
                                wintypes.DWORD, wintypes.DWORD, wintypes.HANDLE]
    file_append_data, share_all, open_always, normal = 0x4, 0x7, 4, 0x80
    handle = k32.CreateFileW(str(path), file_append_data, share_all, None, open_always, normal, None)
    if handle is None or handle == wintypes.HANDLE(-1).value:
        raise ctypes.WinError(ctypes.get_last_error())
    return msvcrt.open_osfhandle(handle, os.O_WRONLY | os.O_BINARY)
