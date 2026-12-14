"""Packs the Gemini CLI extension: one archive per build, with that build's bdxguard only.

`gemini extensions install https://github.com/boxdawn/guard` takes, from the release marked latest, the
asset whose name starts with its own `<platform>.<arch>.`, else `<platform>.` (a Windows on ARM: the x64
build), and unpacks it as the extension's folder: `gemini-extension.json` is at the top.

Usage: python pack.py <dist folder with windows-x64/, linux-x64/, ...> <out folder>
"""
from __future__ import annotations

import os
import sys
import tarfile

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
# dist folder (as build.yml names it, and gemini-hook.js looks for it) -> node's platform and arch.
PLATFORMS = {"windows-x64": "win32.x64", "macos-arm64": "darwin.arm64", "macos-x64": "darwin.x64",
             "linux-x64": "linux.x64", "linux-arm64": "linux.arm64"}
FILES = ("gemini-extension.json", "hooks/hooks.json", "scripts/gemini-hook.js", "scripts/gemini-hook.cmd")


def _plain(info: tarfile.TarInfo) -> tarfile.TarInfo:
    """Nobody's files, and the guard program executable wherever this ran."""
    info.uid = info.gid = 0
    info.uname = info.gname = ""
    if info.isfile():
        info.mode = 0o755 if os.path.basename(info.name) in ("bdxguard", "bdxguard.exe") else 0o644
    elif info.isdir():
        info.mode = 0o755
    return info


def main(dist: str, out: str) -> int:
    os.makedirs(out, exist_ok=True)
    for folder, node in PLATFORMS.items():
        src = os.path.join(dist, folder)
        if not os.path.isdir(src):
            sys.exit(f"missing build {src}")
        path = os.path.join(out, f"{node}.boxdawn-guard.tar.gz")
        with tarfile.open(path, "w:gz") as tar:
            for name in FILES:
                tar.add(os.path.join(HERE, *name.split("/")), arcname=name, filter=_plain)
            for name in ("LICENSE", "NOTICE"):
                tar.add(os.path.join(ROOT, name), arcname=name, filter=_plain)
            tar.add(src, arcname=f"dist/{folder}", filter=_plain)
        print(f"{path} {os.path.getsize(path)}")
    return 0


if __name__ == "__main__":
    sys.exit(main(*sys.argv[1:3]))
