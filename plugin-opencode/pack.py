"""Lays out the npm packages of the OpenCode plugin: `@boxdawn/oc` (the plugin) and one
`@boxdawn/oc-<os>-<cpu>` per build, holding that build's bdxguard. npm installs only the one whose
`os` and `cpu` match, as an optional dependency of the plugin.

Usage: python pack.py <dist folder with windows-x64/, linux-x64/, ...> <out folder>
Each folder written to <out> is one package, ready for `npm publish` (the OS packages before the
plugin, whose optional dependencies name them). Run it where the builds keep their executable bit.
"""
from __future__ import annotations

import json
import os
import shutil
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
# dist folder (as build.yml names it) -> npm's os and cpu.
PLATFORMS = {"windows-x64": ("win32", "x64"), "macos-arm64": ("darwin", "arm64"), "macos-x64": ("darwin", "x64"),
             "linux-x64": ("linux", "x64"), "linux-arm64": ("linux", "arm64")}


def platform_package(name: str, version: str, os_name: str, cpu: str) -> dict:
    return {"name": f"{name}-{os_name}-{cpu}", "version": version,
            "description": f"The Boxdawn guard program for OpenCode on {os_name}-{cpu}; installed by {name}.",
            "os": [os_name], "cpu": [cpu], "files": ["bin", "LICENSE", "NOTICE"],
            "license": "Apache-2.0", "homepage": "https://github.com/boxdawn/guard",
            "repository": {"type": "git", "url": "git+https://github.com/boxdawn/guard.git"}}


def main(dist: str, out: str) -> int:
    with open(os.path.join(HERE, "package.json"), encoding="utf-8") as f:
        plugin = json.load(f)
    name, version = plugin["name"], plugin["version"]
    expected = {f"{name}-{o}-{c}" for o, c in PLATFORMS.values()}
    if set(plugin["optionalDependencies"]) != expected or set(plugin["optionalDependencies"].values()) != {version}:
        sys.exit(f"package.json optionalDependencies must be {sorted(expected)} at {version}")
    licence = [os.path.join(ROOT, f) for f in ("LICENSE", "NOTICE")]
    for folder, (os_name, cpu) in PLATFORMS.items():
        src = os.path.join(dist, folder)
        if not os.path.isdir(src):
            sys.exit(f"missing build {src}")
        dst = os.path.join(out, f"{name.split('/')[-1]}-{os_name}-{cpu}")
        shutil.copytree(src, os.path.join(dst, "bin"))
        for f in licence:
            shutil.copy(f, dst)
        with open(os.path.join(dst, "package.json"), "w", encoding="utf-8") as f:
            json.dump(platform_package(name, version, os_name, cpu), f, indent=2)
            f.write("\n")
    dst = os.path.join(out, name.split("/")[-1])
    os.makedirs(dst)
    for file in ("index.js", "calls.js", "package.json", "README.md"):
        shutil.copy(os.path.join(HERE, file), dst)
    for f in licence:
        shutil.copy(f, dst)
    print(f"{name} {version}: {len(PLATFORMS) + 1} packages in {out}")
    return 0


if __name__ == "__main__":
    sys.exit(main(*sys.argv[1:3]))
