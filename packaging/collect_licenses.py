"""Put the license texts of what a built bdxguard carries into its folder, under licenses/.

PyInstaller bundles the Python that ran it, the Python packages the guard imports and, on
Linux, the system libraries those link to. Run with that same Python, after
`pyinstaller packaging/bdxguard.spec`. Exits non-zero when a text is not found, so CI goes red.

Usage: python packaging/collect_licenses.py <folder with the built bdxguard and _internal>
"""
from __future__ import annotations

import glob
import importlib.metadata as md
import os
import shutil
import subprocess
import sys
import sysconfig

HERE = os.path.dirname(os.path.abspath(__file__))
# The Python packages the binary carries, with their licenses as each project states them.
PACKAGES = {
    "tree-sitter": "MIT",
    "tree-sitter-bash": "MIT",
    "cffi": "MIT-0",
    "cryptography": "Apache-2.0 OR BSD-3-Clause",
    "pyinstaller": "its bootloader: GPL-2.0-or-later with the Bootloader Exception; run-time hooks: Apache-2.0",
}


def _python(out: str) -> list[str]:
    # The LICENSE.txt this Python came with: at its root on Windows (with the libraries the
    # Windows build carries), in the standard library's folder elsewhere.
    for path in (os.path.join(sys.base_prefix, "LICENSE.txt"),
                 os.path.join(sysconfig.get_path("stdlib"), "LICENSE.txt")):
        if os.path.isfile(path):
            break
    else:
        sys.exit("no LICENSE.txt in this Python")
    os.makedirs(os.path.join(out, "python"))
    shutil.copy(path, os.path.join(out, "python", "LICENSE.txt"))
    # The software Python incorporates (OpenSSL, libffi, zlib, expat, libmpdec, ...), from
    # CPython 3.12's Doc/license.rst.
    shutil.copy(os.path.join(HERE, "licenses", "cpython-3.12-license.rst"),
                os.path.join(out, "python", "incorporated-software.rst"))
    return [f"python/  Python {sys.version.split()[0]}: PSF License, and the software it incorporates"]


def _packages(out: str) -> list[str]:
    lines = []
    for name, license in PACKAGES.items():
        dist = md.distribution(name)
        found = [f for f in dist.files or ()
                 if f.parts[0].endswith(".dist-info")
                 and ("licenses" in f.parts[1:-1]
                      or f.name.upper().startswith(("LICENSE", "LICENCE", "COPYING", "NOTICE")))]
        if not found:
            sys.exit(f"no license file in {name} {dist.version}")
        os.makedirs(os.path.join(out, name))
        for f in found:
            shutil.copy(f.locate(), os.path.join(out, name, f.name))
        lines.append(f"{name}/  {name} {dist.version}: {license}")
    return lines


def _linux_libraries(internal: str, out: str) -> list[str]:
    # Each system library PyInstaller copied, by the Debian package that installed it.
    lines = []
    for path in sorted(glob.glob(os.path.join(internal, "lib*.so*"))):
        name = os.path.basename(path)
        if name.startswith("libpython"):
            continue  # Python's own, under python/
        found = subprocess.run(["dpkg", "-S", f"*/{name}"], capture_output=True, text=True)
        packages = sorted({line.split(":")[0] for line in found.stdout.splitlines() if ": /" in line})
        if not packages:
            sys.exit(f"no Debian package has {name}")
        for package in packages:
            src = f"/usr/share/doc/{package}/copyright"
            if not os.path.isfile(src):
                sys.exit(f"no {src} (for {name})")
            os.makedirs(os.path.join(out, "linux"), exist_ok=True)
            shutil.copy(src, os.path.join(out, "linux", f"{package}.copyright"))
            lines.append(f"linux/{package}.copyright  {name}")
    return lines


def main(folder: str) -> int:
    out = os.path.join(folder, "licenses")
    if os.path.exists(out):
        shutil.rmtree(out)
    os.makedirs(out)
    lines = _python(out) + _packages(out)
    if sys.platform.startswith("linux"):
        lines += _linux_libraries(os.path.join(folder, "_internal"), out)
    with open(os.path.join(out, "README.txt"), "w", encoding="utf-8", newline="\n") as f:
        f.write("The license texts of the software this bdxguard build carries. The guard itself:\n"
                "LICENSE and NOTICE at the top of the plugin, https://github.com/boxdawn/guard.\n\n")
        f.write("\n".join(lines) + "\n")
    print("\n".join(lines))
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1]))
