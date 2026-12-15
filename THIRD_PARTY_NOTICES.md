# Third-party software

The guard itself is under the [Apache License 2.0](LICENSE). The `bdxguard` program in each release is built with PyInstaller and carries other software, each under its own license. The full texts are in `licenses/` next to the program (`dist/<platform>/licenses/` in the plugin), with a `README.txt` that says which file is which; [`packaging/collect_licenses.py`](packaging/collect_licenses.py) puts them there at build time.

| Software | License |
|---|---|
| Python 3.12 and the software it incorporates (OpenSSL, libffi, zlib, expat, libmpdec and others; on Windows also bzip2 and the Microsoft C runtime) | PSF License Version 2, and each incorporated part's own license |
| [tree-sitter](https://github.com/tree-sitter/py-tree-sitter) | MIT |
| [tree-sitter-bash](https://github.com/tree-sitter/tree-sitter-bash) | MIT |
| [cffi](https://github.com/python-cffi/cffi) | MIT-0 |
| [cryptography](https://github.com/pyca/cryptography) | Apache-2.0 or BSD-3-Clause |
| [PyInstaller](https://github.com/pyinstaller/pyinstaller) bootloader and run-time hooks | GPL-2.0-or-later with the Bootloader Exception; run-time hooks Apache-2.0 |
| On Linux, the system libraries the build machine's Python links to: OpenSSL (libssl, libcrypto), libffi, zlib, bzip2, xz (liblzma), zstd, libuuid, libgcc_s | Each one's Debian `copyright` file, in `licenses/linux/` |

On Windows, `bdxpsparse.exe` is built from this repository's [`packaging/psparse`](packaging/psparse) and uses the PowerShell that comes with Windows; it carries no other code.

`packaging/licenses/cpython-3.12-license.rst` is CPython 3.12's `Doc/license.rst`, under the PSF License.
