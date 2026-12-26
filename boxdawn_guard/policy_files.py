"""Where the rule files of `tool_policy` are, and reading them.

The org's file sits where a person without administrator rights cannot write, so neither can an
agent running as that person:

    Windows   <Program Files>\\Boxdawn\\guard\\policy.json
    macOS     /Library/Application Support/Boxdawn/guard/policy.json
    Linux     /etc/boxdawn-guard/policy.json

An org may name one more with `BOXDAWN_GUARD_ORG_POLICY`, from settings its people cannot change
(managed settings). The named file is read as well as the one in the fixed place, never in its
stead: an agent that can set the hook's environment (a project's settings) can name a file, and a
file of no rules must not stand for the org's. For the same reason the Program Files folder is read
from the registry, not from the environment. The person's own file is `~/.boxdawn-guard/policy.json`.

Nothing here checks who may write the org's file: the place is the org's to keep. That is safe to
leave so because a rule can only ask or deny: a file an agent put there makes the guard ask more,
never less. Taking a file away is what must show. So a file that is named and not there, or any
file that is there and not readable as rules, is `BROKEN`, and the caller asks about every call the
file could have had a rule for. No file in a fixed place is a machine with no rules there: `NONE`.

Not seen: an environment that stops naming the org's file (managed settings are what keeps it
named), and on WSL `/etc` belongs to the person at the keyboard.
"""
from __future__ import annotations

import os
from dataclasses import dataclass
from typing import Mapping, Optional

from boxdawn_guard.tool_policy import Policy, PolicyError, parse

ORG_ENV = "BOXDAWN_GUARD_ORG_POLICY"
FILE_NAME = "policy.json"
NONE, READ, BROKEN = "none", "read", "broken"
_BYTES_MOST = 512 * 1024


@dataclass(frozen=True)
class Rules:
    """One rule file as it was found."""
    whose: str                        # "org" or "person"
    state: str                        # NONE, READ or BROKEN
    policy: Optional[Policy] = None   # with READ
    why: str = ""                     # with BROKEN: what was wrong, for the person asked


def _program_files() -> Optional[str]:
    """The 64-bit Program Files folder as Windows itself has it."""
    try:
        import winreg
        with winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, r"SOFTWARE\Microsoft\Windows\CurrentVersion",
                            0, winreg.KEY_READ | winreg.KEY_WOW64_64KEY) as key:
            value, _ = winreg.QueryValueEx(key, "ProgramFilesDir")
    except (ImportError, OSError):
        return None
    return value if isinstance(value, str) and value else None


def org_paths(env: Mapping[str, str], *, platform: str) -> list[tuple[str, bool]]:
    """The org's files, and of each whether something names it (so that its absence is not ordinary)."""
    if platform == "win32":
        root = _program_files()
        fixed = os.path.join(root, "Boxdawn", "guard", FILE_NAME) if root else None
    elif platform == "darwin":
        fixed = f"/Library/Application Support/Boxdawn/guard/{FILE_NAME}"
    else:
        fixed = f"/etc/boxdawn-guard/{FILE_NAME}"
    named = env.get(ORG_ENV, "").strip()
    return ([(fixed, False)] if fixed else []) + ([(named, True)] if named else [])


def person_path(home: str) -> Optional[str]:
    return os.path.join(home, ".boxdawn-guard", FILE_NAME) if home else None


def read(path: Optional[str], whose: str, *, named: bool = False) -> Rules:
    """The rules in the file at `path`. A file that is not there is NONE unless something named it."""
    if not path:
        return Rules(whose, NONE)
    try:
        with open(path, "rb") as f:
            raw = f.read(_BYTES_MOST + 1)
    except FileNotFoundError:
        return Rules(whose, BROKEN, why="the rule file that is named is not there") if named else Rules(whose, NONE)
    except OSError as e:
        return Rules(whose, BROKEN, why=f"the rule file could not be read ({type(e).__name__})")
    try:
        # Notepad and Windows PowerShell write a mark before the text (a BOM).
        return Rules(whose, READ, policy=parse(raw.decode("utf-8-sig")))
    except UnicodeDecodeError:
        return Rules(whose, BROKEN, why="the rule file is not UTF-8")
    except PolicyError as e:
        return Rules(whose, BROKEN, why=str(e))


def places(env: Mapping[str, str], home: str, *, platform: str, other_home: Optional[str] = None) -> list:
    """Where the rule files are: (path, whose, whether something names it), the org's and then the
    person's. `other_home`: the person's home as the system has it, when the hook's own home may have been
    moved (a session started with another HOME must not lose the person's rules): both are read."""
    homes = [home] + ([other_home] if other_home and os.path.normcase(os.path.normpath(other_home))
                      != os.path.normcase(os.path.normpath(home or ".")) else [])
    return [(path, "org", named) for path, named in org_paths(env, platform=platform)] + [
        (person_path(h), "person", False) for h in homes if h]


def found(env: Mapping[str, str], home: str, *, platform: str, other_home: Optional[str] = None) -> list[Rules]:
    """Every rule file as found: the org's, then the person's. Each is asked by itself
    (`tool_policy.strongest`)."""
    return [read(path, whose, named=named)
            for path, whose, named in places(env, home, platform=platform, other_home=other_home)]
