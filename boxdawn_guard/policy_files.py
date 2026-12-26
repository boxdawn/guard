"""Where the rule files of `tool_policy` are, and reading them.

Two files, the same shape. The org's sits where a person without administrator rights cannot
write, so neither can an agent running as that person:

    Windows   %ProgramFiles%\\Boxdawn\\guard\\policy.json
    macOS     /Library/Application Support/Boxdawn/guard/policy.json
    Linux     /etc/boxdawn-guard/policy.json

or wherever `BOXDAWN_GUARD_ORG_POLICY` names, for an org that sets it from settings its people
cannot change (managed settings). The person's own is `~/.boxdawn-guard/policy.json`.

Nothing here checks who may write the org's file: the place is the org's to keep. That is safe to
leave so because a rule can only ask or deny: a file an agent put there makes the guard ask more,
never less. Taking the org's file away is what must show. So a file that is named and not there, or
there and not readable as rules, is `BROKEN`, and the caller asks about every call the file could
have had a rule for. No file in the fixed place, with nothing naming one, is a machine with no org
rules: `NONE`.

On WSL `/etc` belongs to the person at the keyboard: an org file there is only as kept as they keep it.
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


def org_path(env: Mapping[str, str], *, platform: str) -> tuple[Optional[str], bool]:
    """The org's file, and whether something names it (so that its absence is not ordinary)."""
    named = env.get(ORG_ENV, "").strip()
    if named:
        return named, True
    if platform == "win32":
        root = env.get("ProgramW6432") or env.get("ProgramFiles")
        return (os.path.join(root, "Boxdawn", "guard", FILE_NAME) if root else None), False
    if platform == "darwin":
        return f"/Library/Application Support/Boxdawn/guard/{FILE_NAME}", False
    return f"/etc/boxdawn-guard/{FILE_NAME}", False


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
        return Rules(whose, READ, policy=parse(raw.decode("utf-8")))
    except UnicodeDecodeError:
        return Rules(whose, BROKEN, why="the rule file is not UTF-8")
    except PolicyError as e:
        return Rules(whose, BROKEN, why=str(e))


def found(env: Mapping[str, str], home: str, *, platform: str) -> tuple[Rules, Rules]:
    """The org's rules and the person's, each as found. Each is asked by itself (`tool_policy.strongest`)."""
    path, named = org_path(env, platform=platform)
    return read(path, "org", named=named), read(person_path(home), "person")
