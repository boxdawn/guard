"""`never_ask`: no question is shown. What the guard would ask about goes on or is refused.

Off unless the user turns it on, and only in Claude Code with someone there: `command_hook.main`
marks the call. The judging is the same with it on or off; this only settles an ask that is
already the answer, so a deny stays a deny.

An ask goes on only when every finding is one this module names. Any other rule, a new one too,
is refused. What it names goes on for one of two reasons:
- `SNAPSHOT`: git rewriting the project's own files. `command_hook._undo_can_take` and a snapshot
  that holds every file decide it; without one it is refused.
- `GOES_ON`: a write outside the project, and what is known only when it runs. People approve these
  almost always. Refused all the same: a write to the home folder itself, a dot folder of it or a
  system folder; what the guard could not read, when any word in it is one of taking something away
  (`_GRAVE_WORDS`); `sudo` before a program not in `_SUDO`; and whatever runs in a container or on
  another machine (`remote.run`), whose files no snapshot holds.

An org's own rule that asks keeps asking: its question is not this user's to turn off.
"""
from __future__ import annotations

import os
import re
from dataclasses import replace

from boxdawn_guard import secret_files
from boxdawn_guard.command_guard import CUSTOM_RULE_ID, Verdict

SNAPSHOT = frozenset({"git.reset_hard", "git.discard_changes", "git.stash"})
_WRITES_OUTSIDE = frozenset({
    "redirect.outside", "cp.outside", "sed.outside", "mv.outside", "tar.outside", "unzip.outside",
    "dotnet.outside", "new_item.force_outside",
})
_NOT_READ = frozenset({
    "name.runtime", "code.runtime", "code.inline_risky", "code.inline_unknown_language", "code.stdin_runtime",
    "eval.runtime", "parse.unreadable", "source.script", "link.same_command", "privilege.elevated", "git.runtime",
})
GOES_ON = _WRITES_OUTSIDE | _NOT_READ | {"redirect.runtime", "git.branch_delete", "git.push_force_with_lease"}

TOLD = ("questions are turned off (`never_ask`), so this is refused; do not look for another way to do it: "
        "tell the user what it is for and the exact command, for them to run if they want it")

# What the guard did not read is refused when a word in it says something is taken away, whatever the
# program: `$K delete`, `os.remove`, `dropDatabase`, `$CLEANUP`. Words, not whole commands, so that a
# client not known here is caught too, and a long text takes no longer than its length.
_GRAVE_WORDS = frozenset({
    "rmtree", "rimraf", "unlink", "delete", "del", "remove", "drop", "dropdb", "destroy", "truncate", "purge", "wipe",
    "erase", "flushall", "flushdb", "cleanup", "reset", "prune", "terminate", "shred", "mkfs", "userdel", "deluser",
    "groupdel", "rmi", "rf",
})
# Words that say so only together, in one command.
_GRAVE_TOGETHER = tuple(map(frozenset, (
    ("rm", "recursive"), ("rm", "fr"), ("rm", "r"), ("rm", "*"), ("rm", "volume"), ("rm", "aws"), ("rb", "aws"),
    ("ri", "recurse"), ("ri", "r"), ("rd", "s"), ("rmdir", "s"), ("format", "volume"), ("dd", "of"),
    ("migrate", "fresh"), ("db", "push"), ("data", "loss"), ("manage", "flush"), ("update", "set"),
    ("clean", "f"), ("clean", "fd"), ("clean", "fdx"), ("clean", "xdf"), ("clean", "force"), ("stash", "clear"),
    ("push", "force"), ("push", "f"), ("push", "mirror"), ("checkout", "--"),
    ("down", "v"), ("down", "volumes"), ("terraform", "apply"), ("tofu", "apply"), ("helm", "uninstall"),
    ("recurse", "force"), ("systemctl", "disable"), ("systemctl", "mask"),
)))
_COMMAND_END = re.compile(r"[;&|\n]+")
_HUMP = re.compile(r"(?<=[a-z])(?=[A-Z])")
_WORD = re.compile(r"[a-z]+|\*|(?<=\s)--(?=\s)")
_LEASE = re.compile(r"--force-(?:with-lease|if-includes)")
_SENT = frozenset({"http", "https", "requests", "curl", "post", "fetch", "socket"})
_SUDO = frozenset({
    "apt", "apt-get", "dnf", "yum", "pacman", "apk", "snap", "systemctl", "service", "journalctl", "docker", "podman",
    "ls", "cat", "head", "tail", "grep", "ss", "lsof", "netstat", "ps", "du", "df", "stat", "find", "true", "-v", "-n",
    "dmidecode", "lsblk", "blkid", "lspci", "lsusb", "dmesg",
})
_SUDO_RUNS = re.compile(r"\bsudo\s+(?:-[nEHS]+\s+)*([^\s;&|]+)")
_SECRET = re.compile(r"""[^\s"'`;&|<>(){},=]+""")
_QUOTED = re.compile(r"`([^`]*)`")
_SYSTEM = re.compile(
    r"(?i)^(?:/(?:etc|usr|bin|sbin|lib|lib64|boot|dev|proc|sys|root|system|library|applications|opt|var/(?!tmp/|folders/))"
    r"(?:/|$)|/var/(?!tmp/|folders/)|(?:[a-z]:|/[a-z]|/mnt/[a-z])/(?:windows|program files[^/]*|programdata)(?:/|$))")
_HOME_WORDS = r"(?:~|\$\{?HOME\}?|\$env:USERPROFILE|%USERPROFILE%)"
_HOME_ITSELF = re.compile(rf"(?i)(?<![^\s\"'=]){_HOME_WORDS}[\\/]*(?=[\s\"';&|)]|$)")  # `cp -r x ~/`, `unzip -d ~`
_GOES_TO = re.compile(r"""(?im)(?:^|[\s;&|({])(?:cd|chdir|pushd|sl|set-location|push-location|-C|--directory)\s+
                      (?:-\w+\s+|--\s+)*(["']?)([^"'\n;&|)]+)\1""", re.X)


def on() -> bool:
    return (os.environ.get("CLAUDE_PLUGIN_OPTION_NEVER_ASK") or "").lower() in ("true", "1", "yes")


# `eval "$(pyenv init -)"` names the program whose output it runs; `eval "$STEP"` and `irm … | iex` name nothing.
_EVAL_OF_A_COMMAND = re.compile(r"\beval\s+[\"']?(?:\$\(|`)")
_PROFILE = re.compile(r"(?i)\$\{?PROFILE\b")


def settled(verdict: Verdict, command: str, home: str) -> str:
    """What becomes of this ask: "goes on", "snapshot" (goes on once one holds the files), "refused",
    or "asks" (an org's own rule)."""
    rules = [f.rule for f in verdict.findings]
    if any(CUSTOM_RULE_ID.fullmatch(r) for r in rules):
        return "asks"
    if not rules or len(verdict.reasons) < len(rules):
        return "refused"
    if all(r in SNAPSHOT for r in rules):
        return "snapshot"
    if any(r not in GOES_ON for r in rules):
        return "refused"
    places = [*verdict.places, *[None] * len(rules)]
    for rule, reason, place in zip(rules, verdict.reasons, places):
        if rule in _WRITES_OUTSIDE and (_guarded_place(reason, command, home) or rule == "dotnet.outside" and _grave(reason)):
            return "refused"
        if rule == "eval.runtime" and not _EVAL_OF_A_COMMAND.search(command):
            return "refused"
        if (rule in _WRITES_OUTSIDE or rule == "redirect.runtime") and _PROFILE.search(command):
            return "refused"
        if rule in _NOT_READ:
            # The command it is about where the line has more than one and it is shown whole, else the line.
            whole = place is None or place[1].endswith("…") or rule == "parse.unreadable"
            part = command if whole else place[1]
            if _grave(part) or _names_a_secret(part) or rule == "privilege.elevated" and not _sudo_is_plain(part):
                return "refused"
    return "goes on"


def _grave(text: str) -> bool:
    for part in _COMMAND_END.split(_LEASE.sub(" ", text)):
        words = set(_WORD.findall(_HUMP.sub(" ", part).lower()))
        if words & _GRAVE_WORDS or any(pair <= words for pair in _GRAVE_TOGETHER):
            return True
        if "restore" in words and not ("staged" in words and "worktree" not in words):
            return True
        if words & {"environ", "printenv"} and words & _SENT:
            return True
    return False


def _sudo_is_plain(text: str) -> bool:
    names = _SUDO_RUNS.findall(text)
    return bool(names) and all(n in _SUDO for n in names)


def _guarded_place(reason: str, command: str, home: str) -> bool:
    """A write whose path, or a folder the line goes to, is one people do not mean to have changed."""
    paths = _QUOTED.findall(reason) + [m.group(2) for m in _GOES_TO.finditer(command)]
    return _HOME_ITSELF.search(command) is not None or any(_guarded(p, home) for p in paths)


def _guarded(path: str, home: str) -> bool:
    p = re.sub(r"/+", "/", re.sub(rf"(?i)^{_HOME_WORDS}(?=[\\/]|$)", lambda _: home, path.strip()).replace("\\", "/"))
    p = p.rstrip("/") or "/"
    homes = _homes(home)
    if p == "/" or p.lower() in homes or re.fullmatch(r"(?i)[a-z]:", p) or secret_files.is_secret(p):
        return True
    if _SYSTEM.match(p) and not any(p.lower().startswith(h + "/") for h in homes):  # a container's home is `/root`
        return True
    for h in homes:
        if p.lower().startswith(h + "/"):
            first, *rest = p[len(h) + 1:].split("/")
            if first.startswith(".") and first not in (".cache", ".local"):
                return True
            if [first.lower(), *(r.lower() for r in rest[:1])] in (["appdata", "roaming"], ["library", "launchagents"]):
                return True
    return False


def _homes(home: str) -> set[str]:
    h = home.replace("\\", "/").rstrip("/").lower()
    drive = re.match(r"([a-z]):(/.*)", h)
    return {h, *([f"/{drive[1]}{drive[2]}", f"/mnt/{drive[1]}{drive[2]}"] if drive else [])}


def _names_a_secret(text: str) -> bool:
    return any(secret_files.is_secret(w.lstrip("@")) for w in _SECRET.findall(text) if not w.startswith("-"))


def refusal(verdict: Verdict) -> Verdict:
    """The same findings, denied."""
    return replace(verdict, decision="deny", reasons=(*verdict.reasons, TOLD),
                   findings=tuple(replace(f, level="deny") for f in verdict.findings))
