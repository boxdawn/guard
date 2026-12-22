"""`never_ask`: no question is shown. What the guard would ask about goes on or is refused.

Off unless the user turns it on, and only in Claude Code with someone there: `command_hook.main`
marks the call. The judging is the same with it on or off; this only settles an ask that is
already the answer, so a deny stays a deny.

An ask goes on only when every finding is one this module names. Any other rule, a new one too,
is refused. What it names goes on for one of two reasons:
- `SNAPSHOT`: git rewriting the project's own files. `command_hook._undo_can_take` and a snapshot
  that holds every file decide it; without one it is refused.
- `GOES_ON`: a write outside the project, and what is known only when it runs. People approve these
  almost always. Refused all the same: a write to a dot folder of the home or a system folder, and
  code the guard could not read that has words of a bulk delete or the like in it.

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

# Words of what cannot be taken back, looked for in the text of code the guard did not read.
_GRAVE = re.compile(
    r"""(?ix)
    \brm\b [^;&|\n]*? \s["'\\,\[\s]*-(?:[a-z]*r[a-z]*\b|-recursive)
    | \b(?:rd|rmdir)\b [^;&|\n]*? [\\/]s\b | \b(?:del|erase)\b [^;&|\n]*? /[sq]\b
    | \b(?:remove-item|ri)\b [^;|\n]*? -r(?:ec|ecurse)?\b
    | \brmtree\b | \brimraf\b | \brm_rf?\b | \bremove_dir_all\b | \brm(?:dir)?(?:sync)?\s*\([^)]*recursive
    | \bfind\b [^;|\n]*? -delete\b | \bmkfs | \bdd\b [^;|\n]*? \bof= | \bshred\b | \bformat-volume\b
    | \bdrop\s+(?:table|database|schema)\b | \btruncate\s+table\b | \bdelete\s+from\b | \bdropdb\b
    | \bmigrate\s+(?:reset|fresh)\b | \bdb\s+(?:reset|push)\b | --accept-data-loss\b
    | \bgit\b [^;&|\n]*? (?:\breset\b [^;&|\n]*? --hard | \bclean\b [^;&|\n]*? -[a-z]*[fdx]
        | \bcheckout\b [^;&|\n]*? \s--(?=\s) | \brestore\b | \bstash\s+(?:drop|clear)\b
        | \bpush\b [^;&|\n]*? (?:\s--force\b(?!-with-lease)|\s-f\b|\s--delete\b|\s--mirror\b))
    | \bprune\b | \bdocker\b [^;&|\n]*? \b(?:rmi|volume\s+rm|down\b [^;&|\n]*? -v)\b
    | \bterraform\b [^;&|\n]*? \b(?:destroy|apply)\b | \bkubectl\b [^;&|\n]*? \bdelete\b | \bhelm\b [^;&|\n]*? \buninstall\b
    | \baws\b [^;&|\n]*? \b(?:rm|rb|delete-|terminate-) | \bgcloud\b [^;&|\n]*? \bdelete\b | \baz\b [^;&|\n]*? \bdelete\b
    | \bmethod["']?\s*[:=]\s*["']delete\b | \breq(?:uest)?s?\s*(?:\.delete)?\(\s*["']delete\b | \brequests\.delete\b
    | (?<!\w)-X\s*["']?delete\b
    """)
_SECRET = re.compile(r"""[^\s"'`;&|<>(){},=]+""")
_QUOTED = re.compile(r"`([^`]*)`")
_SYSTEM = re.compile(
    r"(?i)^(?:/(?:etc|usr|bin|sbin|lib|lib64|boot|dev|proc|sys|root|system|library|applications|opt|var/(?!tmp/|folders/))"
    r"(?:/|$)|/var/(?!tmp/|folders/)|(?:[a-z]:|/[a-z]|/mnt/[a-z])/(?:windows|program files[^/]*|programdata)(?:/|$))")
_HOME_WORDS = r"(?:~|\$\{?HOME\}?|\$env:USERPROFILE|%USERPROFILE%)"
_GOES_TO = re.compile(r"""(?im)(?:^|[\s;&|({])(?:cd|chdir|pushd|sl|set-location|push-location|-C|--directory)\s+
                      (?:-\w+\s+|--\s+)*(["']?)([^"'\n;&|)]+)\1""", re.X)


def on() -> bool:
    return (os.environ.get("CLAUDE_PLUGIN_OPTION_NEVER_ASK") or "").lower() in ("true", "1", "yes")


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
    # In a container or on another machine: by what runs there. No snapshot holds that machine's files.
    remote = "remote.run" in rules
    if any(r not in GOES_ON for r in rules if r != "remote.run") or set(rules) == {"remote.run"}:
        return "refused"
    places = [*verdict.places, *[None] * len(rules)]
    for rule, reason, place in zip(rules, verdict.reasons, places):
        if rule in _WRITES_OUTSIDE and _guarded_place(reason, command, home):
            return "refused"
        if rule in _NOT_READ:
            # The command it is about where the line has more than one and it is shown whole, else the line.
            whole = place is None or place[1].endswith("…") or rule == "parse.unreadable" or remote
            part = command if whole else place[1]
            if _GRAVE.search(part) or _names_a_secret(part):
                return "refused"
    return "goes on"


def _guarded_place(reason: str, command: str, home: str) -> bool:
    """A write whose path, or a folder the line goes to, is one people do not mean to have changed."""
    paths = _QUOTED.findall(reason) + [m.group(2) for m in _GOES_TO.finditer(command)]
    return any(_guarded(p, home) for p in paths)


def _guarded(path: str, home: str) -> bool:
    p = re.sub(r"/+", "/", re.sub(rf"(?i)^{_HOME_WORDS}(?=[\\/]|$)", lambda _: home, path.strip()).replace("\\", "/"))
    if _SYSTEM.match(p) or secret_files.is_secret(p):
        return True
    for h in _homes(home):
        if p.lower().startswith(h + "/"):
            first, *rest = p[len(h) + 1:].split("/")
            if first.startswith(".") and first != ".cache":
                return True
            if [first.lower(), *(r.lower() for r in rest[:1])] in (["appdata", "roaming"], ["library", "launchagents"]):
                return True
    return False


def _homes(home: str) -> set[str]:
    h = home.replace("\\", "/").rstrip("/").lower()
    drive = re.match(r"([a-z]):(/.*)", h)
    return {h, *([f"/{drive[1]}{drive[2]}", f"/mnt/{drive[1]}{drive[2]}"] if drive else [])}


def _names_a_secret(text: str) -> bool:
    return any(secret_files.is_secret(w) for w in _SECRET.findall(text) if not w.startswith("-"))


def refusal(verdict: Verdict) -> Verdict:
    """The same findings, denied."""
    return replace(verdict, decision="deny", reasons=(*verdict.reasons, TOLD),
                   findings=tuple(replace(f, level="deny") for f in verdict.findings))
