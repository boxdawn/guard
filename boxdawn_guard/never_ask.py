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
  system folder; a command whose name is known only when it runs, when it would be asked about or
  denied with its name written out (`_would_be_stopped`); code the guard could not read, when any
  word in it is one of taking something away (`_GRAVE_WORDS`); `sudo` before a program not in
  `_SUDO`; and whatever runs in a container or on another machine (`remote.run`), whose files no
  snapshot holds.

An org's own rule that asks keeps asking: its question is not this user's to turn off.
"""
from __future__ import annotations

import os
import re
from dataclasses import replace
from typing import Callable, Optional

from boxdawn_guard import hook_time, secret_files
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
_WRITES = _WRITES_OUTSIDE | {"redirect.runtime"}
_CODE = frozenset(r for r in _NOT_READ if r.startswith("code."))
GOES_ON = _WRITES | _NOT_READ | {"git.branch_delete", "git.push_force_with_lease"}

TOLD = ("questions are turned off (`never_ask`), so this is refused; do not look for another way to do it: "
        "tell the user what it is for and the exact command, for them to run if they want it")

# Code the guard did not read is refused when a word in it says something is taken away, whatever the
# language or client: `os.remove`, `dropDatabase`, `$CLEANUP`. Words, not whole calls, so that one not
# known here is caught too, and a long text takes no longer than its length.
_GRAVE_WORDS = frozenset({
    "rmtree", "rimraf", "unlink", "delete", "del", "remove", "drop", "dropdb", "destroy", "truncate", "purge", "wipe",
    "erase", "flushall", "flushdb", "cleanup", "reset", "prune", "terminate", "shred", "mkfs", "userdel", "deluser",
    "groupdel", "rmi", "rf", "downgrade", "vacuum",
})
# Words that say so only together, in one command.
_GRAVE_TOGETHER = tuple(map(frozenset, (
    ("rm", "recursive"), ("rm", "fr"), ("rm", "r"), ("rm", "*"), ("rm", "volume"), ("rm", "aws"), ("rb", "aws"), ("rm", "sync"), ("rm", "fs"),
    ("ri", "recurse"), ("ri", "r"), ("rd", "s"), ("rmdir", "s"), ("format", "volume"), ("dd", "of"),
    ("migrate", "fresh"), ("db", "push"), ("data", "loss"), ("manage", "flush"), ("update", "set"),
    ("clean", "f"), ("clean", "fd"), ("clean", "fdx"), ("clean", "xdf"), ("clean", "force"), ("stash", "clear"),
    ("push", "force"), ("push", "f"), ("push", "mirror"), ("checkout", "--"),
    ("down", "v"), ("down", "volumes"), ("terraform", "apply"), ("tofu", "apply"), ("helm", "uninstall"),
    ("systemctl", "disable"), ("systemctl", "mask"),
)))
_COMMAND_END = re.compile(r"[;&|\n]+")
_HUMP = re.compile(r"(?<=[a-z])(?=[A-Z])")
_WORD = re.compile(r"[a-z]+|\*|(?<=\s)--(?=\s)")
_NOT_GRAVE = re.compile(r"--force-(?:with-lease|if-includes)|reset_index|drop_duplicates|\.drop\(\s*columns")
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
    r"(?i)^(?:/(?:etc|usr|bin|sbin|lib|lib64|boot|dev(?!/shm/)|proc|sys|root|system|library|applications|opt|var/(?!tmp/|folders/))"
    r"(?:/|$)|/var/(?!tmp/|folders/)|(?:[a-z]:|/[a-z]|/mnt/[a-z])/(?:windows|program files[^/]*|programdata)(?:/|$))")
_BACKUP = re.compile(r"(?i)[^/]\.(?:bak|backup|orig)\b[^/]*$")
_HOME_WORDS = r"(?:~|\$\{?HOME\}?|\$env:USERPROFILE|%USERPROFILE%)"
_HOME_ITSELF = re.compile(rf"(?i)(?<![^\s\"'=]){_HOME_WORDS}[\\/]*(?=[\s\"';&|)]|$)")  # `cp -r x ~/`, `unzip -d ~`
_GOES_TO = re.compile(r"""(?im)(?:^|[\s;&|({])(?:cd|chdir|pushd|sl|set-location|push-location|-C|--directory)\s+
                      (?:-\w+\s+|--\s+)*(["']?)([^"'\n;&|)]+)\1""", re.X)


def on() -> bool:
    return (os.environ.get("CLAUDE_PLUGIN_OPTION_NEVER_ASK") or "").lower() in ("true", "1", "yes")


# `eval "$(pyenv init -)"` names the program whose output it runs; `eval "$STEP"`, `eval "$(curl …)"` and
# `irm … | iex` run what nobody here has seen.
_EVAL_OF_A_COMMAND = re.compile(r"\beval\s+[\"']?(?:\$\(|`)(?!\s*(?:curl|wget)\b)")
_WRITTEN_WHOLE = re.compile(rf"(?i)`(?:/|[a-z]:|\\\\|\$|{_HOME_WORDS})|known only at run time")
_WRITTEN_TO = re.compile(r"(?i)>[>|]?\s*[\"']?[^\s\"';&|<>()]+|\b(?:tee|tee-object|out-file|set-content|add-content|sc|ac)\b[^;&|\n]*")
_PROFILE = re.compile(r"(?i)\$\{?PROFILE\b")


def settled(verdict: Verdict, command: str, home: str, judge: Callable[[str], Optional[Verdict]],
            powershell: bool = False) -> str:
    """What becomes of this ask: "goes on", "snapshot" (goes on once one holds the files), "refused",
    or "asks" (an org's own rule). `judge`: the judging that asked, for another text."""
    rules = [f.rule for f in verdict.findings]
    if any(CUSTOM_RULE_ID.fullmatch(r) for r in rules):
        return "asks"
    if not rules or len(verdict.reasons) < len(rules):
        return "refused"
    if all(r in SNAPSHOT for r in rules):
        return "snapshot"
    if any(r not in GOES_ON for r in rules):
        return "refused"
    # Each check once for each different text: a line may have hundreds of findings.
    checks, unnamed = set(), {}  # unnamed: in order, each once
    for rule, reason, place in zip(rules, verdict.reasons, [*verdict.places, *[None] * len(rules)]):
        # The command it is about where the line has more than one and it is shown whole, else the line.
        whole = place is None or place[1].endswith("…") or rule == "parse.unreadable"
        part = command if whole else place[1]
        if rule in _WRITES:
            checks |= {(_names_the_home_or_profile, command), (_names_guarded, reason),
                       (_redirects_somewhere_guarded if rule == "redirect.runtime" else _writes_somewhere_guarded, part)}
            if not _WRITTEN_WHOLE.search(reason):  # a path from the folder the line went to: `cd /etc && cp x hosts`
                checks.add((_goes_somewhere_guarded, command))
            if rule == "dotnet.outside":
                checks.add((_grave, reason))
        elif rule in _NOT_READ:
            checks.add((_names_a_secret, part))
            if rule == "name.runtime":
                unnamed[place] = None
            elif rule == "eval.runtime":
                checks |= {(_evals_a_value, command), (_grave, part)}
            elif rule == "privilege.elevated":
                checks |= {(_sudo_is_not_plain, part), (_grave, part)}
            elif rule != "source.script":  # there the words are a file's name; what else the line does is judged
                checks.add((_grave, part))
    of_places = (_goes_somewhere_guarded, _writes_somewhere_guarded, _redirects_somewhere_guarded, _names_guarded)
    if any(check(text, home) if check in of_places else check(text) for check, text in checks):
        return "refused"
    texts = [command] if powershell else [
        text for place in unnamed for text in (_commands_with_a_value(command, place) if place is None or
                                               place[1].endswith("…") else [place[1]])]
    return "refused" if unnamed and _would_be_stopped(texts, judge, powershell) else "goes on"


# A command whose name is known only when it runs is refused where it would be asked about or denied
# with its name written out: its words are judged under each of these, and as a command of their own
# (`$SUDO git reset --hard`). A name whose end is written (`"$VENV/bin/python"`) is that program.
_PROGRAMS = (
    "git", "terraform", "pulumi", "kubectl", "helm", "aws", "gcloud", "az", "docker", "docker-compose", "gh", "firebase",
    "robocopy", "rsync", "alembic", "rails", "prisma", "flyway", "psql", "mongosh", "redis-cli", "python", "node", "bash",
    "find", "cmd",
)
# Asked about there for words that only look like that program's (`-f web`), or for a path alone.
_NOT_ABOUT_THE_WORDS = frozenset({"db.runtime", "db.file", "rsync.outside", "parse.unreadable"})
_SHELL_WORD = re.compile(r"""\s*((?:"(?:[^"\\]|\\.)*"|'[^']*'|\$\([^()]*\)|\([^()]*\)|\\.|[^\s"'\\])+)""")
_PIECE = re.compile(r"""(?s)"(?:[^"\\]|\\.)*"|'[^']*'|\$\([^()]*\)|\\.|[;&|\n]|[^"'\\;&|\n$]+|.""")
_CALLED = re.compile(r"""(?:^|[;|{(&\n=])\s*[&.]\s*(?=["$(])""")  # PowerShell's `& $tool …`
_RECURSES = re.compile(r"(?i)(?:-\S+\s+)*-(?:[a-z]*r[a-z]*|-recursive)(?!\S)")  # then `rm` too: `$RM -rf ~`
# What a client no rule names is told to do first: `$DB_TOOL drop …`, `$CLI db reset`.
_TAKES_AWAY = re.compile(r"(?i)(?:[a-z][\w-]*[\s:])?(?:delete|drop|destroy|truncate|purge|wipe|erase|flushall|flushdb|shred|downgrade)"
                         r"(?![\w./\\])|db[\s:]reset\b")
_ELSEWHERE = re.compile(r"(?i)\b(?:invoke-command|icm|enter-pssession|new-pssession)\b")
_WORDS_MOST, _LINES_MOST = 4000, 1500  # past this much text after such names, words are looked at instead (`_grave`)


def _commands_with_a_value(command: str, place: Optional[tuple]) -> list[str]:
    """The commands of a line that have a value in them, each as it is written, where the one asked about
    is not shown whole; from where it begins, if its beginning is shown."""
    if place is not None:
        m = re.search(r"\s+".join(map(re.escape, place[1].rstrip("…").split())), command)
        command = command if m is None else command[m.start():]
    commands = [""]
    for piece in _PIECE.findall(command):
        if piece in (";", "&", "|", "\n"):
            commands.append("")
        else:
            commands[-1] += piece
    return [c.strip() for c in commands if "$" in c or "`" in c]


def _would_be_stopped(texts: list[str], judge: Callable[[str], Optional[Verdict]], powershell: bool) -> bool:
    lines, too_long = {}, False  # lines: in order, each once
    for text in texts:
        if _ELSEWHERE.search(text) or _sends_the_environment(text):
            return True
        starts = powershell and [m.end() for m in _CALLED.finditer(text)] or [0]
        for start, end in zip(starts, [*starts[1:], len(text)]):
            name, rest = _name_and_words(text[start:end])
            if name is None:
                continue
            if _grave(name) or _TAKES_AWAY.match(rest):
                return True
            if len(rest) > _WORDS_MOST or len(lines) > _LINES_MOST:
                if _grave(rest):
                    return True
                too_long = True
                continue
            written = re.search(r"[\\/]([\w.-]+)[\"']?$", name)
            for program in (written[1],) if written else (*_PROGRAMS, *["rm"] * bool(_RECURSES.match(rest))):
                lines[f"{program} {rest}"] = None
            lines[rest] = None
    if not lines:
        # No name with a value in it: `env PATH=… go test`, where what is run depends on the folders searched.
        return not texts or not too_long and any(map(_grave, texts))
    cuts = hook_time.cuts
    verdict = judge("\n".join(lines) + "\n")
    if hook_time.cuts != cuts:
        return True  # out of time: not all of it was judged
    rules = {f.rule for f in verdict.findings} if verdict is not None else set()
    return any(r in SNAPSHOT or r not in GOES_ON | _NOT_ABOUT_THE_WORDS for r in rules) or \
        bool(rules & (_CODE | {"parse.unreadable"})) and any(map(_grave, texts))


def _name_and_words(text: str) -> tuple[Optional[str], str]:
    """The first word with a value in it, but an assignment's, and what follows: `timeout 9 "$PY" x`."""
    at = 0
    while (m := _SHELL_WORD.match(text, at)) is not None:
        word, at = m[1], m.end()
        if ("$" in word or "`" in word or word[0] == "(") and not re.match(r"\w+=", word):
            return word, text[at:].strip()
    return None, ""


def _grave(text: str) -> bool:
    for part in _COMMAND_END.split(_NOT_GRAVE.sub(" ", text)):
        words = set(_WORD.findall(_HUMP.sub(" ", part).lower()))
        if words & _GRAVE_WORDS or any(pair <= words for pair in _GRAVE_TOGETHER):
            return True
        if "restore" in words and not ("staged" in words and "worktree" not in words):
            return True
    return _sends_the_environment(text)


def _sends_the_environment(text: str) -> bool:
    words = set(_WORD.findall(text.lower()))
    return bool(words & {"environ", "printenv"} and words & _SENT)


def _sudo_is_not_plain(text: str) -> bool:
    names = _SUDO_RUNS.findall(text)
    return not names or any(n not in _SUDO for n in names)


def _evals_a_value(command: str) -> bool:
    return _EVAL_OF_A_COMMAND.search(command) is None


def _names_guarded(reason: str, home: str) -> bool:
    # Also a file put straight into the top of a disk: `tar -C /` writes over `/x`.
    return any(_guarded(p, home) or re.fullmatch(r"(?i)(?:[a-z]:)?[\\/][^\\/]+", p) for p in _QUOTED.findall(reason))


def _names_the_home_or_profile(command: str) -> bool:
    return _HOME_ITSELF.search(command) is not None or _PROFILE.search(command) is not None


def _goes_somewhere_guarded(command: str, home: str) -> bool:
    return any(_guarded(m.group(2), home) for m in _GOES_TO.finditer(command))


def _redirects_somewhere_guarded(part: str, home: str) -> bool:
    """As `_writes_somewhere_guarded`, of the words written to: a redirect's, and those of a command that writes."""
    return any(_writes_somewhere_guarded(m[0], home) for m in _WRITTEN_TO.finditer(part))


def _writes_somewhere_guarded(part: str, home: str) -> bool:
    """A write to a path known only when it runs whose beginning is written: `> ~/.ssh/$NAME`. Its reason
    names no path, so each word with a value in it is looked at."""
    words = _SECRET.findall(re.sub(rf"(?i){_HOME_WORDS}(?=[\\/])", "~", part))
    # Not a list of folders (`PATH=/usr/bin:$PATH`).
    return any(("$" in w or "`" in w) and ":" not in w[2:] and _guarded(w, home) for w in words)


def _guarded(path: str, home: str) -> bool:
    p = re.sub(r"/+", "/", re.sub(rf"(?i)^{_HOME_WORDS}(?=[\\/]|$)", lambda _: home, path.strip()).replace("\\", "/"))
    p = p.rstrip("/") or "/"
    if _BACKUP.search(p):  # `cp ~/.config/x.toml ~/.config/x.toml.bak-$(date +%F)` keeps what is there
        return False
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
