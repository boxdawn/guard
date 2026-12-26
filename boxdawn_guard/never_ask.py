"""`never_ask`: no question is shown. What the guard would ask about goes on or is refused.

Off unless the user turns it on, and only in Claude Code with someone there: `command_hook.main`
marks the call. The judging is the same with it on or off; this only settles an ask that is
already the answer, so a deny stays a deny.

What the guard asks about because it is known only when it runs is judged once more first (`Look`):
a command whose name is a variable under the names that may stand for, code and statements known in
part as they are written. Then an ask goes on only when every finding is one this module names. Any
other rule, a new one too, is refused. What it names goes on for one of two reasons:
- `SNAPSHOT`: git rewriting files of the project, from folders the line names.
  `command_hook._snapshot_holds_it` and a snapshot that holds every file decide it; without one it is
  refused. In a temporary folder, which the guard lets a line delete whole, it goes on as it is.
- `GOES_ON`: a write outside the project, and what is still not known. People approve these almost
  always. Refused all the same: a write to the home folder itself, a dot folder of it, a system
  folder or the top of a disk; code the guard could not read, when any word in it is one of taking
  something away (`_GRAVE_WORDS`); keys loaded from a secret file (`source .env`), when the line shows
  them or takes something away; `sudo` before a program not in `_SUDO`; and whatever is asked about in
  a container or on another machine (`remote.run`), whose files no snapshot holds.

Words are only words: code that takes something away without one of them goes on.
An org's own rule that asks keeps asking: its question is not this user's to turn off.
"""
from __future__ import annotations

import os
import posixpath
import functools
import re
import shlex
from dataclasses import replace
from typing import Callable, Optional

from boxdawn_guard import hook_time, secret_files
from boxdawn_guard.settings_paths import never_ask_on
from boxdawn_guard.command_guard import (
    _FLOOR, _LEVEL, _RARE_FLOOR, _REMOTE_CWD, _SECOND_LOOK, CUSTOM_RULE_ID, Value, Verdict, _ContainerJudge, _late,
    _parse, _value, _walk,
)

SNAPSHOT = frozenset({"git.reset_hard", "git.discard_changes", "git.stash"})
_UNPACKS = frozenset({"tar.outside", "unzip.outside"})
_WRITES = _UNPACKS | {
    "redirect.outside", "redirect.runtime", "cp.outside", "sed.outside", "mv.outside", "rsync.outside",
    "dotnet.outside", "new_item.force_outside",
}
_NOT_READ = frozenset({
    "name.runtime", "code.runtime", "code.inline_risky", "code.inline_unknown_language", "code.stdin_runtime",
    "eval.runtime", "parse.unreadable", "source.script", "link.same_command", "privilege.elevated", "git.runtime",
})
GOES_ON = _WRITES | _NOT_READ | {"git.branch_delete", "git.push_force_with_lease"}
# What `Look` answers: the finding stands only if the line judged that way has it too.
_LOOKED_AT_AGAIN = frozenset({
    "name.runtime", "eval.runtime", "git.runtime", "db.runtime", "remote.run",
    "code.runtime", "code.stdin_runtime", "code.inline_risky", "code.inline_unknown_language",
})

TOLD = ("questions are turned off (`never_ask`), so this is refused; do not look for another way to do it: "
        "tell the user what it is for and the exact command, for them to run if they want it")

# Code the guard did not read is refused when a word in it says something is taken away, whatever the
# language or client: `os.remove`, `dropDatabase`, `$CLEANUP`. Words, not whole calls, so that one not
# known here is caught too, and a long text takes no longer than its length.
_GRAVE_WORDS = frozenset({
    "rmtree", "rimraf", "unlink", "delete", "del", "remove", "drop", "dropdb", "destroy", "truncate", "purge", "wipe",
    "wipefs", "erase", "cleanup", "reset", "prune", "terminate", "shred", "mkfs", "userdel",
    "deluser", "groupdel", "rmi", "downgrade", "vacuum", "unpublish",
})
# Words that say so only together, in one command. An option of one letter counts with its dash.
_GRAVE_TOGETHER = tuple(map(frozenset, (
    ("rm", "recursive"), ("rm", "-fr"), ("rm", "-rf"), ("rm", "-r"), ("rm", "-f"), ("rm", "*"), ("rm", "volume"), ("rm", "aws"),
    ("rb", "aws"), ("rm", "sync"), ("rm", "fs"), ("rm", "gsutil"), ("ri", "recurse"), ("ri", "-r"), ("rd", "/s"), ("rmdir", "/s"),
    ("rmdir", "recursive"), ("dd", "of"), ("empty", "trash"), ("clear", "recycle"), ("crontab", "-r"),
    ("migrate", "fresh"), ("db", "push"), ("rollback", "all"), ("manage", "flush"),
    ("clean", "-f"), ("clean", "-fd"), ("clean", "-fdx"), ("clean", "-xdf"), ("clean", "force"), ("stash", "clear"),
    ("push", "force"), ("push", "-f"), ("push", "mirror"), ("checkout", "--"), ("checkout", "-f"), ("switch", "-f"),
    ("switch", "discard"), ("down", "-v"), ("down", "volumes"), ("terraform", "apply"), ("tofu", "apply"), ("helm", "uninstall"),
    ("systemctl", "disable"), ("systemctl", "mask"),
)))
_GRAVE_PHRASE = re.compile(
    r"""(?i)\bupdate\s+(?:only\s+)?[\w."`\[\]]+(?:\s+(?:as\s+)?\w+)?\s+set\b|\bflush_?(?:all|db)\b|\bempty[_-]?dir(?:sync)?\b"""
    r"""|\bformat-volume\b|\baccept[_-]data[_-]loss\b|\bif_exists\s*=\s*['"]replace|\bmode\(\s*['"]overwrite""")
_COMMAND_END = re.compile(r"[;&|\n]+")
_HUMP = re.compile(r"(?<=[a-z])(?=[A-Z])")
_WORD = re.compile(r"(?<![\w/-])[-/][a-z]{1,4}(?![\w/-])|[a-z]+|\*|(?<=\s)--(?=\s)")
_NOT_GRAVE = re.compile(
    r"--force-(?:with-lease|if-includes)|reset_(?:index|peak|parameters|mock|state|default_graph)\w*|drop_duplicates"
    r"|\.drop\(\s*(?:columns|index|labels|['\"\[])|\bdel\s+[\w.]+\["
    r"|(?<=[;{}(>,])\s*delete\s+[\w$]+(?:\.[\w$]+|\[[^\[\]\n]*\])+(?=\s*(?:[;,)}]|$))")  # JavaScript: a key of an object
# What only a git command that takes something away is told: `git $ACTION --hard origin/main`.
_GIT_TOLD = re.compile(r"--(?:hard|force|mirror|discard-changes)|-(?=[a-zA-Z]*f)[a-zA-Z]+|\+[\w./-]+|:[\w./-]+")
_GIT_READS = frozenset({"diff", "log", "show", "status", "grep", "blame", "ls-files", "shortlog", "rev-list"})
# A database statement known in part. A value may stand in quotes or after one of these, and so may a name; anywhere
# else it may be the statement itself or its WHERE.
# In quotes or in a name it is no comment, and one that is not closed is kept, as is MySQL's `/*! … */`, which it runs.
# `--` begins one only between blanks: `i--;` in mongosh and MySQL's `5--1` do not.
_SQL_COMMENT = re.compile(r"""('[^']*'|"[^"]*"|`[^`\n]*`|\[[^\]\n]{0,200}\]|\$\$[^$\n]*\$\$|/\*!(?:[^*]|\*(?!/))*\*/|/\*(?:[^*]|\*(?!/))*\Z)"""
                          r"""|/\*(?:[^*]|\*(?!/))*\*/|(?:(?<=[\s;])|\A)--(?=\s|\Z)[^\n]*""")
_VALUE_IN_IT = re.compile(r"\$\((?:[^()]|\((?:[^()]|\([^()]*\))*\))*\)|`[^`]*`|\$\{[^{}]*\}|\$\w+|[$`]")
_AN_OPERATOR = re.compile(r"\$\w+(?=[\"']?\s*:(?!:))")  # MongoDB's `{$set: …}`
_IN_QUOTES = re.compile(r"'[^'\n]*'|\"[^\"\n]*\"")
_AS_A_VALUE = re.compile(r"(?i)(?:[=<>,+]|\b(?:in\s*\(|like|limit|offset|between|and|password|update|from|join|only|exists|table|user|role|database|schema))\s*\0")
_CHANGES_ROWS = frozenset({"delete", "update", "drop", "truncate", "alter", "remove", "replace"})
# A statement that begins so takes nothing away, whatever words it has after (`GRANT DELETE ON …`, `ON DELETE CASCADE`).
_ADDS = frozenset({"select", "insert", "create", "grant", "revoke", "show", "set", "comment", "copy", "use", "describe", "desc"})
# But where one that changes rows follows with no `;` between: `SET NOCOUNT ON DELETE users …`, a next line of mongosh.
# Any such word is taken for one, but where it is known to be a part of the statement (`_PART_OF_IT`).
_ROWS_CHANGED = re.compile(r"(?i)(?<![\w.$-])(?:delete|update|drop|truncate|alter|replace)(?![\w(]|-\w)"
                           r"|\.\w{0,40}(?:delete|remove|update|replace|drop|bulkwrite|findandmodify)\w{0,40}\s*\(")
_PART_OF_IT = re.compile(
    r"(?i)\bon\s+(?:delete|update)\s+(?:cascade\b(?!\s+set\b)|restrict|set\s+(?:null|default)|no\s+action|current_timestamp|now\b)"
    r"|\bfor\s+(?:no\s+key\s+)?update\b(?=\s*(?:\Z|\)|(?:of|nowait|skip|wait)\b))"
    r"|\bfor\s+(?:delete|update)(?=\s+(?:to|using|with)\b)|\bdo\s+update\s+set\b|\bkey\s+update\b"
    r"|\bor\s+(?:replace|alter)\b|\b(?:after|before|of|or)\s+(?:delete|update|truncate)(?=\s+(?:on|or|of)\b)"
    r"|\b(?:grant|revoke)\s+\w+(?:\s*\([^()]*\))?(?:\s*,\s*\w+(?:\s*\([^()]*\))?)*\s+on\b")
# What gives a variable a value the assignments read do not: after one of these its name (`read -r CMD`, `mapfile -t CMDS`),
# or `${CMD:=…}`, or `CMD=` in a text the line writes to a file it loads or gives to `eval`.
_READS = re.compile(r"\b(?:read|mapfile|readarray|getopts|printf\s+-v)\b")
_SENT = frozenset({"http", "https", "requests", "curl", "post", "fetch", "socket"})
_SUDO = frozenset({
    "apt", "apt-get", "dnf", "yum", "pacman", "apk", "snap", "systemctl", "service", "journalctl", "docker", "podman",
    "ls", "cat", "head", "tail", "grep", "ss", "lsof", "netstat", "ps", "du", "df", "stat", "find", "true", "-v", "-n",
    "dmidecode", "lsblk", "blkid", "lspci", "lsusb", "dmesg",
})
_SUDO_RUNS = re.compile(r"(?:\bsudo|\$\{?SUDO\}?\"?)\s+(?:(?:-[nEHS]+|\w+=\S*)\s+)*([^\s;&|]+)")
# `eval "$(pyenv init -)"` names the program whose output it runs; `eval "$STEP"`, `eval "$(curl …)"` and
# `irm … | iex` run what nobody here has seen.
_EVAL_OF_A_COMMAND = re.compile(r"\beval\s+[\"']?(?:\$\(|`)(?!\s*(?:curl|wget)\b)")
# `eval.runtime` of a line that holds the code itself, or that only gives a variable its value.
_ON_THE_LINE = re.compile("|".join(map(re.escape, (_FLOOR, _RARE_FLOOR))) + r"|sets a (?:name|value) |\(`IFS`\)")
# `source .env` gives its keys to the commands after it, which is what people do it for: refused where those take
# something away (`_grave`) and for these, which put the values on the screen.
_SHOWS = re.compile(r"(?i)\b(?:environ|process\.env|printenv|compgen|declare|typeset)\b|\bset\s+-[a-z]*x")
_SHOWS_ALL = re.compile(r"[\s({]*(?:env|set|export(?:\s+-p)?)\s*(?:$|[)}>])")
_PRINTS, _A_VALUE = re.compile(r"(?i)\b(?:echo|printf|print|cat)\b"), re.compile(r"(?i)\$\{?[a-z_]")
_CURL, _VERBOSE = re.compile(r"\bcurl\b"), re.compile(r"\s(?:-(?=[a-zA-Z]*v)[a-zA-Z]+|--verbose|--trace\S*)(?!\S)")
_SOURCES_A_DOWNLOAD = re.compile(r"(?m)(?:\bsource|(?:^|[\s;&|({])\.)\s+<\(\s*(?:curl|wget)\b")

_WORD_TYPED = re.compile(r"""[^\s"'`;&|<>(){},=]+""")
_QUOTED = re.compile(r"`([^`]*)`")
_ROOTED = re.compile(r"/|[a-zA-Z]:|~")
_SYSTEM = re.compile(
    r"(?i)^(?:/(?:etc|usr|bin|sbin|lib|lib64|boot|dev(?!/(?:shm/|null$))|proc|sys|root|system|library|applications|opt|var/(?!tmp/|folders/))"
    r"(?:/|$)|/var/(?!tmp/|folders/)|(?:[a-z]:|/[a-z]|/mnt/[a-z])/(?:windows|program files[^/]*|programdata)(?:/|$))")
_TOP_OF_A_DISK = re.compile(r"(?i)(?:[a-z]:|/[a-z]|/mnt/[a-z])?/[^/]+")
_BACKUP = re.compile(r"(?i)[^/]\.(?:bak|backup|orig)\b")
_WORKED_IN = re.compile(r"(?i)[^/]+/(?:.*/)?\.?worktrees/|\.claude/(?:plans|projects|jobs|tmp)/")  # of the dot folders of the home
# Folders named by a variable the system sets, as paths. PowerShell's `$PROFILE` is a file it runs at its start.
_FOLDER_WORDS = tuple((re.compile(rf"(?i)^[\"']?(?:\$\{{?(?:env:)?(?:{name})\}}?|%(?:{name})%)(?=[\\/\"']|$)"), folder) for name, folder in (
    ("HOME|USERPROFILE", "~"), ("PROFILE", "~/.profile"), ("windir|SystemRoot", "C:/Windows"),
    (r"ProgramFiles(?:\(x86\))?|ProgramW6432", "C:/Program Files"), ("ProgramData|ALLUSERSPROFILE", "C:/ProgramData"),
    ("APPDATA", "~/AppData/Roaming"), ("XDG_CONFIG_HOME", "~/.config")))
_GOES_TO = re.compile(r"""(?mx)(?:(?:^|[\s;&|({"'`])(?i:(cd|chdir|pushd|sl|set-location|push-location))(?![\w=:-])
                          (?:[ \t]+(?:-(?i:path|literalpath|L|P|e)|--|/[dD])(?=\s))*
                      |(?:^|[ \t])(?:-C|--directory|--cd|--chdir|-WorkingDirectory)(?=[= \t]))
                      [= \t]*(?:"([^"\n]*)"|'([^'\n]*)'|([^\s"'`;&|)]*))""")
_FOLDERS_MOST = 64  # `cd`s of one line followed
_MANY = re.compile(r"[*?\[{]")  # in the name of a folder: more than one, or one filled in later (`xargs -I{}`)
_MOVES_UNSEEN = frozenset({"eval", "source", ".", "trap", "popd"})  # may take the shell to another folder
_DEFINES = re.compile(r"\(\s*\)|\b(?:function|alias)\b")
_MAY_CHANGE_A_FILE = re.compile(r"(?i)>|\b(?:git|cp|mv|sed|tee|tar|unzip|rsync|ln|install|copy-item|move-item|set-content|add-content|out-file)\b")
_GIT_ELSEWHERE = re.compile(r"(?i)\bGIT_(?:DIR|WORK_TREE|INDEX_FILE|COMMON_DIR|CONFIG)|--git-dir|--work-tree|core\.worktree|-execdir\b"
                            r"|--recurse-submodules|\bsubmodule\s+foreach\b")
_FILLS_IN, _GOES = re.compile(r"\b(?:xargs|parallel)\b|\s-(?:exec|ok)\b"), re.compile(r"\b(?:cd|pushd)\b|\s-C\b")
STASH, _IGNORED_TOO = re.compile(r"\bstash\b"), re.compile(r"\s(?:--all|-(?=[a-z]*a)[a-z]+)(?!\S)")
_WRITTEN_TO = re.compile(r"(?i)>[>|]?\s*[\"']?[^\s\"';&|<>()]+|\b(?:tee|tee-object|out-file|set-content|add-content|sc|ac)\b[^;&|\n]*")


on = never_ask_on  # the setting, read where the hook can read it without loading this module


def settled(verdict: Verdict, command: str, judge: Callable[[str], Optional[Verdict]], *, home: str, cwd: str,
            project: Optional[str] = None, powershell: bool = False,
            holds: Callable[[list[str]], bool] = lambda folders: True) -> str:
    """What becomes of this ask: "goes on", "snapshot" (goes on once one of `project` holds the files), "refused",
    or "asks" (an org's own rule). `judge`: the judging that asked. `holds`: whether a snapshot can hold what git
    rewrites from these folders."""
    found = _rows(verdict)
    rules = {rule for rule, _, _ in found}
    if any(map(CUSTOM_RULE_ID.fullmatch, rules)):
        return "asks"
    if not rules or len(verdict.reasons) < len(verdict.findings) or rules - GOES_ON - SNAPSHOT - _LOOKED_AT_AGAIN:
        return "refused"
    look, cuts = Look(command, powershell), hook_time.cuts
    if rules & (_LOOKED_AT_AGAIN | SNAPSHOT):
        token = _SECOND_LOOK.set(look)
        try:
            again = judge(command)
        finally:
            _SECOND_LOOK.reset(token)
        if look.refused or hook_time.cuts != cuts:  # out of time: not all of it was judged
            return "refused"
        found = [row for row in found if row[0] not in _LOOKED_AT_AGAIN] + (_rows(again) if again is not None else [])
        rules = {rule for rule, _, _ in found}
        if any(map(CUSTOM_RULE_ID.fullmatch, rules)):
            return "asks"
        if rules - GOES_ON - SNAPSHOT:
            return "refused"
    folders = folders_of(command, cwd, home) if rules & _WRITES else []
    if len(folders) > _FOLDERS_MOST:
        return "refused"
    checks = {}  # each once for each different text: a line may have hundreds of findings
    for rule, reason, place in found:
        # The command it is about where the line has more than one and it is shown whole, else the line.
        whole = place is None or place[1].endswith("…") or rule == "parse.unreadable"
        part = command if whole else place[1]
        if rule in _WRITES:
            checks[_written, reason, rule in _UNPACKS] = lambda t, u: any(
                _guarded(p, home) or _TOP_OF_A_DISK.fullmatch(p) for p in _written(t, u, folders, home))
            if "known only at run time" in reason:
                written = _WRITTEN_TO.findall(_as_one(part)) if rule == "redirect.runtime" else [_as_one(part)]
                checks[(_late_paths, rule == "redirect.runtime", *written)] = lambda only, *ts: any(
                    _guarded(p, home) for t in ts for p in _late_paths(t, home, command, only))
            if rule == "dotnet.outside":
                checks[_grave, reason] = _grave
        elif rule in _NOT_READ:
            if rule == "source.script":  # its other words are a file's name; what else the line does is judged
                checks[_SOURCES_A_DOWNLOAD, command] = _SOURCES_A_DOWNLOAD.search
                checks[_shows_values, part, command] = lambda t, whole: _names_a_secret(t) and (
                    _shows_values(whole) or _grave(whole))
                continue
            checks[_names_a_secret, part] = _names_a_secret
            # Code nobody can see comes from somewhere on the line, or from outside it.
            text = command if rule in ("code.runtime", "code.stdin_runtime") else part
            checks[_grave, text] = _grave
            if rule == "eval.runtime" and not _ON_THE_LINE.search(reason):
                checks[_EVAL_OF_A_COMMAND, command] = lambda t: _EVAL_OF_A_COMMAND.search(t) is None
            elif rule == "privilege.elevated":
                checks[_sudo_is_not_plain, part] = _sudo_is_not_plain
    if any(check(*texts) for (_, *texts), check in checks.items()):
        return "refused"
    if not rules & SNAPSHOT:
        return "goes on"
    if not look.git_in or None in look.git_in or len(look.git_in) > _FOLDERS_MOST or _git_elsewhere(command):
        return "refused"

    def through_links(folder: str) -> str:
        folder = _plain(folder, home)
        return _plain(os.path.realpath(folder), home) if os.path.isdir(folder) else folder
    root, *folders = map(through_links, (project or cwd, *sorted(look.git_in)))
    inside = [f for f in folders if (f + "/").lower().startswith(root.lower() + "/")]
    # Elsewhere, only in a temporary folder, which the guard lets the line take whole.
    takes = "Remove-Item -Recurse -Force " if powershell else "rm -rf "
    for taken in (judge(takes + "'" + f.replace("'", "") + "'") for f in folders if f not in inside):
        if taken is not None and taken.decision is not None:
            return "refused"
    return "goes on" if not inside else "snapshot" if holds(inside) else "refused"


def _rows(verdict: Verdict) -> list[tuple[str, str, Optional[tuple]]]:
    places = [*verdict.places, *[None] * len(verdict.findings)]
    return [(f.rule, reason, place) for f, reason, place in zip(verdict.findings, verdict.reasons, places)]


# ── a second look at what is known only when it runs ────────────────────────

# A command whose name nothing says is judged as each of these, and its words as a command of their own
# (`$SUDO git reset --hard`).
_PROGRAMS = (
    "git", "terraform", "pulumi", "kubectl", "helm", "aws", "gcloud", "az", "docker", "docker-compose", "gh", "firebase",
    "robocopy", "rsync", "alembic", "rails", "prisma", "flyway", "psql", "mongosh", "redis-cli", "python", "node", "bash",
    "find", "cmd", "ssh", "curl", "cat",
)
# Found there for words that only look like that program's (`-f web`), or for being that program at all.
_NOT_ABOUT_THE_WORDS = frozenset({
    "db.runtime", "db.file", "rsync.outside", "parse.unreadable", "remote.run", "code.runtime", "code.stdin_runtime",
    "pipe.into_interpreter", "name.runtime",
})
# What a client no rule names is told to do first: `$DB_TOOL drop …`, `$CLI db reset`.
_TAKES_AWAY = re.compile(r"(?i)(?:--?[a-z][\w-]*(?:=\S+|\s+[^\s-]\S*)?\s+){0,6}(?:(?:[a-z][\w-]*[\s:])?(?:delete|drop|destroy|remove|truncate|"
                         r"purge|wipe|erase|flushall|flushdb|shred|downgrade|unpublish)(?![\w./\\])|db[\s:]reset\b|reset_db\b|flush(?![\w./\\]))")
_TOLD_TO = re.compile(r"(?i)(?<!\S)(?:--(?:delete|purge|wipe|destroy|erase)|r[mb](?=\s.{0,400}--(?:recursive|force)\b))(?!\S)")
_ELSEWHERE = re.compile(r"(?i)\b(?:invoke-command|icm|enter-pssession|new-pssession)\b")  # another machine
# A variable is called after the program in it: `$PIP`, `"$PYTHON_BIN"`, `$tfPath`. One of these is taken for that program.
_NAMED = frozenset("""
    adb alembic ansible artisan aws az bash bazel black brew bun bundle cargo cat cc chmod chrome clang cl cmake cmd composer
    conda cp crontab curl deno docker docker-compose dotnet emulator eslint ffmpeg ffprobe find firebase flutter flyway g++ gcc gcloud
    gh git go gradle gradlew grep gunzip gzip helm heroku jar java javac jq just kubectl ln ls make mkdir mongosh msbuild mv mvn
    mypy mysql mysqldump ninja node npm npx nuget openssl pdftotext perl pg_dump pg_restore php pip pnpm podman poetry prisma psql
    pulumi pwsh powershell pytest python rails redis-cli rg rm robocopy rsync ruby ruff rustc scp sed sh sqlite3 ssh sudo tar tee
    terraform timeout touch tsc unzip uv uvicorn uvx vercel vite vitest wget wrangler xargs xcodebuild xcrun yarn yq zip zsh
""".split())
_SHORT = {"py": "python", "tf": "terraform", "dc": "docker-compose", "compose": "docker-compose", "k": "kubectl", "kc": "kubectl",
          "mongo": "mongosh", "redis": "redis-cli", "pg": "psql", "shell": "bash", "mvnw": "mvn", "gmake": "make"}
_NOT_THE_PROGRAM = frozenset("bin cmd exe path tool cli command program prog executable the my venv local sys system real".split())
_VARIABLE = re.compile(r"""["']?\$\{?(\w+)(?:\[[^\]]*\]|:?[-=][^}]*)?\}?["']?""")
_VARIABLES = re.compile(r"(?i)\$\{?(?:env:)?(\w+)")
_SPLITS = re.compile(r"\bIFS=")
_LOOKED_UP = re.compile(r"""(?i)(?:\bcommand\s+-v|\bwhich|\btype\s+-p|\bwhere(?:\.exe)?|\bget-command|\bgcm)\s+["']?([\w.+/\\:-]+)""")
_DEFAULT = re.compile(r"\$\{\w+:?[-=]([^}\s]+)\}")
_POWERSHELL_NAME = re.compile(r"""\s*(?:[&.]\s*)?(\((?:[^()]|\([^()]*\))*\)[\w.]*|"[^"]*"|'[^']*'|[^\s;|&(){}]+)""")
# Code that runs programs, and the texts in it: one alone, or the words of a command in a list.
_RUNS_PROGRAMS = re.compile(r"(?i)\b(?:subprocess|system|popen\w*|exec(?:file)?(?:sync)?|spawn(?:sync)?|check_(?:call|output)|"
                            r"child_process|open3|shell_exec|proc_open|passthru)\b|%x|`")
_TEXT = r"""(?:'''(?:[^'\\]|\\.|'(?!''))*'''|\"""(?:[^"\\]|\\.|"(?!""))*\"""|'(?:[^'\\\n]|\\.)*'?|"(?:[^"\\\n]|\\.)*"?|(?<!\\)`(?:[^`\\]|\\.){0,2000}`)"""
_TEXTS = re.compile(rf"(?s)\[\s*({_TEXT}(?:\s*,\s*{_TEXT})+)(\s*,)?|({_TEXT})")
_ONE_TEXT = re.compile(f"(?s){_TEXT}")
_TEXTS_MOST = 300


class Look:
    """A line judged once more, with this in `command_guard._SECOND_LOOK`. A text known in part is read with
    the rest as it is written, and the judge hands over what is still not known. `refused`: something
    read there is not to go on; the rest is in the verdict it gives."""

    def __init__(self, command: str, powershell: bool) -> None:
        self.refused = False
        self.powershell = powershell
        self.follows = _DEFINES.search(command) is None  # whether a `cd` can be followed: no name stands for another command
        self.supposing = 0
        self.git_in: set[Optional[str]] = set()  # the folders git rewrites files from; None: one not known
        self.gives: dict[str, dict] = {}  # a text of code: what it gives each variable, as nodes
        self.otherwise: dict[tuple[str, str], bool] = {}  # a text of code and a variable: whether it is set in another way too

    def code(self, judge, code: str, patterns: Optional[tuple]) -> None:
        """Code that is not the shell's: its words count where the guard would ask about it, and where it was
        not known before. A text in it that may be a command it runs is judged as one."""
        if self.refused or not (self.supposing or "$" in code or patterns is None or any(re.search(p, code) for p in patterns)):
            return
        lines = _command_texts(code) if _RUNS_PROGRAMS.search(code) else []
        self.refused = _grave(code) or len(lines) > _TEXTS_MOST
        if not self.refused:
            self._suppose(judge, lambda: [judge.run(line, 1) for line in lines], _NOT_READ - {"privilege.elevated", "eval.runtime"})

    def statement(self, text: str) -> None:
        """Statements a database client runs, with a value in them left as it is written."""
        text = _AN_OPERATOR.sub("", _SQL_COMMENT.sub(lambda m: m[1] or " ", text).replace("\\$", "").replace("$$", ""))
        # Quotes that do not pair as they seem to (`'it\'s'`) may hold a statement of their own.
        text = _IN_QUOTES.sub(lambda m: m[0] if "\0" in m[0] and ";" in m[0] and _ROWS_CHANGED.search(m[0]) else "''",
                              _VALUE_IN_IT.sub("\0", text))
        for part in text.split(";"):
            if "\0" not in part:
                continue
            words = _WORD.findall(_HUMP.sub(" ", part).lower())
            if part.lstrip(" \t\r\n(").startswith("\0"):
                self.refused = True
            elif words[:1] and (words[0] not in _ADDS or _ROWS_CHANGED.search(_PART_OF_IT.sub(" ", part))) \
                    and _CHANGES_ROWS & set(words):
                self.refused = self.refused or "\0" in _AS_A_VALUE.sub("", part) or words[0] in ("drop", "truncate") \
                    or words[0] == "delete" and "where" not in words

    def git_unnamed(self, words: list[Value]) -> None:
        """Git told to do what is known only when it runs, with these words after it."""
        a_file = bool(words) and (words[0] in _GIT_READS or words[0] == "add")  # `show :README.md`, `add :/`
        self.refused = self.refused or any(w is not None and _GIT_TOLD.fullmatch(w) and not (a_file and w[0] in ":+")
                                           for w in words) \
            or "--" in words and words[0] not in _GIT_READS

    def git(self, judge, moved: list[Value]) -> None:
        """A git command the guard asks about: the folders it may run in. `moved`: its `-C`s."""
        at = _chained_from(judge, judge.command_node) if self.follows else None
        for folder in [at] if at is not None and at in judge.workdirs else judge.workdirs or [judge.cwd]:
            for d in moved:
                folder = None if d is None or folder is None or _MANY.search(d) else judge._absolute(d, folder)
            self.git_in.add(None if folder is None or _late(folder) or _MANY.search(folder) else folder)

    def unnamed(self, judge, node, word: str, args: list[Value], run: Callable[[str, list[Value]], None]) -> None:
        """A command of a bash line whose name is known only when it runs: `word`, as it is written. `run`
        judges it under a name, with what it is fed and the values of the line."""
        given = self._given(judge, node, word)
        names, guessed = _programs(word, given)
        if guessed and None in given:  # what it is may be written elsewhere on the line: `read CMD <<< "…"; $CMD`
            m = _VARIABLE.fullmatch(word)  # a function's `$1`: in a text the line hands it
            texts = _IN_QUOTES.findall(judge.line_text) if m is not None and m[1].isdigit() else [judge.line_text]
            self.refused = self.refused or any(map(_grave, (t for t in texts if len(texts) == 1 or " " in t)))
        if guessed:
            names = self._guesses(names, word, args, isinstance(judge, _ContainerJudge) or judge.cwd == _REMOTE_CWD)

        def all_of_them():
            for name, *more in (n or [None] for n in names):
                words = [*([] if name is None else [name]), *more, *args]  # an empty value: its words are the command
                if words and words[0] and not _late(words[0]) and not (name is None and words[0].startswith("-")):
                    run(judge._program(words[0]), words[1:])
        self._suppose(judge, all_of_them, _NOT_ABOUT_THE_WORDS if guessed else None)

    def unnamed_powershell(self, shell, start: Optional[int], args: list[Value], run: Callable[[str], None]) -> None:
        """The same on a PowerShell line, from where the command begins in its text."""
        m = _POWERSHELL_NAME.match(shell.text, start) if start is not None else None
        word = m[1] if m else ""
        given = [_powershell_names(v) for var in _VARIABLES.findall(word)[-1:] for v in re.findall(
            rf"(?i)\${re.escape(var)}\s*=(?!=)\s*([^;\n]+)", shell.text)]
        given += [None for var in _VARIABLES.findall(word)[-1:] if self._set_otherwise(shell.text, var, 0)]
        looked = _powershell_names(word) if word[:1] in ("(", '"', "'") else None
        names, guessed = _programs(word, [looked] if looked else given)
        if guessed:
            names = self._guesses(names, word, args, _ELSEWHERE.search(shell.text) is not None)
        self._suppose(shell.j, lambda: [run(n[0]) for n in names if n and n[0]], _NOT_ABOUT_THE_WORDS if guessed else None)

    def _guesses(self, names: list[list[Value]], word: str, args: list[Value], elsewhere: bool) -> list[list[Value]]:
        """Nothing says what is run: refused by what the variable is called or what it is told to do, and always in a
        container or on another machine; else judged as each of `names`, and as `rm` with a flag that recurses."""
        told = " ".join("$" if a is None else a for a in args)
        if elsewhere or _grave(word) or _TAKES_AWAY.match(told) or _TOLD_TO.search(told) or _sends_the_environment(told):
            self.refused = True
        if self.refused:
            return []
        return [*names, ["rm"]] if _recurses(args) else names

    def _suppose(self, judge, runs: Callable[[], object], leaves_out: Optional[frozenset]) -> None:
        """`runs`, for a command as the line gives it, or (`leaves_out`) for one it may be: without the rules that
        say no more than that."""
        start, decision = len(judge.findings), judge.decision
        self.supposing += 1
        try:
            if leaves_out is None:
                runs()
            else:
                judge._aside(runs)
        finally:
            self.supposing -= 1
        if leaves_out is not None:
            # `$RUN git reset --hard`: in whose folder nothing says.
            self.refused = self.refused or any(f.rule in SNAPSHOT for f in judge.findings[start:])
            for i in range(len(judge.findings) - 1, start - 1, -1):
                if judge.findings[i].rule in leaves_out:
                    del judge.findings[i], judge.reasons[i], judge.places[i]
            judge.decision = max([decision, *(f.level for f in judge.findings[start:])], key=_LEVEL.get)

    def _given(self, judge, node, word: str) -> list[Optional[list[Value]]]:
        """What the line gives the variable in `word`, each as the words it holds; None for one not known."""
        m = _VARIABLE.fullmatch(word)
        if node is None or m is None:
            return []
        gives = self.gives.get(judge.line_text)
        if gives is None:
            gives = self.gives[judge.line_text] = {}
            for n in _walk(_parse(judge.line_text).root_node):
                if n.type == "variable_assignment":
                    name, value = n.child_by_field_name("name").text.decode(), n.child_by_field_name("value")
                    gives.setdefault(name.split("[")[0], []).append((any(c.type == "+=" for c in n.children), [value]))
                elif n.type == "for_statement":
                    gives.setdefault(n.child_by_field_name("variable").text.decode(), []).append(
                        (False, n.children_by_field_name("value")))
        if m[1] not in gives:  # `read -r CMD`, `mapfile -t CMDS`: the line gives it, not here
            return [None] if m[1].isdigit() or _reads_into(judge.line_text, m[1]) else []
        out: list[Optional[list[Value]]] = []
        for added, values in gives[m[1]]:
            words = [w for value in values for w in _words(value, judge.env)]
            if added:  # `cmd+=(--force)`
                out = [None if w is None or None in words else [*w, *words[0]] for w in out]
            else:
                out += words
        return [*out, None] if out and self._set_otherwise(judge.line_text, m[1], len(gives[m[1]])) else out

    def _set_otherwise(self, text: str, name: str, known: int) -> bool:
        """Whether the line names the variable more often than by the `known` places that give it a value
        (`read V`, `printf -v V`, `eval 'V=…'`), or changes how its value is split."""
        if (text, name) not in self.otherwise:
            self.otherwise[text, name] = _SPLITS.search(text) is not None or len(
                re.findall(rf"(?<![\w${{:.-]){re.escape(name)}(?!\w)", text)) > known
        return self.otherwise[text, name]


def _reads_into(text: str, name: str) -> bool:
    """Whether the line may give the variable a value in a way its assignments do not show. Quotes, line breaks and `;`
    between `read` and the name are not looked at: they may be in the question it asks."""
    reads, name = _READS.search(text), re.escape(name)
    return reads is not None and re.compile(rf"(?<![\w${{]){name}(?!\w)").search(text, reads.end()) is not None \
        or re.search(rf"(?<![\w${{-]){name}(?:\[[^\]\n]{{0,200}}\])?\+?=|\$\{{{name}:?=", text) is not None


def _chained_from(judge, node) -> Optional[str]:
    """The folder a `cd` before this command in its own `&&` chain went to, named from the root: the command runs
    there or not at all. None when that is not sure, or takes long to see. The judge keeps every folder the line
    goes to, in no order."""
    def chain(n) -> bool:
        return n.type == "list" and all(c.type == "&&" for c in n.children if not c.is_named)
    before, folder = [], None
    for _ in range(_FOLDERS_MOST):  # up to the chain it is not the first of
        parent = node.parent if node is not None else None
        if before or parent is None or parent.type not in ("list", "pipeline", "redirected_statement"):
            break
        if chain(parent):
            before = [c for c in parent.named_children if c.end_byte <= node.start_byte]
        node = parent
    for _ in range(_FOLDERS_MOST):
        if not before:
            return folder
        part = before.pop(0)
        if chain(part):
            before[:0] = part.named_children
            continue
        for command in _walk(part):
            first, words = judge._name_args(command) if command.type == "command" else ("", [])
            name, args = judge._final(first, words)
            if name is None or _late(name) or name in _MOVES_UNSEEN:
                return None
            if name in ("cd", "pushd"):  # `env cd /x` moves nothing
                to = args[0] if len(args) == 1 and command is part and first in ("cd", "pushd", "command", "builtin") else None
                if to is None or _late(to) or _MANY.search(to) or to[:1] == "-" or (
                        not _ROOTED.match(to) and (folder is None or judge.cdpaths)):
                    return None
                folder = judge._absolute(to, folder or "/")
    return None


def _command_texts(code: str) -> list[str]:
    """The texts of code that may be commands it runs: `os.system("…")`, `["git", "reset", "--hard"]`."""
    def said(text: str) -> str:
        text = text[3:-3] if text[:3] in ("'''", '\"""') and len(text) > 5 else text[1:].removesuffix(text[0])
        return re.sub(r"(?s)\\(.)", lambda m: {"n": "\n", "t": "\t"}.get(m[1], m[1]), text)
    out = {}
    for words, more, text in _TEXTS.findall(code):
        line = said(text) if text else " ".join(shlex.quote(said(w)) for w in _ONE_TEXT.findall(words)) + (' "$_"' if more else "")
        if re.search(r"\S\s+\S", line):
            out[line] = None
    return list(out)


def _recurses(args: list[Value]) -> bool:
    for a in args:
        if a is None or not a.startswith("-"):
            return False
        if a.lower() == "--recursive" or a[1:].isalpha() and "r" in a.lower():
            return True
    return False


def _words(value, env: dict) -> list[Optional[list[Value]]]:
    """The words a value holds, once for each way it may be read; [None] when it is not known."""
    if value is None:
        return [[]]
    if value.type == "array":
        # Its words are a command, or each of them is one: `CMDS=("npm ci" "git clean -fd"); ${CMDS[$i]}`.
        whole = [_value(c, env) for c in value.named_children]
        each = [re.sub(r"^\[[^\]]*\]=", "", w) for w in whole if w is not None]
        return [whole, *(e.split() for e in each if len(e.split()) > 1)]
    text = value.text.decode("utf-8", "replace")
    looked = _LOOKED_UP.findall(text) or _DEFAULT.findall(text)
    if looked:
        return [[name] for name in looked]
    known = _value(value, env)
    if known is None:
        return [None]
    split = known.split()
    return [split, [known]] if len(split) > 1 and re.search(r"[\\/]", split[0]) else [split]  # `/c/Program Files/…`


def _powershell_names(value: str) -> Optional[list[Value]]:
    """The program a value stands for: looked up, or the end of a path or a name in quotes."""
    value = value.strip()
    looked = _LOOKED_UP.search(value)
    m = looked or re.search(r"""["'](?:[^"']*[\\/])?([\w.+-]+)["']\)*$""", value) or re.fullmatch(r"[^\s\"'()]*[\\/]([\w.+-]+)", value)
    return [m[1]] if m else None


def _programs(word: str, given: list[Optional[list[Value]]]) -> tuple[list[list[Value]], bool]:
    """The programs a name known only when it runs may stand for, each with the words it brings: what the line
    gives it, else what it is called after, else (True) each of `_PROGRAMS`. `[]`: the words after it."""
    known = [*([n] for n in _LOOKED_UP.findall(word) or _DEFAULT.findall(word)),
             *(g for g in given if g is not None and not (g and (g[0] is None or _late(posixpath.basename(g[0])))))]
    if known and len(known) >= len(given):
        return known, False
    after = _called_after(word)
    if after is not None:
        return [*known, [after]], False
    return [*known, *([p] for p in _PROGRAMS), []], True


def _called_after(word: str) -> Optional[str]:
    names = _VARIABLES.findall(word)
    parts = [p for p in _HUMP.sub("_", names[-1]).lower().split("_") if p and p not in _NOT_THE_PROGRAM] if names else []
    for joined in ("-".join(parts), "_".join(parts)):
        for name in (joined, joined.rstrip("0123456789")):
            name = _SHORT.get(name, name)
            if name in _NAMED:
                return name
    return None


# ── what the words say ──────────────────────────────────────────────────────

def _grave(text: str) -> bool:
    text = _NOT_GRAVE.sub(" ", re.sub(r"\\[nrt]", " ", text))  # `"cd x\nrm -rf y"` in code
    for part in _COMMAND_END.split(text):
        words = set(_WORD.findall(_HUMP.sub(" ", part).lower()))
        if words & _GRAVE_WORDS or any(pair <= words for pair in _GRAVE_TOGETHER):
            return True
        if "restore" in words and not ("staged" in words and "worktree" not in words):
            return True
    return _GRAVE_PHRASE.search(text) is not None or _sends_the_environment(text)


def in_one_command(text: str, *words: re.Pattern) -> bool:
    """Whether one command of the line has each of these. They are looked for apart, so a long line takes no longer
    than its length."""
    return any(all(w.search(part) for w in words) for part in _COMMAND_END.split(text))


def _shows_values(text: str) -> bool:
    return _SHOWS.search(text) is not None or any(map(_SHOWS_ALL.match, _COMMAND_END.split(text))) \
        or in_one_command(text, _PRINTS, _A_VALUE) or in_one_command(text, _CURL, _VERBOSE)


def _git_elsewhere(text: str) -> bool:
    """Git sent to another folder's files, or to files a snapshot leaves out, by something other than a `cd` or `-C`,
    or by one whose folder `xargs` or `find` fills in."""
    fills = _FILLS_IN.search(text)
    return _GIT_ELSEWHERE.search(text) is not None or _ELSEWHERE.search(text) is not None \
        or fills is not None and _GOES.search(text, fills.end()) is not None or in_one_command(text, STASH, _IGNORED_TOO)


def _sends_the_environment(text: str) -> bool:
    words = set(_WORD.findall(text.lower()))
    return bool(words & {"environ", "printenv"} and words & _SENT)


def _sudo_is_not_plain(text: str) -> bool:
    names = _SUDO_RUNS.findall(text)
    return not names or any(n not in _SUDO for n in names)


def _names_a_secret(text: str) -> bool:
    return any(secret_files.is_secret(w.lstrip("@")) for w in _WORD_TYPED.findall(text) if not w.startswith("-"))


# ── where it writes ─────────────────────────────────────────────────────────

def _plain(path: str, home: str) -> str:
    """The path with `/` between its parts, a folder's variable at its start (`~`, `$HOME`, `%APPDATA%`) as that
    folder and, on Windows, `/c/x` as `C:/x`."""
    path = path.strip()
    for word, folder in _FOLDER_WORDS:
        path = word.sub(folder, path)
    path = re.sub(r"^~(?=[\\/]|$)", lambda _: home, path)
    path = re.sub(r"/+", "/", path.replace("\\", "/")).rstrip("/") or "/"
    return re.sub(r"^/(?:mnt/)?([a-z])(?=/|$)", r"\1:", path) if re.match(r"[a-zA-Z]:", home) else path


def folders_of(command: str, cwd: str, home: str) -> list[str]:
    """The folder the line starts in, unless it leaves it first, and each it goes to that is written out."""
    out: list[Optional[str]] = [_plain(cwd, home)]
    leaves = False
    for m in _GOES_TO.finditer(command):
        if m[1] and len(out) == 1 and command[m.start():m.start(1)].strip(" \t\n;&") == "" and \
                not _MAY_CHANGE_A_FILE.search(command, 0, m.start()):
            leaves = True  # `cd x && …`: nothing before it changes a file in the folder it leaves
        to = next((g for g in m.groups()[1:] if g), "~" if m[1] else "")
        if to in ("", "-"):  # `cd -`: back to one of these
            continue
        to = _plain(to, home)
        if "$" in to or "`" in to or not _ROOTED.match(to) and out[-1] is None:
            out.append(None)
        else:
            out.append(posixpath.normpath(to if _ROOTED.match(to) else posixpath.join(out[-1], to)))
        if len(out) > _FOLDERS_MOST:
            break
    return [f for f in (out[1:] if leaves and len(out) > 1 else out) if f is not None]


def _written(reason: str, unpacks: bool, folders: list[str], home: str) -> list[str]:
    """The path a reason names, from each folder the line may be in. `unpacks`: the reason names a file put in the
    folder written to (`tar -C ~`: `~/x`)."""
    named = _QUOTED.findall(reason)
    paths = [_plain(p, home) for p in (named[1:] if reason.startswith("`") else named) if p]  # `sed -i ''`: no path
    paths = [q for p in paths for q in ([p] if _ROOTED.match(p) else [posixpath.normpath(posixpath.join(f, p)) for f in folders])]
    return [posixpath.dirname(p) for p in paths] if unpacks else paths


_RUN_HERE = re.compile(  # before a command's name: `; "$BIN/x"`, `then $PY`, `A="$A" "$PY"`
    r"""(?:^|[;&|\n({]|\b(?:then|do|else|exec|time|!)[ \t])[ \t]*(?:[A-Za-z_]\w*=(?:"[^"\n]*"|'[^'\n]*'|[^\s;&|]*)[ \t]+)*["']?$""")
_SET_ON_THE_LINE = re.compile(r"""(?:^|[\s;&|({])\$?([A-Za-z_]\w*) ?= ?(?:"([^"`\n]*)"|'([^'\n]*)'|([^\s;&|`"'()<>]+))""")
_WRITES_LAST = re.compile(  # programs whose last word is what they write to, unless `-t` names it
    r"(?i)(?:^|[\s/\\])(?:(?:cp|mv|install|ln)(?:\.exe)?\s(?!(?:.*\s)?(?-i:-t|--target-directory)[\s=])"
    r"|(?:rsync|scp|copy-item|move-item|cpi|mi|copy|move|robocopy|xcopy)(?:\.exe)?\s)")
_WRITES_NEXT = re.compile(  # the word after these is written to: `tar -x … -C`, `unzip -d`, `cp -t`
    r"""(?i)(?:\s(?:-Destination|-OutFile|--target-directory)[\s:=]+"""
    r"""|(?:^|[\s/\\])(?:tar|bsdtar)(?:\.exe)?\s+(?=(?-i:-?[A-Za-wyz]*x|.*\s(?:-[A-Za-wyz]*x|--extract|--get)\b)).*\s(?-i:-C)\s+"""
    r"""|(?:^|[\s/\\])unzip(?:\.exe)?\s(?:.*\s)?(?-i:-d)\s+"""
    r"""|(?:^|[\s/\\])(?:cp|mv|install|ln)(?:\.exe)?\s(?:.*\s)?(?-i:-t)\s+)["']?$""")
_LAST_WORD = re.compile(r"""["']?(?:[ \t]+(?:\d?>>?[ \t]*[^\s;&|]+|-[A-Za-z][\w-]*))*[ \t]*(?:$|[;&|\n)}])""")
_A_NAME = re.compile(r"\$(?:([A-Za-z_]\w*)|\{([A-Za-z_]\w*)\})")
_LATE = re.compile(r"[$%`]")


def _as_one(text: str) -> str:
    """The text with a continued line joined and a word in pieces as one: `/etc/"$B"` is `/etc/$B`."""
    text = re.sub(r"`\r?\n[ \t]*", " ", re.sub(r"\\\r?\n", "", text))
    return re.sub(r"""(?<=[^\s;&|<>()=])["'](?=[^\s;&|<>()])""", "", text)


@functools.lru_cache(maxsize=8)
def _set_on(line: str) -> dict[str, tuple[str, ...]]:
    """Each name the line gives a value written out, and those values. Not a value with its own name in it."""
    out: dict[str, list[str]] = {}
    for name, *values in _SET_ON_THE_LINE.findall(line):
        value = "".join(values)
        if name not in (a or b for a, b in _A_NAME.findall(value)) and value not in out.setdefault(name, []):
            out[name].append(value)
    return {name: tuple(values) for name, values in out.items()}


def _forms(word: str, values: dict[str, tuple[str, ...]]) -> Optional[set[str]]:
    """The word with every value the line gives each name in it, a value made of another too (four deep).
    None: more than is followed."""
    forms, new = {word}, {word}
    for _ in range(4):
        made = set()
        for f in new:
            for name in {a or b for a, b in _A_NAME.findall(f)} & values.keys():
                named = re.compile(r"\$(?:%s(?!\w)|\{%s\})" % (name, name))
                made |= {named.sub(lambda _: value, f) for value in values[name]}
                if len(forms) + len(made) > _FOLDERS_MOST or any(len(m) > 4096 for m in made):
                    return None
        new = made - forms
        forms |= new
    return forms


@functools.lru_cache(maxsize=64)
def _late_paths(part: str, home: str, line: str = "", written: bool = False) -> list[str]:
    """The words of a write with a value in them known only when it runs, whose beginning may say enough:
    `> ~/.ssh/$NAME`, and `"$A/$NAME"` after `A=/etc` on the `line`. `part` is as `_as_one` gives it. Unless
    every word is `written` to, not the program run (`"$BIN/tool" x`), nor a path all known by then that may
    be one read (`cp "$CONF" "$OUT/$NAME"`, not `cp "$F" "$A"`). Not a list of folders (`PATH=/usr/bin:$PATH`)."""
    values, words, given = _set_on(line), [], 0
    for m in re.finditer(r"""[^\s"';&|<>(),=]+""", part):
        if not _LATE.search(m.group()):
            continue
        word = re.sub(r"^-[\w-]+:", "", m.group())
        words.append(word)
        if not {a or b for a, b in _A_NAME.findall(word)} & values.keys():
            continue
        before = part[max(0, m.start() - 400):m.start()]
        if _RUN_HERE.search(before):
            continue
        head = before[max(before.rfind(c) for c in ";&|\n({") + 1:]
        to = written or _WRITES_NEXT.search(head) is not None or \
            _WRITES_LAST.search(head) is not None and _LAST_WORD.match(part, m.end()) is not None
        forms, given = _forms(word, values), given + 1
        if forms is None or given > _FOLDERS_MOST:
            return ["~"]  # more than is followed: as the home itself
        words += [f for f in forms - {word} if to or _LATE.search(f)]
    return [w for w in map(lambda w: _plain(w, home), words) if ":" not in w[2:]]


def _guarded(p: str, home: str) -> bool:
    """`p`, as `_plain` gives it: the home folder, a dot folder of it, a system folder, a whole disk or a secret file."""
    if _BACKUP.search(posixpath.basename(p)):  # `cp ~/.config/x.toml ~/.config/x.toml.bak-$(date +%F)` keeps what is there
        return False
    h = _plain(home, home).lower()
    if p in ("/", "") or p.lower() == h or re.fullmatch(r"(?i)[a-z]:", p) or p.startswith("~") or secret_files.is_secret(p):
        return True
    if not p.lower().startswith(h + "/"):  # a container's home is `/root`
        return _SYSTEM.match(p) is not None
    inside = p[len(h) + 1:].lower()
    first, *rest = inside.split("/")
    return first.startswith(".") and first not in (".cache", ".local") and _WORKED_IN.match(inside) is None or \
        [first, *rest[:1]] in (["appdata", "roaming"], ["library", "launchagents"])


def refusal(verdict: Verdict) -> Verdict:
    """The same findings, denied."""
    return replace(verdict, decision="deny", reasons=(*verdict.reasons, TOLD),
                   findings=tuple(replace(f, level="deny") for f in verdict.findings))
