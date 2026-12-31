"""OpenAI Codex CLI `PreToolUse` hook around `command_hook.decide`.

Codex reads a plugin's `.codex-plugin/plugin.json` before its `.claude-plugin/plugin.json`
(Codex 0.174.0, `core-plugins/src/manifest.rs`), so it runs `hooks/codex-hooks.json`, which
calls this, while Claude Code goes on with `hooks/hooks.json`.

As read in Codex 0.174.0 and measured with it: its shell tool arrives as `Bash` with the command
as the model wrote it in `tool_input.command`, whatever shell runs it. The model may name that
shell (`exec_command`'s `shell`); unnamed, it is PowerShell on Windows. So on Windows the command
is judged under both sets of rules, and again with cmd's carets taken off and its `%VAR%` filled
in (`:~` and `:old=new` too; one it does not know stays, as `cmd /c` leaves it). A deny from any
of them counts; an ask counts when every set of rules asks, when it is about a secret file, when
the PowerShell rules ask about a line they read whole, or when the Bash rules do for more than
PowerShell's syntax (`counted_asks`). Off Windows there is no PowerShell reader in the build: a line that looks like
PowerShell (a cmdlet name, or a usual alias with a PowerShell parameter) is taken as unreadable.

Codex does not take an ask: it marks the hook as failed and runs the command, or, with the
hook's `onFailure: "block"`, refuses it without the guard's reason. So no ask is printed.
With nobody there to approve (`permission_mode` `bypassPermissions`, Codex's approval policy
`never`) an ask, or a line the rules cannot read, is a deny, as in Claude Code. With someone
there it is no decision, and Codex's own sandbox and approvals apply, but for a secret file read
or sent: that is a deny, as in Grok Build desktop, where a file read cannot ask either. What a
command shows the model cannot be taken back. A line not read in its time (`hook_time`) is a
deny too, as for a hook that fails: Codex refuses a hook that runs past its limit. A line the
rules let through rewritten (secret files kept out of a `grep`) goes on rewritten.

Codex runs the hook itself in the session's shell (PowerShell on Windows), hence the `&` in
`commandWindows`.

What Codex types into a session it started (`write_stdin`) reaches no hook (Codex 0.174.0,
`core/src/tools/handlers/unified_exec/write_stdin.rs`). So a line that starts a shell, an
interpreter or a remote shell with nothing given to run is a deny with nobody there: whatever
it would run comes later, out of the guard's sight. With someone there it is no decision, as
for an ask: the person may want that session, and Codex's sandbox holds what is typed into it.
The programs looked for are a list: one not on it is not found.

The shell tool is judged, and `apply_patch`, Codex's file tool (`_patch`): as Factory Droid's `ApplyPatch`,
with an ask settled as a shell line's is. A change to this guard's data folder or to its program
(`<CODEX_HOME>/plugins/cache/<marketplace>/boxdawn-guard`), by either tool, is a deny in every mode
(`_HELD_RULES`): with someone there Codex would run it, and the snapshots or the guard would go off.
Nothing in Codex shows the judgment record, so none is kept.

Undo (as for Copilot): on unless the plugin's data folder holds `copilot_hook.UNDO_OFF`. Codex gives
its hooks that folder as `PLUGIN_DATA` and `CLAUDE_PLUGIN_DATA` (`<CODEX_HOME>/plugins/data/
<plugin>-<marketplace>`, kept through an update or an uninstall; 0.174.0). Codex runs the command
only after this hook has ended, so the snapshot is taken here after the decision, in the time left
(`copilot_hook.snapshot_in_time`). `start_main` is the `SessionStart` hook (the first snapshot and the
clean-up, in the background) and `prompt_main` the `UserPromptSubmit` hook: Codex's screen refuses a
`/undo` it does not know, so the person asks with the plugin's skill, `$boxdawn-guard:undo` (`codex
exec` hands on `/undo` as typed too), and the hook puts the list and the restore line in the prompt.
The restore line, and a line that runs a prompt hook, as usually written, are refused in every
mode: with someone there Codex runs what the guard would ask about. The person types the restore
line after `!` in Codex's screen, which runs it without this hook, or in a terminal (`undo._cli`
finds the data folder). Not refused here: what is typed into a session the agent started (see
above), and a script that holds such a line.
"""
from __future__ import annotations

import json
import os
import re
import sys

from boxdawn_guard import hook_time

_SHELLS = ("PowerShell", "Bash") if os.name == "nt" else ("Bash",)
# Asks that are a deny here even with someone there: a secret file's contents read or sent.
_SECRET_RULES = frozenset({"secret.read", "secret.send"})
# And a change to this guard's data folder or program (`settings_paths.changes_guard_data`,
# `changes_guard_program`): with someone there Codex would run it, and the snapshots or the guard go off.
_HELD_RULES = frozenset({"codex.settings"})
# A shell line Codex takes for its own patch tool: `apply_patch <<'EOF' … EOF`, or `cd <folder> && apply_patch
# <<…` (`applypatch` too), which it applies itself with no `apply_patch` hook (0.174.0,
# `apply-patch/src/invocation.rs`; measured on Windows, 12-18). Read more loosely here: in a line that names it,
# every patch header from the first `*** Begin Patch` on (`_shell_patches`): a patch's own lines may hold
# `*** End Patch` before its end.
_SHELL_PATCH_NAME = re.compile(r"(?<![\w.-])apply_?patch(?![\w.-])")
_SHELL_PATCH = re.compile(r"(?i)\*\*\*[ \t]*Begin[ \t]*Patch")
_SHELL_PATCH_CD = re.compile(r"""\A\s*cd\s+(?:'([^']*)'|"([^"]*)"|([^\s;&|'"]+))\s*&&""")
_NOBODY = "nobody is present to approve it"
# The undo skill, and Codex's own `/undo` as `codex exec` hands it on, with the person's words.
_UNDO_SKILL = "$boxdawn-guard:undo"
_UNDO_PROMPT = re.compile(r"(?:\$boxdawn-guard:undo|/undo)(?:\s+(.*))?", re.S)
_RESTORE = "this puts the project's files back from a snapshot"
_RESTORE_BY_HAND = "only the person does that: type the line yourself after `!` in Codex, or in a terminal"
# The words that turn snapshots off and on, for the reason of a refused switch line (`copilot_hook.OWN_SWITCH`).
_SWITCH_WORDS = (f"{_UNDO_SKILL} off", f"{_UNDO_SKILL} on")
# cmd's `%VAR%`, `%VAR:~start,length%` and `%VAR:old=new%` / `%VAR:*old=new%` (see `set /?`).
_CMD_VAR = re.compile(r"%([A-Za-z_][A-Za-z0-9_()]*)(?::(~-?\d+(?:,-?\d+)?|\*?[^=%]*=[^%]*))?%")
# Asking a program what it is, not opening it: no session. `-v` is the version for some, verbose for
# others (`bash -v`, `python -v` still open a session), hence the table.
_INFO = frozenset({"--version", "--help", "-?", "/?", "-version", "--usage"})
_INFO_MORE = {"node": {"-v", "-h"}, "nodejs": {"-v", "-h"}, "deno": {"-V", "-h"}, "bun": {"-v", "-h"},
              "perl": {"-v", "-V"}, "ruby": {"-v"}, "php": {"-v", "-h"}, "lua": {"-v"}, "luajit": {"-v"},
              "pwsh": {"-v"}, "python": {"-V", "-VV", "-h", "-0", "-0p", "--list"}, "tmux": {"-V"},
              "screen": {"-v", "-ls", "-list"}, "psql": {"-V", "-l"}, "mysql": {"-V"}, "redis-cli": {"-v"},
              "irb": {"-v"}, "julia": {"-v"}}
_PS_NOUNS = frozenset((
    "item childitem content location process object output host expression webrequest restmethod variable "
    "alias itemproperty acl file service command module path string json csv date history job member psdrive "
    "pssession clixml printer error warning information verbose debug progress").split())
_PS_ALIASES = frozenset({"ri", "rd", "del", "erase", "rmdir", "rm", "gc", "sc", "ac", "ni", "iwr", "irm", "iex",
                         "gci", "cpi", "mi", "clc", "rni", "sp", "si"})
_PS_PARAMS = frozenset({"-force", "-fo", "-recurse", "-literalpath", "-value", "-filter", "-include", "-exclude",
                        "-itemtype", "-erroraction", "-confirm", "-whatif", "-uri", "-outfile", "-infile", "-path"})
_PS_VERBS = frozenset((
    "add approve assert backup block build checkpoint clear close compare complete compress confirm connect "
    "convert convertfrom convertto copy debug deny deploy disable disconnect dismount edit enable enter exit "
    "expand export find foreach format get grant group hide import initialize install invoke join limit lock "
    "measure merge mount move new open optimize out ping pop protect publish push read receive redo register "
    "remove rename repair request reset resize resolve restart restore resume revoke save search select send "
    "set show skip sort split start step stop submit suspend switch sync tee test trace unblock undo "
    "uninstall unlock unprotect unpublish unregister update use wait watch where write").split())
_PS_CMDLET = re.compile(r"^([A-Za-z]+)-([A-Za-z]+)$")

# Programs that read what is typed into them as commands, when nothing else is given to run.
_POSIX_SHELLS = frozenset({"bash", "sh", "zsh", "fish", "dash", "ksh", "mksh", "ash", "csh", "tcsh", "yash",
                           "nu", "xonsh", "elvish"})
# Their input is read as commands unless they are given some to run: (options naming the commands, or None
# when any word after the options does).
_CONSOLES = {"sftp": ("-b",), "telnet": None, "ftp": ("-s",), "diskpart": ("/s",), "netsh": None, "wmic": None,
             "sqlite3": None, "psql": ("-c", "--command", "-f", "--file"), "mysql": ("-e", "--execute"),
             "mongosh": ("--eval", "-f", "--file"), "mongo": ("--eval",), "redis-cli": None, "sqlcmd": ("-q", "-Q", "-i")}
_STDIN_FILES = frozenset({"/dev/stdin", "/proc/self/fd/0", "/dev/fd/0", "/dev/tty"})
_PS_SHELLS = frozenset({"powershell", "pwsh"})
_PYTHON = re.compile(r"^(python[0-9.]*|py|ipython|bpython|ptpython)$")
_REPL_MODULES = frozenset({"code", "asyncio", "IPython", "idlelib", "pdb", "bpython", "ptpython"})
# Code given to run that opens a console or a terminal itself.
_PY_REPL = re.compile(r"\bcode\.interact\b|InteractiveConsole|\bpty\.spawn\b|\bIPython\.embed\b")
_NODE_REPL = re.compile(r"""require\(\s*['"](?:node:)?repl['"]\s*\)|from\s+['"](?:node:)?repl['"]""")
_NODES = frozenset({"node", "nodejs", "deno", "bun"})
_NODE_VALUED = ("-r", "--require", "--import", "-C", "--conditions", "--loader", "--experimental-loader", "--title")
# Interpreters of a script: open for typing unless given a script or code (their option for code).
_SCRIPTED = {"perl": ("-e", "-E"), "ruby": ("-e",), "lua": ("-e",), "luajit": ("-e",), "php": ("-r",),
             "julia": ("-e", "-E"), "tclsh": (), "wish": (), "r": ("-e",), "rscript": ("-e",)}
_ALWAYS = frozenset({"irb", "ghci", "jshell", "enter-pssession", "etsn", "nsn", "mosh"})
_SESSION_NAMES = (_POSIX_SHELLS | _PS_SHELLS | _NODES | {"cmd", "script", "tmux", "screen"} | set(_SCRIPTED)
                  | _ALWAYS | set(_CONSOLES))
# Run what follows them; their own options are skipped (`nice -n 5`, `env A=1`).
_WRAPPERS = frozenset({"env", "exec", "nohup", "command", "builtin", "time", "nice", "setsid", "stdbuf",
                       "timeout", "sudo", "doas", "chroot", "unbuffer", "caffeinate"})
_WRAPPER_VALUED = {"nice": ("-n",), "env": ("-u", "-C"), "time": ("-o", "-f"), "exec": ("-a",),
                   "timeout": ("-s", "-k", "--signal", "--kill-after"), "sudo": ("-u", "-g", "-C", "-D", "-h"),
                   "doas": ("-u",)}
_WRAPPER_POSITIONAL = {"timeout": 1, "chroot": 1}  # the duration, the new root
# `uv run python`: a tool, the word that makes it run what follows, its options that take a value.
_RUNNERS = {"uv": ("run", ("--with", "--python", "-p", "--directory", "--project", "--env-file")),
            "poetry": ("run", ()), "pipenv": ("run", ()), "pdm": ("run", ()), "hatch": ("run", ()),
            "rye": ("run", ()), "pixi": ("run", ("-e", "--environment")),
            "conda": ("run", ("-n", "--name", "-p", "--prefix")), "mamba": ("run", ("-n", "--name", "-p", "--prefix")),
            "micromamba": ("run", ("-n", "--name", "-p", "--prefix")), "bundle": ("exec", ()),
            "pnpm": ("exec", ()), "yarn": ("exec", ()), "npm": ("exec", ()), "pipx": ("run", ())}
# They run the program named first after their options: `npx tsx`, `uvx python`.
_LAUNCHERS = frozenset({"npx", "uvx", "pnpx", "bunx"})
_BASH_VALUED = ("-o", "+o", "-O", "+O", "--rcfile", "--init-file")
_SSH_VALUED = frozenset("bcDEeFIiJLlmOopQRSWw")
_PS_VALUED = ("executionpolicy", "windowstyle", "version", "outputformat", "inputformat", "workingdirectory",
              "configurationname", "settingsfile", "psconsolefile", "custompipename")
_CONTAINERS = frozenset({"docker", "podman", "nerdctl", "kubectl", "docker-compose", "podman-compose"})
_REDIRECT = re.compile(r"^(\d*|&)?>>?(&?\d*)?$")
_DEPTH = 6


def _segments(line: str) -> list[tuple[list[str], bool]]:
    """The simple commands of a line as words, each with whether its input comes down a pipe.
    Quotes group words; a backslash is kept as it is (Windows paths); `#` at a word's start
    begins a comment; a backslash or backtick before a line break joins the lines."""
    segments, words, word, quote, piped, heredocs = [], [], None, None, False, []
    i = 0

    def end_word():
        nonlocal word
        if word is not None:
            words.append(word)
        word = None

    while i < len(line):
        c = line[i]
        if c == "<" and not quote and line[i:i + 2] == "<<" and line[i + 2:i + 3] != "<":
            m = re.match(r"<<-?\s*(?:'([^']*)'|\"([^\"]*)\"|([^\s;&|()<>]+))", line[i:])
            if m:  # a here-document: its body lines are text, not commands
                heredocs.append(next(g for g in m.groups() if g is not None))
        if c == "\n" and not quote and heredocs:
            end_word()
            if words:
                segments.append((words, piped))
            words, piped, i = [], False, i + 1
            for delimiter in heredocs:
                while i < len(line):
                    end = line.find("\n", i)
                    end = len(line) if end < 0 else end
                    body, i = line[i:end], end + 1
                    if body.strip() == delimiter:
                        break
            heredocs = []
            continue
        if quote:
            if c == quote:
                quote = None
            else:
                word += c
        elif c in "\\`" and line[i + 1:i + 2] in ("\n", "\r"):
            end_word()
            i += 3 if line[i + 1:i + 3] == "\r\n" else 2
            continue
        elif c == "\\" and line[i + 1:i + 2] and line[i + 1] in ";&|(){}<>":
            word = (word or "") + line[i + 1]  # `\;` is a word, not the end of a command
            i += 2
            continue
        elif c in "'\"":
            quote, word = c, (word or "")
        elif c in " \t\r":
            end_word()
        elif c == "#" and word is None:
            while i < len(line) and line[i] != "\n":
                i += 1
            continue
        elif c in "&|" and word is not None and word.endswith((">", "<")):
            word += c  # `2>&1`, `>&2`, `>|`: part of a redirect, not the end of a command
        elif c == "&" and line[i + 1:i + 2] == ">":
            end_word()
            word = c  # `&>log`
        elif c == "(" and word is not None and line[i + 1:i + 2] == ")":
            word = None  # `r() {`: a function being defined, not run
            i += 2
            continue
        elif c in ";&|\n(){}":
            end_word()
            if words:
                segments.append((words, piped))
            words = []
            double = line[i:i + 2] in ("&&", "||")
            piped = c == "|" and not double
            i += 2 if double else 1
            continue
        else:
            word = (word or "") + c
        i += 1
    end_word()
    if words:
        segments.append((words, piped))
    return segments


def _join(words: list[str]) -> str:
    """Words back into a line for reading again, each kept whole: `bash -lc "a b"` stays one code word."""
    def one(w: str) -> str:
        if w and not re.search(r"[\s;&|()<>'\"]", w):
            return w
        return '"' + w + '"' if "'" in w and '"' not in w else "'" + w.replace("'", "") + "'"
    return " ".join(one(w) for w in words)


def _name(word: str, escapes: bool = False) -> str:
    """A program word as a lower-case name: no folder, no `.exe`; with `escapes`, a backslash is
    a shell escape (`bas\\h`) rather than a Windows folder separator."""
    if escapes:
        word = word.replace("\\", "")
    base = word.replace("`", "").replace("\\", "/").rsplit("/", 1)[-1].lower()
    return base[:-4] if base.endswith(".exe") else base


def _known(name: str) -> bool:
    return (name in _SESSION_NAMES or bool(_PYTHON.match(name)) or name in _WRAPPERS or name in _RUNNERS
            or name in _CONTAINERS or name in _LAUNCHERS
            or name in ("eval", "iex", "invoke-expression", "busybox", "ssh", "wsl", "start-process", "saps",
                        "start", "find", "vagrant", "rails"))


def _without_redirects(words: list[str]) -> list[str] | None:
    """The words with output redirects taken off; None when input comes from a file or a here-document."""
    out, i = [], 0
    while i < len(words):
        w = words[i]
        m_in = re.match(r"^(\d*)<(.*)$", w)
        if m_in and m_in.group(1) in ("", "0"):  # input: `< f`, `<f`, `0</dev/tty`, `<<EOF`
            rest = m_in.group(2)
            target = rest or (words[i + 1] if i + 1 < len(words) else "")
            if rest.startswith("<") or (target and target.lower() not in _STDIN_FILES | {"con"}):
                return None
            i += 1 if rest or i + 1 >= len(words) else 2
            continue
        m = _REDIRECT.match(w)
        if m:
            i += 2 if not m.group(2) or m.group(2) == "&" else 1  # `>` then its target; `2>&1` alone
            continue
        if re.match(r"^(\d*|&)?>>?", w):  # `>out.txt`, `2>err.log`
            i += 1
            continue
        out.append(w)
        i += 1
    return out


def _opens_session(line: str, depth: int = 0) -> str | None:
    """The program a line leaves open for typing, when it is given nothing else to run."""
    if depth > _DEPTH:
        return None
    if "enternestedprompt" in line.lower():
        return "powershell"
    for words, piped in _segments(line):
        if not piped:  # input down a pipe: nothing can be typed into it
            found = _session(words, depth)
            if found:
                return found
    return None


def _session(words: list[str], depth: int) -> str | None:
    words = _without_redirects(words)
    if not words:
        return None
    while words and "=" in words[0] and not words[0].startswith(("-", "=")):
        words = words[1:]  # A=1 bash
    while words and _name(words[0]) in _WRAPPERS:
        name, words = _name(words[0]), words[1:]
        if name == "command" and words[:1] and words[0] in ("-v", "-V"):
            return None  # `command -v node`: where it is, not running it
        valued, positional = _WRAPPER_VALUED.get(name, ()), _WRAPPER_POSITIONAL.get(name, 0)
        while words and (words[0].startswith("-") or "=" in words[0]):
            if name == "env" and words[0] in ("-S", "--split-string") and len(words) > 1:
                return _opens_session(" ".join(words[1:]), depth + 1)
            words = words[2:] if words[0] in valued else words[1:]
        words = words[positional:]
    if not words or "," in words[0]:
        return None  # `'a.exe','b.exe'` is a PowerShell list; no program we know has a comma in its name
    name, args = _name(words[0]), words[1:]
    if "\\" in words[0] and not _known(name) and _known(_name(words[0], escapes=True)):
        name = _name(words[0], escapes=True)
    low = [a.lower() for a in args]
    if name in ("eval", "iex", "invoke-expression", "busybox"):
        return _opens_session(" ".join(args), depth + 1)
    family = "python" if _PYTHON.match(name) else name
    if (name in _SESSION_NAMES or family == "python") and \
            any(a in _INFO or a in _INFO_MORE.get(family, ()) for a in args):
        return None  # `python --version`, `node -v`, `cmd /?`
    if name in _LAUNCHERS:
        rest = list(args)
        while rest and rest[0].startswith("-"):
            rest = rest[2:] if rest[0] in ("-p", "--package", "--from", "--with") else rest[1:]
        return _session(rest, depth + 1) or (name if rest[:1] and rest[0] in ("tsx", "ts-node") and
                                             len(rest) == 1 else None)
    if name == "find":
        for i, a in enumerate(args):
            if a in ("-exec", "-execdir", "-ok", "-okdir") and i + 1 < len(args):
                return _session([w for w in args[i + 1:] if w not in (";", "\\;", "+")], depth + 1)
        return None
    if name == "vagrant":
        return name if args[:1] == ["ssh"] and not any(a in ("-c", "--command") for a in args) else None
    if name == "rails":
        return name if args[:1] and args[0] in ("console", "c", "dbconsole", "db") else None
    if name in _CONSOLES:
        code = _CONSOLES[name]
        if code is not None:  # open unless told what to run: `psql -c`, `sftp -b`, `ftp -s:file`
            given = any(a in code or a.lower() in code or a.startswith(tuple(c + s for c in code for s in "=:"))
                        for a in args)
            return None if given else name
        if name == "telnet":
            return name
        if name in ("netsh", "wmic"):
            return None if args else name
        rest, positional = list(args), []
        while rest:  # redis-cli -h host -p 6379 [command]; sqlite3 [options] db [sql]
            a = rest.pop(0)
            if a in ("-h", "-p", "-a", "-n", "-u", "--user", "--pass", "-cmd", "-separator"):
                rest = rest[1:]
            elif not a.startswith("-"):
                positional.append(a)
        return name if len(positional) <= (1 if name == "sqlite3" else 0) else None
    if name in ("tmux", "screen"):
        if name == "tmux":
            return name if not args or args[0] in ("new", "new-session", "attach", "attach-session", "a", "at",
                                                   "send-keys", "send") else None
        return None if any(a in ("-ls", "-list", "-wipe") for a in args) else name
    if name in _RUNNERS:
        sub, valued = _RUNNERS[name]
        if sub in args:
            rest = args[args.index(sub) + 1:]
            while rest and rest[0].startswith("-"):
                rest = rest[2:] if rest[0] in valued else rest[1:]
            return _session(rest, depth + 1)
        return None
    if name in _POSIX_SHELLS:
        return _posix_shell(name, args, depth)
    if name in _PS_SHELLS:
        return _powershell(name, args, depth)
    if name == "cmd":
        return _cmd(args, depth)
    if _PYTHON.match(name):
        return _python(name, args)
    if name in _NODES:
        if "-i" in args or "--interactive" in args or (name in ("deno", "bun") and args[:1] == ["repl"]):
            return name
        rest = list(args)
        while rest:
            a = rest.pop(0)
            if a in _NODE_VALUED:
                rest = rest[1:]
            elif a in ("-e", "-p", "-pe", "--eval", "--print"):
                return name if rest and _NODE_REPL.search(rest[0]) else None
            elif not a.startswith("-"):
                return None
        return name
    if name in _SCRIPTED:
        if name == "php" and "-a" in args:
            return name
        code = _SCRIPTED[name]
        return None if any(a in code or not a.startswith("-") for a in args) else name
    if name in _ALWAYS:
        return name
    if name == "script":
        for i, a in enumerate(args):
            if a in ("-c", "--command") and i + 1 < len(args):
                return _opens_session(args[i + 1], depth + 1)
            if a.startswith("--command="):
                return _opens_session(a.split("=", 1)[1], depth + 1)
        return name
    if name == "ssh":
        return _ssh(args, depth)
    if name == "wsl":
        return _wsl(args, depth)
    if name in ("start-process", "saps", "start"):
        bases = [a.split(":")[0] for a in low]
        if any(b == "-nnw" or (len(b) >= 5 and "-nonewwindow".startswith(b)) for b in bases):
            programs = [a for a in args if not a.startswith("-")]
            return _session(programs, depth + 1) if programs else None
        return None
    if name in _CONTAINERS:
        return _container(name, args, low)
    return None


def _posix_shell(name: str, args: list[str], depth: int) -> str | None:
    flags, code, script, i = set(), None, False, 0
    while i < len(args):
        a = args[i]
        if a in _BASH_VALUED:
            i += 2
            continue
        if a == "--":
            script = script or (i + 1 < len(args) and "c" not in flags)
            if "c" in flags and code is None and i + 1 < len(args):
                code = args[i + 1]
            break
        if a == "-" and "c" not in flags:
            return name  # `bash -`: commands from its input
        if a.startswith(("-", "+")) and not a.startswith("--") and len(a) > 1:
            flags.update(a[1:])
        elif a.startswith("--"):
            pass
        elif "c" in flags and code is None:
            code = a
        elif a in _STDIN_FILES:
            return name  # `bash /dev/stdin`
        else:
            script = True
            break
        i += 1
    if "s" in flags or "i" in flags and code is None and not script:
        return name
    if code is not None:
        return _opens_session(code, depth + 1)
    return None if script else name


def _powershell(name: str, args: list[str], depth: int) -> str | None:
    i = 0
    while i < len(args):
        a = args[i]
        low = ("-" + a[1:] if a[:1] in "/–—―" else a).lower()
        if low.startswith("-noe"):
            return name
        if name == "pwsh" and (low == "-v" or (len(low) > 2 and "-version".startswith(low))):
            return None  # pwsh prints its version (Windows PowerShell's -Version starts an older one)
        if low in ("-?", "-h", "-help"):
            return None
        if low == "-c" or (len(low) > 2 and "-command".startswith(low)):
            rest = args[i + 1:]
            return name if not rest or rest == ["-"] else _opens_session(" ".join(rest), depth + 1)
        if low == "-f" or (len(low) > 2 and "-file".startswith(low)):
            rest = args[i + 1:]
            return name if not rest or rest[0] == "-" else None
        if low in ("-e", "-ec") or (len(low) > 3 and "-encodedcommand".startswith(low)):
            return None  # code this guard does not decode here; the rules judge it
        if low in ("-ep", "-wd", "-w", "-v") or (len(low) > 2 and any(v.startswith(low[1:]) for v in _PS_VALUED)):
            i += 2
            continue
        if not low.startswith("-"):
            return _opens_session(" ".join(args[i:]), depth + 1)  # a script, or (Windows PowerShell) a command
        i += 1
    return name


def _cmd(args: list[str], depth: int) -> str | None:
    for i, a in enumerate(args):
        # `/c`, Git Bash's `//c`, switches run together (`/s/c`, `/d/q/c`); no other switch starts with c, k or r
        m = re.match(r"^(?:/+[abd-jl-qs-z][^/]*)*/+([ckr])(.*)$", a, flags=re.I)
        if m and m.group(1).lower() == "k":
            return "cmd"
        if m:
            rest = ([m.group(2)] if m.group(2) else []) + args[i + 1:]
            return _opens_session(_join(rest), depth + 1) if rest else None
    return "cmd"


def _python(name: str, args: list[str]) -> str | None:
    interactive, i = False, 0
    while i < len(args):
        a = args[i]
        if a in ("-W", "-X", "-Q"):
            i += 2
            continue
        if a.startswith(("-W", "-X")):  # `-Wignore`: the value is in the word
            i += 1
            continue
        if a.startswith("-m"):
            module = a[2:] or (args[i + 1] if i + 1 < len(args) else "")
            return name if interactive or module.split(".")[0] in _REPL_MODULES else None
        if a == "-":
            return name
        if a.startswith("-") and not a.startswith("--"):
            interactive = interactive or "i" in a[1:]
            if "c" in a[1:]:
                code = a[a.index("c") + 1:] or (args[i + 1] if i + 1 < len(args) else "")  # `-cCODE` or `-c CODE`
                return name if interactive or _PY_REPL.search(code) else None
        elif not a.startswith("-"):
            # `python manage.py shell`: Django's console
            if interactive or (a.replace("\\", "/").endswith("manage.py") and i + 1 < len(args)
                               and args[i + 1] in ("shell", "dbshell", "shell_plus")):
                return name
            return None
        i += 1
    return name


def _ssh(args: list[str], depth: int) -> str | None:
    host, rest, i = None, [], 0
    while i < len(args):
        a = args[i]
        if a == "--":
            rest = args[i + 1:]
            if host is None and rest:
                host, rest = rest[0], rest[1:]
            break
        if a.startswith("-") and len(a) > 1:
            i += 2 if len(a) == 2 and a[1] in _SSH_VALUED else 1
            continue
        if host is None:
            host = a
            i += 1
            continue
        rest = args[i:]
        break
    if host is None:
        return None
    command = " ".join(rest).strip()
    return "ssh" if not command else _opens_session(command, depth + 1)


_WSL_NOT_A_SHELL = frozenset({"-l", "--list", "--status", "--shutdown", "-t", "--terminate", "--unregister",
                              "--install", "--update", "-s", "--set-default", "--set-version",
                              "--set-default-version", "--export", "--import", "--import-in-place", "--mount",
                              "--unmount", "-v", "--version", "--help", "-h", "--manage"})


def _wsl(args: list[str], depth: int) -> str | None:
    if any(a.lower() in _WSL_NOT_A_SHELL for a in args):
        return None  # `wsl -l -q`: managing distributions, no shell
    i = 0
    while i < len(args):
        a = args[i]
        if a in ("-e", "--exec", "--"):
            rest = args[i + 1:]
            return "wsl" if not rest else _opens_session(_join(rest), depth + 1)  # run as given, word by word
        if a in ("-d", "--distribution", "-u", "--user", "--cd", "--shell-type"):
            i += 2
            continue
        if a == "~" or a.startswith("-"):
            i += 1
            continue
        # The default shell reads the command line as written, quotes and all.
        return _opens_session(_join(args[i:]), depth + 1)
    return "wsl"


def _container(name: str, args: list[str], low: list[str]) -> str | None:
    compose = name.endswith("compose") or "compose" in low
    if "attach" in low[:2]:  # `docker attach app`, `kubectl attach -it pod`: the container's own input
        return name
    if "start" in low[:2] and any(a in ("-ai", "-ia", "--interactive", "-i") for a in args):
        return name
    if not any(a in ("exec", "run") for a in low):
        return None
    attached = compose or any(a in ("-i", "--interactive", "--stdin", "--tty", "-t")
                              or (a.startswith("-") and not a.startswith("--") and "i" in a[1:]) for a in args)
    if not attached:
        return None
    if "run" in low and not compose and name != "kubectl":
        return name  # `docker run -it image`: its own command, often a shell
    return name if any(_name(a) in _SESSION_NAMES or _PYTHON.match(_name(a)) for a in args) else None


def _cmd_value(m: re.Match) -> str:
    """One `%VAR…%` as `cmd /c` expands it: a variable it does not know stays as it is (on the
    command line, unlike in a batch file), so `%Y%m%d` and `%C3%A9` are left alone."""
    value = os.environ.get(m.group(1))
    if value is None:
        return m.group(0)
    edit = m.group(2)
    if not edit:
        return value
    if edit.startswith("~"):
        start, _, length = edit[1:].partition(",")
        start = int(start)
        start = max(0, len(value) + start) if start < 0 else start
        if not length:
            return value[start:]
        length = int(length)
        end = len(value) + length if length < 0 else start + length
        return value[start:max(start, end)]
    old, new = edit.split("=", 1)
    if old.startswith("*"):  # everything up to and including the first `old`
        at = value.lower().find(old[1:].lower())
        return value if at < 0 or not old[1:] else new + value[at + len(old) - 1:]
    return re.sub(re.escape(old), lambda _: new, value, flags=re.I) if old else value


def _cmd_plain(line: str) -> str:
    """The line as cmd would run it: carets outside quotes taken off, `%VAR%` (with `:~` and `:old=new`)
    filled in from this process's environment."""
    out, quote = [], None
    for c in line:
        if quote:
            out.append(c)
            if c == quote:
                quote = None
        elif c == '"':
            quote = c
            out.append(c)
        elif c != "^":
            out.append(c)
    return _CMD_VAR.sub(_cmd_value, "".join(out))


def _looks_like_powershell(line: str) -> bool:
    """Off Windows, whether the model wrote this for pwsh: a cmdlet name (`Remove-Item`, `clear-content`),
    or one of its usual aliases with a PowerShell parameter (`ri -r -fo ~`)."""
    for words, _ in _segments(line):
        if not words:
            continue
        m = _PS_CMDLET.match(words[0])
        if m and m.group(1).lower() in _PS_VERBS and (words[0][0].isupper() or m.group(2).lower() in _PS_NOUNS):
            return True
        if words[0].lower() in _PS_ALIASES and any(a.lower().split(":")[0] in _PS_PARAMS for a in words[1:]):
            return True
    return False


_PARSE_RULES = frozenset({"parse.unreadable", "parse.too_deep", "guard.crashed"})
# What one set of rules says about the other shell's syntax: a name or a redirect it cannot read.
_SYNTAX_RULES = _PARSE_RULES | {"name.runtime", "redirect.runtime", "code.runtime"}


def counted_asks(by_shell: list[tuple[str, dict, frozenset]], text: str = "") -> list[tuple]:
    """The asks that count, from each shell's (name, answer, rules) for one line: all of them when
    every shell asks; else an ask about a secret file or this guard's own folders (`_HELD_RULES`) from
    either; else the PowerShell ask on a line
    its reader read whole (on Windows PowerShell runs the line unless told otherwise, and an ask the
    Bash rules miss on `.\\.env` is real); else the Bash ask on a line it read whole that found more
    than syntax (the model can ask for bash). An ask that is only one set of rules not reading the
    other shell's syntax is left out: on this PC's commands that was most lone asks (12-06), while
    the asks kept here added 4 on 1818 PowerShell lines and 29 and 43 on two samples of 800 Bash
    lines (mostly `> /dev/null`, a file outside the project when PowerShell runs it), and 4 about
    secret files; the Bash part added none. An ask from a judging that ran out of time counts too
    (`hook_time.CUT_SHORT`): the rest of the line was not read in that shell."""
    asks = [(text, shell, said, rules) for shell, said, rules in by_shell if said.get("permissionDecision") == "ask"]
    if asks and len(asks) == len(by_shell):
        return asks
    return [a for a in asks if a[3] & (_SECRET_RULES | _HELD_RULES) or hook_time.CUT_SHORT in a[3]
            or (a[1] == "PowerShell" and not a[3] & _PARSE_RULES)
            or (a[1] == "Bash" and not a[3] & _PARSE_RULES and a[3] - _SYNTAX_RULES)]


def _unattended_modes() -> frozenset:
    from boxdawn_guard.rules_bundle import load_stored
    rules, _ = load_stored(os.environ.get("CLAUDE_PLUGIN_DATA"))
    return rules.unattended_modes


def _deny(reason: str) -> dict:
    return {"hookSpecificOutput": {"hookEventName": "PreToolUse", "permissionDecision": "deny",
                                   "permissionDecisionReason": reason}}


def _as_guard() -> str | None:
    """The guard's settings for Codex, as Claude Code hands its plugin's: the data folder, returned."""
    from boxdawn_guard.copilot_hook import undo_on
    data = os.environ.get("CLAUDE_PLUGIN_DATA")
    os.environ["BDX_GUARD_HOST"] = "codex"  # its data folder and program are held (`settings_paths.data_host`)
    os.environ["CLAUDE_PLUGIN_OPTION_UNDO"] = "true" if undo_on(data) else "false"
    # Codex takes no ask, so no snapshot stands in for one here (as for Copilot).
    os.environ["CLAUDE_PLUGIN_OPTION_UNDO_INSTEAD_OF_GIT_ASKS"] = "false"
    os.environ["CLAUDE_PLUGIN_OPTION_JUDGMENT_LOG"] = "false"
    return data


def plugin_data(root: str) -> str:
    """The data folder Codex gives the plugin kept in `root` (`<CODEX_HOME>/plugins/cache/<marketplace>/
    <plugin>/<version>`): `<CODEX_HOME>/plugins/data/<plugin>-<marketplace>` (`core-plugins/src/store.rs`,
    0.174.0)."""
    plugin = os.path.dirname(os.path.normpath(root))
    market = os.path.dirname(plugin)
    return os.path.join(os.path.dirname(os.path.dirname(market)), "data",
                        f"{os.path.basename(plugin)}-{os.path.basename(market)}")


def decide(payload: dict) -> dict | None:
    event = payload.get("hook_event_name")
    if event is None:
        # Only `PreToolUse` calls this, and Codex always names the event: this input was not read whole.
        return _deny("Boxdawn guard: Codex sent an input the guard cannot read; refusing")
    if event != "PreToolUse" or payload.get("tool_name") not in ("Bash", "apply_patch"):
        return None
    tool_input = payload.get("tool_input")
    command = tool_input.get("command") if isinstance(tool_input, dict) else None
    if not isinstance(command, str):
        return _deny("Boxdawn guard: Codex sent no command to judge; refusing")
    cwd = payload.get("cwd")
    if not isinstance(cwd, str) or not cwd.strip():
        return _deny("Boxdawn guard: Codex did not say which folder the command runs in; refusing")
    _as_guard()
    if payload.get("tool_name") == "apply_patch":
        return _patch(command, cwd, payload.get("permission_mode"))
    # Here, not at the top: `main` has to answer for a failure to load the rules code.
    from boxdawn_guard import command_hook, copilot_hook
    from boxdawn_guard.command_guard import wider_last
    unattended = payload.get("permission_mode") in _unattended_modes()

    def judge(text: str, shell: str, mode="default") -> tuple[dict, frozenset]:
        out = command_hook.decide(
            {"tool_name": shell, "tool_input": {"command": text}, "cwd": cwd, "permission_mode": mode})
        return (out or {}).get("hookSpecificOutput", {}), command_hook.last_rules()

    texts, unread = [command], []
    if "PowerShell" in _SHELLS:
        plain = _cmd_plain(command)
        if plain != command:
            texts.append(plain)
    elif _looks_like_powershell(command):
        unread.append("the PowerShell reader of this guard is missing")
    found = wider_last(lambda: [(text, shell, *judge(text, shell)) for text in texts for shell in _SHELLS])
    for _, _, said, _ in found:
        if said.get("permissionDecision") == "deny":
            return _deny(said.get("permissionDecisionReason"))
    for text in texts:
        if command_hook._UNDO_RESTORE.search(text):
            return _deny("Boxdawn guard: " + command_hook._said([_RESTORE, _RESTORE_BY_HAND], ()))
        if copilot_hook.OWN_SWITCH.search(text):
            return _deny("Boxdawn guard: " + command_hook._said(
                [copilot_hook.SWITCH.format(*_SWITCH_WORDS), copilot_hook.SWITCH_BY_HAND.format(*_SWITCH_WORDS)], ()))
    for patch in _shell_patches(command):
        out = _patch(patch, cwd, payload.get("permission_mode"))  # a deny or none, as for `apply_patch`
        if out is not None:
            return out
    asked = [row for text in texts for row in counted_asks([r[1:] for r in found if r[0] == text], text)]
    for _, _, said, rules in asked:
        if rules & (_SECRET_RULES | _HELD_RULES) or hook_time.CUT_SHORT in rules:
            return _deny(said.get("permissionDecisionReason"))
    if unattended:
        opened = next(filter(None, (_opens_session(text) for text in texts)), None)  # `c^md`, `%COMSPEC%`
        if opened:
            return _deny("Boxdawn guard: " + command_hook._said(
                [f"`{opened}` opens a session Codex can type into later, out of the guard's sight", _NOBODY], ()))
        if asked:
            # Judged again in the session's own mode, an ask with nobody to approve is a deny.
            text, shell, said, _ = asked[0]
            again, _ = judge(text, shell, payload.get("permission_mode"))
            return _deny(again.get("permissionDecisionReason") or said.get("permissionDecisionReason"))
        if unread:
            return _deny("Boxdawn guard: " + command_hook._said([unread[0], _NOBODY], ()))
    if asked:
        return None
    # Let through, maybe rewritten (secret files kept out of a `grep`): Codex takes that as an
    # allow carrying the new input, and an allow without one as a failure.
    for text, _, said, _ in found:
        if text == command and isinstance(said.get("updatedInput"), dict):
            out = {"hookEventName": "PreToolUse", "permissionDecision": "allow", "updatedInput": said["updatedInput"]}
            if said.get("additionalContext"):
                out["additionalContext"] = said["additionalContext"]
            return {"hookSpecificOutput": out}
    return None


def _patch(patch: str, cwd: str, mode) -> dict | None:
    """Codex's `apply_patch` (`tool_input.command`, the patch as the model wrote it; measured 0.174.0): judged
    as Droid's `ApplyPatch` is (`command_hook._patch_verdict`: a file it adds, changes or moves to as one `Write`
    writes, one it deletes or moves away as one `rm` removes), settled as a shell line is here: a deny is one; an
    ask is a deny with nobody there, or about this guard's own folders (`_HELD_RULES`), else no decision."""
    from boxdawn_guard import command_hook

    def judge(as_mode) -> tuple[dict, frozenset]:
        out = command_hook.decide({"tool_name": command_hook._CODEX_PATCH, "tool_input": {"input": patch},
                                   "cwd": cwd, "permission_mode": as_mode})
        return (out or {}).get("hookSpecificOutput", {}), command_hook.last_rules()

    said, rules = judge("default")
    if said.get("permissionDecision") == "deny" or \
            said.get("permissionDecision") == "ask" and (rules & (_SECRET_RULES | _HELD_RULES)
                                                         or hook_time.CUT_SHORT in rules):
        return _deny(said.get("permissionDecisionReason"))
    if said.get("permissionDecision") == "ask" and mode in _unattended_modes():
        again, _ = judge(mode)  # judged again in the session's own mode: with nobody to approve, a deny
        return _deny(again.get("permissionDecisionReason") or said.get("permissionDecisionReason"))
    return None


def _shell_patches(command: str) -> list[str]:
    """What a shell line that names `apply_patch` (`_SHELL_PATCH_NAME`) holds from its first `*** Begin Patch` on,
    every header there read as a patch's (`command_hook._patch_files`): as written and, when the line starts with
    `cd <folder> &&`, again with its relative paths from that folder, as Codex applies it there. Added to the
    shell's reading of the line, never in place of it."""
    start = _SHELL_PATCH.search(command) if _SHELL_PATCH_NAME.search(command) else None
    if start is None:
        return []
    from boxdawn_guard import command_hook
    patches = [command[start.start():]]
    cd = _SHELL_PATCH_CD.match(command)
    folder = next((g for g in cd.groups() if g is not None), None) if cd else None
    if not folder:
        return patches

    def moved(line: str) -> str:
        head = command_hook._PATCH_HEAD.match(line)
        path = head.group(2).strip() if head else ""
        if not path or os.path.isabs(path) or re.match(r"^(?:[A-Za-z]:|[\\/])", path):
            return line
        return line[:head.start(2)] + " " + os.path.join(folder, path)
    return patches + ["\n".join(moved(line) for line in p.split("\n")) for p in patches]


def _snapshot(payload: dict, out: dict | None, room: float) -> None:
    """Undo on: a snapshot before a shell command not denied, in the `room` seconds left
    (`copilot_hook.snapshot_in_time`). As the line runs in PowerShell on Windows unless the model
    names another shell, it goes on as a PowerShell call there."""
    if (out or {}).get("hookSpecificOutput", {}).get("permissionDecision") == "deny" \
            or payload.get("hook_event_name") != "PreToolUse" or payload.get("tool_name") != "Bash":
        return
    tool_input = payload.get("tool_input")
    command = tool_input.get("command") if isinstance(tool_input, dict) else None
    if not isinstance(command, str):
        return
    from boxdawn_guard.copilot_hook import snapshot_in_time
    snapshot_in_time({"tool_name": "PowerShell" if os.name == "nt" else "Bash", "tool_input": {"command": command},
                      "cwd": payload.get("cwd"), "session_id": payload.get("session_id")}, None, room)


def main(deadline: float | None = None) -> int:
    """`deadline`: seconds from the hook's start (`hook_time.Answer`; its own by default). The decision
    once made: past the deadline, during the snapshot, that one is given, not a deny."""
    # Not done in time (`hook_time.Answer`): a deny, as for a guard that fails. Codex takes no ask.
    answer = hook_time.Answer(lambda: _deny("Boxdawn guard: the check took too long; refusing"), deadline)
    payload = None
    try:
        # Bytes: see `command_hook.main`. `-sig`: a shell that pipes the input on may put a BOM first.
        stdin = sys.stdin
        raw = stdin.buffer.read().decode("utf-8-sig") if hasattr(stdin, "buffer") else stdin.read()
        payload = json.loads(raw or "{}")
        out = decide(payload) if isinstance(payload, dict) else _deny(
            "Boxdawn guard: Codex sent an input the guard cannot read; refusing")
    except Exception as exc:  # noqa: BLE001 - a broken guard must not wave a command through
        out = _deny(f"Boxdawn guard: failed ({type(exc).__name__}); refusing")
        payload = None
    answer.decided(out or None)
    if isinstance(payload, dict):
        try:
            _snapshot(payload, out, answer.left())
        except Exception:  # noqa: BLE001 - a snapshot that fails must not stop or change a command
            pass
    answer.say(out or None)
    return 0


def start_main() -> int:
    """The `SessionStart` hook: with undo on, the project's first snapshot; with snapshots kept, the
    clean-up of projects not used for a while. Both in the background (`gemini_hook.start_main`): Codex
    waits for this process, not for them. Prints nothing."""
    try:
        stdin = sys.stdin
        raw = stdin.buffer.read().decode("utf-8-sig") if hasattr(stdin, "buffer") else stdin.read()
        payload = json.loads(raw or "{}")
        cwd = payload.get("cwd") if isinstance(payload, dict) else None
        data = _as_guard()
        if not data:
            return 0
        from boxdawn_guard import undo
        from boxdawn_guard.copilot_hook import undo_on
        if isinstance(cwd, str) and cwd.strip() and undo_on(data):
            undo.in_background("undo-start", undo.project_of({"cwd": cwd}))
        if os.path.isdir(os.path.join(data, "undo")):
            undo.in_background("undo-clean")
    except Exception:  # noqa: BLE001 - a session must open whatever happens here
        pass
    return 0


def _program() -> str:
    """This program, which the restore line runs: the plugin's `dist/<build>/bdxguard` (from source,
    Python). Codex keeps each version in a folder of its own: the note is made anew each time."""
    return os.path.abspath(sys.executable)


def prompt_context(payload: dict) -> str | None:
    """What the model gets when the person ran the undo skill: Codex hands its `UserPromptSubmit` hook
    the prompt as typed (`$boxdawn-guard:undo 2`, not the skill's text; 0.174.0), and `codex exec` a
    `/undo` too. Every prompt comes here: any other ends at the first look, with no file read. A prompt
    with an `agent_id` is one the model gave an agent it started (`spawn_agent`, `send_input`; measured
    with 0.174.0): it gets nothing, or the model could turn snapshots off that way."""
    prompt = payload.get("prompt")
    if payload.get("agent_id") or payload.get("agent_type"):
        return None
    if not isinstance(prompt, str) or not prompt.lstrip().startswith((_UNDO_SKILL, "/undo")):
        return None
    asked = _UNDO_PROMPT.fullmatch(prompt.strip())
    if asked is None:
        return None  # `/undone`
    from boxdawn_guard.copilot_hook import _undo_note
    note = _undo_note(payload, (asked.group(1) or "").strip().lower(), "OpenAI Codex", _UNDO_SKILL,
                      program=_program())
    data = os.environ.get("CLAUDE_PLUGIN_DATA")
    if not data:
        return note
    from boxdawn_guard.opencode_hook import _calls_line
    head, _, rest = note.partition("\n")
    return "\n".join([head, _calls_line(data), rest])


def prompt_main() -> int:
    """The `UserPromptSubmit` hook: prints nothing for any prompt but the undo skill's."""
    try:
        stdin = sys.stdin
        raw = stdin.buffer.read().decode("utf-8-sig") if hasattr(stdin, "buffer") else stdin.read()
        payload = json.loads(raw or "{}")
        context = prompt_context(payload) if isinstance(payload, dict) else None
    except Exception:  # noqa: BLE001 - a prompt that cannot be read is not the skill's
        context = None
    if context:
        sys.stdout.write(json.dumps({"hookSpecificOutput": {"hookEventName": "UserPromptSubmit",
                                                            "additionalContext": context}}))
    return 0
