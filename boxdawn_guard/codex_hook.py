"""OpenAI Codex CLI `PreToolUse` hook around `command_hook.decide`.

Codex reads a plugin's `.codex-plugin/plugin.json` before its `.claude-plugin/plugin.json`
(Codex 0.174.0, `core-plugins/src/manifest.rs`), so it runs `hooks/codex-hooks.json`, which
calls this, while Claude Code goes on with `hooks/hooks.json`.

As read in Codex 0.174.0 and measured with it: its shell tool arrives as `Bash` with the command
as the model wrote it in `tool_input.command`, whatever shell runs it. The model may name that
shell (`exec_command`'s `shell`); unnamed, it is PowerShell on Windows. So on Windows the command
is judged under both sets of rules, and again with cmd's carets taken off and its `%VAR%` filled
in. A deny from any of them counts; an ask counts when every set of rules asks, or when the
PowerShell rules ask about a line they read whole (`counted_asks`). Off Windows there is no
PowerShell reader in the build: a line that looks like PowerShell is taken as unreadable.

Codex does not take an ask: it marks the hook as failed and runs the command, or, with the
hook's `onFailure: "block"`, refuses it without the guard's reason. So no ask is printed.
With nobody there to approve (`permission_mode` `bypassPermissions`, Codex's approval policy
`never`) an ask, or a line the rules cannot read, is a deny, as in Claude Code. With someone
there it is no decision, and Codex's own sandbox and approvals apply, but for a secret file read
or sent: that is a deny, as in Grok Build desktop, where a file read cannot ask either. What a
command shows the model cannot be taken back. A line the rules let through rewritten (secret
files kept out of a `grep`) goes on rewritten.

Codex runs the hook itself in the session's shell (PowerShell on Windows), hence the `&` in
`commandWindows`.

What Codex types into a session it started (`write_stdin`) reaches no hook (Codex 0.174.0,
`core/src/tools/handlers/unified_exec/write_stdin.rs`). So a line that starts a shell, an
interpreter or a remote shell with nothing given to run is a deny with nobody there: whatever
it would run comes later, out of the guard's sight. With someone there it is no decision, as
for an ask: the person may want that session, and Codex's sandbox holds what is typed into it.
The programs looked for are a list: one not on it is not found.

Only the shell tool is judged. Nothing in Codex lists or puts back snapshots, nor shows the
judgment record, so neither is kept here (as for Copilot and Grok Build desktop).
"""
from __future__ import annotations

import json
import os
import re
import sys

_SHELLS = ("PowerShell", "Bash") if os.name == "nt" else ("Bash",)
# Asks that are a deny here even with someone there: a secret file's contents read or sent.
_SECRET_RULES = frozenset({"secret.read", "secret.send"})
_NOBODY = "nobody is present to approve it"
_CMD_VAR = re.compile(r"%([A-Za-z_][A-Za-z0-9_()]*)%")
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
_POSIX_SHELLS = frozenset({"bash", "sh", "zsh", "fish", "dash", "ksh", "mksh", "ash", "csh", "tcsh", "yash"})
_PS_SHELLS = frozenset({"powershell", "pwsh"})
_PYTHON = re.compile(r"^(python[0-9.]*|py|ipython|bpython|ptpython)$")
_REPL_MODULES = frozenset({"code", "asyncio", "IPython", "idlelib", "pdb", "bpython", "ptpython"})
_NODES = frozenset({"node", "nodejs", "deno", "bun"})
_NODE_VALUED = ("-r", "--require", "--import", "-C", "--conditions", "--loader", "--experimental-loader", "--title")
# Interpreters of a script: open for typing unless given a script or code (their option for code).
_SCRIPTED = {"perl": ("-e", "-E"), "ruby": ("-e",), "lua": ("-e",), "luajit": ("-e",), "php": ("-r",),
             "julia": ("-e", "-E"), "tclsh": (), "wish": (), "r": ("-e",), "rscript": ("-e",)}
_ALWAYS = frozenset({"irb", "ghci", "jshell", "tmux", "screen", "enter-pssession", "etsn", "nsn"})
_SESSION_NAMES = _POSIX_SHELLS | _PS_SHELLS | _NODES | {"cmd", "script"} | set(_SCRIPTED) | _ALWAYS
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
            "pnpm": ("exec", ()), "yarn": ("exec", ())}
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
    segments, words, word, quote, piped = [], [], None, None, False
    i = 0

    def end_word():
        nonlocal word
        if word is not None:
            words.append(word)
        word = None

    while i < len(line):
        c = line[i]
        if quote:
            if c == quote:
                quote = None
            else:
                word += c
        elif c in "\\`" and line[i + 1:i + 2] in ("\n", "\r"):
            end_word()
            i += 3 if line[i + 1:i + 3] == "\r\n" else 2
            continue
        elif c in "'\"":
            quote, word = c, (word or "")
        elif c in " \t\r":
            end_word()
        elif c == "#" and word is None:
            while i < len(line) and line[i] != "\n":
                i += 1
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


def _name(word: str, escapes: bool = False) -> str:
    """A program word as a lower-case name: no folder, no `.exe`; with `escapes`, a backslash is
    a shell escape (`bas\\h`) rather than a Windows folder separator."""
    if escapes:
        word = word.replace("\\", "")
    base = word.replace("`", "").replace("\\", "/").rsplit("/", 1)[-1].lower()
    return base[:-4] if base.endswith(".exe") else base


def _known(name: str) -> bool:
    return (name in _SESSION_NAMES or bool(_PYTHON.match(name)) or name in _WRAPPERS or name in _RUNNERS
            or name in _CONTAINERS or name in ("eval", "iex", "invoke-expression", "busybox", "ssh", "wsl",
                                              "start-process", "saps", "start"))


def _without_redirects(words: list[str]) -> list[str] | None:
    """The words with output redirects taken off; None when input comes from a file or a here-document."""
    out, i = [], 0
    while i < len(words):
        w = words[i]
        if w.startswith("<"):
            target = w.lstrip("<") or (words[i + 1] if i + 1 < len(words) else "")
            if w.startswith("<<") or (target and target.lower() not in ("/dev/tty", "con", "/dev/stdin")):
                return None
            i += 1 if w.lstrip("<") or i + 1 >= len(words) else 2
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
        valued, positional = _WRAPPER_VALUED.get(name, ()), _WRAPPER_POSITIONAL.get(name, 0)
        while words and (words[0].startswith("-") or "=" in words[0]):
            if name == "env" and words[0] in ("-S", "--split-string") and len(words) > 1:
                return _opens_session(" ".join(words[1:]), depth + 1)
            words = words[2:] if words[0] in valued else words[1:]
        words = words[positional:]
    if not words:
        return None
    name, args = _name(words[0]), words[1:]
    if "\\" in words[0] and not _known(name) and _known(_name(words[0], escapes=True)):
        name = _name(words[0], escapes=True)
    low = [a.lower() for a in args]
    if name in ("eval", "iex", "invoke-expression", "busybox"):
        return _opens_session(" ".join(args), depth + 1)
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
            elif a in ("-e", "-p", "-pe", "--eval", "--print") or not a.startswith("-"):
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
        return None if any(a in ("-c", "--command") or a.startswith("--command=") for a in args) else name
    if name == "ssh":
        return _ssh(args, depth)
    if name == "wsl":
        return _wsl(args, depth)
    if name in ("start-process", "saps", "start"):
        if "-nonewwindow" in low or "-nonew" in low:
            programs = [a for a in args if not a.startswith("-")]
            return _session(programs[:1], depth + 1) if programs else None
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
        if a.startswith(("-", "+")) and not a.startswith("--") and len(a) > 1:
            flags.update(a[1:])
        elif a.startswith("--"):
            pass
        elif "c" in flags and code is None:
            code = a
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
        low = a.lower()
        if low.startswith(("/c", "/r")):
            rest = ([a[2:]] if len(a) > 2 else []) + args[i + 1:]
            return _opens_session(" ".join(rest), depth + 1) if rest else None
        if low.startswith("/k"):
            return "cmd"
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
                return name if interactive else None
        elif not a.startswith("-"):
            return name if interactive else None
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


def _wsl(args: list[str], depth: int) -> str | None:
    i = 0
    while i < len(args):
        a = args[i]
        if a in ("-e", "--exec", "--"):
            rest = args[i + 1:]
            return "wsl" if not rest else _opens_session(" ".join(rest), depth + 1)
        if a in ("-d", "--distribution", "-u", "--user", "--cd", "--shell-type"):
            i += 2
            continue
        if a == "~" or a.startswith("-"):
            i += 1
            continue
        return _opens_session(" ".join(args[i:]), depth + 1)
    return "wsl"


def _container(name: str, args: list[str], low: list[str]) -> str | None:
    compose = name.endswith("compose") or "compose" in low
    if not any(a in ("exec", "run") for a in low):
        return None
    attached = compose or any(a in ("-i", "--interactive", "--stdin", "--tty", "-t")
                              or (a.startswith("-") and not a.startswith("--") and "i" in a[1:]) for a in args)
    if not attached:
        return None
    if "run" in low and not compose and name != "kubectl":
        return name  # `docker run -it image`: its own command, often a shell
    return name if any(_name(a) in _SESSION_NAMES or _PYTHON.match(_name(a)) for a in args) else None


def _cmd_plain(line: str) -> tuple[str, bool]:
    """The line as cmd would run it: carets outside quotes taken off, `%VAR%` filled in from this
    process's environment; and whether a `%VAR%` it does not know is left."""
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
    text = _CMD_VAR.sub(lambda m: os.environ.get(m.group(1), m.group(0)), "".join(out))
    return text, bool(_CMD_VAR.search(text))


def _looks_like_powershell(line: str) -> bool:
    for words, _ in _segments(line):
        m = _PS_CMDLET.match(words[0]) if words else None
        if m and m.group(1).lower() in _PS_VERBS and (words[0][0].isupper() or m.group(1).lower() in
                                                      ("get", "set", "remove", "invoke", "new", "copy", "move")):
            return True
    return False


_PARSE_RULES = frozenset({"parse.unreadable", "parse.too_deep", "guard.crashed"})


def counted_asks(by_shell: list[tuple[str, dict, frozenset]], text: str = "") -> list[tuple]:
    """The asks that count, from each shell's (name, answer, rules) for one line: all of them when
    every shell asks; else the PowerShell ask, if its reader read the whole line (on Windows
    PowerShell runs the line unless told otherwise, and an ask the Bash rules miss on `.\\.env` is
    real). An ask that is only one set of rules not reading the other shell's syntax is left out:
    on this PC's commands that was most lone asks (12-06), while a PowerShell ask on a line it read
    added 4 on 1814 PowerShell lines and 29 on 800 Bash lines (mostly `> /dev/null`)."""
    asks = [(text, shell, said, rules) for shell, said, rules in by_shell if said.get("permissionDecision") == "ask"]
    if asks and len(asks) == len(by_shell):
        return asks
    return [a for a in asks if a[1] == "PowerShell" and not a[3] & _PARSE_RULES]


def _unattended_modes() -> frozenset:
    from boxdawn_guard.rules_bundle import load_stored
    rules, _ = load_stored(os.environ.get("CLAUDE_PLUGIN_DATA"))
    return rules.unattended_modes


def _deny(reason: str) -> dict:
    return {"hookSpecificOutput": {"hookEventName": "PreToolUse", "permissionDecision": "deny",
                                   "permissionDecisionReason": reason}}


def decide(payload: dict) -> dict | None:
    event = payload.get("hook_event_name")
    if event is None:
        # Only `PreToolUse` calls this, and Codex always names the event: this input was not read whole.
        return _deny("Boxdawn guard: Codex sent an input the guard cannot read; refusing")
    if event != "PreToolUse" or payload.get("tool_name") != "Bash":
        return None
    tool_input = payload.get("tool_input")
    command = tool_input.get("command") if isinstance(tool_input, dict) else None
    if not isinstance(command, str):
        return _deny("Boxdawn guard: Codex sent no command to judge; refusing")
    cwd = payload.get("cwd")
    if not isinstance(cwd, str) or not cwd.strip():
        return _deny("Boxdawn guard: Codex did not say which folder the command runs in; refusing")
    os.environ["CLAUDE_PLUGIN_OPTION_UNDO"] = "false"
    os.environ["CLAUDE_PLUGIN_OPTION_JUDGMENT_LOG"] = "false"
    # Here, not at the top: `main` has to answer for a failure to load the rules code.
    from boxdawn_guard import command_hook
    unattended = payload.get("permission_mode") in _unattended_modes()

    def judge(text: str, shell: str, mode="default") -> tuple[dict, frozenset]:
        out = command_hook.decide(
            {"tool_name": shell, "tool_input": {"command": text}, "cwd": cwd, "permission_mode": mode})
        return (out or {}).get("hookSpecificOutput", {}), command_hook.last_rules()

    texts, unread = [command], []
    if "PowerShell" in _SHELLS:
        plain, unknown = _cmd_plain(command)
        if plain != command:
            texts.append(plain)
        if unknown:
            unread.append("the cmd syntax could not be read")
    elif _looks_like_powershell(command):
        unread.append("the PowerShell reader of this guard is missing")
    found = [(text, shell, *judge(text, shell)) for text in texts for shell in _SHELLS]
    for _, _, said, _ in found:
        if said.get("permissionDecision") == "deny":
            return _deny(said.get("permissionDecisionReason"))
    asked = [row for text in texts for row in counted_asks([r[1:] for r in found if r[0] == text], text)]
    for _, _, said, rules in asked:
        if rules & _SECRET_RULES:
            return _deny(said.get("permissionDecisionReason"))
    if unattended:
        opened = _opens_session(command)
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


def main() -> int:
    try:
        # Bytes: see `command_hook.main`. `-sig`: a shell that pipes the input on may put a BOM first.
        stdin = sys.stdin
        raw = stdin.buffer.read().decode("utf-8-sig") if hasattr(stdin, "buffer") else stdin.read()
        payload = json.loads(raw or "{}")
        out = decide(payload) if isinstance(payload, dict) else _deny(
            "Boxdawn guard: Codex sent an input the guard cannot read; refusing")
    except Exception as exc:  # noqa: BLE001 - a broken guard must not wave a command through
        out = _deny(f"Boxdawn guard: failed ({type(exc).__name__}); refusing")
    if out:
        sys.stdout.write(json.dumps(out))
        sys.stdout.flush()
    return 0
