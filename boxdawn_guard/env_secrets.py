"""Secrets held in environment variables: where on one line they go.

Followed in the line's own order, by name only (no value is ever read): what prints the whole environment (`env`,
`printenv`, `export -p`, `Get-ChildItem env:`) or a variable with a secret's name, through pipes, `$( )`, names the
line sets and files it writes, to what `gh` posts, what a sender sends, or the screen. This only adds to what the
judge says; what is not followed here (a program's own code, a script, the next line) gets no answer from it.

The walk is made of generators run by `_drive`, not of calls inside calls: a line nested thousands deep is read.
"""
from __future__ import annotations

import os
import posixpath
import re
from typing import NamedTuple, Optional

from boxdawn_guard import secret_files

# The one table of names. `TOKEN_COUNT`, `MAX_TOKENS`, `AWS_ACCESS_KEY_ID` are none.
# `_PASS` counts after these words only: `TESTS_PASS` is how many passed. `_PWD` is mostly a folder. An address
# (`DATABASE_URL`) has its password in it; Sentry says its DSN is safe to keep public.
_SECRET_NAME = re.compile(r"""(?:\w*_)?(?:TOKEN|SECRET|PASSWORD|API_KEY|PRIVATE_KEY|SECRET_ACCESS_KEY|PAT|PASSWD|PASSPHRASE
    |(?:DB|DATABASE|MYSQL|POSTGRES|PG|REDIS|SMTP|MAIL|FTP|SFTP|SSH|SMB|ADMIN|USER)_PASS
    |(?:DATABASE|DB|REDIS|MONGO|MONGODB|POSTGRES|POSTGRESQL|PG|MYSQL|AMQP|RABBITMQ|BROKER)_(?:URL|URI|DSN)|(?<!SENTRY_)DSN|CONNECTION_STRING)
    |PGPASSWORD|MYSQL_PWD""", re.A | re.X)


def is_secret_name(name: str, any_case: bool = False) -> bool:
    """`any_case`: a name of Windows' environment (`$env:github_token`, `%Github_Token%`)."""
    return _SECRET_NAME.fullmatch(name.upper() if any_case else name) is not None


# A line with none of these holds nothing to follow.
_MAY_HOLD = re.compile(r"env|export|declare|typeset|\bset\b|\bps\b|TOKEN|SECRET|PASSWORD|API_KEY|PRIVATE_KEY|ACCESS_KEY"
                       r"|(?<![A-Z])PAT\b|PASSWD|PASSPHRASE|_PASS\b|_UR[LI]\b|DSN\b|CONNECTION_STRING|MYSQL_PWD", re.I)


class Held(NamedTuple):
    """What a text holds. 1: a variable with a secret's name. 2: the environment with some of it left out
    (`env | grep x`). 3: all of it. Below these, .5: the path of a process's environment, not what is in it."""
    rank: float
    name: str = ""


NOTHING, PATH, SOME, ALL = Held(0), Held(.5), Held(2), Held(3)


class Word(NamedTuple):
    value: Optional[str]  # None: known only at run time
    held: Held = NOTHING  # in the word itself
    file: Held = NOTHING  # in the file it names (`<(env)`)
    raw: str = ""
    into: object = None  # `>(curl …)`: what is written there goes to these commands
    shape: str = ""  # on a line that names /proc: as written, a part known only at run time as `\0`


def _most(*held: Held) -> Held:
    return max(held, key=lambda h: h.rank, default=NOTHING)


def on_runner() -> bool:
    return os.environ.get("GITHUB_ACTIONS") == "true"


_PROCESS_ENV = re.compile(r"(?:/proc/\S*|\0\S*)/environ|/proc/\S*\0environ|\0environ")

# What is read comes out again, all of it.
_PASSES = frozenset("""cat tac nl sort uniq base64 base32 xxd od hexdump tr column fold fmt paste rev gzip bzip2 xz zstd openssl
    jq yq pr expand unexpand iconv dos2unix less more bat strings pv sponge tee""".split())
_FILTERS = frozenset("grep egrep fgrep rg ag head tail sed awk gawk mawk cut look findstr find".split())
_SHELLS = frozenset({"bash", "sh", "zsh", "dash", "ksh", "ash"})
_DIGESTS = frozenset({"dgst", "md5", "sha1", "sha224", "sha256", "sha384", "sha512"})

_GH_POSTS = {
    "issue": frozenset({"create", "new", "comment", "edit", "close"}),
    "pr": frozenset({"create", "new", "comment", "edit", "review", "close", "merge"}),
    "release": frozenset({"create", "new", "edit", "upload"}),
    "gist": frozenset({"create", "new", "edit"}),
}
_GH_API_POSTS = re.compile(r"(?:^|/)(?:issues|pulls|comments|reviews|releases|gists|discussions)(?:[/?\"']|$)")
_GH_API_VALUES = frozenset({"-X", "--method", "-H", "--header", "-f", "--raw-field", "-F", "--field", "--input", "-q", "--jq",
                            "-t", "--template", "-p", "--preview", "--cache", "--hostname"})
_BODY_FILE_FLAGS = frozenset({"-F", "--body-file", "--notes-file"})

_GROUPS_OF_WORDS = frozenset({"string", "concatenation", "array", "translated_string", "command_name", "subscript"})
_PLAIN_WORDS = frozenset({"word", "raw_string", "number", "ansi_c_string", "variable_name", "heredoc_content", "string_content",
                          "special_variable_name", "regex", "extglob_pattern", "test_operator", "comment", "arithmetic_expansion",
                          "heredoc_start", "heredoc_end", "file_descriptor"})
_CODE_DEEP_MOST = 12  # `bash -c "bash -c '…'"`


def _drive(first):
    """Run a generator that yields the generators it waits for, without a call inside a call."""
    from boxdawn_guard.command_guard import _on_time
    stack, value = [first], None
    while stack:
        _on_time()
        try:
            child = stack[-1].send(value)
        except StopIteration as done:
            stack.pop()
            value = done.value
        else:
            stack.append(child)
            value = None
    return value


def read_bash(judge, command: str) -> list:
    """[("send" or "read", the reason)] for a Bash line."""
    return _read(judge, command, _Line._bash)


def read_powershell(judge, command: str) -> list:
    return _read(judge, command, _Line._powershell)


def _read(judge, command: str, how) -> list:
    from boxdawn_guard.command_guard import _TooLong
    if not _MAY_HOLD.search(command):
        return []
    line, outer = _Line(judge, command), judge.env
    judge.env = line.values
    try:
        shown = _drive(how(line, command, NOTHING))
        if shown.rank == ALL.rank and on_runner() and not line.unread:
            line.say("read", "the whole environment, its secrets included, can end up in this job's log")
    except _TooLong:
        raise
    except Exception:  # noqa: BLE001 - it only adds; what it found up to here counts
        pass
    finally:
        judge.env = outer
    return line.found


_FETCHERS = secret_files.SENDERS | {"gh"}  # what they print may be anybody's text (a page, a pull request's title)
_EVENT = "GITHUB_EVENT_PATH"  # and so may what is in the file this names: what set the job off, with its title and text
_CARRY = _SHELLS | {"eval", "cmd", "tee", "read", "mapfile", "readarray", "cp", "mv", "install", "printf"}  # followed by `_does` itself


# Why a write to the runner's file is asked about. No backtick in them: `never_ask` reads a quoted word as a path.
SECRET_GOES_IN = "a secret of the environment may go into this step's output or summary file"
OUTSIDE_GOES_IN = "text from outside (a page, an issue, a pull request) may go into this step's output, which later steps can put in their commands"


def held_back(judge, command: str, names: frozenset) -> dict:
    """Of `evaluate`'s `runner_files`, those this line may put a secret of the environment in, and
    `$GITHUB_OUTPUT` where it may put in text it fetched, or took from the event's file: later steps can have an output in their commands. All of
    them where the line cannot be followed. Each with the reason to give, None there."""
    from boxdawn_guard.command_guard import _TooLong
    out: dict = {}
    outer = judge.env
    try:
        for fetched in (False, True):
            line = _Line(judge, command, fetched)
            judge.env = line.values
            _drive(line._bash(command, NOTHING))
            for n in names:
                if line.files.get("$" + n, NOTHING).rank > PATH.rank and (not fetched or n == "GITHUB_OUTPUT"):
                    out.setdefault(n, OUTSIDE_GOES_IN if fetched else SECRET_GOES_IN)
    except _TooLong:
        raise
    except Exception:  # noqa: BLE001
        return dict.fromkeys(names)
    finally:
        judge.env = outer
    return out


class _Line:
    def __init__(self, judge, text: str, fetched: bool = False) -> None:
        self.j = judge
        self.fetched = fetched  # follow text from outside in place of the environment: any program may hand it on
        self.saved = False  # and a file it was saved in may be any
        self.found: list = []
        self.held: dict[str, Held] = {}  # by variable: `X`, PowerShell's own `$x`
        self.values: dict = {}  # those whose value the line writes out, as the judge's `env`
        self.files: dict[str, Held] = {}  # by path, or as written where that is not known (`$F`)
        self.deep = 0
        self.stdin_text: Optional[str] = None  # a here-document's text, for a shell that runs it
        self.names_proc = "/proc" in text
        self.folder = ""  # where a `cd` on the line went, as a word's `shape`
        self.unread = False  # not Bash's grammar (fish: `set x (cmd)`): the judge asks about it as before

    def say(self, kind: str, reason: str) -> None:
        if (kind, reason) not in self.found:
            self.found.append((kind, reason))

    # ── Bash ────────────────────────────────────────────────────────────────
    def _bash(self, code: str, fed: Held):
        from boxdawn_guard.command_guard import _parse
        if self.deep >= _CODE_DEEP_MOST:
            return NOTHING
        self.deep += 1
        root = _parse(code).root_node
        self.unread = self.unread or root.has_error
        out = yield self._run(root, fed)
        self.deep -= 1
        return out

    def _run(self, node, fed: Held, redirects: tuple = ()):
        """What this part of the line prints, given what its stdin holds."""
        kind = node.type
        if kind == "redirected_statement":
            body = node.child_by_field_name("body")
            own = tuple(node.children_by_field_name("redirect"))
            if body is None:
                return (yield self._through(None, fed, own + redirects))
            return (yield self._run(body, fed, own + redirects))
        if kind == "list" and redirects:  # they are its last command's
            parts = node.named_children
            before = NOTHING
            for part in parts[:-1]:
                before = _most(before, (yield self._run(part, fed)))
            return _most(before, (yield self._run(parts[-1], fed, redirects)))
        if kind == "pipeline":
            stages = node.named_children
            for stage in stages[:-1]:
                fed = yield self._run(stage, fed)
            return (yield self._run(stages[-1], fed, redirects)) if stages else NOTHING
        if redirects:
            return (yield self._through(node, fed, redirects))
        if kind == "command":
            return (yield self._command(node, fed))
        if kind == "variable_assignment":
            yield self._assign(node)
            return NOTHING
        if kind == "declaration_command":
            return (yield self._declaration(node))
        if kind == "function_definition":
            body = node.child_by_field_name("body")
            if body is not None:
                yield self._run(body, NOTHING)
            return NOTHING
        if kind in ("for_statement", "select_statement"):
            each = NOTHING
            for value in node.children_by_field_name("value"):
                each = _most(each, (yield self._word(value)).held)
            var = node.child_by_field_name("variable")
            if var is not None:
                self._set(var.text.decode("utf-8", "replace"), each, None)
            body = node.child_by_field_name("body")
            return (yield self._run(body, fed)) if body is not None else NOTHING
        if kind in ("file_redirect", "herestring_redirect", "heredoc_redirect"):
            return (yield self._through(None, fed, (node,)))  # `$(< f)`
        if kind in _PLAIN_WORDS:
            return NOTHING
        if kind in _GROUPS_OF_WORDS or kind in ("simple_expansion", "expansion", "command_substitution", "test_command"):
            yield self._word(node)  # for what runs inside it
            return NOTHING
        out = NOTHING
        for part in node.named_children:
            out = _most(out, (yield self._run(part, fed)))
        return out

    def _through(self, node, fed: Held, redirects: tuple, its_own: bool = False):
        """`node` (none: `> f`, `$(< f)`) with its redirects: what is left for the screen or the next stage."""
        outs, after, text = [], [], None
        nested = list(redirects)
        while nested:
            r = nested.pop(0)
            if r.type == "heredoc_redirect":
                fed = NOTHING
                for part in r.named_children:
                    if part.type == "heredoc_body":
                        text = part.text.decode("utf-8", "replace")
                        for piece in part.named_children:
                            fed = _most(fed, (yield self._word(piece)).held)
                    elif part.type == "file_redirect":
                        nested.append(part)
                    elif part.type not in ("heredoc_start", "heredoc_end"):
                        after.append(part)
            elif r.type == "herestring_redirect":
                fed = NOTHING
                for part in r.named_children:
                    word = yield self._word(part)
                    fed, text = _most(fed, word.held), word.value
            elif r.type == "file_redirect":
                to = r.child_by_field_name("destination")
                op = "".join(c.text.decode() for c in r.children if not c.is_named)
                if to is None or to.type == "number":
                    continue  # `2>&1`, `>&2`: still the screen
                if "<" in op:
                    word = yield self._word(to)
                    fed = _most(word.file, self._file(word))
                    if self._process(word):
                        self._says_process("a redirect", word)
                    continue
                descriptor = r.child_by_field_name("descriptor")
                if descriptor is None or descriptor.text == b"1":
                    outs.append((to, ">>" in op))
        self.stdin_text = text
        out = fed
        if node is not None:
            out = yield (self._command(node, fed, True) if its_own else self._run(node, fed))
        self.stdin_text = None
        if outs:
            out = yield self._written(out, outs)
        for part in after:
            if part.type == "pipeline":
                for stage in part.named_children:
                    out = yield self._run(stage, out)
            else:
                out = _most(out, (yield self._run(part, NOTHING)))
        return out

    def _written(self, out: Held, outs: list):
        left = NOTHING
        for to, adds in outs:
            word = yield self._word(to)
            if word.into is not None:
                left = _most(left, (yield self._run(word.into, out)))
            elif (word.value or "").startswith(("/dev/tcp/", "/dev/udp/")):
                self._sends(word.value, out)
            elif word.value in ("/dev/stdout", "/dev/stderr", "/dev/tty", "/dev/fd/1", "/dev/fd/2"):
                left = out
            else:
                self._keep(word, out, adds)
        return left

    @staticmethod
    def _key(value: Optional[str], raw: str) -> str:
        if value is None:
            return re.sub(r"\$\{(\w+)\}", r"$\1", raw.strip("\"'"))
        return posixpath.normpath(value.replace("\\", "/")) if value else ""

    def _keep(self, word: Word, held: Held, adds: bool = False) -> None:
        key = self._key(word.value, word.raw)
        self.files[key] = _most(held, self.files.get(key, NOTHING)) if adds else held

    def _file(self, word: Word) -> Held:
        """What the file this word names holds: `f`, `@f`, `f=@f`, `--body-file=f`."""
        if self.saved or self.fetched and (word.held.rank == PATH.rank or _EVENT in word.raw):
            return ALL
        if word.file.rank or not (self.files or word.raw or word.held.rank):
            return word.file
        value = word.value
        if self._process(word):
            return ALL
        if value is None:
            return self.files.get(self._key(None, word.raw), NOTHING)
        tries = [value]
        if "=" in value:
            tries.append(value.split("=", 1)[1])
        tries += [t[1:].split(";", 1)[0] for t in tries if t.startswith(("@", "<"))]
        held = NOTHING
        for t in tries:
            held = _most(held, ALL if secret_files.is_process_environment(t) else self.files.get(self._key(t, ""), NOTHING))
        return held

    def _process(self, word: Word) -> bool:
        """The word is, or may be, the path of a process's environment, and the judge cannot know it: made at run
        time (`/proc/$(pgrep x)/environ`, `$f` of `for f in /proc/*/environ`), or from a `cd` (`environ`)."""
        if not self.names_proc or word.value is not None and secret_files.is_process_environment(word.value):
            return False
        return word.held.rank == PATH.rank or self.folder != "" and word.shape == "environ" \
            and _PROCESS_ENV.fullmatch(self.folder + "/environ") is not None

    def _says_process(self, name: str, word: Word) -> None:
        shown = word.raw.strip("\"'")[:80]
        self.say("read", f"`{name}` reads the whole environment of a process: `{shown}`")

    def _word(self, node):
        from boxdawn_guard.command_guard import _value
        kind = node.type
        if kind in _PLAIN_WORDS:
            if kind == "comment":
                return Word("")
            raw = node.text.decode("utf-8", "replace")
            return self._as_path(Word(_value(node, self.values), raw=raw, shape=raw.strip("'") if self.names_proc else ""))
        held, shapes = NOTHING, []
        if kind in ("simple_expansion", "expansion"):
            held = yield self._expansion(node)
        elif kind == "command_substitution":
            for part in node.named_children:
                held = _most(held, (yield self._run(part, NOTHING)))
            return Word(None, held, raw="$(", shape="\0")
        elif kind == "process_substitution":
            if node.text.startswith(b">"):
                return Word(None, raw=">(", into=node)
            for part in node.named_children:
                held = _most(held, (yield self._run(part, NOTHING)))
            return Word(None, NOTHING, held, raw="<(")
        else:
            file = NOTHING
            for part in node.named_children:
                word = yield self._word(part)
                held, file = _most(held, word.held), _most(file, word.file)
                shapes.append((part.start_byte - node.start_byte, part.end_byte - node.start_byte, word.shape))
            if kind == "command_name" or file.rank:
                return Word(None, held, file, raw="")
        value, shape = _value(node, self.values), ""
        if self.names_proc and len(node.text) <= 2000:
            at, text = 0, b""
            for start, end, piece in shapes:
                text += node.text[at:start] + piece.encode("utf-8", "replace")
                at = end
            shape = "\0" if not shapes and kind in ("simple_expansion", "expansion") else (text + node.text[at:]).decode("utf-8", "replace")
            shape = value if value is not None else shape.replace('"', "")
        return self._as_path(Word(value, held, raw=node.text.decode("utf-8", "replace"), shape=shape))

    def _as_path(self, word: Word) -> Word:
        """`word`, known for the path of a process's environment where it is one."""
        if word.held.rank or not self.names_proc:
            return word
        found = secret_files.is_process_environment(word.value) if word.value is not None else _PROCESS_ENV.fullmatch(word.shape)
        return word._replace(held=PATH) if found or _PROCESS_ENV.fullmatch(word.shape) else word

    def _expansion(self, node):
        text = node.text[:300].decode("utf-8", "replace")
        m = re.match(r"\$\{?([#!]?)(\w+)(?:\[[^\]]*\])?(:?[-+=?])?", text)
        if m is None or m[1]:
            return NOTHING  # `${#X}`: a length; `${!X}`: a name known only at run time
        own = NOTHING if (m[3] or "").endswith("+") else self._variable(m[2])  # `${X:+set}` has no value in it
        for part in node.named_children[1:]:
            own = _most(own, (yield self._word(part)).held)
        return own

    def _variable(self, name: str) -> Held:
        if name in self.held:
            return self.held[name]
        if self.fetched:
            return PATH if name == _EVENT else NOTHING
        return Held(1, name) if is_secret_name(name) else NOTHING

    def _set(self, name: str, held: Held, value: Optional[str], adds: bool = False) -> None:
        if adds:
            held, value = _most(held, self._variable(name)), None
        elif not held.rank and value is None and is_secret_name(name) and not self.fetched:
            held = Held(1, name)  # `X_TOKEN=$(vault read …)`: still what its name says
        self.held[name] = held
        self.values[name] = [(-1, value if value is not None and len(value) <= 4096 else None, None)]

    def _assign(self, node):
        name = node.child_by_field_name("name")
        value = node.child_by_field_name("value")
        if name is None:
            return
        word = Word("") if value is None else (yield self._word(value))
        if name.type == "subscript":
            name = name.named_children[0]
        adds = any(c.type == "+=" for c in node.children) or value is not None and value.type == "array" and not word.held.rank
        self._set(name.text.decode("utf-8", "replace"), word.held, word.value, adds)

    def _declaration(self, node):
        words = []
        for part in node.named_children:
            if part.type == "variable_assignment":
                yield self._assign(part)
                words.append("=")
            else:
                word = yield self._word(part)
                words.append(word.value or part.text.decode("utf-8", "replace"))
        return self._declares(node.children[0].text.decode("utf-8", "replace"), words)

    def _declares(self, keyword: str, words: list) -> Held:
        """`export`, `export -p`, `declare -x`, `declare -p` print the environment, `declare -p X_TOKEN` that one."""
        flags = "".join(w[1:] for w in words if w.startswith("-"))
        names = [w for w in words if not w.startswith("-")]
        if self.fetched or keyword not in ("export", "declare", "typeset") or set(flags) - set("pxgr"):
            return NOTHING
        if not names:
            return ALL if keyword == "export" or not flags or set("px") & set(flags) else NOTHING
        return _most(*(self._variable(n) for n in names if re.fullmatch(r"\w+", n))) if "p" in flags and keyword != "export" else NOTHING

    def _command(self, node, fed: Held, redirected: bool = False):
        from boxdawn_guard.command_guard import _arguments
        own = tuple(node.children_by_field_name("redirect"))
        if own and not redirected:
            return (yield self._through(node, fed, own, its_own=True))
        before = {}
        for part in node.named_children:
            if part.type == "variable_assignment":  # for this command alone (`GH_TOKEN=$X gh …`)
                name = part.child_by_field_name("name")
                key = name.text.decode("utf-8", "replace") if name is not None else ""
                before.setdefault(key, (self.held.get(key), self.values.get(key)))
                yield self._assign(part)
        name_node = node.child_by_field_name("name")
        if name_node is not None:
            yield self._word(name_node)
        name, args = self.j._name_args(node)
        words, parts = [], _arguments(node, more=True)
        for part in parts:
            words.append((yield self._word(part)))
        if len(parts) != len(_arguments(node)):  # words after a here-document's mark (`env <<EOF ls`)
            args = [w.value for w in words]
        text, self.stdin_text = self.stdin_text, None
        if name == "xargs":
            for flag, w in zip(words, words[1:]):  # `xargs -a /proc/1/environ`
                if flag.value in ("-a", "--arg-file") and self._file(w).rank:
                    if w.held.rank == PATH.rank:
                        self._says_process(name, w)
                    fed = self._file(w)
            words, fed = self._handed(words, fed), NOTHING
            args = [w.value for w in words]
        looks_up = name == "command" and args[:1] in (["-v"], ["-V"])  # `command -v env`
        final, rest = (None, args) if looks_up else self.j._final(name, args)
        if final != name or len(rest) != len(words):
            words = words[len(words) - len(rest):] if rest and len(rest) <= len(words) else [Word(a) for a in rest]
        out = NOTHING
        if final:
            self._reads_a_process(final, words)
            out = yield self._does(final, words, fed, text)
        for key, (held, value) in before.items():
            for table, old in ((self.held, held), (self.values, value)):
                table.pop(key, None)
                if old is not None:
                    table[key] = old
        return out

    @staticmethod
    def _handed(words: list, fed: Held) -> list:
        """The words `xargs` makes of its stdin: in place of `{}`, or added at the end."""
        mark = None
        for i, w in enumerate(words):
            if w.value in ("-I", "--replace") and i + 1 < len(words):
                mark = words[i + 1].value
                at = i + 2
                break
            if w.value and (m := re.fullmatch(r"(?:-I|--replace=)(.+)|-i", w.value)):
                mark, at = m[1] or "{}", i + 1
                break
        if mark is None:
            return [*words, Word(None, fed)] if fed.rank else words
        return words[:at] + [w._replace(held=_most(w.held, fed), value=None if fed.rank == PATH.rank else w.value)
                             if mark in (w.value or w.raw) else w for w in words[at:]]

    def _reads_a_process(self, name: str, words: list) -> None:
        if self.names_proc and name.lower() not in secret_files.METADATA_ONLY:
            for w in words:
                if self._process(w):
                    self._says_process(name, w)

    # ── what a program does with it ─────────────────────────────────────────
    def _does(self, name: str, words: list, fed: Held, text: Optional[str] = None):
        from boxdawn_guard.command_guard import _cmd_code
        low = name.lower()
        values = [w.value for w in words]
        flags = [v for v in values if v and v.startswith("-")]
        given = _most(*(w.held for w in words))
        if self.fetched and low in _FETCHERS:
            self.saved = self.saved or any(re.match(r"-[a-zA-Z]*[oO]|--output|--remote-name|-P", f) for f in flags) or low not in ("curl", "gh")
            return ALL
        if self.fetched and low not in _CARRY:
            return _most(fed, given, *(self._file(w) for w in words if low not in secret_files.METADATA_ONLY))
        if low == "gh":
            self._gh(words, fed)
            return NOTHING
        if low in secret_files.SENDERS:
            self._sender(name, words, fed)
            return NOTHING
        if low == "env":
            return NOTHING if {"-i", "-", "--ignore-environment", "--help", "--version"} & set(values) else ALL
        if low == "printenv":
            names = [v for v in values if v is None or not v.startswith("-")]
            if not names:
                return NOTHING if {"--help", "--version"} & set(flags) else ALL
            return _most(*(self._variable(n) for n in names if n))
        if low == "set" and not words:
            return NOTHING if self.unread else ALL
        if low in ("export", "declare", "typeset"):  # `command export -p`
            return self._declares(low, [v or "=" for v in values])
        if low == "ps":
            if ps_shows_environment(values):
                self.say("read", "`ps` shows the whole environment of processes, their secrets included")
                return ALL
            return NOTHING
        if low == "cd" and words:
            self.folder = words[-1].shape.rstrip("/")
            return NOTHING
        if low == "ls":
            return PATH if given.rank == PATH.rank else NOTHING
        if low == "find" and self.names_proc:
            return self._finds(values)
        if low in ("echo", "printf"):
            if low == "printf" and values[:1] == ["-v"] and len(words) > 1 and values[1]:
                self._set(values[1], given, None)
                return NOTHING
            return given
        if low in ("read", "mapfile", "readarray"):
            self._reads_into(low, values, fed)
            return NOTHING
        if low in _SHELLS:
            code = next((i + 1 for i, v in enumerate(values) if v and re.fullmatch(r"-[a-zA-Z]*c", v)), None)
            if code is not None:
                return (yield self._bash(values[code], fed)) if code < len(values) and values[code] else NOTHING
            if text is not None and len(flags) == len(values):
                return (yield self._bash(text, NOTHING))
            return NOTHING
        if low == "eval":
            return (yield self._bash(" ".join(values), fed)) if values and None not in values else NOTHING
        if low == "cmd":
            code = _cmd_code(values)
            return (yield self._cmd(code, fed)) if isinstance(code, str) else NOTHING
        if low in ("powershell", "pwsh"):
            code = next((i + 1 for i, v in enumerate(values) if v and re.fullmatch(r"[-/](?:c|co\w*)", v, re.I)), None)
            if code is None or None in values[code:]:
                return NOTHING
            return (yield self._powershell(" ".join(values[code:]), fed))
        if low in ("cp", "mv", "copy", "copy-item", "move-item", "install") and len(words) >= 2:
            self._keep(words[-1], _most(*(self._file(w) for w in words[:-1])))
            return NOTHING
        if low == "openssl" and values[:1] and values[0] in _DIGESTS:
            return NOTHING
        if low in _PASSES or low in _FILTERS:
            held = _most(*(self._file(w) for w in words))
            operands = [v for v in values if v is None or not v.startswith("-") or v == "-"]
            if low != "cat" or not operands or "-" in operands:
                held = _most(held, fed)
            if low in ("jq", "yq"):
                held = _most(held, given)  # `jq -n --arg b "$X"`
            if low == "tee":
                for w in words:
                    if w.into is not None:
                        yield self._run(w.into, held)
                    elif w.value is None or not w.value.startswith("-"):
                        self._keep(w, held, bool({"-a", "--append"} & set(flags)))
            return kept(low, values, held) if low in _FILTERS else held
        return NOTHING

    def _finds(self, values: list) -> Held:
        """`find /proc -name environ`: their paths, or what is in them where it runs a program on each."""
        named = any(a in ("-name", "-path", "-wholename", "-iname") and b and b.rsplit("/", 1)[-1] == "environ" for a, b in zip(values, values[1:]))
        if not named or not any(v and v.startswith("/proc") for v in values):
            return NOTHING
        for a, b in zip(values, values[1:]):
            if a in ("-exec", "-execdir", "-ok") and b and posixpath.basename(b) not in secret_files.METADATA_ONLY:
                self.say("read", f"`{b}` reads the whole environment of a process: `/proc/*/environ`")
                return ALL
        return PATH

    def _reads_into(self, name: str, values: list, fed: Held) -> None:
        takes = "dnNptui" if name == "read" else "dnOsuCc"
        i = 0
        while i < len(values):
            v = values[i]
            i += 1
            if v is None or not v:
                continue
            if v.startswith("-"):
                if name == "read" and v.endswith("a"):
                    continue  # the next word is the array
                i += v[-1] in takes
            elif re.fullmatch(r"\w+", v):
                self._set(v, fed, None)

    def _sender(self, name: str, words: list, fed: Held) -> None:
        """What a program that sends is given: its words, its stdin, the files it is told to upload."""
        sent = _most(fed, *(_most(w.held, w.file) for w in words))
        if self.files or self.names_proc:
            # `-d @$f`, `$f` a process's: any such path stands for it
            paths = secret_files.sent_paths(name.lower(), [
                w.value if w.value is not None or w.held.rank != PATH.rank else "@"[:"@" in w.raw] + "/proc/1/environ" for w in words])
            sent = _most(sent, *(self._file(Word(p, raw=p)) for p in paths))
        self._sends(name, sent)

    def _sends(self, name: str, sent: Held) -> None:
        """Not one secret (rank 1): in a request that is how an API is called."""
        if sent.rank == SOME.rank:
            self.say("send", f"`{name}` sends part of the environment, which may hold its secrets, out of this computer")
        elif sent.rank == ALL.rank:
            self.say("send", f"`{name}` sends the whole environment, its secrets included, out of this computer")

    def _gh(self, words: list, fed: Held) -> None:
        plain, skip, repo = [], False, set()
        for i, w in enumerate(words):
            if skip or (w.value or "").startswith("--repo="):
                skip = False
                repo.add(i)
            elif w.value in ("-R", "--repo"):
                skip = True
            elif len(plain) < 2 and not (w.value or "").startswith("-"):
                plain.append((i, w.value))
        what = plain[0][1] if plain else None
        if what == "api":
            self._gh_api(words[plain[0][0] + 1:], fed)
            return
        verb = plain[1][1] if len(plain) > 1 else None
        if verb not in _GH_POSTS.get(what, ()):
            return
        rest = [w for i, w in enumerate(words) if i > plain[1][0] and i not in repo]
        sent = _most(*(_most(w.held, self._file(w)) for w in rest))
        if fed.rank:
            values = [w.value for w in rest]
            reads = any(v in ("-", "/dev/stdin") or v is not None and re.fullmatch(r"(?:--[\w-]+=|-F)(?:-|/dev/stdin)", v) for v in values) \
                or values[-1:] and values[-1] in _BODY_FILE_FLAGS \
                or what == "gist" and verb != "edit" and self._no_file(values)
            if reads:  # (`-F - <<EOF`: the grammar may leave the `-` out)
                sent = _most(sent, fed)
        self._posts(f"gh {what} {verb}", sent)

    @staticmethod
    def _no_file(values: list) -> bool:
        """`env | gh gist create -d x`: no file is named, so stdin is the gist."""
        i = 0
        while i < len(values):
            v = values[i]
            if v is None or not v.startswith("-"):
                return False
            i += 2 if v in ("-d", "--desc", "-f", "--filename") else 1
        return True

    def _gh_api(self, words: list, fed: Held) -> None:
        where, method, sent, i = "", "", NOTHING, 0
        texts = " ".join(w.value or w.raw for w in words)
        while i < len(words):
            w = words[i]
            i += 1
            flag, equals, _ = (w.value or "").partition("=")
            short = re.match(r"-[XHfFqtp](?=.)", w.value or "")
            if short and not equals or short and w.value[2:3] != "=" and not (w.value or "").startswith("--"):
                flag, value = short[0], w._replace(value=w.value[2:])
            elif w.value is None and re.match(r"[\"']?-|--", w.raw):  # `-fbody="$X"`, `--field=body=$X`
                flag, value = ("-H" if re.match(r"[\"']?(?:-H|--header)", w.raw) else "-f"), w
            elif flag in _GH_API_VALUES:
                if equals:
                    value = w._replace(value=w.value.split("=", 1)[1])
                elif i < len(words):
                    value = words[i]
                    i += 1
                else:
                    value = Word("-" if flag == "--input" else "")
            else:
                if not (w.value or "").startswith("-") and not where:
                    where = w.value or w.raw.strip("\"'")
                continue
            if flag in ("-X", "--method"):
                method = (value.value or "").upper()
            elif flag in ("-f", "--raw-field", "-F", "--field", "--input"):
                sent = _most(sent, value.held, value.file, self._file(value) if flag not in ("-f", "--raw-field") else NOTHING)
                if fed.rank and flag not in ("-f", "--raw-field") and re.search(r"(?:^|=@)(?:-|/dev/stdin)$", value.value or ""):
                    sent = _most(sent, fed)
        posts = "mutation" in texts if where == "graphql" else \
            _GH_API_POSTS.search(where) and not re.search(r"/(?:secrets|variables)(?:/|$)", where) and method != "GET"
        if posts:
            self._posts("gh api", sent)

    def _posts(self, name: str, sent: Held) -> None:
        if sent.rank == 1:
            self.say("send", f"`{name}` posts the value of the secret variable `{sent.name}`")
        elif sent.rank == SOME.rank:
            self.say("send", f"`{name}` posts part of the environment, which may hold its secrets")
        elif sent.rank == ALL.rank:
            self.say("send", f"`{name}` posts the whole environment, its secrets included")

    # ── cmd ─────────────────────────────────────────────────────────────────
    def _cmd(self, code: str, fed: Held):
        """`set`, `%X_TOKEN%`, `type f`, `|`, `&`, `>` on one cmd line."""
        shown, held = NOTHING, fed
        if self.deep >= _CODE_DEEP_MOST:
            return NOTHING
        self.deep += 1
        parts = re.findall(r'((?:"[^"\n]*"?|[^"&|\n])*)(&&|\|\||[&|\n]|$)', code)
        for part, then in parts:
            outs = [(m[1] == ">>", m[2].strip('"')) for m in re.finditer(r'(?<![\d>])>(>?)\s*("[^"]*"|[^\s>&|]+)', part)]
            words = []
            for raw in re.findall(r'(?:"[^"]*"?|[^\s"])+', re.sub(r'(?<!>)\d?>>?\s*(?:"[^"]*"|[^\s>&|]+)', " ", part)):
                names = re.findall(r"%(\w+)%", raw)
                words.append(Word(None if names else raw.replace('"', ""), _most(*(self._windows_variable(n) for n in names)), raw=raw))
            name = (words[0].value or "").lstrip("@(").lower() if words else ""
            name, rest = re.sub(r"\.exe$", "", posixpath.basename(name.replace("\\", "/"))), words[1:]
            if name == "set":
                out, first = NOTHING, rest[0] if rest else None
                if first is None:
                    out = ALL
                elif "=" in first.raw:
                    self.held["%" + first.raw.split("=", 1)[0].strip('"').upper()] = _most(*(w.held for w in rest))
                elif not first.raw.startswith("/"):
                    out = SOME  # `set GITHUB`: each name that starts so
            elif name == "echo":
                out = _most(*(w.held for w in rest))
            elif name == "type":
                out = _most(*(self._file(w) for w in rest))
            else:
                out = (yield self._does(name, rest, held)) if name else NOTHING
            for adds, to in outs:
                if to.lower() != "nul":
                    self._keep(Word(to, raw=to), out, adds)
                out = NOTHING
            held = out if then == "|" else NOTHING
            shown = shown if then == "|" else _most(shown, out)
        self.deep -= 1
        return shown

    def _windows_variable(self, name: str) -> Held:
        key = "%" + name.upper()
        if key in self.held:
            return self.held[key]
        return Held(1, name) if is_secret_name(name, any_case=True) else NOTHING

    # ── PowerShell ──────────────────────────────────────────────────────────
    def _powershell(self, code: str, fed: Held):
        if self.deep >= _CODE_DEEP_MOST:
            return NOTHING
        self.deep += 1
        _, out = yield self._ps_block(code, 0, "", fed)
        self.deep -= 1
        return out

    def _ps_block(self, text: str, i: int, close: str, item: Held):
        """Statements up to `close`: (where it ends, what they print). `item`: what `$_` holds there."""
        out = NOTHING
        while i < len(text):
            i = _PS_BLANK.match(text, i).end()
            if i >= len(text):
                break
            if text[i] in ";\n,":
                i += 1
            elif text[i] in ")}":
                if text[i] == close:
                    return i + 1, out
                i += 1
            else:
                start = i
                i, held = yield self._ps_statement(text, i, item)
                out = _most(out, held)
                i = max(i, start + 1)
        return i, out

    def _ps_statement(self, text: str, i: int, item: Held):
        target = _PS_ASSIGN.match(text, i)
        if target is not None:
            i = target.end()
        fed, held, first = item, NOTHING, True
        each = _PS_FOREACH.match(text, i) if target is None else None
        if each is not None:  # `foreach ($e in gci env:) { … $e … }`
            i, self.held["$" + each[1].lower()] = yield self._ps_block(text, each.end(), ")", item)
        while True:
            i = _PS_BLANK.match(text, i).end()
            words, outs = [], []
            while i < len(text) and text[i] not in ";\n|)}" and not text.startswith("&&", i):
                redirect = _PS_REDIRECT.match(text, i)
                if redirect is not None:
                    i = _PS_BLANK.match(text, redirect.end()).end()
                    if redirect[2]:
                        continue  # `2>&1`
                    start = i
                    i, to = yield self._ps_word(text, i, item)
                    i = max(i, start + 1)
                    if redirect[1] in ("", "1", "*"):
                        outs.append((to, ">>" in redirect[0]))
                    continue
                start = i
                i, word = yield self._ps_word(text, i, fed if words else item, bool(words))
                words.append(word)
                i = max(i, start + 1)
                i = _PS_BLANK.match(text, i).end()
                if i < len(text) and text[i] == ",":
                    i += 1
                    while i < len(text) and text[i] in " \t\r\n":
                        i += 1
            held = (yield self._ps_stage(words, fed, first)) if words else NOTHING
            for to, adds in outs:
                if (to.value or "").lower() != "$null" and to.raw.lower() != "$null":
                    self._keep(to, held, adds)
                held = NOTHING
            if i < len(text) and text[i] == "|" and not text.startswith("||", i):
                fed, first = held, False
                i += 1
                while i < len(text) and text[i] in " \t\r\n":
                    i += 1
                continue
            break
        if text.startswith(("||", "&&"), i):
            i += 2
        if target is not None:
            env = (target[1] or "").lower() == "env:"
            key = ("%" if env else "$") + (target[2] or target[3]).lower()
            key = key.upper() if env else key
            if target[4].startswith("+"):
                held = _most(held, self.held.get(key, NOTHING))
            self.held[key] = held
            held = NOTHING
        return i, held

    def _ps_word(self, text: str, i: int, item: Held, argument: bool = False):
        """One word or expression piece from `i`: (where it ends, the word)."""
        start, held, literal, plain = i, NOTHING, [], True
        negated = text[i] == "!"
        while i < len(text):
            ch = text[i]
            if ch in " \t\r\n;|," or ch in ")}" or text.startswith("&&", i):
                break
            piece = NOTHING
            if ch == "`" and i + 1 < len(text):
                literal.append(text[i + 1])
                i += 2
                continue
            if ch == "'" or text.startswith("@'", i):
                end = _PS_SINGLE.match(text, i) if ch == "'" else _PS_HERE_SINGLE.match(text, i)
                i, body = (end.end(), end[1]) if end else (len(text), "")
                literal.append(body.replace("''", "'"))
                continue
            if ch == '"' or text.startswith('@"', i):
                i, piece, body = yield self._ps_string(text, i, item)
                plain = plain and body is not None
                literal.append(body or "")
            elif text.startswith(("$(", "@(", "@{"), i) or ch in "({":
                opens = i + (1 if ch in "$@" else 0)
                close = ")" if text[opens] == "(" else "}"
                table = ch == "@" and close == "}"
                i, piece = yield (self._ps_inside(text, opens + 1, close, item) if table else self._ps_block(text, opens + 1, close, item))
                plain = False
            elif ch == "$":
                m = _PS_VARIABLE.match(text, i)
                if m is None:
                    literal.append(ch)
                    i += 1
                    continue
                i, piece, plain = m.end(), self._ps_variable(m, item), False
                if m[0].lower() == "$null":
                    plain = True
                    literal.append("$null")
            elif ch == "@" and (m := _PS_SPLAT.match(text, i)):
                i, piece, plain = m.end(), self.held.get("$" + m[1].lower(), NOTHING), False
            elif ch == "[" and (m := _PS_TYPE.match(text, i)):
                i = m.end()
                literal.append(m[0])
                if m[2]:  # `[Environment]::GetEnvironmentVariable('X')`
                    i, inside = yield self._ps_inside(text, i, ")", item)
                    member, plain = m[2].lower(), False
                    if m[1].lower() in ("environment", "system.environment") and member == "getenvironmentvariables":
                        piece = ALL
                    elif member == "getenvironmentvariable":
                        name = re.match(r"\s*['\"](\w+)['\"]", text[m.end():m.end() + 200])
                        piece = self._windows_variable(name[1]) if name else NOTHING
                    elif not member.startswith("is"):
                        piece = inside
                elif m[1].lower() in ("bool", "void", "int"):
                    i, _ = yield self._ps_word(text, i, item)
                    plain = False
                    continue
            else:
                m = _PS_BARE.match(text, i)
                literal.append(m[0] if m else ch)
                i = m.end() if m else i + 1
                continue
            while m := _PS_MEMBER.match(text, i):  # `.Name`, `.Length`: not the value
                i = m.end()
                plain = False
                if m[2]:
                    i, _ = yield self._ps_block(text, i, ")", item)
                if m[1].lower() in ("name", "key", "keys", "length", "count", "gettype") or m[1].lower().startswith(("contains", "startswith", "endswith", "equals")):
                    piece = NOTHING
            held = _most(held, piece)
        raw = text[start:i]
        return i, Word("".join(literal) if plain else None, NOTHING if negated else held, raw=raw)

    def _ps_inside(self, text: str, i: int, close: str, item: Held):
        """What the arguments of a method hold, or the values of `@{ a = "$env:X"; b = (gci env:) }`."""
        held = NOTHING
        while i < len(text) and text[i] != close:
            if text[i] in " \t\r\n;=,|)}":
                i += 1
                continue
            start = i
            i, word = yield self._ps_word(text, i, item)
            i = max(i, start + 1)
            held = _most(held, word.held)
        return i + 1, held

    def _ps_string(self, text: str, i: int, item: Held):
        here = text[i] == "@"
        i += 2 if here else 1
        held, body, plain = NOTHING, [], True
        while i < len(text):
            ch = text[i]
            if here and ch == "\n" and text.startswith('\n"@', i):
                return i + 3, held, "".join(body) if plain else None
            if not here and ch == '"':
                if not text.startswith('""', i):
                    return i + 1, held, "".join(body) if plain else None
                i += 1
            elif ch == "`":
                i += 1
            elif text.startswith("$(", i):
                i, piece = yield self._ps_block(text, i + 2, ")", item)
                held, plain = _most(held, piece), False
                continue
            elif ch == "$" and (m := _PS_VARIABLE.match(text, i)):
                held, plain, i = _most(held, self._ps_variable(m, item)), False, m.end()
                continue
            body.append(text[i:i + 1])
            i += 1
        return i, held, None

    def _ps_variable(self, m: re.Match, item: Held) -> Held:
        scope, name = (m[1] or m[3] or "").lower(), m[2] or m[4]
        if scope == "env:":
            return self._windows_variable(name)
        if name in ("_", "input") or name.lower() == "psitem":
            return item
        return self.held.get("$" + name.lower(), NOTHING)

    def _ps_stage(self, words: list, fed: Held, first: bool):
        from boxdawn_guard.powershell_guard import _canonical
        while words and words[0].raw in ("&", "."):
            words = words[1:]
        if not words:
            return NOTHING
        head, rest = words[0], words[1:]
        given = _most(*(w.held for w in rest))
        if head.value is None or re.match(r"[\"'$(\[@!\d-]", head.raw):
            if any(re.fullmatch(r"-(?:not|i?c?(?:eq|ne|lt|gt|le|ge|like|notlike|match|notmatch|contains|notcontains|in|notin)|is|isnot|and|or)",
                                w.raw, re.I) for w in rest):
                return NOTHING  # true or false
            return _most(head.held, given)
        low = head.value.lower()
        if low in ("if", "elseif", "else", "while", "for", "foreach", "switch", "try", "catch", "finally", "do", "function", "return") and first:
            return NOTHING if low == "function" else _most(*(w.held for w in rest if low == "return" or w.raw.startswith("{")))
        name = _canonical(head.value) or low
        name = _PS_NAMES.get(name, name)
        if name in ("get-childitem", "get-item", "get-content", "get-itemproperty"):
            held = NOTHING
            for w in rest:
                if m := re.fullmatch(r"(?:-(?:literal)?path:)?env:[\\/]*(.*)", w.value or "", re.I):
                    held = _most(held, ALL if m[1] in ("", "*") else SOME if re.search(r"[*?\[]", m[1]) else self._windows_variable(m[1]))
                elif name == "get-content":
                    held = _most(held, self._file(w))
            return held
        plain = [w.value.lower() for w in rest if w.value and not w.value.startswith("-")]
        flags = [w.value.lower() for w in rest if w.value and w.value.startswith("-")]
        if name in ("write-output", "write-host"):
            return _most(given, fed) if not rest else given
        if name in _PS_PASSES:
            return _most(fed, self._ps_given_input(rest))
        if name == "select-object":
            if plain and set(plain) <= {"name", "key"}:
                return NOTHING
            return kept("head", [], fed) if any(f.startswith(("-f", "-l", "-sk", "-i")) for f in flags) else fed
        if name == "foreach-object":
            blocks = [w for w in rest if w.raw.startswith("{")]
            return _most(*(w.held for w in blocks)) if blocks else NOTHING if set(plain) & {"name", "key"} else fed
        if name in ("where-object", "select-string"):
            return kept("head", [], fed)
        if name in ("set-content", "add-content", "out-file", "tee-object", "export-csv", "export-clixml"):
            held = _most(fed, given)
            for w in rest:
                if w.value and not w.value.startswith("-"):
                    self._keep(w, held, name == "add-content" or "-append" in flags)
                    break
            return held if name == "tee-object" else NOTHING
        if name in ("ps", "set", "get-process", "set-variable"):
            return NOTHING
        return (yield self._does(name, rest, fed))

    @staticmethod
    def _ps_given_input(words: list) -> Held:
        """`Out-String -InputObject $x`, `ConvertTo-Json $x`."""
        return _most(*(w.held for w in words))


_PS_BLANK = re.compile(r"(?:[ \t\r]|`\r?\n|<#.*?#>|#[^\n]*)*", re.S)
_PS_ASSIGN = re.compile(r"(?:\[[\w.\[\]]+\]\s*)?\$(?:(env:|global:|script:|local:)?(\w+)|\{(?:env:)?(\w+)\})\s*(\+?=)(?!=)\s*", re.I)
_PS_REDIRECT = re.compile(r"([1-6*]?)>>?(&[12])?")
_PS_VARIABLE = re.compile(r"\$(?:(env:|global:|script:|local:|using:)?(\w+)|\{(env:|global:|script:|local:)?([^}]+)\})", re.I)
_PS_SINGLE = re.compile(r"'((?:[^']|'')*)'")
_PS_HERE_SINGLE = re.compile(r"@'[ \t]*(\r?\n.*?)(?<=\n)'@", re.S)
_PS_TYPE = re.compile(r"\[([\w.]+)\](?:::(\w+)\()?")
_PS_FOREACH = re.compile(r"foreach\s*\(\s*\$(\w+)\s+in\s+", re.I)
_PS_SPLAT = re.compile(r"@(\w+)")
_PS_MEMBER = re.compile(r"\.(\w+)(\()?")
_PS_BARE = re.compile(r"[^\s;|,(){}'\"`$@\[&]+")
_PS_PASSES = frozenset("""out-string sort-object format-table format-list format-wide format-custom convertto-json convertto-csv
    convertto-xml convertto-html out-host out-default get-unique group-object join-string""".split())
_PS_NAMES = {
    "gci": "get-childitem", "ls": "get-childitem", "dir": "get-childitem", "gi": "get-item", "gc": "get-content", "cat": "get-content",
    "type": "get-content", "gp": "get-itemproperty", "sort": "sort-object", "ft": "format-table", "fl": "format-list", "fw": "format-wide",
    "echo": "write-output", "write": "write-output", "select": "select-object", "%": "foreach-object", "foreach": "foreach-object",
    "?": "where-object", "where": "where-object", "sls": "select-string", "sc": "set-content", "ac": "add-content", "tee": "tee-object",
    "cp": "copy-item", "copy": "copy-item", "cpi": "copy-item", "mv": "move-item", "mi": "move-item", "move": "move-item",
    "group": "group-object", "oh": "out-host",
}


def kept(name: str, values: list, held: Held) -> Held:
    """What is left of the environment after a filter: all of it, some, or its names alone. One secret's value
    is taken to come through."""
    if held.rank < SOME.rank:
        return held
    words = [v for v in values if v]
    text = " ".join(words)
    if name == "cut" and re.search(r"(?:^|\s)(?:-d\s?|--delimiter[= ])=(?:\s|$)", text) and re.search(r"(?:^|\s)(?:-f\s?|--fields[= ])1(?:\s|$)", text):
        return NOTHING
    if name in ("awk", "gawk", "mawk"):
        program = next((w for w in words if "{" in w), "")
        if re.fullmatch(r"\s*(?:[^{}]*)\{\s*print \$1;?\s*\}\s*", program) and re.search(r"(?:^|\s)-F\s?=|FS\s*=\s*\"?=", text):
            return NOTHING
        return held if re.fullmatch(r"\s*(?:1|\{\s*print(?: \$0)?;?\s*\})\s*", program or (words[-1] if words else "")) else SOME
    if name == "sed":
        # `s/=.*//`, `s/=.*/=***/`: the values are taken out
        if re.search(r"s([/|,#!])=\.[*+]\$?\1[^/|,#!$&\\]*\1", text):
            return NOTHING
        script = next((w for w in words if not w.startswith("-")), "")
        whole = not any(re.match(r"-[a-zA-Z]*n|--quiet|--silent", w) for w in words) and re.match(r"s\W", script)
        return held if whole else SOME
    if name in ("grep", "egrep", "fgrep", "rg", "ag"):
        flags = "".join(w[1:] for w in words if re.match(r"-[A-Za-z]", w))
        if set("cqlL") & set(flags) or {"--count", "--quiet", "--files-with-matches"} & set(words):
            return NOTHING
        pattern = next((w for w in words if not w.startswith("-")), None)
        if "o" in flags and pattern and re.fullmatch(r"\^\[[^\]]*\]\\?[*+]", pattern) and "=" not in pattern.replace("[^=", "["):
            return NOTHING
        return held if pattern in ("", ".", "=", "^", ".*") and "v" not in flags else SOME
    return SOME


_PS_LONG_VALUES = frozenset({"--pid", "--ppid", "--format", "--user", "--group", "--tty", "--sid", "--sort", "--cols", "--rows", "--User", "--Group"})


def ps_shows_environment(args: list) -> bool:
    """`ps e`, `ps auxe`, `ps eww` (no dash), macOS `ps -E`. Not `ps -e`, which is every process."""
    i = 0
    while i < len(args):
        a = args[i]
        i += 1
        if not a or not re.match(r"-?[A-Za-z]|--", a):
            continue
        if a.startswith("--"):
            i += a in _PS_LONG_VALUES
            continue
        letters = a.lstrip("-")
        for at, letter in enumerate(letters):
            if letter == ("E" if a.startswith("-") else "e"):
                return True
            if letter in ("opCuUGgtsOkN" if a.startswith("-") else "oOptUk"):
                i += at == len(letters) - 1 and letter != "N"  # its value is the next word
                break
    return False
