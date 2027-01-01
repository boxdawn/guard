"""Judge a shell command before it runs: deny, ask, or no decision.

What it is built against:

- GuardFall (CSA research note, 2026-07-11): filters that read the command as
  text lose to the shell rewriting it — quote removal, $IFS, command
  substitution, base64 piped to sh, other tools with the same effect. So the
  command is parsed (tree-sitter-bash) and every word is reduced to the value
  the shell would see, or to "unknown" when that value only exists at run time.
- Continue CVE-2026-76072: its evaluator survived GuardFall and still fell to
  `rm -rf $HOME` (a variable read as an empty token), to directories missing
  from its list, and to "needs permission" passing unattended. So an unknown
  value is never a safe one, anything risky outside a list asks rather than
  passing, and `unattended=True` turns every ask into a deny.

The output is deny, ask or None — never allow. None leaves the call to the
user's own permission settings; this guard only ever adds friction.

The parser is not bash (it splits `rm$IFS-rf$IFS/` differently), so any parse
error or unreadable name is "ask", not a guess.
"""
from __future__ import annotations

import base64
import bisect
import contextvars
import fnmatch
import json
import os
import posixpath
import re
import shlex
import sys
import time
from collections import Counter
from dataclasses import dataclass, field, replace
from functools import lru_cache
from glob import escape as glob_escape, iglob
from itertools import islice
from typing import Any, Callable, NamedTuple, Optional

import tree_sitter_bash
from tree_sitter import Language, Node, Parser

from boxdawn_guard import disk_tools, env_secrets, grep_walk, hook_time, secret_files
from boxdawn_guard.settings_paths import (  # noqa: F401 - judged here, kept apart to load fast
    _CLAUDE_SETTINGS, _DEVICE_DRIVE, _DROID_FILES, _OPENCODE_CODE_FOLDERS, _OPENCODE_CONFIGS, WRITING_TOOLS,
    _path_text, _posix_text, _text_where, _turns_guard_off, changes_copilot_off, changes_droid_off, changes_gemini_off,
    changes_guard_data, changes_guard_off, changes_guard_program, copilot_settings, data_host, gemini_host,
    gemini_settings, opencode_dirs, opencode_host, changes_policy_file, policy_file, writes_policy_file,
    writes_copilot_off, writes_droid_off, writes_for_another, writes_own_folder,
    writes_guard_off, writes_opencode_off, writes_runs_later)

Value = Optional[str]  # None: only known at run time

_LEVEL = {None: 0, "ask": 1, "deny": 2}
_MAX_DEPTH = 4  # sh -c inside eval inside sh -c ...
_REREADS_MOST = 16  # code read a second time with changed values unknown, for one line (see `run`)

_PARSER = Parser(Language(tree_sitter_bash.language()))
# The grammar takes a word that is just `==` for the start of a comparison: before a line
# break it joins the next line to the command (`echo ==` ⏎ `rm -rf ~` read as one `echo`),
# before `;`, `|` or `&` it fails. Such a `==` is read as the word it is, through a stand-in
# of the same length, so every offset in the text stays where it was.
# `=~` trips it the same way. A word after a blank (space, tab, form feed, vertical tab: the grammar
# reads them all as blanks), or first on a line continued with `\`.
_LONE_EQ = re.compile(r"(?:(?<=[ \t\f\v])|(?<=\\\n)|(?<=\\\r\n))(==|=~)(?=[ \t\f\v]*(?:\r?\n|;|&|\||\)|#|$))")
# A here-document's end mark may hold such a word (`<<'a =='`, `<<-\==`): a stand-in there would
# move where the document ends. A line with a here-document is read as it is.
_HEREDOC = re.compile(r"<<(?!<)")


# The trees of the texts parsed for the line being judged (`evaluate`), by text: a line is read many
# times over, and each reading parses the same few texts. A tree is never changed once made.
_PARSED: contextvars.ContextVar[Optional[dict]] = contextvars.ContextVar("bdx_parsed", default=None)


def _parse(text: str):
    return _once("", text, lambda: _parse_anew(text))


def _once(what: str, text: str, made: Callable[[], Any]) -> Any:
    """`made()`, which `text` alone decides, made once for the line being judged (`_PARSED`)."""
    parsed = _PARSED.get()
    if parsed is None:
        return made()
    key = (what, text)
    if key not in parsed:
        parsed[key] = made()
    return parsed[key]


def _parse_anew(text: str):
    if not _HEREDOC.search(text):
        text = _LONE_EQ.sub(lambda m: "\\" + m.group(1)[1], text)  # `==` -> `\=`, `=~` -> `\~`
    data = text.encode("utf-8")
    tree = _PARSER.parse(data)
    # After an assignment (`A=1 C:/tools/python.exe x`) the grammar reads a drive letter as a
    # stray name and the command as `:/tools/python.exe`. The letter is read as Git Bash reads
    # the path, `/c/tools/…`: the same length, so every offset stays where it was.
    for _ in range(_DRIVE_FIXES_MOST if len(data) <= _DRIVE_FIX_BYTES_MOST else 0):
        spot = next((n.named_children[-1].start_byte for n in _walk(tree.root_node)
                     if n.type == "ERROR" and n.named_children and _drive_letter(n.named_children[-1], data)), None)
        if spot is None:
            break
        data = data[:spot] + b"/" + bytes([data[spot]]).lower() + data[spot + 2:]
        tree = _PARSER.parse(data)
    # After a pipeline of three or more stages, when a later line has a redirect, a here-document,
    # `&&` or `||`, the grammar reads the line break as a blank: the lines in between become words
    # of the last stage (`a | b | c` ⏎ `rm -rf ~ 2>/dev/null` read as `c rm -rf ~`), with no ERROR
    # (tree-sitter-bash #366, #347). Each such line break is read as the `;` it stands for. A comment
    # right before it is blanked first, or the `;` would be part of it, and the line break is read on
    # the next pass. Only blanked: the line break before the comment may be a `;` by then, and `;` ⏎
    # `;` does not read. Same length, as above. Not in a tree with an ERROR: a `;` there changes how
    # the grammar recovers from it, and what it finds.
    if tree.root_node.has_error and len(data) <= _DRIVE_FIX_BYTES_MOST:
        data, tree = _quiet_heredocs(data, tree)
    if len(data) > _DRIVE_FIX_BYTES_MOST or tree.root_node.has_error:
        return tree
    return _unfold(data, tree)


def _quiet_heredocs(data: bytes, tree):
    """`python - <<'EOF' 2>&1 | tail` ⏎ … ⏎ `EOF`: the grammar cannot read a redirect right after a quoted
    here-document mark. Such a ` 2>&1` or ` 2>/dev/null` writes no file; it is read as blanks of the same
    length when the line has nothing else the grammar cannot read and each one sits right after the mark of a
    here-document it then reads. Only the plain form: one blank before it, then `|`, `||`, `&&`, `;` or the
    end of the line; no file number or `\\` before `<<`."""
    try:
        text = data.decode("utf-8")
    except UnicodeDecodeError:
        return data, tree
    spans = _heredoc_stderr(text)
    if not spans:
        return data, tree
    fixed = bytearray(data)
    marks = set()
    for s, e in spans:
        bs = len(text[:s].encode("utf-8"))
        fixed[bs:bs + e - s] = b" " * (e - s)
        marks.add(bs)
    other = _PARSER.parse(bytes(fixed))
    if other.root_node.has_error:
        return data, tree
    ends = {c.end_byte for n in _walk(other.root_node) if n.type == "heredoc_redirect"
            for c in n.children if c.type == "heredoc_start"}
    if not marks <= ends:  # each blanked redirect sits right after a mark the grammar reads as one
        return data, tree
    return bytes(fixed), other


_HEREDOC_MARK = re.compile(r"<<(-?)[ \t]*(?:(['\"])(\w+)\2|\\?(\w+))")
_STDERR_AFTER = re.compile(r"(['\"])\w+\1( 2>&1| 2>/dev/null)[ \t]*(?:\|\||\|(?!&)|&&|;(?![;&])|\n|$)")


def _heredoc_stderr(text: str) -> list[tuple[int, int]]:
    """Where ` 2>&1` / ` 2>/dev/null` follows a quoted here-document mark (`_quiet_heredocs`): outside
    quotes, backticks, comments and other here-documents. [] when a `<<` cannot be followed."""
    spans, i, q, pending, n = [], 0, None, [], len(text)
    while i < n:
        ch = text[i]
        if ch == "\n" and q is None and pending:  # the documents start on the next line, in order
            i += 1
            for dash, tag in pending:
                while True:
                    end = text.find("\n", i)
                    line = text[i:] if end < 0 else text[i:end]
                    i = n if end < 0 else end + 1
                    if (line.lstrip("\t") if dash else line) == tag:
                        break
                    if end < 0:
                        return []
            pending = []
            continue
        if q == "'":
            q = None if ch == "'" else q
        elif q in ('"', "`"):
            if ch == "\\":
                i += 2
                continue
            q = None if ch == q else q
        elif ch == "\\":
            i += 2
            continue
        elif ch in "'\"`":
            q = ch
        elif ch == "#" and (i == 0 or text[i - 1] in " \t\n;&|("):
            end = text.find("\n", i)
            i = n if end < 0 else end
            continue
        elif text.startswith("<<<", i):
            i += 3
            continue
        elif text.startswith("<<", i):
            m = _HEREDOC_MARK.match(text, i)
            if not m:
                return []
            pending.append((m.group(1) == "-", m.group(3) or m.group(4)))
            before = text[i - 1] if i else " "
            t = _STDERR_AFTER.match(text, m.start(2)) if m.group(2) else None
            if t and not before.isdigit() and before != "\\":
                spans.append(t.span(2))
            i = m.end()
            continue
        i += 1
    return spans


def _unfold(data: bytes, tree):
    for _ in range(_FOLD_FIXES_MOST):
        fixed = bytearray(data)
        for before, at in _folds(tree.root_node):
            if at is None:
                continue
            if before.type == "comment":
                fixed[before.start_byte:before.end_byte] = b" " * (before.end_byte - before.start_byte)
            elif not (before.type == "word" and before.text in _NO_SEMICOLON_AFTER):
                # `else` ⏎ folded in: `;` after it does not read; with the `;` before it, it is a
                # word of its own again on the next pass, and the line break after it reads
                fixed[at] = ord(";")
        if fixed == data:
            break
        other = _PARSER.parse(bytes(fixed))
        if other.root_node.has_error:
            # read with the `;` it does not parse (`[[ -d ~ ]]` after it, ...): the grammar would
            # leave out what it cannot place. Kept as it was; `run` asks for the fold left.
            break
        data, tree = bytes(fixed), other
    return tree


_DRIVE_FIXES_MOST = 32
_DRIVE_FIX_BYTES_MOST = 32 * 1024  # a longer line is not parsed again: each pass costs as much as the first
_FOLD_FIXES_MOST = 32
_FOLD_NODES = frozenset({"command", "declaration_command", "unset_command"})
_NO_SEMICOLON_AFTER = frozenset({b"then", b"else", b"do", b"if", b"elif", b"while", b"until", b"{"})


def _folds(root) -> list:
    """Line breaks the grammar read as blanks inside one command: (the child before, offset in
    the text). The offset is None for a break that ends a line holding `<<`, whose here-document
    starts right after it: that one is not read as `;`, and `run` asks. A line break right before a
    backslash (`ls` ⏎ `\\rm -rf ~`) the grammar takes into the word it starts."""
    data, base = root.text, root.start_byte
    spots = []
    for node in _walk(root):
        if node.type == "word" and node.text[:1] == b"\n":
            before = _before_in_command(node)
            if before is not None:
                at = node.start_byte - base
                line = data[data.rfind(b"\n", 0, at) + 1:at].replace(b"<<<", b"")  # a here-string has no lines
                spots.append((before, None if b"<<" in line else at + base))
            continue
        if node.type not in _FOLD_NODES:
            continue
        for a, b in zip(node.children, node.children[1:]):
            gap = data[a.end_byte - base:b.start_byte - base]
            at = gap.find(b"\n")
            while at != -1 and gap[:at].endswith((b"\\", b"\\\r")):  # `\` ⏎ continues the line
                at = gap.find(b"\n", at + 1)
            if at == -1:
                continue
            at += a.end_byte - base
            line = data[data.rfind(b"\n", 0, at) + 1:at]
            spots.append((a, None if _HEREDOC.search(line.decode("utf-8", "replace")) else at + base))
    return spots


def _before_in_command(word):
    """What stands before `word` in the command or redirect it is in; None when it starts that, is no part of
    one (`case x in` ⏎ `\\a)`), or stands after a here-document's mark, where the line break starts the text."""
    node, before = word, None
    while node is not None and before is None:
        before, node = node.prev_sibling, node.parent
    if node is None or node.type not in _FOLD_NODES | {"file_redirect"}:
        return None
    up = node
    while up is not None:
        if up.type == "heredoc_redirect":
            return None
        up = up.parent
    return before


def _grammar_misreads(root) -> bool:
    """Text the grammar reads otherwise than bash and zsh, so that what it takes for text they may
    run as commands:
    - a `$'…'` it ends at another `'`: they read a backslash in it with the character after it and
      end it at the first `'` left; the grammar does not always.
    - backticks holding a backslash before a backslash, `$` or a backtick (or `"`, inside "…"):
      they take that backslash off before reading the text; the grammar reads it as written.
    - a here-document it ends at a line they do not end it at (`EOF;`, `EOF # x`, `  EOF` for `<<EOF`),
      or past one they end it at (`_heredoc_ends_elsewhere`)."""
    data, base = root.text, root.start_byte
    stack = [(root, False)]
    while stack:
        node, quoted = stack.pop()
        _on_time()
        if node.type == "heredoc_redirect" and _heredoc_ends_elsewhere(node, data, base):
            return True
        if node.type == "ansi_c_string":
            i = node.start_byte - base + 2
            while i < len(data) and data[i:i + 1] != b"'":
                i += 2 if data[i:i + 1] == b"\\" else 1
            if i + 1 != node.end_byte - base:
                return True
        elif node.type == "command_substitution" and _is_backticks(node) and re.search(
                rb'\\[\\$`"]' if quoted else rb"\\[\\$`]", node.text[_opens_at(node) - node.start_byte + 1:-1]):
            return True
        if node.type in ("string", "command_substitution"):
            quoted = node.type == "string"
        stack.extend((c, quoted) for c in node.children)
    return False


def _heredoc_ends_elsewhere(node, data: bytes, base: int) -> bool:
    """Whether bash and zsh end the here-document `node` elsewhere than the grammar: at the first line that is
    its mark (with the quotes taken off), whole, or for `<<-` once leading tabs are taken off. A mark holding
    `$` or a backtick is not followed: asked about."""
    start = end = body = None
    dash = False
    for c in node.children:
        if c.type == "heredoc_start":
            start = c
        elif c.type == "heredoc_end":
            end = c
        elif c.type == "heredoc_body":
            body = c
        elif c.type == "<<-":
            dash = True
    if start is None or end is None:
        return False
    if re.search(rb"[$`]", start.text):
        return True
    mark = _mark_text(start.text)

    def ends(line: bytes) -> bool:
        return (line.lstrip(b"\t") if dash else line) == mark

    at = data.rfind(b"\n", 0, end.start_byte - base) + 1  # the line the grammar ends it at
    stop = data.find(b"\n", end.end_byte - base)
    if not ends(data[at:] if stop < 0 else data[at:stop]):
        return True
    lines = data[body.start_byte - base:at].split(b"\n")[:-1] if body is not None else []
    return any(ends(line) for line in lines)


def _mark_text(word: bytes) -> bytes:
    """A here-document mark with its quotes and escaping backslashes taken off, as bash takes them off."""
    out, q, i = bytearray(), None, 0
    while i < len(word):
        ch = word[i:i + 1]
        if q == b"'":
            if ch == b"'":
                q = None
            else:
                out += ch
        elif ch == b"\\" and i + 1 < len(word) and (q is None or word[i + 1:i + 2] in b'$`"\\\n'):
            out += word[i + 1:i + 2]
            i += 2
            continue
        elif ch in (b"'", b'"') and q in (None, ch):
            q = None if q else ch
        else:
            out += ch
        i += 1
    return bytes(out)


_RUNS_A_COMMAND = re.compile(rb"\$\(|[<>]\(|`")
_SUBSCRIPT_OPENS = re.compile(r"[A-Za-z_]\w*\[")
_SUBSTITUTES = re.compile(r"\$\(|`")
_WORDS = frozenset({"word", "number", "string", "raw_string", "ansi_c_string", "concatenation"})
_EXPANDS = frozenset({"command_substitution", "process_substitution", "expansion", "simple_expansion",
                      "arithmetic_expansion"})
_NUMBER_TESTS = frozenset({"-eq", "-ne", "-lt", "-le", "-gt", "-ge"})
_READERS = frozenset({b"read", b"mapfile", b"readarray"})
_NAME_TAKERS = _READERS | {b"unset", b"wait", b"getopts", b"test", b"["}
_PROMPTS = frozenset({"PS0", "PS1", "PS4"})
_POSITIONAL = frozenset("123456789@*")
_NAMES = re.compile(r"[A-Za-z_]\w*|(?<=\$)[0-9@*]|(?<=\$\{)[0-9@*]")
# Programs a here-document can go to without its text coming back to the shell (`_kept_heredoc`)
_KEEPERS = frozenset({b"cat", b"tee", b"python", b"python3", b"py", b"uv", b"node", b"git", b"gh"})
# On a line with one of these, a program's output can go back to the shell some other way
_OUTPUT_TURNS = re.compile(r"\b(?:exec|coproc|alias|enable)\b")
_FLOOR = "a value holding a command may be read as code on this line"
# For the floor: a `$(` or backtick, or a printf/echo escape spelling `$` or a backtick
_FLOOR_HOLDS = re.compile(r"\$\(|`|\\(?:x24|x60|0?44|0?140|u0024|u0060|U00000024|U00000060)")


def _opens_at(node: Node) -> int:
    """Where the `$` or backtick of an expansion is: inside a "…" the grammar takes the blanks before it into it."""
    m = re.search(rb"[$`]", node.children[0].text) if node.children else None
    return node.start_byte + (m.start() if m else 0)


def _is_backticks(node: Node) -> bool:
    """A command substitution written with backticks."""
    return node.children[0].text.endswith(b"`")


def _pieces(string: Node) -> list:
    """What a "…" is made of, in order: the text in it (a str, as the shell gives it) and what is expanded (its
    node). The text is taken from the line: the grammar has no node for a line break, and none for the blanks
    before an expansion (`_opens_at`) or before the closing `"`, which it takes into that."""
    out, at, text, base = [], 1, string.text, string.start_byte
    for c in string.named_children:
        if c.type != "string_content":
            out += [_unescape_dq(text[at:_opens_at(c) - base].decode("utf-8", "replace")), c]
            at = c.end_byte - base
    end = len(text) - string.children[-1].text.endswith(b'"')  # a `"` that is missing has no text
    return out + [_unescape_dq(text[at:end].decode("utf-8", "replace"))]


def _expansions_unread(root) -> list:
    """What to write otherwise for the grammar to read each expansion the shell does, as (start, end, bytes) in
    the text of `root`; [] when it reads them all. It takes for text, or for a part of another command:
    - in a here-document whose mark is not quoted, backticks, and an expansion on a line that starts with
      blanks, with all that follows it: `$(…)` is written for the backticks, and the blanks are left out.
    - the first line of a here-document, quoted or not, when it starts with a backslash (`bash <<'EOF'` ⏎
      `\\rm x`), as words after the mark, and what follows a backslash right after a `"…"` or a `$x`
      (`"r"\\m x`), as a word of its own: the character is written in quotes (`_backslash_out`).
    - backticks after others with only blanks or line breaks between (`` `a` `b` ``), read as one: `$(…)` for each.
    - in the word of a `${x:-…}`, backticks, and inside "…" or a here-document what is in '…', which quotes
      nothing there: `$(…)` is written for the backticks, and the quotes are left out.
    - a `$(…)` after a `$` and blanks or line breaks in a "…" or a here-document, lines continued among them
      (`\\` ⏎: with nothing else between, the shell has `$$`), as it takes both `$` for one `$$`: the first `$`,
      which is a plain `$`, is written `\\$`.
    - backticks after a `$` and a line continued in a here-document (`$\\` ⏎ `` `…` ``), as it takes the `$\\` ⏎ for
      an expansion: the `$` is written `\\$`, then `$(…)` for the backticks.
    - in the word of a `${x:-…}`, after a blank, a `$(…)` after `\\$` (`${x:-a \\$$(…)}`): `\\\\` is written for
      the `\\$`."""
    data, base, edits = root.text, root.start_byte, []
    stack = [(root, False, "")]  # a node, whether it is inside "…" or a here-document, and what it is a child of
    while stack:
        node, quoted, parent = stack.pop()
        _on_time()
        kind, start, end = node.type, node.start_byte - base, node.end_byte - base
        if kind == "command_substitution":
            quoted = False
            first = _BACKTICKED.search(data, start, end) if _is_backticks(node) else None
            if first is not None and first.end() < end:
                edits += _unread_in(data, _opens_at(node) - base, end, {}, parent == "string")
                continue
        elif kind == "string" or kind == "heredoc_body":
            quoted = True
        elif kind == "heredoc_redirect":
            mark = next((c for c in node.children if c.type == "heredoc_start"), None)
            body = next((c for c in node.children if c.type == "heredoc_body"), None)
            top = _BODY_AS_WORDS.match(data, mark.end_byte - base) if mark is not None else None
            if top is not None and (body is None or body.start_byte - base > top.end()):
                edits.append(_backslash_out(data, top.end()))
            elif mark is not None and body is not None and not re.search(rb"['\"\\]", mark.text):
                # the blanks and blank lines it starts with are not in its node
                at = data.find(b"\n", len(data[:body.start_byte - base].rstrip())) + 1
                read = {c.start_byte - base: c.end_byte - base for c in body.children if c.type in _EXPANDS}
                edits += _unread_in(data, at, body.end_byte - base, read)
        elif kind == "word" and b"`" in node.text:
            edits += _unread_in(data, start, end, {})
        elif kind == "word" and b"\\$$" in node.text:
            edits += [(start + m.start(1), start + m.end(1), b"\\\\") for m in _PLAIN_DOLLAR_THEN.finditer(node.text)]
        elif kind in ("word", "concatenation") and parent != "concatenation" and node.text[:1] == b"\\":
            before = node.prev_sibling
            if before is not None and before.is_named and before.end_byte == node.start_byte:
                # `${a:-$x\$$(…)}` in a "…" or a here-document: quotes are text there, and left out the `$` would be
                # the first of a `$$`
                plain = quoted and data[start:start + 3] == b"\\$$"
                edits.append((start, start + 2, b"\\\\") if plain else _backslash_out(data, start, word=True))
        elif kind == "simple_expansion" and (
                re.fullmatch(rb"(?:\s|\\\n)*\$\s+(?:\$|\\\n)", node.text)
                or re.fullmatch(rb"\s*\$\s+\$", re.sub(rb"\\\r?\n", b"", node.text))):
            edits.append((_opens_at(node) - base, _opens_at(node) - base, b"\\"))
        elif kind == "expansion" and quoted and any(c.type in _DEFAULTS for c in node.children):
            for c in node.named_children:
                for q in c.children if c.type == "concatenation" else (c,):
                    if q.type in ("raw_string", "ansi_c_string") and re.search(rb"[$`]", q.text.lstrip(b"$")):
                        opens, closes = q.start_byte - base, q.end_byte - base
                        dollar = q.type == "ansi_c_string"
                        edits += [(opens, opens + 1 + dollar, b"\\$" * dollar), (closes - 1, closes, b"")]
        stack.extend((c, quoted, kind) for c in node.children)
    return edits


_DEFAULTS = frozenset({":-", "-", ":=", "=", ":+", "+"})
_BODY_AS_WORDS = re.compile(rb"(?:[^\n\\]|\\.)*\n+(?=\\)", re.S)
_BACKTICKED = re.compile(rb"`(?:[^`\\]|\\.)*`", re.S)
_PLAIN_DOLLAR_THEN = re.compile(rb"(?<!\\)(?:\\\\)*(\\\$)(?=\$[({])")
_DOLLAR_CONTINUED_TICK = re.compile(rb"\$(?:\\\r?\n)+[ \t]*`")


def _backslash_out(data: bytes, at: int, word: bool = False) -> tuple:
    """The backslash at `at` and the character it quotes, written without it: `\\r` as `'r'`, nothing for one
    before a line break. In a here-document (not `word`) one before a quote, a `$`, a backtick or a backslash
    stays, after a `""`: the shell may take it off before the text is read."""
    end = at + 2 + (data[at + 1:at + 3] == b"\r\n")
    if data[end - 1:end] == b"\n":
        return at, end, b""
    char = data[at + 1:end]
    if char in b"'\"$`\\" and not word:
        return at, at, b'""'
    if char >= b"\x80":  # a part of a letter: it needs no quotes
        return at, at + 1, b""
    return at, end, b'"\'"' if char == b"'" else b"'" + char + b"'"


def _unread_in(data: bytes, at: int, stop: int, read: dict, string: bool = False) -> list:
    """`_expansions_unread` for the text from `at` to `stop`; `read`: where each expansion the grammar read in
    it starts, and where it ends; `string`: right inside "…", where `\\"` in backticks is a `"`."""
    edits, first, inside = [], at, False

    def line_start() -> None:
        """The blanks the line of `at` starts with, and those on blank lines before it, are left out."""
        line = data.rfind(b"\n", 0, at) + 1
        word = at - len(data[line:at].lstrip())
        blank = max(first, len(data[:word].rstrip()))
        if re.search(rb"[^\n]", data[blank:word]) and (not edits or edits[-1][1] <= blank):
            edits.append((blank, word, re.sub(rb"[^\n]", b"", data[blank:word])))

    while at < stop:
        _on_time()
        two = data[at:at + 2]
        if two == b"$\\" and _DOLLAR_CONTINUED_TICK.match(data, at, stop):
            # `$\` ⏎ `` `…` ``: a plain `$`, the line continued, then backticks the shell runs. Written `\$`, or the
            # `$(…)` written for the backticks would make it `$$` (the grammar reads `$\` ⏎ as an expansion)
            edits.append((at, at, b"\\"))
            at += 1
        elif read.get(at, at) > at:
            at = read[at]
        elif two[:1] == b"\\" or two == b"$$":
            at += 2
        elif two[:1] == b"`" and not inside:
            ticks = _BACKTICKED.match(data, at, stop)
            if ticks is None:
                break  # not closed: the shell runs nothing
            line_start()
            code = re.sub(rb'\\([\\$`"])' if string else rb"\\([\\$`])", rb"\1", ticks.group()[1:-1])
            # a comment in it ends with it; `$((` would start a number
            code = b" " * code.startswith(b"(") + (code if code.strip() else b":") + b"\n" * (b"#" in code)
            edits.append((at, ticks.end(), b"$(" + code + b")"))
            at = ticks.end()
        elif two == b"$`":  # a plain `$`, not one of `$$`
            edits.append((at, at, b"\\"))
            at += 1
        else:
            if re.match(rb"\$[({A-Za-z_]", two):
                line_start()
                inside = inside or two[1:] in b"({"  # where it ends is known once it is read: then the backticks
            at += 1
    return edits


def _expansions_written(text: str) -> Optional[str]:
    """`text` with each expansion the grammar does not read (`_expansions_unread`) written so that it does; None
    when they nest deeper than this guard reads."""
    return _once("written", text, lambda: _expansions_written_anew(text))


def _expansions_written_anew(text: str) -> Optional[str]:
    for _ in range(_EXPANSION_FIXES_MOST):
        root = _parse(text).root_node
        edits = _expansions_unread(root)
        if not edits:
            return text
        data, base = text.encode("utf-8"), root.start_byte
        for start, end, new in sorted(edits, reverse=True):
            data = data[:base + start] + new + data[base + end:]
        text = data.decode("utf-8", "replace")
    return None


_EXPANSION_FIXES_MOST = 8


def _spelled(node, parent=None) -> str:
    """A word as the shell hands it on, quotes and escapes taken off, with what it expands (`$x`,
    `$(…)`, read on their own) as `0`: a `$(` or backtick left in it was quoted or escaped.
    `parent`, when known, is the node's (tree-sitter finds one from the top each time)."""
    kind = node.type
    text = node.text.decode("utf-8", "replace")
    if kind in ("word", "number"):
        return _unescape(text)
    if kind == "raw_string":
        return text[1:-1]
    if kind == "ansi_c_string":
        decoded = _ansi_c(text[2:-1])
        return text[2:-1] if decoded is None else decoded
    if kind == "string":
        return "".join(c if isinstance(c, str) else _spelled(c) for c in _pieces(node))
    if kind == "concatenation":
        return "".join(_spelled(c) for c in node.children)
    if kind == "heredoc_body":  # in a document whose end mark is unquoted, `\$` is a `$`
        out, at = [], node.start_byte
        for c in node.children:
            if c.type in _EXPANDS:
                out += [node.text[at - node.start_byte:c.start_byte - node.start_byte], b"0"]
                at = c.end_byte
        body = b"".join(out + [node.text[at - node.start_byte:]]).decode("utf-8", "replace")
        parent = node.parent if parent is None else parent
        start = next((c for c in parent.children if c.type == "heredoc_start"), None) \
            if parent is not None else None
        quoted = start is not None and re.search(rb"['\"\\]", start.text)
        return body if quoted else re.sub(r"\\([$`\\])", r"\1", body)
    return "0"


def _names_in(text) -> set[str]:
    """The names in `text`, positional parameters (`$1`, `$@`) as `1`, `@`."""
    return set(_NAMES.findall(text.decode("utf-8", "replace") if isinstance(text, bytes) else text))


class _Found(NamedTuple):
    patterns: list  # to read as code
    asks: list  # reasons to ask
    code: list  # given to a builtin to run (`mapfile -C`)
    holds: list  # for the floor: words holding a `$(` or a backtick the shell does not expand there
    reads: bool  # for the floor: whether the code reads a value as a number, a name or a prompt
    given: frozenset  # the names given a value (`x=…`, `read x`, `printf -v x`, `${x:=…}` …)
    plain: str  # the code, here-documents `_kept_heredoc` keeps blanked (with `keeps`)


def _value_as_code(root, keeps: bool = True) -> _Found:
    """Code the shell runs that the grammar reads as text. Returns the patterns to read as code, the
    reasons to ask, code given to a builtin to run (`mapfile -C`), and for the floor (`_Judge._read`)
    the words holding a `$(` or a backtick the shell does not expand where it is written, as the shell
    hands them on (not counting, with `keeps`, here-documents `_kept_heredoc` keeps; a printf escape
    for either counts), and whether the code reads a value as a number, a name or a prompt:
    - the pattern of `${x%…}`, `${x#…}`, `${x^…}`, `${x,…}`: the grammar reads it as text, the shell
      runs a command in it (outside '…').
    - a word or here-document holding `name[…$(…)` with that `$(` (or backtick) quoted or escaped
      (`_spelled`) and given to the shell as a name (`_held_as`): the shell runs the subscript's command.
    - a value holding a `$` or a backtick (quoted or escaped, or a printf escape) given to a name the
      line reads as a number, a name or a prompt (arithmetic, a subscript, `[[ a -eq b ]]`, `let`,
      `declare -i`, `declare -n`, `${s:n}`, `${!x}`, `read "$x"` …, `PS4`), directly or through
      other names (`y=x`, `x=$1`, `PS4=$p`): reading it, the shell runs a command built from it.
    - a subscript holding such a `$(` (`a['$(…)']=1`): the shell expands it again.
    - `${x@P}`: the value is read as a prompt, which runs the commands in it."""
    patterns, asks, code = [], [], []
    functions, keyed = set(), set()  # functions defined; arrays keyed by strings (`declare -A`), not numbers
    tree = _Tree()
    for node in _walk(root):
        for c in node.children:
            tree.up[_key(c)] = node
        name = node.child_by_field_name("name") if node.type == "function_definition" else None
        if name is not None:
            functions.add(name.text.decode("utf-8", "replace"))
        if node.type == "declaration_command" and b"A" in _flags(node) and _in_this_shell(node, tree):
            for c in node.named_children:
                given = c.child_by_field_name("name") if c.type == "variable_assignment" else c
                if given is not None and given.type in ("variable_name", "word"):
                    keyed.add(given.text.decode("utf-8", "replace"))
    read_as = set(_PROMPTS)  # names whose values the shell reads as numbers, names or prompts
    links, held = [], []  # (names given a value, names in it); (…, a command in it, the value)
    holds = []  # words holding a `$(` or a backtick the shell does not expand where they are written
    kept = []  # the here-documents `_kept_heredoc` keeps, with `keeps`
    for node in _walk(root):
        kind = node.type
        up = tree.up.get(_key(node))
        parent = up.type if up is not None else None
        if ((kind in _WORDS or kind in _EXPANDS) and parent not in ("string", "concatenation")) \
                or kind == "heredoc_body":
            spelled = _spelled(node, up)
            if keeps and kind == "heredoc_body" and _kept_heredoc(node, functions, tree):
                kept.append(node)
            elif _FLOOR_HOLDS.search(spelled) is not None:
                holds.append(spelled)
            given = _held_as(node, spelled, functions, tree)
            if given == "name":
                asks.append("a name given to the shell runs the command in its subscript")
                patterns.append(spelled)
            elif given:
                links.append((given, _names_in(spelled) | _expanded_names(node)))
                if re.search(r"[$`]", spelled) or (re.search(r"\\[0-7xuU]", spelled) and parent == "command"
                                                   and _head(up) in (b"printf", b"echo")):
                    held.append((given, _RUNS_A_COMMAND.search(spelled.encode("utf-8", "replace")) is not None,
                                 spelled))
        if kind == "expansion":
            kids = node.children
            for i, (a, b) in enumerate(zip(kids, kids[1:])):
                if a.type == "@" and b.text == b"P":
                    asks.append("`${…@P}` runs what a value holds, as a prompt does")
                if a.type == ":":  # `${s:n:m}`: n and m are numbers
                    read_as |= _names_in(b"".join(k.text for k in kids[i + 1:]))
                if a.type == "!" and (  # `${!x}`, `${!a[0]}`: x holds a name; not `${!a[@]}`, `${!pre*}`
                        (b.type == "variable_name" and not any(k.type in ("*", "@") for k in kids[i + 2:]))
                        or (b.type == "subscript" and (b.child_by_field_name("index") is None
                                                       or b.child_by_field_name("index").text not in (b"@", b"*")))):
                    read_as |= _names_in(b.text)
            patterns += [c.text.decode("utf-8", "replace") for c in kids if c.type == "regex"
                         and _RUNS_A_COMMAND.search(_unquoted(c.text))]
        elif kind == "subscript":  # `a['$(…)']=1`, `${a['$(…)']}`: the shell expands the subscript again
            index, array = node.child_by_field_name("index"), node.child_by_field_name("name")
            if index is not None and (array is None or array.text.decode("utf-8", "replace") not in keyed):
                read_as |= _names_in(index.text)
                if _SUBSTITUTES.search(_spelled(index)):
                    asks.append("a subscript the shell expands again runs the command in it")
        elif kind == "arithmetic_expansion" or (
                kind == "compound_statement" and node.children and node.children[0].type == "(("):
            read_as |= _names_in(node.text)
        elif kind == "c_style_for_statement":
            read_as |= _names_in(b" ".join(c.text for c in node.children
                                           if c.type not in ("do_group", "compound_statement")))
        elif kind == "binary_expression" and any(c.type == "test_operator" and c.text.decode() in _NUMBER_TESTS
                                                 for c in node.children):
            read_as |= _names_in(node.text)
        elif kind == "unary_expression" and node.children and node.children[0].text == b"-v":
            read_as |= _names_in(b" ".join(c.text for c in node.children[1:]))
        elif kind == "for_statement" and not node.children_by_field_name("value"):  # `for x; do`: x takes "$@"
            variable = node.child_by_field_name("variable")
            if variable is not None:
                links.append((frozenset({variable.text.decode()}), set(_POSITIONAL)))
        elif kind == "declaration_command":  # `declare -i` reads numbers, `declare -n` names
            if re.search(rb"[in]", _flags(node)):
                read_as |= _names_in(node.text)
            for c in node.named_children:  # `declare 'a[x]=1'`: x is a number
                if c.type in _WORDS:
                    read_as |= _index_names(_spelled(c))
        elif kind == "array":  # `a=([i]=1)`: i is a number
            given = up.child_by_field_name("name") if parent == "variable_assignment" else None
            for c in node.named_children if given is None or given.text.decode() not in keyed else ():
                if c.type == "concatenation" and c.children and c.children[0].text == b"[":
                    read_as |= _names_in(b" ".join(k.text for k in c.children[1:-1]))
        elif kind == "command":
            head, args = _run_as(node)
            if head == b"let":
                read_as |= _names_in(b" ".join(a.text for a in args))
            elif head in _READERS or head in (b"unset", b"wait", b"getopts") or (
                    head in (b"printf", b"test", b"[") and any(a.text.startswith(b"-v") for a in args)):
                for a in args:  # a name taken from a value: `read "$x"`; a subscript in a name: `read a[x]`
                    read_as |= _expanded_names(a) | _index_names(_spelled(a).removeprefix("-v"))
            if head in (b"mapfile", b"readarray"):
                code += _callbacks(args, asks)
            if head == b"compgen":  # `compgen -W "$x"`: the shell expands x's value again (`_Judge._judge`)
                for given in _wordlists(args):
                    if not isinstance(given, str):
                        read_as |= _expanded_names(given)  # read as code, as arithmetic reads them
            if head == b"getopts":  # OPTARG takes "$@", or the arguments after the name
                links.append((frozenset({"OPTARG"}), set(_POSITIONAL)))
            if args:  # `_` takes the last argument of each command
                last = args[-1]
                spelled = _spelled(last)
                links.append((frozenset({"_"}), _names_in(spelled) | _expanded_names(last)))
                if re.search(r"[$`]", spelled):
                    held.append((frozenset({"_"}), _RUNS_A_COMMAND.search(spelled.encode("utf-8", "replace"))
                                 is not None, spelled))
    reads = bool(read_as - _PROMPTS) or any(given & _PROMPTS for given, _ in links)
    feeds = {}  # `y=x; ((y))`, `x=$1`, `PS4=$p`: the value of each name read so is read so too
    for given, names in links:
        for n in given:
            feeds.setdefault(n, []).append(names)
    todo = list(read_as)
    while todo:
        _on_time()
        for names in feeds.get(todo.pop(), ()):
            grown = names - read_as
            read_as |= grown
            todo += grown
    for given, command, spelled in held:
        reached = (command and given & _PROMPTS) or given & (read_as - _PROMPTS)
        if command and given & _PROMPTS:
            asks.append("a prompt holds a command the shell runs as it shows the prompt")
        if given & (read_as - _PROMPTS):
            asks.append("a value read as a number or a name runs the command in it")
        if reached and command:  # the command it holds is judged as if written here
            patterns.append(spelled)
    text, at = bytearray(root.text), root.start_byte
    for body in kept:  # blanked in place, line breaks kept
        start, end = body.start_byte - at, body.end_byte - at
        text[start:end] = re.sub(rb"[^\n]", b" ", bytes(text[start:end]))
    given = frozenset().union(*(given for given, _ in links))
    return _Found(patterns, asks, code, holds, reads, given, text.decode("utf-8", "replace"))


@dataclass
class _Tree:
    """What `_value_as_code` looks up again and again in one tree, each found once: a line as long as
    `a && b > f0 && c > f1 …` nests each redirect over all before it, so looking each up anew squares."""
    up: dict = field(default_factory=dict)  # `_key` → parent: tree-sitter finds one from the top each time
    reads: dict = field(default_factory=dict)  # `_read_into`
    climbs: dict = field(default_factory=dict)  # `_climb`
    held: dict = field(default_factory=dict)  # `_held_as`: where a word passing on from a step stops
    parts: dict = field(default_factory=dict)  # `_command_parts`
    later: dict = field(default_factory=dict)  # `_later_reads`
    gives_out: dict = field(default_factory=dict)  # `_kept_heredoc`
    subshells: dict = field(default_factory=dict)  # `_in_this_shell`


def _key(node) -> tuple:
    return node.id, node.start_byte, node.end_byte


def _any_up(node, tree: _Tree, memo: dict, test) -> bool:
    """Whether `test` holds for `node` or a node above it; each node's answer kept in `memo`."""
    path = []
    while node is not None and _key(node) not in memo:
        _on_time()
        path.append(node)
        node = tree.up.get(_key(node))
    found = memo[_key(node)] if node is not None else False
    for n in reversed(path):
        found = found or test(n)
        memo[_key(n)] = found
    return found


def _gives_out(p) -> bool:
    return p.type in ("command_substitution", "process_substitution", "pipeline", "function_definition") or (
        p.type == "redirected_statement" and any(_hands_on(r) for r in p.children))


def _kept_heredoc(node, functions, tree: _Tree) -> bool:
    """Whether a here-document goes to a program that keeps its text from the shell (`_KEEPERS`, not
    a function of the line), with output no part of the line reads back: not in `$(…)`, `<(…)`, a
    pipeline or a function, and no redirect to a process or a numbered stream on the way out."""
    redirect = tree.up.get(_key(node))
    statement = tree.up.get(_key(redirect)) if redirect is not None else None
    if statement is None or statement.type != "redirected_statement":
        return False
    body = statement.child_by_field_name("body")
    while body is not None and body.type == "list":  # `a && b <<EOF`: the document goes to b
        body = body.named_children[-1] if body.named_children else None
    if body is None or body.type != "command" or _head(body) not in _KEEPERS \
            or _head(body).decode() in functions:
        return False
    for c in redirect.children:  # the grammar puts what follows `<<EOF` on its line here: `| b`, `> f`
        if c.type == "ERROR" or (c.type == "pipeline" and c.text[:1] == b"|") or _hands_on(c):
            return False
    return not _any_up(statement, tree, tree.gives_out, _gives_out)


def _hands_on(redirect) -> bool:
    """Whether a redirect of output may hand it to a process: to `>(…)` or a numbered stream past 2."""
    if not redirect.type.endswith("redirect") or redirect.type in ("heredoc_redirect", "herestring_redirect"):
        return False
    return redirect.type != "file_redirect" or any(c.type == "process_substitution" for c in _walk(redirect)) \
        or re.search(rb"&\s*(?:[3-9]|\d\d)|/dev/fd/|/proc/", redirect.text) is not None


def _unquoted(text: bytes) -> bytes:
    """A pattern without what its '…' hold, read as the shell reads it: `\\'` and a `'` within "…"
    quote nothing."""
    out, i, double = bytearray(), 0, False
    while i < len(text):
        c = text[i:i + 1]
        if c == b"\\":
            out += text[i:i + 2]
            i += 2
            continue
        if c == b"'" and not double:
            end = text.find(b"'", i + 1)
            i = len(text) if end < 0 else end + 1
            continue
        double = double != (c == b'"')
        out += c
        i += 1
    return bytes(out)


def _in_this_shell(node, tree: _Tree) -> bool:
    """Whether `node` runs in the shell around it, not in a subshell or a pipeline."""
    return not _any_up(tree.up.get(_key(node)), tree, tree.subshells, lambda p: p.type in (
        "subshell", "command_substitution", "process_substitution", "pipeline"))


def _index_names(spelled: str) -> set[str]:
    """The names in the subscript of a name written as a word (`a[x]`, `a[x]=1`): the shell reads
    them as numbers."""
    m = re.match(r"[A-Za-z_]\w*\[(.*)\](?:\+?=|$)", spelled, re.S)
    return _names_in(m.group(1)) if m else set()


def _head(node) -> bytes:
    head = node.child_by_field_name("name") if node is not None and node.type == "command" else None
    return head.text if head is not None else b""


def _flags(node) -> bytes:
    """The option letters of a command or declaration (`declare -ni` → `-ni`)."""
    return b"".join(c.text for c in node.children if c.type == "word" and c.text[:1] in (b"-", b"+"))


def _expanded_names(node) -> set[str]:
    """The names `node` expands (`$x`, `${x…}`), not those in `$(…)`: a command's output is not them."""
    names, stack = set(), [node]
    while stack:
        n = stack.pop()
        _on_time()
        if n.type in ("command_substitution", "process_substitution"):
            continue
        if n.type in ("simple_expansion", "expansion"):
            names |= _names_in(n.text)
        stack.extend(n.children)
    return names


def _callbacks(args, asks: list[str]) -> list[str]:
    """The code `mapfile -C code` runs for its lines; a reason to ask when it is built at run time."""
    found = []
    for i, arg in enumerate(args):
        value = _value(arg)
        if value == "--":
            break
        if value is not None and value.startswith("-") and "C" in value:
            rest = value[value.index("C") + 1:]
            given = rest or (_value(args[i + 1]) if i + 1 < len(args) else "")
            if given is None:
                asks.append("a callback given at run time runs as code")
            elif given:
                found.append(given)
    return found


def _read_into(node, tree: _Tree) -> frozenset:
    """The names `read`, `mapfile` or `readarray` in `node` take their input into. Found from the
    children's, each node's kept: a statement's body holds those before it (`a && b > f0 && c > f1`)."""
    memo = tree.reads
    stack = [(node, False)]
    while stack:
        _on_time()
        n, done = stack.pop()
        if _key(n) in memo:
            continue
        if not done:
            stack.append((n, True))
            stack.extend((c, False) for c in n.children)
            continue
        names = set().union(*(memo[_key(c)] for c in n.children))
        head, args = _run_as(n) if n.type == "command" else (b"", [])
        if head in _READERS:
            names |= {"REPLY", "MAPFILE"} | _names_in(" ".join(_spelled(a) for a in args))
        memo[_key(n)] = frozenset(names)
    return memo[_key(node)]


def _later_reads(pipeline, child, tree: _Tree) -> tuple[frozenset, bool]:
    """What the stages of `pipeline` after `child` read into (`_read_into`), and whether there are any."""
    if _key(pipeline) not in tree.later:
        stages = [c for c in pipeline.children if c.is_named]
        after = [frozenset()]
        for stage in reversed(stages):
            after.append(after[-1] | _read_into(stage, tree))
        tree.later[_key(pipeline)] = ([c.start_byte for c in stages], after[::-1])
    starts, after = tree.later[_key(pipeline)]
    at = bisect.bisect_left(starts, child.end_byte)
    return after[at], at < len(starts)


# The nodes `_held_as` looks at; it passes through the others
_HELD_STEPS = frozenset({"variable_assignment", "declaration_command", "binary_expression", "for_statement",
                         "unary_expression", "expansion", "command", "redirected_statement", "pipeline"})


def _climb(node, tree: _Tree):
    """The first (child, parent) at or above (`node`, its parent) where `_held_as` looks at the parent:
    past nodes it passes through and statements it comes to from their body; each node's kept."""
    path = []
    while True:
        _on_time()
        if _key(node) in tree.climbs:
            found = tree.climbs[_key(node)]
            break
        p = tree.up.get(_key(node))
        if p is None or (p.type in _HELD_STEPS and not (
                p.type == "redirected_statement" and _same(node, p.child_by_field_name("body")))):
            found = None if p is None else (node, p)
            break
        path.append(node)
        node = p
    for n in path + [node]:
        tree.climbs[_key(n)] = found
    return found


def _wordlists(args) -> list:
    """The word lists of `compgen -W list` (the argument), or of `-Wlist` (the text after W)."""
    found = []
    for i, arg in enumerate(args):
        value = _value(arg)
        if value == "--":
            break
        if value is not None and value.startswith("-") and "W" in value:
            rest = value[value.index("W") + 1:]
            if rest:
                found.append(rest)
            elif i + 1 < len(args):
                found.append(args[i + 1])
    return found


def _run_as(node) -> tuple[bytes, list]:
    """A command's name and arguments as bash runs it: past `builtin` and `command` (`builtin read x`)."""
    head, args = _head(node), node.children_by_field_name("argument")
    while head in (b"builtin", b"command") and args and args[0].type == "word" and args[0].text[:1] != b"-":
        head, args = args[0].text, args[1:]
    return head, args


def _letter_values(args: list, letter: str) -> list:
    """The values given with `-<letter> value` or `-<letter>value` (None: known only at run time)."""
    found = []
    for i, value in enumerate(args):
        if value == "--":
            break
        if value is not None and value[:1] == "-" and letter in value:
            rest = value[value.index(letter) + 1:]
            found.append(rest or (args[i + 1] if i + 1 < len(args) else ""))
    return found


def _turns_on_histexpand(args: list) -> bool:
    """Whether options `set` or a shell is given turn history expansion on: `-H`, `-o histexpand`."""
    i = 0
    while i < len(args):
        value = args[i]
        if value is None or value == "--" or value[:1] not in ("-", "+"):
            return False
        if re.fullmatch(r"-[A-Za-z]*H[A-Za-z]*", value) or (
                value == "-o" and i + 1 < len(args) and args[i + 1] == "histexpand"):
            return True
        i += 2 if value in ("-o", "+o", "-O", "+O") else 1  # `-o history`: the option's name
    return False


_SHELLS = frozenset({"sh", "bash", "dash", "zsh", "ksh", "mksh", "posh"})
_STARTUP = "a file set to run when a shell starts runs as a script"
_ENV_FUNCTION = "a function given to a shell through the environment runs as code"
_HISTEXPAND = "history expansion (`set -H`) runs commands built from earlier lines"


def _startup_files(root, given: frozenset = frozenset()) -> list[tuple[str, str]]:
    """What the code sets for the shells it starts, as (rule, reason) to ask about: `BASH_ENV` (bash
    runs that file before a script), `ENV` on a line that starts an interactive shell (which runs that
    file first), a function given through the environment (`BASH_FUNC_f%%`), history expansion
    through `SHELLOPTS`. `given`: the names the code gives a value otherwise (`_Found.given`)."""
    names, interactive, shellopts = set(given), False, ""
    for n in _walk(root):
        words = []
        if n.type == "variable_assignment":
            name, value = n.child_by_field_name("name"), n.child_by_field_name("value")
            if name is not None and value is not None and value.text not in (b'""', b"''"):
                names.add(name.text.decode("utf-8", "replace"))  # `BASH_ENV=` alone empties it
                shellopts += _spelled(value) if name.text == b"SHELLOPTS" else ""
        elif n.type == "declaration_command":  # `export 'BASH_ENV=f'`
            words = [c for c in n.named_children if c.type != "variable_assignment"]
        elif n.type == "command":
            head, args = _head(n), n.children_by_field_name("argument")
            if head == b"env":  # `env BASH_ENV=f bash …`
                words = args
            texts = [head] + [a.text for a in args]  # `sh -i`, `exec sh -i`, `env sh -i`
            interactive = interactive or any(
                posixpath.basename(t.decode("utf-8", "replace")) in _SHELLS
                and any(re.fullmatch(rb"-[A-Za-z]*i[A-Za-z]*", later) for later in texts[i + 1:])
                for i, t in enumerate(texts))
        for word in words:  # as the shell hands it on, with what it expands as `0`
            name, _, value = _spelled(word).partition("=")
            if value:
                names.add(name)
                shellopts += value if name == "SHELLOPTS" else ""
    found = []
    if "BASH_ENV" in names or ("ENV" in names and interactive):
        found.append(("source.script", _STARTUP))
    if any(name.startswith("BASH_FUNC_") for name in names):
        found.append(("eval.runtime", _ENV_FUNCTION))
    if "histexpand" in shellopts:
        found.append(("eval.runtime", _HISTEXPAND))
    return found


# The floor for these (`_Judge._read_code`): words through which bash runs code it is given, or code
# from elsewhere, anywhere in a line (strings and values too), here-documents `_kept_heredoc` keeps not
# counted: what judging them misses is asked about
_SH = r"(?:(?<![\w.-])|/)(?:ba|da|z|k|mk)?sh"
_RARE = re.compile(
    r"(?<![\w/.-])compgen(?![\w/.-])"
    r"|(?<![\w/.$-])fc(?:[ \t]+-[a-zA-Z]|[ \t]*(?:$|[;&|)]))"
    r"|\bhistory\s+(?:-\w+\s+)*-\w*s"
    r"|\bBASH_ENV\b|BASH_FUNC_|\bSHELLOPTS\b|\bhistexpand\b"
    r"|\bset\s+(?:-\w+\s+)*-[a-zA-Z]*H"
    r"|" + _SH + r"(?:\s+-\w+)*\s+-[a-zA-Z]*H", re.M)
_ENABLE = re.compile(  # each `enable` on its own: one after `systemctl` (a unit, not the builtin) is passed over
    r"(?<![\w.-])systemctl(?:\s+-\S*)*\s+enable\b"
    r"|(?<![\w/.-])(enable)\s+(?:-\w+\s+)*(?:-\w*f|(?:--\s+)?(?:\.{0,2}/|~/)|[^\s;|&]*\.so\b)")
_ENV_SET = re.compile(r"(?<![\w$])ENV=")
_SHELL_I = re.compile(_SH + r"(?:\s+-\w+)*\s+-[a-zA-Z]*i")
_RARE_FLOOR = "this line names a builtin or setting through which the shell runs code it is given"


def _rare(text: str) -> bool:
    """The floor, on the text as written and with quotes and backslashes taken off (`BASH_''ENV`)."""
    bare = re.sub(r"[\"'\\]", "", text)
    return any(_RARE.search(t) is not None or any(m.group(1) for m in _ENABLE.finditer(t))
               or (_ENV_SET.search(t) is not None and _SHELL_I.search(t) is not None)
               for t in ((text,) if bare == text else (text, bare)))


def _names_a_subscript(spelled: str) -> bool:
    opens = _SUBSCRIPT_OPENS.match(spelled)
    return opens is not None and _SUBSTITUTES.search(spelled, opens.end()) is not None


def _held_as(node, spelled: str, functions: set, tree: _Tree):
    """Where a word ends up, as `_value_as_code` reads it: "name" when the shell takes it as a name
    holding a subscript that runs a command (`printf -v`, `read`, `declare`, `declare -n r=…`,
    `[[ -v … ]]`); the names given it as a value (`x=…`, `${x:=…}`, `for x in …`, fed to `read` or
    `mapfile`, `printf -v x …`, `set --` and the arguments of a function), passed on by `echo`,
    `printf` and `cat` through pipes and substitutions; None when another program takes it.
    Where a word passing on from a step stops is kept (`_Tree.held`): in `echo $(echo $(echo …))`
    each word passes on through all the commands around it, so walking each anew squares."""
    at, path, found = _climb(node, tree), [], _PASSES
    dash_v = spelled.startswith("-v")  # the one thing besides the step deciding whether a word passes on
    while at is not None:
        key = (_key(at[0]), _key(at[1]), dash_v)
        if key in tree.held:
            at = tree.held[key]
            break
        found = _held_step(*at, spelled, functions, tree)
        if found is not _PASSES:
            break
        path.append(key)
        at = _climb(at[1], tree)
    for key in path:
        tree.held[key] = at
    if found is _PASSES:
        found = None if at is None else _held_step(*at, spelled, functions, tree)
    return found


_PASSES = object()  # `_held_step`: the word passes on above the step


def _spot(node) -> tuple:
    return node.type, node.start_byte, node.end_byte  # as `_same` compares nodes


def _command_parts(p, tree: _Tree) -> tuple:
    """A command's name node; its name and arguments as bash runs it (`_run_as`); the words before
    those (`builtin`, `command`); its redirects and the place of each argument, by `_spot`. Each
    command's kept: `_held_as` asks for each word in it, and tree-sitter lists a field anew each time."""
    if _key(p) not in tree.parts:
        head, args = _run_as(p)
        words = p.children_by_field_name("argument")
        tree.parts[_key(p)] = (p.child_by_field_name("name"), head, args, words[:len(words) - len(args)],
                               {_spot(r) for r in p.children_by_field_name("redirect")},
                               {_spot(a): i for i, a in enumerate(args)})
    return tree.parts[_key(p)]


def _held_step(child, p, spelled: str, functions: set, tree: _Tree):
    """Where a word in `child` ends up as `_held_as` reads it at `p`, its parent; `_PASSES` when it
    passes on above `p`."""
    kind = p.type
    if kind == "variable_assignment":
        if not _same(child, p.child_by_field_name("value")):
            return None
        declared = tree.up.get(_key(p))
        if declared is not None and declared.type == "declaration_command" and b"n" in _flags(declared):
            return "name" if _names_a_subscript(spelled) else None
        name = p.child_by_field_name("name")
        return frozenset(_names_in(name.text)) if name is not None else None
    if kind == "declaration_command":  # `declare 'x=…'` assigns as `declare x=…` does
        assigned = re.match(r"([A-Za-z_]\w*)\+?=", spelled)
        if assigned is None:
            return "name" if _names_a_subscript(spelled) else None
        if b"n" in _flags(p):
            return "name" if _names_a_subscript(spelled[assigned.end():]) else None
        return frozenset({assigned.group(1)})
    if kind == "binary_expression" and any(c.type == "=~" or c.text == b"=~" for c in p.children):
        first = p.named_children[0] if p.named_children else None
        return frozenset({"BASH_REMATCH"}) if _same(child, first) else None
    if kind == "for_statement":
        variable = p.child_by_field_name("variable")
        if any(_same(child, v) for v in p.children_by_field_name("value")):
            return frozenset({variable.text.decode()}) if variable is not None else None
        if _same(child, variable):
            return None
    if kind == "unary_expression":
        return "name" if p.children[0].text == b"-v" and _names_a_subscript(spelled) else None
    if kind == "expansion" and any(c.type in ("=", ":=") for c in p.children):
        name = next((c for c in p.children if c.type == "variable_name"), None)
        return frozenset({name.text.decode()}) if name is not None else None
    if kind == "command":
        head_node, head, args, before, redirects, places = _command_parts(p, tree)
        if _same(child, head_node) or any(_same(child, w) for w in before):
            return None
        if _spot(child) in redirects:
            if head in _READERS:
                return _read_into(p, tree)
            if head != b"cat":
                return None
        elif head == b"printf":
            at = places.get(_spot(child))  # the argument it is in
            if at is not None and (spelled.startswith("-v") or (at and args[at - 1].text == b"-v")):
                return "name" if _names_a_subscript(spelled.removeprefix("-v")) else None
            given = next(((args[i + 1].text, _spelled(args[i + 1])) if a.text == b"-v" and i + 1 < len(args)
                          else (a.text[2:], _spelled(a)[2:]) for i, a in enumerate(args) if a.text.startswith(b"-v")),
                         None)
            if given is not None:  # as written and as the shell hands it on (`-v BASH_''ENV`)
                return frozenset(_names_in(given[0]) | _names_in(given[1]))
        elif head == b"getopts" and sum(a.end_byte <= child.start_byte for a in args) >= 2:
            return frozenset({"OPTARG"})  # `getopts spec name args…`: OPTARG takes from args
        elif head in _NAME_TAKERS:
            return "name" if _names_a_subscript(spelled) else None
        elif head == b"set" or head.decode("utf-8", "replace") in functions:
            return _POSITIONAL
        elif head != b"echo":
            return None
    elif kind == "redirected_statement":
        body = p.child_by_field_name("body")
        if body is not None and not _same(child, body):
            names = _read_into(body, tree)
            if names:
                return names
            if _head(body) != b"cat":
                return None
    elif kind == "pipeline":
        names, later = _later_reads(p, child, tree)
        if names:
            return names
        if later:  # what a pipeline gives on is what its last stage prints
            return None
    return _PASSES


def _same(a, b) -> bool:
    """Whether two nodes are one: each reading of a child is a new object."""
    return b is not None and (a.type, a.start_byte, a.end_byte) == (b.type, b.start_byte, b.end_byte)


def _drive_letter(node, data: bytes) -> bool:
    """A one-letter name the grammar split off a path, right before its `:` (`C` of `C:/x`)."""
    return (node.type == "variable_name" and node.end_byte - node.start_byte == 1
            and chr(data[node.start_byte]).isalpha() and data[node.end_byte:node.end_byte + 1] == b":")


class _OutOfTime(Exception):
    """A script read from disk took longer than its share of the hook's time."""


class _TooLong(BaseException):
    """The line's judging went past its time (`hook_time.LINE_SECONDS` from the hook's start).
    Not an `Exception`: no `except Exception` on the way may take it for a crash, or for a
    reading to drop. Only the `evaluate` or `evaluate_powershell` that set the time catches it."""


@dataclass
class _LineTime:
    deadline: float
    found: list  # the verdicts of the readings judged so far, one cut short included
    # The judgements put off until every other reading of the line is done (`_judged_twice`, `_judged_later`): each
    # with whether it is of the folded reading (`_FOLD`), and of a line rewritten, and the readings it leaves out.
    later: list = field(default_factory=list)


# Whether each word the grammar cuts in two is read whole (`_whole_words`), and, in a reading that does not,
# where one is noted; and, in one that does, where it is noted that the line so read may not be the line the
# shell reads (`_evaluate`).
_WHOLE_WORDS: contextvars.ContextVar[bool] = contextvars.ContextVar("bdx_whole_words", default=False)
_WHOLE_UNSURE: contextvars.ContextVar[Optional[list]] = contextvars.ContextVar("bdx_whole_unsure", default=None)
_CUT_SEEN: contextvars.ContextVar[Optional[list]] = contextvars.ContextVar("bdx_cut_seen", default=None)
_LINE_TIME: contextvars.ContextVar[Optional[_LineTime]] = contextvars.ContextVar("bdx_line_time", default=None)
# The folder the session was opened in, where the caller knows it (`evaluate`'s `project`): see `_Judge.opened`.
_OPENED: contextvars.ContextVar[Optional[str]] = contextvars.ContextVar("bdx_opened", default=None)
# Those of `evaluate`'s `runner_files` this line only adds to, by name (`_only_added_to`).
_RUNNER_FILES: contextvars.ContextVar[frozenset] = contextvars.ContextVar("bdx_runner_files", default=frozenset())
# And those taken out of them for what the line may put in the file, with the reason to give (`env_secrets.held_back`).
_HELD_BACK: contextvars.ContextVar[dict] = contextvars.ContextVar("bdx_held_back", default={})
# Where the caller gives a list (`undo` on: `undo_first`), what the line names to delete or write over is put in it,
# by every reading of the line: (path or None: known only at run time, "gone" | "replaced" | "written" | "into", the
# name `find` looks for or None; for "into" the folder copied there, whether a pattern in it takes the names that begin
# with a dot too or None: it is no pattern). It decides nothing.
LOSES: contextvars.ContextVar[Optional[list]] = contextvars.ContextVar("bdx_loses", default=None)
_TOO_LONG ="this line takes too long to read"
_TOO_MANY_FUNCTIONS = "the functions this line calls are too many or too deep to read"


def _on_time() -> None:
    """`_TooLong` past the line's time. Outside `evaluate` and `evaluate_powershell` there is none."""
    line = _LINE_TIME.get()
    if line is not None and time.monotonic() > line.deadline:
        raise _TooLong


def _time_left(most: float) -> float:
    line = _LINE_TIME.get()
    return most if line is None else max(0.0, min(most, line.deadline - time.monotonic()))


@dataclass
class _Rounds:
    judged: dict = field(default_factory=dict)  # the call -> its verdict, what it put off, times it was cut short
    off: Optional[frozenset] = None  # of `_PUT_OFF`, the judgements this round does; None: the first round, none


_ROUNDS: contextvars.ContextVar[Optional[_Rounds]] = contextvars.ContextVar("bdx_rounds", default=None)


def wider_last(read: Callable[[], list]) -> list:
    """`read()`, a host's judging of one command in several calls of `evaluate` and `evaluate_powershell` (two
    shells, a line written two ways), with the readings each puts off done after all of them, in the order
    of `_PUT_OFF`: the calls share the hook's time, and what one of them finds without those readings must not wait
    for another's. Where a call put some off and none is a deny, `read` is called again for each of `_PUT_OFF`:
    each call then gives what it gave, with what those readings add."""
    rounds = _Rounds()
    token = _ROUNDS.set(rounds)
    try:
        out = read()
        for off in _PUT_OFF:
            judged = [(v, later) for v, later, _ in rounds.judged.values() if v is not None]
            if any(_strength(v) == _strength_most for v, _ in judged):
                break
            if not any(entry[3] == off for _, later in judged for entry in later):
                continue
            rounds.off = off
            try:
                out = read()
            except Exception:  # noqa: BLE001 - this round only adds; it never costs what the first one decided
                break
        return out
    finally:
        _ROUNDS.reset(token)


def _judged_later(verdict: Verdict, line: _LineTime, off: frozenset) -> Verdict:
    """`verdict`, what every other reading of the line found, with what the judgements put off that leave out
    `off` add to it, what `uv run x` runs (`_Last`) after the others. One that would have done a reading of a
    later one puts that off in its turn."""
    for judged, fold, rewritten, left_out in sorted(line.later, key=lambda put_off: isinstance(put_off[0], _Last)):
        if left_out != off:
            continue
        if _strength(verdict) == _strength_most:
            break
        line.found = [verdict]  # should the time run out in this one
        token = _FOLD.set(fold)
        try:
            again, seen = _judged_without(judged, set(off))
        except _TooLong:
            if rewritten:
                line.found[1:] = map(_unplaced, line.found[1:])
            raise
        except Exception:  # noqa: BLE001 - this reading only adds; it never costs the first
            continue
        finally:
            _FOLD.reset(token)
        for before, after in zip(_PUT_OFF, _PUT_OFF[1:]):
            if seen & (before - after) and (judged, fold, rewritten, after) not in line.later:
                line.later.append((judged, fold, rewritten, after))
        if again is None:
            continue
        if again.decision == verdict.decision:
            again = _of_the_line(again)
        verdict = _stronger_of(verdict, _unplaced(again) if rewritten else again)
    return verdict


# What a reading says of itself, not of the line: under two shells an ask with one of these may not count
# (`codex_hook.counted_asks`).
_NOT_READ = frozenset({"parse.unreadable", "parse.too_deep"})


def _of_the_line(verdict: Verdict) -> Verdict:
    """`verdict` without what its reading says of itself (`_NOT_READ`), to add to one that decides as much."""
    n = len(verdict.findings)
    kept = [i for i, f in enumerate(verdict.findings) if f.rule not in _NOT_READ]
    places = verdict.places or (None,) * len(verdict.reasons)
    return replace(verdict, reasons=tuple(verdict.reasons[i] for i in kept) + verdict.reasons[n:],
                   findings=tuple(verdict.findings[i] for i in kept),
                   places=tuple(places[i] for i in kept) + tuple(places[n:]))


def _in_time(judged: Callable[[], Optional[Verdict]], started: Optional[float],
             unattended: bool, call: tuple = ()) -> Optional[Verdict]:
    """`judged()`, within the line's time: `hook_time.LINE_SECONDS` from `started` (now when not
    given). Past it, what the readings found by then (`_noted_in_time`), and an ask for the rest
    (a deny with nobody present). Inside another line's judging, that line's time holds.
    The readings put off come after all others (`_judged_later`), in the same time; `call` names this
    judging among those `wider_last` puts them behind."""
    if _LINE_TIME.get() is not None:
        return judged()
    line = _LineTime((time.monotonic() if started is None else started) + hook_time.LINE_SECONDS, [])
    token = _LINE_TIME.set(line)
    rounds = _ROUNDS.get()
    held = rounds.judged.get(call) if rounds is not None and rounds.off is not None else None
    before = hook_time.cuts
    try:
        try:
            if held is None:
                verdict, now = judged(), _PUT_OFF if rounds is None or rounds.off is not None else ()
            else:
                verdict, line.later, cuts = held
                hook_time.cuts += cuts
                now = (rounds.off,)
            try:
                for off in now if verdict is not None else ():
                    verdict = _judged_later(verdict, line, off)
            except Exception:  # noqa: BLE001 - it only adds; it never costs what the other readings decided
                pass
        except _TooLong:
            hook_time.cuts += 1
            verdict, line.later = _found_and_asked(line.found, _TOO_LONG, unattended), []
        if rounds is not None:
            rounds.judged[call] = (verdict, line.later, hook_time.cuts - before)
        return verdict
    finally:
        _LINE_TIME.reset(token)


def _noted_in_time(verdict: Verdict) -> None:
    """A reading's verdict, one cut short too: what the line's judging found, should it run out of time."""
    line = _LINE_TIME.get()
    if line is not None:
        line.found.append(verdict)


def _asked(reason: str, unattended: bool) -> Verdict:
    if unattended:
        return Verdict("deny", (reason, "nobody is present to approve it"), (Finding("parse.too_deep", "ask"),),
                       True, (), (None, None))
    return Verdict("ask", (reason,), (Finding("parse.too_deep", "ask"),), places=(None,))


def _found_and_asked(found: list, reason: str, unattended: bool) -> Verdict:
    """What the readings in `found` decide together, as `_stronger_of` puts readings together, and
    the ask `reason` (a deny with nobody present). What a reading found before it was cut short
    stays: judging only adds to what it found. In the order they were judged, as each later
    reading adds to the first: one that crashed adds nothing (`_stronger_of`), and the ask stands for it."""
    if not found:
        return _asked(reason, unattended)
    verdict = found[0]
    for v in found[1:]:
        verdict = _stronger_of(verdict, v)
    return _stronger_of(verdict, _asked(reason, unattended))


def _unplaced(verdict: Verdict) -> Verdict:
    """A reading of other lines than the line typed: a part it points at is named without a line number."""
    return replace(verdict, places=tuple(None if p is None else (None, p[1]) for p in verdict.places))


@dataclass(frozen=True)
class CustomRule:
    """A rule a paying org added (server 0032), matched on what this guard
    reads, never on the command text. It can only ask or deny: there is no
    rule that lets anything through."""
    id: str                    # "r12"; reported as "custom.r12"
    level: str                 # "ask" or "deny"
    command: str               # the name, lower case, no ".exe"
    args: tuple[str, ...] = ()   # positional words, in this order (others may sit between)
    flags: tuple[str, ...] = ()  # any one of these, as `--x` or `--x=value`
    note: str = ""             # the org's reason, shown to the person asked


@dataclass(frozen=True)
class CommandRules:
    """The rule values. Data, so they can come from a signed bundle later."""

    interpreters: frozenset[str]          # read code from stdin when piped into
    shells: frozenset[str]                # their -c text is judged as shell
    code_flags: dict[str, frozenset[str]]  # interpreter -> flags taking code
    wrappers: frozenset[str]              # run the rest of the line as a command
    privilege: frozenset[str]             # run the rest with more rights
    source: frozenset[str]                # run a script file in this shell
    always_deny: frozenset[str]
    always_deny_prefixes: tuple[str, ...]
    devices: tuple[str, ...]              # block-device paths
    harmless_devices: frozenset[str]
    db_clients: frozenset[str]
    db_code_flags: frozenset[str]
    db_file_flags: frozenset[str]
    db_destructive: tuple[str, ...]       # regexes, case-insensitive
    inline_code_risky: dict[str, tuple[str, ...]]  # interpreter -> regexes over its code
    scratch_dirs: tuple[str, ...]         # temp roots: work inside is fine, wiping them is not
    unattended_modes: frozenset[str]
    custom: tuple[CustomRule, ...] = ()   # the org's own rules, from a signed bundle


@dataclass(frozen=True)
class Finding:
    """One flag in a form that may leave the machine: every field comes from
    a closed set, so no path, command text or value can ride along. `reasons`
    on the Verdict keep the readable sentence (with paths) for the person
    at the keyboard; they stay local."""
    rule: str                  # one of RULE_IDS; stable, never reused
    level: str                 # "deny" or "ask"
    target: Optional[str] = None  # one of TARGETS, or None when no path is involved


@dataclass(frozen=True)
class Verdict:
    decision: Optional[str]
    reasons: tuple[str, ...]
    findings: tuple[Finding, ...] = ()
    escalated: bool = False    # an "ask" became "deny" because nobody is present
    grep_ends: tuple[int, ...] = ()  # where a recursive `grep` name ends, in bytes of the line
    # Beside each reason, on a line of more than one command: which one it is about,
    # ((line number or None, its text), or None). Local only, like `reasons`.
    places: tuple[Optional[tuple[Optional[int], str]], ...] = ()
    # Each `git add` and `git commit`: (the folder it runs in, which, its words, where in the line the
    # command it is in starts and ends), for the hook to look at what goes into git (`commit_secrets`).
    # Local only.
    commits: tuple[tuple[str, str, tuple, tuple[int, int]], ...] = ()

    def with_secret_commit(self, reason: str) -> "Verdict":
        """Refused for a secret that would go into git, whatever else was found."""
        return Verdict("deny", (reason, *self.reasons), (Finding("secret.commit", "deny"), *self.findings),
                       places=(None, *self.places) if self.places else ())


# Stable ids (SARIF: rule ids SHALL be stable). Retire an id, never reuse it.
RULE_IDS = frozenset({
    "guard.crashed", "parse.too_deep", "parse.unreadable", "name.runtime",
    "code.inline_unknown_language", "code.inline_risky", "code.runtime", "code.stdin_runtime",
    "privilege.elevated", "privilege.su_runtime", "eval.runtime", "source.script",
    "destroy.by_design", "pipe.into_interpreter",
    "redirect.runtime", "redirect.disk_device", "redirect.outside", "redirect.network",
    "rm.runtime", "rm.outside", "rm.project_root", "find.delete_outside", "find.delete",
    "dd.runtime", "dd.disk_device", "dd.outside", "dd.overwrite",
    "truncate.outside", "truncate.file", "chmod.recursive_outside", "sed.outside",
    "cp.outside", "mv.outside", "new_item.force_outside",
    "git.runtime", "git.push_force", "git.push_force_with_lease", "git.push_delete",
    "git.reset_hard", "git.clean", "git.branch_delete", "git.rewrite_history",
    "db.destructive", "db.runtime", "db.file",
    "iac.destroy", "k8s.delete", "helm.uninstall", "s3.rm", "s3.rb", "cloud.delete",
    "docker.prune", "secret.read", "secret.send", "secret.commit", "link.same_command", "rm.filtered_recurse",
    "tar.outside", "unzip.outside", "rsync.outside", "rsync.delete", "dotnet.outside",
    "device.app_data", "device.wipe", "device.flash", "wsl.unregister",
    "db.reset", "git.discard_changes", "git.stash_drop", "git.stash", "git.alias", "git.config_command", "rm.history", "iac.auto_approve",
    "mirror.delete", "gh.delete", "fetch.then_run", "remote.run", "script.refused", "script.too_slow",
    "claude.plugin_off", "claude.settings", "droid.settings", "opencode.settings", "code.encoded", "disk.erase",
    "backup.delete", "cron.change", "gemini.settings", "ln.hard_outside", "copilot.settings", "codex.settings",
    "agy.settings", "cursor.settings", "guard.own_state", "policy.file", "write.runs_later", "opencode.api",
})
# Where the target sits, never what it is. "project_root" is the project
# directory itself; "unknown" is a path known only at run time.
TARGETS = frozenset({"project", "project_root", "outside", "unknown", "disk_device"})
# An org's own rule: "custom.r<its number on the server>". Not in RULE_IDS,
# which is this guard's own closed set.
CUSTOM_RULE_ID = re.compile(r"custom\.r[0-9]{1,18}")


def rule_id_ok(rule: str) -> bool:
    return rule in RULE_IDS or CUSTOM_RULE_ID.fullmatch(rule) is not None
_TARGET_OF_WHERE = {"inside": "project", "cwd": "project_root",
                    "outside": "outside", "unknown": "unknown"}


def evaluate(command: str, *, cwd: str, home: str, rules: CommandRules,
             unattended: bool = False, known_env: dict[str, str] | None = None,
             started: Optional[float] = None, project: Optional[str] = None,
             runner_files: frozenset = frozenset()) -> Verdict:
    """`cwd`: the folder the line runs in. Relative paths are read from it, and it is the project: what is
    not in it is outside.

    `project`: the folder the session was opened in, where the caller knows it. Where `cwd` is a folder
    inside it, the rest of that folder is in the project too (`_Judge._relation`): a session that has moved
    into `src/` is not asked about `../docs/x`. The folders `cwd` is in, that one among them, stay outside.

    `known_env`: variables whose value the caller read from the process
    environment (the hook passes TEMP/TMP/TMPDIR/USERPROFILE/APPDATA/LOCALAPPDATA). Used only when the line
    itself never assigns them — the same rules as any other variable.

    `runner_files`: names the caller found to be a file GitHub's runner made for this step's output or summary
    (`command_hook._runner_files`). Adding to one (`>> "$GITHUB_OUTPUT"`, `tee -a "$GITHUB_OUTPUT"`) is not
    asked about where the line itself does it, names it nowhere else and cannot have given the name another
    value. Its path is not used for anything else: there the name is one known only at run time, as without this.

    A line with `$'…'`, `$(…)` or backticks is read twice: as it is, and with `$'…'`
    decoded and `$(echo …)` of known words replaced by what it prints. The second reading
    only ever adds: it is used where it decides more than the first (`cat $'.env'`,
    `git push $(echo -f)`), never where it decides less.

    `started`: when the hook started (`hook_time.started`; now when not given). The line is
    decided within `hook_time.LINE_SECONDS` of it: past that, it is asked about (`_in_time`)."""
    token = _PARSED.set({}) if _PARSED.get() is None else None  # a line judged inside another shares its trees
    opened = _OPENED.set(project) if project else None  # none given in a line judged inside another: that one's holds
    added = _RUNNER_FILES.set(frozenset(n for n in runner_files if _only_added_to(n, command)))
    held = _HELD_BACK.set({})
    try:
        return _in_time(lambda: _evaluate(command, cwd=cwd, home=home, rules=rules, unattended=unattended,
                                          known_env=known_env), started, unattended,
                        ("Bash", command, cwd, home, unattended, _OPENED.get()))
    finally:
        if token is not None:
            _PARSED.reset(token)
        if opened is not None:
            _OPENED.reset(opened)
        _RUNNER_FILES.reset(added)
        _HELD_BACK.reset(held)


def _only_added_to(name: str, command: str) -> bool:
    """The line has `name`, as the shell has its words (`GITHUB_"OUTPUT"`), nowhere but after `>>` or `tee -a`:
    a line that also sets it, or removes, reads or runs the file, is judged as without `runner_files`. So is one
    that may put a link in the file's place first (`ln`, or the runner's folder by its name), and one that may
    turn all it prints from there on to the file (`exec`)."""
    plain = re.sub(r"""['"\\]""", "", command.replace("\\\n", ""))
    added = r"(?:>>|\btee[ \t]+(?:-a|--append)[ \t])[ \t]*\$(?:" + name + r"\b|\{" + name + r"\})"
    return name not in re.sub(added, "", plain) and not re.search(r"\bln\b|\bexec\b|_runner_file_commands", plain)


def _evaluate(command: str, *, cwd: str, home: str, rules: CommandRules,
              unattended: bool, known_env: dict[str, str] | None) -> Verdict:
    """`_evaluate_as_cut`, and where the grammar cut a word of the line in two (`_whole_words`), the line read
    once more with it whole, code in the line too (`bash -c '…'`).
    The line with its words whole is the one the shell runs; the first reading is of a line it never sees.
    So where every word made whole is one this guard is sure of, the second reading alone is the verdict:
    only a `$name` written `${name}`, which the shell reads the same wherever it reads `$name` at all, in
    texts the grammar reads without an error, with no word left cut. Anywhere else (a `\\` after a value,
    a line continued in a word, a lone `$`, a reading that crashed or ran out of time), and where the first
    reading denies, the second only adds."""
    kw = dict(cwd=cwd, home=home, rules=rules, unattended=unattended, known_env=known_env)
    if _WHOLE_WORDS.get():
        return _evaluate_as_cut(command, **kw)
    cut: list = []
    line = _LINE_TIME.get()
    start = len(line.later)
    token = _CUT_SEEN.set(cut)
    try:
        verdict = _evaluate_as_cut(command, **kw)
    finally:
        _CUT_SEEN.reset(token)
    if not cut or _strength(verdict) == _strength_most:
        return verdict
    before = len(line.later)
    unsure: list = []
    alone: list = []

    def joined(first: Verdict, whole: Verdict) -> Verdict:
        # What is told in places of the line typed stays the first reading's.
        if not unsure:
            alone.append(True)
            return replace(whole, grep_ends=first.grep_ends, commits=first.commits)
        # Its reasons come first, where it decides as much (`never_ask` goes by them).
        return replace(_stronger_of(whole, first), grep_ends=first.grep_ends, commits=first.commits)
    token, noted = _WHOLE_WORDS.set(True), _WHOLE_UNSURE.set(unsure)
    try:
        verdict = _another_reading(verdict, command, lambda c: _whole_words(c) or c, _TOO_LONG,
                                   judged_by=_evaluate_as_cut, joined=joined, **kw)
    finally:
        _WHOLE_WORDS.reset(token)
        _WHOLE_UNSURE.reset(noted)
    line.later[before:] = [(_Last(_read_whole(judged)) if isinstance(judged, _Last) else _read_whole(judged),
                            fold, rewritten, off) for judged, fold, rewritten, off in line.later[before:]]
    if alone:
        del line.later[start:before]  # what the first reading put off is of the line as cut
    return verdict


def _read_whole(judged: Callable[[], Optional[Verdict]]) -> Callable[[], Optional[Verdict]]:
    """`judged`, put off until after the reading with whole words, still read so."""
    def again() -> Optional[Verdict]:
        token = _WHOLE_WORDS.set(True)
        try:
            return judged()
        finally:
            _WHOLE_WORDS.reset(token)
    return again


_DOCUMENT_MARK = re.compile(r"<<(-?)[ \t]*(?:'([^'\n]*)'|\"([^\"\n]*)\"|\\?([\w.+-]+))")
_REST_PASSES_MOST = 8


def _rest_after_document(text: str) -> Optional[str]:
    """`text` with what stands after a `;` or a lone `&` on the line of a here-document's mark put after the
    document's end, which is the order the shell runs them in: `tool <<'EOF' 2>&1; echo $?`⏎`…`⏎`EOF` as
    `tool <<'EOF' 2>&1`⏎`…`⏎`EOF`⏎`echo $?`. The grammar reads the first with an error. A lone `&` there is
    left out (the command is judged the same in the background). Only where the grammar reads `text` with an
    error and the result without one; None otherwise. A mark inside quotes is no mark, and is left."""
    if "<<" not in text or not _parse(text).root_node.has_error:
        return None
    moved = text
    for _ in range(_REST_PASSES_MOST):
        once = _rest_after_one_document(moved)
        if once is None:
            break
        moved = once
    if moved == text or _parse(moved).root_node.has_error:
        return None
    return moved


def _rest_after_one_document(text: str) -> Optional[str]:
    """`_rest_after_document` for the first line that has a mark and then a `;` or lone `&`."""
    i, n, quote = 0, len(text), ""
    while i < n:
        c = text[i]
        if quote:
            if c == "\\" and quote == '"':
                i += 1
            elif c == quote:
                quote = ""
        elif c == "\\":
            i += 1
        elif c in "'\"":
            quote = c
        elif c == "#" and (i == 0 or text[i - 1] in " \t\n;&|("):
            i = text.find("\n", i) if "\n" in text[i:] else n  # a comment: to the end of its line
            continue
        elif text.startswith("<<", i) and not text.startswith("<<<", i):
            marks, at, cut = [], i, None
            end = text.find("\n", i) if "\n" in text[i:] else n
            inner = ""
            while at < end:  # the rest of this line: more marks, and the first `;` or lone `&`
                ch = text[at]
                if inner:
                    if ch == "\\" and inner == '"':
                        at += 1
                    elif ch == inner:
                        inner = ""
                elif ch == "\\":
                    at += 1
                elif ch in "'\"":
                    inner = ch
                elif text.startswith("<<", at) and not text.startswith("<<<", at):
                    m = _DOCUMENT_MARK.match(text, at)
                    if not m or m.end() < end and text[m.end()] not in " \t;&|<>":
                        return None  # `<<'E'OF`, `<<$X`: a word this does not read
                    marks.append((bool(m.group(1)), next(g for g in m.groups()[1:] if g is not None),
                                  m.group(4) is not None and not m.group().endswith("\\" + m.group(4))))
                    at = m.end()
                    continue
                elif text.startswith("<<<", at):
                    at += 3
                    continue
                elif ch == ";" and not text.startswith(";;", at):
                    cut = (at, at + 1)
                    break
                elif ch == "&" and not text.startswith("&&", at) and text[at - 1] not in "<>&|" \
                        and not text.startswith("&>", at):
                    cut = (at, at + 1)
                    break
                elif ch in "()`" or text.startswith("$(", at):
                    return None  # the line goes on inside something else: not read here
                at += 1
            if inner or at > end:
                return None
            # past the documents of this line, in order
            line = end + 1
            for tabs, word, plain in marks:
                while True:
                    if line > n:
                        return None  # no end for this document
                    stop = text.find("\n", line) if "\n" in text[line:] else n
                    body = text[line:stop]
                    line = stop + 1
                    if (body.lstrip("\t") if tabs else body) == word:
                        break
                    if plain and body.endswith("\\"):
                        return None  # the shell joins this line to the next: the end may not be where it looks
            if cut is None:
                i = line  # nothing to move on this line: on after its documents
                continue
            rest = text[cut[1]:end].strip()
            head = text[:cut[0]].rstrip(" \t") + text[end:line - 1 if line - 1 <= n else n]
            return head + ("\n" + rest if rest else "") + text[line - 1:] if line - 1 <= n else head + ("\n" + rest if rest else "")
        i += 1
    return None


def _whole_words(text: str) -> Optional[str]:
    """`text` with each word the grammar cuts in two written so that it reads it as the shell does, as one:
    `$S/w$i.txt` (read as `$S/w$` and `i.txt`) as `$S/w${i}.txt`; a character after a `\\` that follows a value
    or a quoted text (`$S\\ b`, `'a b'\\ c`: read as two words) in quotes; and a line continued inside a word
    (`a\\`⏎`b`) put together, as the shell does before it reads words. None when it has none.
    Before that, what stands after a here-document's mark on its line is put after the document
    (`_rest_after_document`), as the shell runs it.
    Where any but the first of these is done, where the grammar reads the text with an error, and where a
    word may be left cut, that is noted (`_WHOLE_UNSURE`)."""
    data = (_rest_after_document(text) or text).encode("utf-8")
    unsure = False
    for _ in range(_CUT_PASSES_MOST):  # a word may be cut again further on
        if not _MAY_BE_CUT.search(data):
            break
        edits: dict[int, tuple[int, bytes]] = {}  # where -> (up to where, what is there instead)
        root = _parse(data.decode("utf-8", "replace")).root_node
        unsure = unsure or root.has_error
        for n in _walk(root):
            _on_time()
            end = n.end_byte
            after = data[end:end + 1]
            if n.type == "$":
                if n.next_sibling is None and n.parent.type == "concatenation" and after and after not in _ENDS_WORD:
                    name = _NAME_AFTER.match(data, end)
                    edits[end if name else end - 1] = (name.end(), b"{" + name.group() + b"}") if name else (end, b"'$'")
                    unsure = unsure or not name
            elif after == b"\\" and end not in edits and (n.type in _WORDS or n.type in _EXPANDS) \
                    and n.parent.type not in _NOT_CUT_IN:
                up = n
                while up.parent is not None and up.parent.type == "concatenation" and up.parent.end_byte == end:
                    up = up.parent
                if up.parent.type in _NOT_CUT_IN or up.parent.type == "concatenation" and up.parent.end_byte != end:
                    continue
                run = _ESCAPED_RUN.match(data, end)
                quoted = b"".join(b'"\'"' if c == b"'" else b"'" + c + b"'"
                                  for c in _ESCAPED.findall(run.group())) if run else b""
                if quoted:
                    edits[end] = (run.end(), quoted)
                    unsure = True
                elif _CONTINUED.match(data, end):
                    edits[end] = (_CONTINUED.match(data, end).end(), b"")
                    unsure = True
        if not edits:
            break
        out, at = [], 0
        for start, (stop, new) in sorted(edits.items()):
            if start >= at:
                out += [data[at:start], new]
                at = stop
        data = b"".join(out + [data[at:]])
    else:
        unsure = True
    whole = data.decode("utf-8", "replace")
    if unsure and whole != text and _WHOLE_UNSURE.get() is not None:
        _WHOLE_UNSURE.get().append(True)
    return None if whole == text else whole


def _evaluate_as_cut(command: str, *, cwd: str, home: str, rules: CommandRules,
                     unattended: bool, known_env: dict[str, str] | None) -> Verdict:
    line = _LINE_TIME.get()
    start = len(line.later) if line else 0
    verdict = _evaluate_folded(command, cwd=cwd, home=home, rules=rules, unattended=unattended,
                               known_env=known_env)
    kw = dict(cwd=cwd, home=home, rules=rules, unattended=unattended, known_env=known_env)
    # A name given the file `mktemp` makes (`f=$(mktemp)`): where the line is asked about for nothing but
    # what it writes, it is read with that file's path in the name's place, and that reading is the verdict.
    if verdict.findings and _MKTEMP.search(command) and all(
            f.level == "ask" and f.rule in _WRITES_ASKED for f in verdict.findings):
        before = len(line.later) if line else 0
        alone: list = []

        def named_alone(first: Verdict, named: Verdict) -> Verdict:
            alone.append(True)
            return replace(named, grep_ends=first.grep_ends, commits=first.commits)
        verdict = _another_reading(verdict, command, lambda c: _mktemp_named(c, known_env), _TOO_LONG,
                                   joined=named_alone, **kw)
        if alone and line:
            del line.later[start:before]  # what the first reading put off is of the line without the path
    # The line is read once more for each of these, as the shell runs it; each reading only adds.
    # `time D=x` sets D for the rest of the line, as `D=x` does: read with that `time` taken out.
    if _strength(verdict) != _strength_most and _TIMED.search(command):
        verdict = _another_reading(verdict, command, _timed_assignments, _TOO_LONG, **kw)
    # A line that defines a function and calls it: read with each call replaced by the function's
    # body, the call's words in place of `$1`, `$@` ….
    if _strength(verdict) != _strength_most and _DEFINES_FUNCTION.search(command):
        verdict = _another_reading(verdict, command, _inline_functions, _TOO_MANY_FUNCTIONS, **kw)
    # An alias it defines: read as a function (`_aliases_as_functions`), in a reading of its own.
    if _strength(verdict) != _strength_most and _DEFINES_ALIAS.search(command):
        verdict = _another_reading(verdict, command, _aliases_inlined, _TOO_MANY_FUNCTIONS, **kw)
        # One whose text that reading does not have (`alias q="$Y"`), used: asked about.
        if _strength(verdict) != _strength_most and _calls_an_unread_alias(command):
            verdict = _stronger_of(verdict, _asked(_UNREAD_ALIAS, unattended))
    return verdict


_MKTEMP = re.compile(r"\bmktemp\b")
# The asks that are about a file written, copied or moved to: the ones the `mktemp` reading may take away.
_WRITES_ASKED = frozenset({"redirect.runtime", "redirect.outside", "cp.outside", "mv.outside", "sed.outside",
                           "unzip.outside", "tar.outside"})
# `f=$(mktemp)`, `d="$(mktemp -d)"`, `-q`: an assignment that is a whole command word, whose value
# is that and no more. No template (`mktemp x.XXXX` makes the file where the line is) and no `-p`, `--tmpdir`,
# `-t` (`-t name` without X's makes nothing with GNU `mktemp`, and the name is left empty).
_MKTEMP_GIVEN = re.compile(
    r"""(^|[\s;&|({])([A-Za-z_]\w*)=("?)\$\(mktemp((?:[ \t]+-[dq]+)*)[ \t]*\)\3(?=[\s;&|)}]|$)""")


def _mktemp_named(command: str, known_env: dict[str, str] | None) -> Optional[str]:
    """The line with each `name=$(mktemp)` written as `name='<the temp folder>/tmp.boxdawn<n>'`, so that the name
    is read as any other the line gives a value: one it sets again, reads into or sources over is unknown as
    before, and a path that is not in a temp folder is asked about as before. The folder is the `TMPDIR` the
    caller read from its environment, `/tmp` without one, as `mktemp` has it.
    None (nothing is read anew) when `mktemp` is on the line in any other way (a function or an alias of that
    name, a template, `-p`), or the line names `TMPDIR` or `PATH`: then `mktemp` may not be that program, or
    may not make its file there."""
    # As the shell has the words: `TMP''DIR`, `mk\temp` and `TMP${e}DIR` are those names. A name put together
    # from values or by braces (`export $a$b=…`, `export TMP{DIR,}=…`) cannot be read here at all.
    joined = command.replace("\\\n", "")  # a line continued in a word
    plain = re.sub(r"""['"\\]""", "", joined)
    bare = re.sub(r"\$\{[^}]*\}|\$\w+", "", plain)
    if re.search(r"TMPDIR|PATH", plain) or re.search(r"TMPDIR|PATH", bare) \
            or len(_MKTEMP.findall(bare)) != len(_MKTEMP.findall(command)) \
            or re.search(r"\b(?:export|declare|typeset|readonly|local|env)\b[^;&|\n]*[${][^=;&|\n]*=", joined):
        return None
    folder = ((known_env or {}).get("TMPDIR") or "/tmp").rstrip("/\\") or "/"
    if "'" in folder or "\n" in folder:
        return None
    made = 0

    def named(m: re.Match) -> str:
        nonlocal made, file_gone_into
        made += 1
        # A file, not a folder (no `-d`): `$f/x` is written only when `mktemp` made nothing and `$f` is empty.
        if "d" not in m[4] and re.search(r"\$\{?" + m[2] + r"\}?[\"']*/", command):
            file_gone_into = True
        return f"{m[1]}{m[2]}='{folder}/tmp.boxdawn{made}'"
    file_gone_into = False
    text = _MKTEMP_GIVEN.sub(named, command)
    return text if made and made == len(_MKTEMP.findall(command)) and not file_gone_into else None


def _braces_first(command: str) -> Optional[tuple[str, str]]:
    """The line with each word whose braces the shell makes into words before it reads values
    written as those words: `$X{a,b}` as `$Xa $Xb` (values here are read before the braces, as
    `${X}a`), and an argument of `export`, `declare` … (`export Y={a,b}` is `export Y=a Y=b`);
    and the line so written with each name so made (`$Xa`) left out, as the shell has it when
    nothing set it. None when it has no such word; `_TooManyWords` when one makes more words than
    `_braces` counts. One walk, in the order of the text; a word so written is not looked into."""
    data = command.encode()
    known, left_out, at = [], [], 0
    stack = [_parse(command).root_node]
    while stack:
        node = stack.pop()
        _on_time()
        if _braced_word(node):
            written = node.text.decode("utf-8", "replace")
            words, without = _braces_written(written), _braces_written(written, True)
            if None in words or None in without:
                raise _TooManyWords
            if " ".join(words) != written or " ".join(without) != written:
                known += [data[at:node.start_byte], " ".join(words).encode()]
                left_out += [data[at:node.start_byte], " ".join(without).encode()]
                at = node.end_byte
                continue
        stack.extend(reversed(node.children))
    if not known:
        return None
    return tuple(b"".join(parts + [data[at:]]).decode("utf-8", "replace") for parts in (known, left_out))


def _braced_word(node: Node) -> bool:
    """A word `_braces_first` writes as the words the shell makes of it: one with `$NAME{` where the
    shell makes words of braces (`_BRACED_WORD_PARENTS`), or an assignment `export`, `declare` …
    are given (not an array's: its words are such words)."""
    if node.parent is None:
        return False
    if node.type == "concatenation":
        parts = node.children
        return node.parent.type in _BRACED_WORD_PARENTS and any(
            a.type == "simple_expansion" and b.start_byte == a.end_byte and b.text.startswith(b"{")
            for a, b in zip(parts, parts[1:]))
    return (node.type == "variable_assignment" and node.parent.type == "declaration_command"
            and b"{" in node.text and not any(c.type == "array" for c in node.children))


class _TooManyWords(Exception):
    """A word whose braces make more words than this guard counts (`_braces`)."""


def _sequence_as_list(m: re.Match) -> str:
    """`{a..e..2}`, `{3..1}` as the list the shell makes of it (`{a,c,e}`). One with more words
    than `_braces` counts, or a sign that is not a letter or digit (`{Z..a}` makes `[`): a
    `_UNCOUNTED`, which `_braces_written` reads as words not known."""
    first, last = m.group(1), m.group(2)
    digits = first.lstrip("-").isdigit()
    if digits != last.lstrip("-").isdigit():
        return m.group(0)  # `{1..a}`: not a sequence, left as written
    step = abs(int(m.group(3) or 1)) or 1
    a, b = (int(first), int(last)) if digits else (ord(first), ord(last))
    if abs(b - a) // step >= _MAX_BRACE_WORDS:
        return _UNCOUNTED
    width = max(len(first), len(last)) if digits and any(re.match(r"-?0\d", x) for x in (first, last)) else 0
    items = [str(x).zfill(width) if digits else chr(x)  # `{01..10}` is 01 … 10
             for x in (range(a, b + 1, step) if a <= b else range(a, b - 1, -step))]
    if not all(x.lstrip("-").isalnum() for x in items):
        return _UNCOUNTED
    return items[0] if len(items) == 1 else "{" + ",".join(items) + "}"


def _braces_written(word: str, empty: bool = False) -> list[Value]:
    """The words the shell makes of a word as written, its quotes, `${…}`, `$(…)` and `\\{` kept
    whole (`_braces` on text with those braces hidden). `empty`: a name a brace makes from
    `$NAME{` (`$Xa`) left out."""
    out, i, depth = [], 0, 0
    while i < len(word):
        c = word[i]
        if depth == 0 and c == "\\":
            out.append(word[i:i + 2].translate(_HIDE_BRACES))
            i += 2
            continue
        if depth == 0 and c in "'\"`":
            end = word.find(c, i + 1)
            end = len(word) if end < 0 else end + 1
            out.append(word[i:end].translate(_HIDE_BRACES))
            i = end
            continue
        if word.startswith(("${", "$("), i):
            depth += 1
            out.append(word[i:i + 2].translate(_HIDE_BRACES))
            i += 2
            continue
        if depth:  # inside `${…}` or `$(…)`, its closing one too
            depth += c in "{("
            depth -= c in "})"
            c = c.translate(_HIDE_BRACES)
        out.append(c)
        i += 1
    text = _NAME_MEETS_BRACE.sub("\\1" + _MEETS + "{", "".join(out))  # where a name meets its brace
    text = _SEQUENCE.sub(_sequence_as_list, text)
    if _UNCOUNTED in text:
        return [None]
    words = []
    for w in _braces(text):
        if w is not None:
            if empty:
                w = _MADE_NAME.sub("", w)
            w = w.replace(_MEETS, "").translate(_SHOW_BRACES)
        words.append(w)
    return words


def _aliases_inlined(command: str) -> Optional[str]:
    """The line with its aliases read as functions and put in where they are called; the
    definitions themselves do nothing, as an alias does nothing until it is used. None when it
    uses none."""
    got = _aliases_as_functions(command)
    inlined = None if got is None else _inline_functions(got[0])
    if inlined is None:
        return None
    for d in got[1]:
        inlined = inlined.replace(d, ":")
    return inlined


def _another_reading(verdict: Verdict, command: str, rewrite, reason: str, *, cwd: str, home: str,
                     rules: CommandRules, unattended: bool, known_env: dict[str, str] | None,
                     judged_by: Optional[Callable[..., Verdict]] = None,
                     joined: Optional[Callable[[Verdict, Verdict], Verdict]] = None) -> Verdict:
    """`verdict`, with what the line is found to do when read as `rewrite` gives it (None: as
    it is). The reading gets `_INLINE_SECONDS` of the line's time: past them, the line is asked
    about (`reason`) without it."""
    line = _LINE_TIME.get()
    share = _LineTime(min(line.deadline, time.monotonic() + _INLINE_SECONDS), [])
    token = _LINE_TIME.set(share)
    try:
        try:
            text = rewrite(command)
            if text is None:
                return verdict
        except _TooMuchToInline:
            return _stronger_of(verdict, _asked(reason, unattended))
        except Exception:  # noqa: BLE001 - this reading only adds; it never costs the first
            return verdict
        try:
            other = (judged_by or _evaluate_folded)(text, cwd=cwd, home=home, rules=rules, unattended=unattended,
                                                    known_env=known_env)
        except Exception:  # noqa: BLE001 - this reading only adds; it never costs the first
            return verdict
    except _TooLong:
        found = [verdict, *map(_unplaced, share.found)]
        if time.monotonic() > line.deadline:
            line.found += found  # `verdict` too: it may hold what an earlier such reading found
            raise
        hook_time.cuts += 1
        return _found_and_asked(found, reason, unattended)
    finally:
        _LINE_TIME.reset(token)
        line.later += [(judged, fold, True, off) for judged, fold, _, off in share.later]
    # Its lines may not be the line typed: a part it points at is named without a line number.
    if joined is None or any(f.rule == "guard.crashed" for f in other.findings):
        return _stronger_of(verdict, _unplaced(other))
    return joined(verdict, _unplaced(other))


def _evaluate_folded(command: str, *, cwd: str, home: str, rules: CommandRules,
                     unattended: bool = False, known_env: dict[str, str] | None = None) -> Verdict:
    first = _evaluate_once(command, cwd=cwd, home=home, rules=rules, unattended=unattended, known_env=known_env)
    # Nothing beats a deny of the line's own (not one an unattended ask became); a line that
    # sets IFS splits words in ways the second reading does not follow.
    if not _FOLDABLE.search(command) or "IFS" in command or _strength(first) == _strength_most:
        return first
    token = _FOLD.set(True)
    try:
        folded = _evaluate_once(command, cwd=cwd, home=home, rules=rules, unattended=unattended,
                                known_env=known_env)
    except Exception:  # noqa: BLE001 - the second reading only adds; it never costs the first
        return first
    finally:
        _FOLD.reset(token)
    return _stronger_of(first, folded)


def _stronger_of(first: Verdict, folded: Verdict) -> Verdict:
    """The first reading, or the second where it decides more (and did not crash), with the
    first reading's reasons kept: no deny or ask of the first can drop. Where both decide as
    much, the first, with the findings of a rule only the second has: a host that answers by
    the rule (`codex_hook`, `opencode_hook` and `counted_asks`: a secret file) must see it."""
    if any(f.rule == "guard.crashed" for f in folded.findings) or _strength(folded) < _strength(first):
        return first
    if _strength(folded) == _strength(first):
        known = {f.rule for f in first.findings}
        added = [i for i, f in enumerate(folded.findings) if f.rule not in known]
        if not added:
            return first
        n = len(first.findings)
        first_places = first.places or (None,) * len(first.reasons)
        folded_places = folded.places or (None,) * len(folded.reasons)
        return Verdict(first.decision,
                       first.reasons[:n] + tuple(folded.reasons[i] for i in added) + first.reasons[n:],
                       first.findings + tuple(folded.findings[i] for i in added), first.escalated, first.grep_ends,
                       first_places[:n] + tuple(folded_places[i] for i in added) + first_places[n:]
                       if first.places or folded.places else (), first.commits)
    # Each reason stays beside its finding and place: the folded reading's, then what the
    # first had that the folded one did not, then the folded "nobody is present", if any.
    def places(v: Verdict) -> tuple:
        return v.places or (None,) * len(v.reasons)  # PowerShell verdicts carry none

    def rows(v: Verdict) -> list:
        n = len(v.findings)
        return list(zip(v.reasons[:n], v.findings, places(v)[:n]))
    told = rows(folded)
    unmatched = Counter(told)
    for row in rows(first):
        if unmatched[row]:
            unmatched[row] -= 1
        else:
            told.append(row)
    tail = list(zip(folded.reasons[len(folded.findings):], places(folded)[len(folded.findings):]))
    kept_places = tuple(p for _, _, p in told) + tuple(p for _, p in tail)
    return Verdict(folded.decision, tuple(r for r, _, _ in told) + tuple(r for r, _ in tail),
                   tuple(f for _, f, _ in told), folded.escalated, first.grep_ends,
                   kept_places if first.places or folded.places else (), first.commits)


def _strength(v: Verdict) -> tuple[int, bool]:
    """How much a verdict decides: deny over ask over none, and a deny the line earns
    itself over one an unattended ask became."""
    return _LEVEL[v.decision], v.decision == "deny" and not v.escalated


_strength_most = (_LEVEL["deny"], True)


# A function defined on the line (`f() { cp "$@"; }`, `function f { … }`) and called there.
_DEFINES_FUNCTION = re.compile(r"\(\s*\)|\bfunction\s")
# An alias defined on the line (`alias q='rm -rf'`, `BASH_ALIASES[q]='rm -rf'`): read as a function
# (`_aliases_as_functions`), and its text where it is defined (`_Judge._alias_text`).
_BASH_ALIASES = r"""B["'\\]*A["'\\]*S["'\\]*H["'\\]*_["'\\]*A["'\\]*L["'\\]*I["'\\]*A["'\\]*S["'\\]*E["'\\]*S"""
_DEFINES_ALIAS = re.compile(r"""\ba["'\\]*l["'\\]*i["'\\]*a["'\\]*s\b|""" + _BASH_ALIASES)  # `al''ias` too
_NAMES_BASH_ALIASES = re.compile(_BASH_ALIASES.encode())
_ALIAS_ELEMENT = re.compile(rb"\[([^\]]*)\]=(.*)", re.S)  # `[q]=V` in `BASH_ALIASES=(…)`
_ALIAS_TEXTS_MOST = 256  # alias texts judged where they are defined, for one line: more, the line is asked about
_ALIAS_TEXT_BYTES_MOST = 32000  # and their bytes, as the bodies the reading of functions puts in
_ALIAS_USES_MOST = 256  # texts an alias used is read as (`_Judge._alias_used`), for one line: more, the same
_ALIAS_USE_BYTES_MOST = 32000  # and their bytes
_ALIAS_NAME = re.compile(rb"[A-Za-z_][\w.+@:-]*")  # a name that also reads as a function's
_ALIAS_ANY_NAME = re.compile(rb"""[^\s;&|()<>`'"\\$/=]+""")  # a name bash takes for an alias
_ALIAS_QUOTES = re.compile(rb"""\$(?=['"])|["'\\]""")
_ALIAS_WORDS = re.compile(rb"""[^\s;&|()<>`'"=]+""")  # where an alias's name may stand as a word
_ALIAS_WORDS_SPLIT = re.compile(rb"""[^\s;&|()<>`'"=\\{},]+""")  # and as a piece of one: `eval \q`, `eval {q,}`
_UNREAD_ALIAS = "an alias this line uses stands for text this guard does not read"
_RESERVED_ALIAS = "this line defines an alias named as one of the shell's reserved words"
_SHELL_RESERVED = frozenset(b"! [[ ]] { } case coproc do done elif else esac fi for function if in select then time "
                            b"until while".split())  # bash's reserved words (`_alias_text`)
_TIMED = re.compile(r"\btime\b")
# A reserved word bash reads before a command and the grammar reads as a program, the command as its words
# (`_reserved_words_out`): what may hold one, and the name `coproc` may be given before a group.
_MAY_HOLD_RESERVED = re.compile(r"\btime\b|\bcoproc\b|!")
_COPROC_NAME = re.compile(rb"\s+[A-Za-z_]\w*(?=\s+(?:[{(]|\[\[|(?:if|for|while|until|case|select)\b))")
# What the grammar reads as the program of a command after a `!`, where bash reads a reserved word.
_AFTER_NOT = frozenset(b"! { if for while until case select time coproc function".split())
_RESERVED_PASSES_MOST = 8
# A word the grammar may cut in two (`_whole_words`), and what stands where it does.
_MAY_BE_CUT = re.compile(rb"\$[^\n]*\$|[^\s\\]\\")
_CUT_PASSES_MOST = 8
_ENDS_WORD = b" \t\r\n;&|<>()`\"'"
_NAME_AFTER = re.compile(rb"[A-Za-z_]\w*|[0-9@*#?!$-]")
_ESCAPED = re.compile(rb"\\((?:[^\r\n\x80-\xff]|[\xc0-\xff][\x80-\xbf]*))")
_ESCAPED_RUN = re.compile(rb"(?:" + _ESCAPED.pattern + rb")+")
_CONTINUED = re.compile(rb"(?:\\\r?\n)+(?=[^\s;&|<>()\\])")
_NOT_CUT_IN = frozenset({"string", "heredoc_body", "expansion", "regex", "extglob_pattern"})
# `$X{a,b}`, `export Y={a,b}` (`_braces_first`): where a word's braces are made into words before its
# values are read (bash does not make them in `X=…`, `[[ ]]`).
_NAME_THEN_BRACE = re.compile(r"\$[A-Za-z_]\w*\{")
_DECLARES = re.compile(r"\b(?:export|declare|typeset|local|readonly)\b")  # on any line of the code (`export \`⏎`Y={a,b}`)
_BRACED_WORD_PARENTS = frozenset({"command", "command_name", "array", "for_statement", "declaration_command"})
_SEQUENCE = re.compile(r"\{(-?\d+|[A-Za-z])\.\.(-?\d+|[A-Za-z])(?:\.\.(-?\d+))?\}")
# Marks in `_braces_written`'s text: where `$NAME` meets a brace, and a sequence too long to write.
_MEETS, _UNCOUNTED = "", ""
_NAME_MEETS_BRACE = re.compile(r"(\$[A-Za-z_]\w*)\{")
_MADE_NAME = re.compile(r"\$[A-Za-z_]\w*" + _MEETS + r"\w+")  # `$X` + `a`: the name `Xa`
_HIDE_BRACES = str.maketrans({"{": "", "}": "", ",": ""})
_SHOW_BRACES = str.maketrans({"": "{", "": "}", "": ","})
_BOTH_TEXTS_MOST = 64000  # here-document text read both as written and as given (`_with_unescaped`)
_ASSIGNMENT_WORD = re.compile(rb"[A-Za-z_]\w*(\[[^\]]*\])?\+?=")
_INLINE_DEPTH = 16           # a call in a body, in a body …: deeper, the line is asked about
_INLINED_BYTES_MOST = 32000  # what the bodies put in add, a call at least `_INLINE_CALL_BYTES`: more, the same
_INLINE_CALL_BYTES = 16
_INLINE_RETRIES_MOST = 64    # calls tried one by one when together they make the line unreadable
_INLINE_SECONDS = 2.0        # of the line's time, for its reading with the bodies put in: past it, the same
_SPLIT_PLAIN = re.compile(rb"[\w./:@%+,=*?\[\]-]+")  # a piece of a value put in unquoted, as it is
_QUOTED_PLAIN = re.compile(rb'[^"\\$`]*')            # a value put in a double-quoted string as it is
_SCOPES = frozenset({"subshell", "command_substitution", "process_substitution"})
_UNWRITTEN = frozenset({"simple_expansion", "expansion", "command_substitution", "process_substitution",
                        "ansi_c_string", "arithmetic_expansion", "brace_expression"})
_SPLITS = frozenset({"command", "command_name", "for_statement", "array"})  # where a value is split into words
# What sets a variable or the folder (or defines a function) for what runs after it.
_SETS_STATE = frozenset({"variable_assignment", "unset_command", "for_statement", "c_style_for_statement",
                         "function_definition", "postfix_expression", "unary_expression"})
_STATE_COMMANDS = frozenset({b"cd", b"pushd", b"popd", b"read", b"mapfile", b"readarray", b"getopts", b"let",
                             b"eval", b"source", b".", b"alias", b"unalias", b"exec", b"builtin", b"command",
                             b"enable", b"export", b"unset", b"declare", b"typeset", b"readonly", b"shopt"})
_ASSIGNS = frozenset({"=", "+=", "-=", "*=", "/=", "%=", "<<=", ">>=", "&=", "^=", "|="})


class _TooMuchToInline(Exception):
    """The bodies of the calls on a line, put in, are more or deeper than is read in time."""


def _sets_state(n: Node) -> bool:
    """A node that sets a variable or the folder, or defines a function. `local x=…` in a body
    sets the body's own."""
    if n.type == "variable_assignment":
        return not (n.parent is not None and n.parent.type == "declaration_command"
                    and n.parent.text.startswith(b"local"))
    if n.type in ("postfix_expression", "unary_expression"):
        return any(c.type in ("++", "--") for c in n.children)
    if n.type in _SETS_STATE:
        return True
    if n.type == "declaration_command":
        return not n.text.startswith(b"local")
    if n.type == "binary_expression" and any(c.type in _ASSIGNS for c in n.children):
        up = n.parent
        while up is not None and up.type not in ("test_command", "program"):
            up = up.parent
        return up is None or up.type != "test_command"  # `[[ a = b ]]` compares
    if n.type == "command":
        head = n.child_by_field_name("name")
        name = head.text if head is not None else b""
        return name in _STATE_COMMANDS or (name == b"printf" and any(
            w.text.startswith(b"-v") for w in _arguments(n)))
    return False


def _state_marks(root: Node, stateful) -> list[int]:
    """Where, in order, something on the line may set a variable or the folder: `_sets_state`, or
    a call of a function in `stateful`."""
    marks = [n.start_byte for n in _walk(root) if _sets_state(n)]
    marks += [c.start_byte for c, _, _ in _function_calls(root, stateful)]
    return sorted(marks)


def _stateful(by_name: dict) -> frozenset:
    """The functions a body of which may set a variable or the folder, or calls one defined on the line."""
    return frozenset(name for name, defs in by_name.items() if any(
        any(_sets_state(n) for n in _walk(d.child_by_field_name("body")))
        or _function_calls(d.child_by_field_name("body"), by_name) for d, _, _, _ in defs))


class _Seen:
    """Calls read already, so that the same call is read once: the same statement, seeing the same
    definitions, with nothing between that may set a variable or the folder, of a function that
    sets neither."""

    def __init__(self, root: Node, stateful: frozenset):
        self.marks, self.stateful, self.done = _state_marks(root, stateful), stateful, {}

    def again(self, call: Node, name: bytes, defs: tuple) -> bool:
        key = (_context(call), defs)
        before = self.done.get(key)
        return before is not None and name not in self.stateful \
            and bisect.bisect_left(self.marks, before) == bisect.bisect_left(self.marks, call.start_byte)

    def read(self, call: Node, defs: tuple) -> None:
        self.done[(_context(call), defs)] = call.end_byte


def _in_backticks(call: Node) -> bool:
    up = call.parent
    while up is not None:
        if up.type == "command_substitution" and _is_backticks(up):
            return True
        up = up.parent
    return False


def _inline_functions(command: str) -> Optional[str]:
    """The line with each call of a function it defines replaced by that function's body, the
    call's words in place of its parameters (`_with_arguments`), and a call in that body likewise,
    up to `_INLINE_DEPTH` deep; None when it calls none. A call on the line sees the functions
    defined before it, but not in a subshell it is not in; a call in a body put in, those and the
    ones defined in a function's body. A name defined twice: both bodies. A definition after a
    chain of `&&` is there only when the chain ran: those `&&` are read as `;`, so what the chain
    sets is set where the function is called.
    Raises `_TooMuchToInline` past `_INLINE_DEPTH` or `_INLINED_BYTES_MOST`, or when the calls make
    the line unreadable together and are too many to try one by one."""
    root = _parse(command).root_node
    by_name: dict[bytes, list] = {}  # name -> [(definition, its subshell's bytes, inside a function)]
    for d in _walk(root):
        if d.type != "function_definition" or d.child_by_field_name("body") is None:
            continue
        name = d.child_by_field_name("name")
        if name is None:
            continue
        lo, hi, nested, up = 0, len(root.text), False, d.parent
        while up is not None:
            if up.type in _SCOPES and hi == len(root.text) and lo == 0:
                lo, hi = up.start_byte, up.end_byte
            nested = nested or up.type == "function_definition"
            up = up.parent
        by_name.setdefault(name.text, []).append((d, lo, hi, nested))
    if not by_name:
        return None

    def seen_from(call: Node):
        def seen(name: bytes, inside: bool) -> list[Node]:
            return [d for d, lo, hi, nested in by_name.get(name, ()) if (inside and nested) or (
                d.end_byte <= call.start_byte and lo <= call.start_byte and call.end_byte <= hi)]
        return seen

    budget = [_INLINED_BYTES_MOST]
    stateful = _stateful(by_name)
    read, found = _Seen(root, stateful), []
    for call, name, words in _outermost(_function_calls(root, by_name)):
        seen = seen_from(call)
        defs = tuple(d.id for d in seen(name, False))
        if not defs or read.again(call, name, defs):
            continue
        new = _replacement(call, name, words, seen, 0, (), budget, by_name, stateful)
        if new is None or (b"`" in new and _in_backticks(call)):  # backticks do not nest
            continue
        read.read(call, defs)
        found.append((call.start_byte, call.end_byte, new))
    if not found:
        return None
    found = sorted(found + [(o.start_byte, o.end_byte, b";") for o in _chain_before_definitions(root)])

    def put(edits: list) -> bytes:
        out, at = [], 0
        for start, end, new in edits:
            out += [root.text[at:start], new]
            at = end
        return b"".join(out + [root.text[at:]])

    unreadable = root.has_error or bool(_folds(root))  # asked about already: anything goes
    data = put(found)
    if not unreadable and not _readable(data):  # leave out the calls that make it unreadable
        if len(found) > _INLINE_RETRIES_MOST:
            raise _TooMuchToInline
        data = put([e for e in found if _readable(put([e]))])
        if data == root.text or not _readable(data):
            return None
    return data.decode("utf-8", "replace")


def _redirect_words(redirects: list) -> list:
    """The words the grammar files under these redirects after the place each one names: more destinations of
    a file redirect, the words after a here-document's mark, and those of the redirects after that mark."""
    words = []
    starts = {r.start_byte for r in redirects}  # `>f {fd}>g`: the `{fd}` is the next redirect's
    for r in redirects:
        if r.type == "file_redirect":
            words += [w for w in r.children_by_field_name("destination")[1:]
                      if not (w.end_byte in starts and _FD_NAME.fullmatch(w.text))]
        elif r.type == "heredoc_redirect" and not r.has_error:  # read with an error, its words may be another's
            words += r.children_by_field_name("argument")
            words += _redirect_words(r.children_by_field_name("redirect"))
    return words


def _words_of_redirects(statement: Node) -> tuple:
    """The command the grammar files as words of a statement's redirects, where the statement has no command
    for them: after nothing but assignments (`X=1 <<EOF rm -rf ~`, `true | X=1 >f rm -rf ~`, also after `!`
    or a chain) or redirects (`>f <<EOF rm -rf ~`). Its words in order, without the assignments before the
    command, and the here-document it is fed, if any; ([], None) when there is none."""
    body = statement.child_by_field_name("body")
    while body is not None and body.type in ("negated_command", "list", "pipeline", "redirected_statement"):
        if body.type == "redirected_statement":
            body = body.child_by_field_name("body")
        elif body.named_children:
            body = body.named_children[-1]  # `true && ! X=1 <<EOF rm -rf ~`: the redirects are the last one's
        else:
            break
    if body is not None and body.type not in ("variable_assignment", "variable_assignments"):
        return [], None
    redirects = statement.children_by_field_name("redirect")
    words = sorted(_redirect_words(redirects), key=lambda w: w.start_byte)
    while words and _ASSIGNMENT_WORD.match(words[0].text):
        words = words[1:]
    return words, next((r for r in redirects if r.type == "heredoc_redirect"), None)


def _words_after_redirect(node: Node) -> bool:
    """Whether a redirect of the statement `node` ends has a word after the place it writes to or reads
    (`> out rm -rf ~`): the grammar files it as one more such place."""
    while node.parent is not None and node.parent.type != "redirected_statement":
        if node.parent.children[-1].end_byte != node.end_byte:
            return False
        node = node.parent
    return node.parent is not None and any(
        len(r.children_by_field_name("destination")) > 1
        for r in node.parent.children_by_field_name("redirect") if r.type == "file_redirect")


def _reserved_words_out(text: str) -> Optional[str]:
    """`text` with each `time` (and its `-p`, `--`), `coproc` (and the name it gives a group) and `!` that the
    grammar reads as the program of a command blanked out, and each `!` before a reserved word it reads as
    one (`! { …; }`, `! if …`) or before a lone assignment (`! X=1 > out rm -rf ~`), so that what bash runs after it reads as the command it is: `time X=1 rm -rf ~`,
    `time { …; }`, `time ! …`, `! ! …`, `coproc rm -rf ~`, `coproc N { …; }`. None when it has none. Blanked
    with spaces, again while one is left (`time ! ! …`), `_RESERVED_PASSES_MOST` times at most; before an
    assignment and its command (`time X=1 rm -rf ~`), `env` is written in the blanks. After an assignment or
    a redirect (`X=1 time …`) these are no reserved words, and are left."""
    if not _MAY_HOLD_RESERVED.search(text):
        return None
    data = bytearray(text.encode("utf-8"))
    aliases = b"alias" in data
    for _ in range(_RESERVED_PASSES_MOST):
        root = _parse(data.decode("utf-8", "replace")).root_node
        changed = False
        for n in _walk(root):
            _on_time()
            if n.type == "negated_command":
                inner = n.named_children[0] if n.named_children else None
                name = inner.child_by_field_name("name") if inner is not None and inner.type == "command" else None
                # `! X=1 > out rm -rf ~`: the grammar ends the `!` at the assignment, and reads the command as
                # places the redirect writes to
                lone = inner is not None and inner.type == "variable_assignment" and _words_after_redirect(n)
                # `! { { …; }; }`: the grammar reads both braces as the one name `{ {`
                if (lone or name is not None and (name.text.split() or [b""])[0] in _AFTER_NOT
                        and inner.children[0].start_byte == name.start_byte) \
                        and data[n.start_byte:n.start_byte + 1] == b"!":
                    data[n.start_byte:n.start_byte + 1] = b" "
                    changed = True
                continue
            head = n.child_by_field_name("name") if n.type == "command" else None
            if head is None or head.text not in (b"time", b"coproc", b"!") \
                    or n.children[0].start_byte != head.start_byte:
                continue
            if head.text == b"!" and n.parent is not None and n.parent.type == "negated_command":
                continue  # its `!` is blanked above
            end, args = head.end_byte, _arguments(n)
            if head.text == b"time":
                while args and args[0].text in (b"-p", b"--"):
                    end, args = args[0].end_byte, args[1:]
            elif head.text == b"coproc":
                name = _COPROC_NAME.match(data, end)
                end = name.end() if name else end
            # Before a command, an assignment is that command's alone (`time D=x true; echo > "$D"` leaves D as
            # it was): where the code reads such a name after the command, the assignments are read as given to
            # `env`, which the guard reads so, unless an alias may name the command (`env` runs none). With
            # nothing but assignments (`time D=x`) the shell keeps them, as `_timed_assignments` reads it.
            names = [m.group().rstrip(b"+=").split(b"[")[0] for m in (_ASSIGNMENT_WORD.match(a.text) for a in args) if m]
            given = bool(head.text != b"!" and names and _ASSIGNMENT_WORD.match(args[0].text) and not aliases
                         and len(names) < len(args)
                         # a value known only at run time is not known to `env` either: read as the shell's
                         and not any(re.search(rb"[$`]", a.text) for a in args if _ASSIGNMENT_WORD.match(a.text))
                         and re.search(rb"\$\{?[!#]?(?:" + b"|".join(names) + rb")\b", data[n.end_byte:]))
            data[head.start_byte:end] = (b"env" if given else b"").ljust(end - head.start_byte)
            changed = True
        if not changed:
            break
    plain = data.decode("utf-8", "replace")
    return None if plain == text else plain


def _timed_assignments(command: str) -> Optional[str]:
    """The line with each `time` that times nothing but assignments (`time D=x`, `time -p D=x`)
    blanked out, so that they read as the assignments bash keeps; None when there is none. Blanked
    with spaces: every other offset stays where it was. After an assignment (`X=1 time D=x`) `time`
    is no keyword but the program, and D is that program's alone."""
    if not _TIMED.search(command):
        return None
    root = _parse(command).root_node
    data = bytearray(root.text)
    for n in _walk(root):
        head = n.child_by_field_name("name") if n.type == "command" else None
        if head is None or head.text != b"time" or n.children[0].start_byte != head.start_byte:
            continue
        args = _arguments(n)
        while args and args[0].text in (b"-p", b"--"):
            args = args[1:]
        if args and all(_ASSIGNMENT_WORD.match(a.text) for a in args):
            data[head.start_byte:args[0].start_byte] = b" " * (args[0].start_byte - head.start_byte)
    return None if data == root.text else data.decode("utf-8", "replace")


def _aliases_as_functions(command: str) -> Optional[tuple[str, list[str]]]:
    """The line with each `alias NAME=VALUE` on it (and `BASH_ALIASES[NAME]=VALUE`, `_alias_definitions`)
    read as the function `NAME() { VALUE "$@" }`: a later `NAME words` runs `VALUE words`, as the shell puts an alias's
    text in place of its name. With it, those definitions as written: an alias does nothing until
    it is used, so they are not judged as a function's body is (`_aliases_inlined`). None when it
    defines none. Read whether the shell expands aliases or not (bash only with `shopt -s
    expand_aliases`, zsh always), and on the line that defines them too (bash expands them from the
    next line on): this reading only adds. A value that starts with the alias's own name runs that
    command (`alias rm='rm -i'`): the shell does not expand an alias in its own text, so it is
    called with `command`, which no function stands for. Other values are left as they were."""
    if not _DEFINES_ALIAS.search(command):
        return None
    root = _parse(command).root_node
    groups: dict = {}
    for n, name, value in _alias_definitions(root):
        function = _alias_function(name, value)
        if function is not None:
            groups.setdefault((n.start_byte, n.end_byte), []).append(function)
    edits = [(start, end, b"\n".join(defined)) for (start, end), defined in groups.items()]
    if not edits:
        return None

    def put(chosen: list) -> bytes:
        out, at = [], 0
        for start, end, new in chosen:
            out += [root.text[at:start], new]
            at = end
        return b"".join(out + [root.text[at:]])
    data = put(edits)
    if not root.has_error and not _readable(data):  # leave out the ones that make it unreadable
        if len(edits) > _INLINE_RETRIES_MOST:
            raise _TooMuchToInline
        edits = [e for e in edits if _readable(put([e]))]
        data = put(edits)
        if data == root.text:
            return None
    return data.decode("utf-8", "replace"), [new.decode("utf-8", "replace") for _, _, new in edits]


def _alias_definitions(root: Node):
    """Each alias defined under `root`: `alias NAME=VALUE` (its command), and each that an assignment
    to BASH_ALIASES makes (`BASH_ALIASES[NAME]=VALUE`, `BASH_ALIASES+=([NAME]=VALUE …)`: bash makes an
    alias of each element; the assignment); with NAME, and VALUE as the shell gives it, or None when
    this guard does not write it out (`alias q="rm -rf $Y"`: the text the line has then, run as code
    where the alias is used) or no function reads as NAME. NAME is b"" where it is not known
    (`alias "$A"`, `BASH_ALIASES[$K]=…`), and at any other place BASH_ALIASES is written
    (`printf -v 'BASH_ALIASES[q]' …`): it may define one there (the leaf at that place); not where
    it is only read (`${BASH_ALIASES[q]}`, `${#BASH_ALIASES[@]}`: a `${…}` with no `=`)."""
    assigned = set()  # where an assignment read here names BASH_ALIASES
    for n in _walk(root):
        if n.type == "variable_assignment":
            made = _bash_aliases_made(n, _written_in_pieces)
            if made is not None:
                assigned.add(_assigned_name(n).start_byte)
                for name, value in made:
                    yield n, name, (value if value is None or _ALIAS_NAME.fullmatch(name) else None)
            continue
        head = n.child_by_field_name("name") if n.type == "command" else None
        if head is None or not head.named_children:
            continue
        words = [head.named_children[0], *_arguments(n)]
        while words and _value(words[0]) in ("command", "builtin", "time"):  # `builtin alias …`, `command -p alias`
            words = words[1:]
            while words and _value(words[0]) in ("-p", "--"):
                words = words[1:]
        if not words or _value(words[0]) != "alias":  # `\alias`, `'alias'` too
            continue
        for word in words[1:]:
            text = _written_in_pieces(word)
            if text is None:  # the name as written, its quotes and `\` left out (`q"=$Y"`); b"": not known
                plain = _ALIAS_QUOTES.sub(b"", word.text)
                name = plain.split(b"=", 1)[0] if b"=" in plain else b""
                yield n, (name if _ALIAS_ANY_NAME.fullmatch(name) else b""), None
            elif b"=" in text:
                name, value = text.split(b"=", 1)
                if _ALIAS_NAME.fullmatch(name):
                    yield n, name, value
                elif _ALIAS_ANY_NAME.fullmatch(name):  # `1q`, `,q`: bash takes it, no function reads as it
                    yield n, name, None
    for m in _NAMES_BASH_ALIASES.finditer(root.text):
        if m.start() in assigned:
            continue
        leaf = root.descendant_for_byte_range(m.start(), m.end())
        up = leaf
        while up is not None and up.type not in ("expansion", "simple_expansion", "command", "program"):
            up = up.parent
        if up is not None and up.type in ("expansion", "simple_expansion") and b"=" not in up.text:
            continue  # read, not set
        yield leaf, b"", None


def _written_in_pieces(word: Node) -> Optional[bytes]:
    """`_written_out`, or a concatenation of pieces each written out (`q=$'\\x72m -rf'`)."""
    text = _written_out(word)
    if text is None and word.type == "concatenation":
        pieces = [_written_out(c) for c in word.children]
        text = None if None in pieces else b"".join(pieces)
    return text


def _assigned_name(n: Node) -> Optional[Node]:
    """The name a `variable_assignment` sets: `X` of `X=…` and of `X[k]=…`."""
    name = n.child_by_field_name("name")
    if name is not None and name.type == "subscript":
        return name.named_children[0] if name.named_children else None
    return name


def _bash_aliases_made(n: Node, value_of: Callable[[Node], Optional[bytes]]) -> Optional[list]:
    """The aliases an assignment to BASH_ALIASES makes, as (NAME, VALUE), each as `value_of` gives it
    (VALUE None, NAME b"": not known): one for `BASH_ALIASES[NAME]=VALUE`, one for each element of
    `BASH_ALIASES=(…)` and `+=(…)`. `BASH_ALIASES[NAME]+=…` adds to the text it has: not known. None
    when `n` sets another name."""
    base = _assigned_name(n)
    if base is None or base.text != b"BASH_ALIASES":
        return None
    name, value = n.child_by_field_name("name"), n.child_by_field_name("value")
    adds = any(c.type == "+=" for c in n.children)
    if name.type == "subscript":
        index = name.child_by_field_name("index")
        key = None if index is None else value_of(index)
        text = None if value is None or adds else value_of(value)
        return [(key if key is not None and _ALIAS_ANY_NAME.fullmatch(key) else b"", text)]
    if value is None or value.type != "array":
        return [(b"", None)]  # `BASH_ALIASES=x` sets the alias `0`
    made = []
    for element in value.named_children:  # one not `[k]=v` (`(k v …)` is a key, then its text): not known
        written = value_of(element)
        m = None if written is None else _ALIAS_ELEMENT.fullmatch(written)
        if m is None:
            made.append((b"", None))
        else:
            made.append((m.group(1) if _ALIAS_ANY_NAME.fullmatch(m.group(1)) else b"", m.group(2)))
    return made


def _alias_function(name: bytes, value: Optional[bytes]) -> Optional[bytes]:
    """The function `NAME() { VALUE "$@" }` an alias is read as (`_aliases_as_functions`), or None
    when its value is not written out or would open a quote or group the rest of the line closes."""
    if value is None:
        return None
    if re.match(rb"\s*" + re.escape(name) + rb"(?![^\s;&|()<>])", value):
        value = b"command " + value.lstrip()
    function = name + b"() { " + value + b' "$@"\n}'
    return function if _one_function(function) else None


def _calls_an_unread_alias(command: str) -> bool:
    """After it defines an alias whose text `_aliases_as_functions` does not read (`alias q="$Y"`),
    the line has its name as a word: that text runs as code wherever the shell takes it as the alias
    (a command's first word, after an alias that ends in a blank, in another alias's text, `eval q`,
    `trap q`). One whose name is not known (`alias "$A"`, BASH_ALIASES written where no assignment
    to it is read: `_alias_definitions`): any command after it. Not read either: one whose
    function `_aliases_as_functions` leaves out, as the line would not read with it in place."""
    if not _DEFINES_ALIAS.search(command):
        return False
    try:
        got = _aliases_as_functions(command)
    except _TooMuchToInline:
        return False  # asked about already, as more than the alias reading reads
    kept = "\n".join(got[1]) if got else ""
    root = _parse(command).root_node
    unread: dict = {}
    for n, name, value in _alias_definitions(root):
        function = _alias_function(name, value)
        if function is None or function.decode("utf-8", "replace") not in kept:
            unread[name] = min(unread.get(name, n.end_byte), n.end_byte)  # not in order: BASH_ALIASES elsewhere
    if b"" in unread and any(c.type == "command" and c.start_byte >= unread[b""] for c in _walk(root)):
        return True
    named = {name: end for name, end in unread.items() if name}
    if not named:
        return False
    for words in (_ALIAS_WORDS, _ALIAS_WORDS_SPLIT):  # one pass each, not one per name
        for word in words.finditer(root.text, min(named.values())):
            end = named.get(word.group())
            if end is not None and word.start() >= end and root.text[word.end():word.end() + 1] != b"=":
                return True
    return False


def _one_function(data: bytes) -> bool:
    """`data` reads as one function's definition and nothing more: an alias's value put in it
    opens no quote or group that the rest of the line would close."""
    _on_time()
    root = _parse(data.decode("utf-8", "replace")).root_node
    return not root.has_error and [c.type for c in root.named_children] == ["function_definition"]


def _readable(data: bytes) -> bool:
    """Read as `_Judge._read` reads a line: no error, no line break read as a blank."""
    _on_time()
    root = _parse(data.decode("utf-8", "replace")).root_node
    return not (root.has_error or _folds(root) or _grammar_misreads(root))


def _function_calls(root: Node, names) -> list[tuple[Node, bytes, list[Node]]]:
    """The commands that call one of `names` by its name, as written out: `f a`, `'f' a`,
    `time f a`; not in a function's own definition, which runs only when it is called."""
    found = []
    stack = [root]
    while stack:
        n = stack.pop()
        if n.type == "function_definition":
            continue
        stack.extend(reversed(n.children))
        if n.type != "command":
            continue
        head = n.child_by_field_name("name")
        if head is None or len(head.named_children) != 1:
            continue
        word = head.named_children[0]
        if word.type == "word" and not re.search(rb"[\\{}~]", word.text):  # as it is written
            if word.text not in names and word.text not in (b"time", b"coproc"):
                continue
            name = word.text
        else:
            name = _written_out(word)
        words = _arguments(n)
        if name in (b"time", b"coproc"):  # the next word is what runs, a function too
            while name == b"time" and words and words[0].text.startswith(b"-"):
                words = words[1:]
            name, words = (_written_out(words[0]), words[1:]) if words else (None, [])
        if name in names:
            found.append((n, name, words))
    return found


def _outermost(calls: list) -> list:
    """The calls not inside another's words, in the order they are written."""
    calls = sorted(calls, key=lambda c: (c[0].start_byte, -c[0].end_byte))
    kept, end = [], -1
    for c in calls:
        if c[0].start_byte >= end:
            kept.append(c)
            end = c[0].end_byte
    return kept


def _chain_before_definitions(root: Node) -> list[Node]:
    """The `&&` of a chain that a function definition ends, when nothing but `&&` comes before it."""
    def operators(chain: Node):
        for c in chain.children:
            if c.type == "list":
                yield from operators(c)
            elif c.type in ("&&", "||"):
                yield c
    found = []
    for d in _walk(root):
        if d.type != "function_definition" or d.parent is None or d.parent.type != "list":
            continue
        top = d.parent
        while top.parent is not None and top.parent.type == "list":
            top = top.parent
        before = [o for o in operators(top) if o.end_byte <= d.start_byte]
        if all(o.type == "&&" for o in before):
            found += [o for o in before if o not in found]
    return found


def _context(call: Node) -> bytes:
    """The statement a call is in, as written: what feeds it and takes its output are in it."""
    up = call
    while up.parent is not None and up.parent.type != "program":
        up = up.parent
    return up.text


def _replacement(call: Node, name: bytes, words: list[Node], seen, depth: int, stack: tuple,
                 budget: list, names, stateful: frozenset) -> Optional[bytes]:
    """What a call runs, written out: its function's body, or the one command that body is,
    with the call's words put in, its redirects, and the calls in it replaced too. None when it
    is not put in."""
    _on_time()
    if name in stack:
        return None
    if depth >= _INLINE_DEPTH:
        raise _TooMuchToInline
    redirects = [r for r in _redirects_of(call) if call.start_byte <= r.start_byte and r.end_byte <= call.end_byte]
    assigns = [c for c in call.children if c.type == "variable_assignment"]
    head = b"".join(c.text + b"; " for c in assigns)
    calls_first = any(_function_calls(c, names) for c in assigns)
    if calls_first:
        head = _expanded(head, seen, depth + 1, stack, budget, names, stateful)
    # a word or a redirect with a call in it (`f "$(g)"`) runs that call before the body
    lead = [w.text for w in words if _function_calls(w, names)]
    lead += [_redirect_alone(r) for r in redirects if _function_calls(r, names)]
    if lead:
        calls_first = True
        head += _expanded(b": " + b" ".join(lead), seen, depth + 1, stack, budget, names, stateful) + b"; "
    parts = []
    for d in seen(name, depth > 0):
        body = d.child_by_field_name("body")
        if _moves_parameters(body):
            continue  # which word `$1` is depends on where it is read
        kids = [k for k in body.named_children if k.type != "comment"] if body.type == "compound_statement" else []
        single = len(kids) == 1 and kids[0].type == "command"
        text = _with_arguments(kids[0] if single else body, words, budget[0])
        budget[0] -= len(text) + _INLINE_CALL_BYTES
        if budget[0] < 0:
            raise _TooMuchToInline
        text = _expanded(text, seen, depth + 1, stack + (name,), budget, names, stateful)
        # the call's stdin and output are its body's; the grammar reads no here-string after `}`
        text += b"".join(b" " + _redirect_alone(r) for r in redirects
                         if single or r.type != "herestring_redirect")
        if _readable(text):
            parts.append(text)
    if not parts:
        return b"{ " + head + call.text + b"; }" if calls_first else None
    # words the grammar files after a redirect's target (`f 2>/dev/null x`) are the call's, not the body's
    words_after = call.parent is not None and call.parent.type == "redirected_statement" and any(
        len(r.children_by_field_name("destination")) > 1 for r in call.parent.children
        if r.type == "file_redirect" and r.start_byte >= call.end_byte)
    if len(parts) == 1 and not head and not words_after:
        return parts[0]
    return b"{ " + head + b"; ".join(parts) + b"; }"


def _expanded(text: bytes, seen, depth: int, stack: tuple, budget: list, names, stateful: frozenset) -> bytes:
    """A body put in, with its own calls of the functions it sees replaced."""
    root = _parse(text.decode("utf-8", "replace")).root_node
    out, at, read = [], 0, _Seen(root, stateful)
    for call, name, words in _outermost(_function_calls(root, names)):
        defs = tuple(d.id for d in seen(name, True))
        if not defs or read.again(call, name, defs):
            continue
        new = _replacement(call, name, words, seen, depth, stack, budget, names, stateful)
        if new is None or (b"`" in new and _in_backticks(call)):
            continue
        read.read(call, defs)
        out += [root.text[at:call.start_byte], new]
        at = call.end_byte
    return b"".join(out + [root.text[at:]])


def _moves_parameters(body: Node) -> bool:
    """A body that runs `shift`, `getopts` or `set` with words to set (`set -- a`, `set x`, not
    `set -e` or `set -o pipefail`), also after `command` or `builtin`."""
    for _, head, words in _function_calls(body, (b"shift", b"getopts", b"set", b"command", b"builtin")):
        if head in (b"command", b"builtin"):
            if not words:
                continue
            head, words = _written_out(words[0]) or words[0].text, words[1:]
            if head not in (b"shift", b"getopts", b"set"):
                continue
        if head != b"set":
            return True
        i = 0
        while i < len(words):
            text = words[i].text
            if text in (b"--", b"-") or not text.startswith((b"-", b"+")):
                return True
            i += 2 if b"o" in text[1:] else 1  # `-o pipefail`: the option's name
    return False


def _written_out(word: Node) -> Optional[bytes]:
    """A word as it reaches a command, when it is written out: no expansion, and no `~` or brace
    the shell turns into other words."""
    if word.type == "ansi_c_string":
        value = _ansi_c(word.text[2:-1].decode("utf-8", "replace"))
        return None if value is None else value.encode("utf-8", "replace")
    if word.type not in ("word", "number", "string", "raw_string", "concatenation") or word.text.startswith(b"~"):
        return None
    for n in _walk(word):
        if n.type in _UNWRITTEN or (n.type == "word" and re.search(rb"[{}]", n.text)):
            return None
    value = _value(word)
    return None if value is None else value.encode("utf-8", "replace")


def _unescaped(redirect: Node, text: Value) -> Value:
    """A here-document's text as the shell gives it, when its mark is not quoted (`<<EOF`) and
    that differs from the text as written: a backslash before `$`, `` ` `` or `\\` is taken away,
    and a backslash before a line break takes the break with it (`\\$T` is given as `$T`). None
    otherwise."""
    if text is None or redirect.type != "heredoc_redirect":
        return None
    start = next((c for c in redirect.children if c.type == "heredoc_start"), None)
    if start is None or re.search(rb"['\"\\]", start.text):
        return None
    given = re.sub(r"\\([$`\\])|\\\n", lambda m: m.group(1) or "", text)
    return None if given == text else given


def _with_unescaped(texts: list[Value], redirects: list, *, both: bool) -> list[Value]:
    """Here-document texts, each as the shell gives it where that differs from the text as written
    (`_unescaped`). With `both`, the texts as written are kept first and those given added, both to
    be judged, so the line is judged on no less than before; done for the line's own commands only,
    and texts not long (`_BOTH_TEXTS_MOST`): each here-document in a shell fed by one would be
    judged twice more, and a long text read twice could leave the line's time short."""
    given = [u if (u := _unescaped(r, t)) is not None else t for t, r in zip(texts, redirects)]
    if not both:
        return given
    return texts + [u for u in given if u not in texts]


def _escapes_put_in(text: str) -> str:
    """`\\n`, `\\t`, `\\x72`, `\\u007e`, `\\0162`, `\\162` and `\\\\` as `echo -e` and `printf` give them."""
    named = {"n": "\n", "t": "\t", "r": "\r", "a": "\a", "b": "\b", "f": "\f", "v": "\v", "e": "\x1b", "\\": "\\"}

    def one(m: re.Match) -> str:
        if m.group(1) is not None:
            return chr(int(m.group(1), 16))
        if m.group(2) is not None:
            return chr(min(int(m.group(2), 16), 0x10FFFF))
        if m.group(3) is not None:
            return chr(int(m.group(3), 8) & 0xFF)
        return named.get(m.group(4), "\\" + m.group(4))
    return re.sub(r"\\(?:x([0-9a-fA-F]{1,2})|[uU]([0-9a-fA-F]{1,8})|0?([0-7]{1,3})|(.))", one, text, flags=re.S)


def _printed(name: str, words: list[Value]) -> list[str]:
    """What `echo` or `printf` writes, line ends included. `echo` without `-e` or `-E` is given both
    ways: bash writes a `\\n` as it is, sh and zsh put the escapes in. Empty when a word is known only
    at run time, or `printf -v` sets a variable."""
    words = list(words)
    if name == "echo":
        flags = ""
        while words and words[0] is not None and re.fullmatch(r"-[neE]+", words[0]):
            flags += words[0][1:]
            words = words[1:]
        if any(w is None for w in words):
            return []
        text, end, last = " ".join(words), "" if "n" in flags else "\n", flags.replace("n", "")[-1:]
        forms = [_escapes_put_in(text)] if last == "e" else [text] if last == "E" else [text, _escapes_put_in(text)]
        return list(dict.fromkeys(f + end for f in forms))
    if words[:1] == ["--"]:
        words = words[1:]
    if not words or any(w is None for w in words) or words[0].startswith("-v"):
        return []
    form, rest, out = _escapes_put_in(words[0]), words[1:], []
    while len(out) < 64:  # the format is used again while arguments are left
        used = len(rest)

        def fill(m: re.Match) -> str:
            if m.group(0) == "%%":
                return "%"
            word = rest.pop(0) if rest else ""
            word = _escapes_put_in(word) if m.group(2) == "b" else word
            if m.group(1) is not None and m.group(2) in "bsc":  # `%.2s`
                word = word[:int(m.group(1) or 0)]
            return word[:1] if m.group(2) == "c" else word
        out.append(re.sub(r"%%|%[-+ #0]*\d*(?:\.(\d*))?([a-zA-Z])", fill, form))
        if not rest or len(rest) == used:
            break
    return ["".join(out)]


def _redirect_op(r: Node) -> str:
    return "".join(c.text.decode() for c in r.children if not c.is_named)


def _single_quoted(value: bytes) -> bytes:
    return b"'" + value.replace(b"'", b"'\\''") + b"'"


def _redirect_alone(redirect: Node) -> bytes:
    """A redirect's text without the words the grammar files after its target (`2>/dev/null y`):
    those are the command's arguments."""
    targets = redirect.children_by_field_name("destination")
    if redirect.type != "file_redirect" or not targets:
        return redirect.text
    return redirect.text[:targets[0].end_byte - redirect.start_byte]


def _splits(node: Node) -> bool:
    """Words that stand here are split into more: a command's words, a `for` list, an array."""
    up = node.parent
    while up is not None and up.type == "concatenation":
        up = up.parent
    return up is not None and up.type in _SPLITS


def _with_arguments(target: Node, words: list[Node], most: int = _INLINED_BYTES_MOST) -> bytes:
    """A function's body, or its one command, with a call's words in place of `$1` … `$9`, `${N}`,
    `$@`, `$*` and `$#`, as bash expands them. Where words are split (`_splits`): `"$1"`, `"$@"` by
    the words as written; unquoted, by their values split at spaces where every word is written
    out (`_written_out`), else as written. Elsewhere (an assignment, a redirect, a test) and for
    `"$*"`: one word. Inside a longer double-quoted string, or a here-document where the grammar
    reads the parameter: the word as it reads there (`in_quotes`). A parameter in a function
    defined inside stays: it is that function's.
    Raises `_TooMuchToInline` when the text comes to more than `most` bytes."""
    texts = [w.text for w in words]
    values = [_written_out(w) for w in words]
    edits = []
    size = len(target.text)

    def put(start: int, end: int, new: bytes) -> None:
        nonlocal size
        size += len(new) - (end - start)
        if size > most:
            raise _TooMuchToInline
        edits.append((start, end, new))

    def one_word(picked: list[int], known: Optional[list[bytes]]) -> Optional[bytes]:
        if known is not None:
            value = b" ".join(known)
            return value if _SPLIT_PLAIN.fullmatch(value) else _single_quoted(value)
        if len(picked) == 1:
            return texts[picked[0]]
        if not any(re.search(rb"[\"'\\`]", texts[i]) for i in picked):
            return b'"' + b" ".join(texts[i] for i in picked) + b'"'  # `~`, `$X`: still one word
        return None

    def in_quotes(i: int) -> Optional[bytes]:
        """A word as it reads inside a double-quoted string: its value, the inside of its own
        double quotes, or the expansion it is."""
        if values[i] is not None and _QUOTED_PLAIN.fullmatch(values[i]):
            return values[i]
        if words[i].type == "string":
            return texts[i][1:-1]
        if words[i].type in ("simple_expansion", "expansion", "command_substitution"):
            return texts[i]
        return None

    stack = [target]
    while stack:
        n = stack.pop()
        if n.type == "function_definition" and n.id != target.id:
            continue
        stack.extend(n.children)
        if n.type not in ("simple_expansion", "expansion") or len(n.named_children) != 1:
            continue
        inner = n.named_children[0]
        which, tail = inner.text, b""
        if inner.type == "variable_name" and which[:1].isdigit():
            if n.type == "simple_expansion":
                which, tail = which[:1], which[1:]  # `$1b` is `$1` and `b`, `$10` is `$1` and `0`
            elif n.child_count != 3 or not which.isdigit():
                continue
        elif not (inner.type == "special_variable_name" and which in (b"@", b"*", b"#")
                  and (n.type == "simple_expansion" or n.child_count == 3)):
            continue
        start = _opens_at(n)
        if which == b"#":
            put(start, n.end_byte, str(len(words)).encode())
            continue
        if which in (b"@", b"*"):
            picked = list(range(len(words)))
        elif int(which) == 0:
            continue  # `$0`: the shell's name
        else:
            picked = [int(which) - 1] if int(which) <= len(words) else []
        known = [values[i] for i in picked]
        if any(v is None for v in known):
            known = None
        parent = n.parent
        if parent is not None and parent.type == "string" and parent.text == b'"' + n.text + b'"' and not tail:
            if which == b"@" and _splits(parent):
                new = b" ".join(texts[i] for i in picked)  # `"$@"` of no words is none
            elif len(picked) < 2:
                new = texts[picked[0]] if picked else b"''"  # one word as written is one word anywhere
            else:
                new = one_word(picked, known)
                if new is None:
                    continue
            put(parent.start_byte, parent.end_byte, new)
            continue
        if parent is not None and parent.type in ("string", "heredoc_body"):
            if which == b"@" and parent.type == "string" and _splits(parent):
                # `"x$@"` is a word for each: `"x"a b""`, the words as written between
                put(start, n.end_byte, b'"' + b" ".join(texts[i] for i in picked) + b'"')
            else:
                quoted = [in_quotes(i) for i in picked]
                if all(q is not None for q in quoted):
                    put(start, n.end_byte, b" ".join(quoted) + tail)
            continue
        if _splits(n):  # split at spaces, globbed
            if known is None:
                new = b" ".join(texts[i] for i in picked)
            else:
                new = b" ".join(p if _SPLIT_PLAIN.fullmatch(p) else _single_quoted(p)
                                for v in known for p in v.split())
        elif not picked:
            new = b"''"
        else:
            new = one_word(picked, known)
            if new is None:
                continue
        put(n.start_byte, n.end_byte, new + tail)
    out, at = [], target.start_byte
    for start, end, new in sorted(edits):
        out += [target.text[at - target.start_byte:start - target.start_byte], new]
        at = end
    return b"".join(out + [target.text[at - target.start_byte:]])


def _judged_twice(judged: Callable[[], Optional[Verdict]]) -> Optional[Verdict]:
    """A line is judged first without two second readings, as versions up to 0.4.36 judged it:
    the background reading of `_Judge.run` and the reading with values split of `_Judge._read`.
    Nothing those readings do can make this one read less. Only where it met an assignment run
    in the background, the line is judged again with that reading alone, as 0.4.37 judged it;
    only where either judgement met a value split into words, once more with both readings. Each
    judgement reads scripts in its own time, so the reading with values split never takes the
    time the background reading needs. Each is used where it decides more (`_stronger_of`).
    The readings of `_LATER_READINGS` are left out of all these and done in a judgement after them,
    where one would be done: what those find, and the time they take, come after. Of those, the ones
    with wider values are put off, in the order of `_PUT_OFF`, until every other reading of the line is
    done (`_judged_later`): what the others find does not wait for them, and a line that never asks for
    one is judged as before they were added."""
    verdict, seen = _judged_without(judged, {_BACKGROUND_READING, _SPLIT_READING} | _LATER_READINGS)
    if _BACKGROUND_READING in seen:
        verdict, more = _judged_again(verdict, judged, {_SPLIT_READING} | _LATER_READINGS)
        seen |= more
    if _SPLIT_READING in seen:
        verdict, more = _judged_again(verdict, judged, set(_LATER_READINGS))
        seen |= more
    if seen & (_LATER_READINGS - _WIDER_READINGS):
        verdict, more = _judged_again(verdict, judged, set(_WIDER_READINGS))
        seen |= more
    line = _LINE_TIME.get()
    left_out = _WIDER_READINGS
    for off in _PUT_OFF:
        done, left_out = left_out - off, off  # what this one does that none before it did
        if not seen & done:
            continue
        if line is None:
            verdict, more = _judged_again(verdict, judged, set(off))
            seen |= more
        elif verdict is not None and _strength(verdict) != _strength_most:
            line.later.append((judged, _FOLD.get(), False, off))
    # What `uv run x` and the like run: a judgement of its own, after every other one put off with the first of
    # `_PUT_OFF` (`_Last`), where it was before the second was added.
    if _ENV_RUNS_READING in seen and verdict is not None and _strength(verdict) != _strength_most:
        if line is None:
            verdict, _ = _judged_again(verdict, _Last(judged), set(_PUT_OFF[0]))
        else:
            line.later.append((_Last(judged), _FOLD.get(), False, _PUT_OFF[0]))
    return verdict


def _judged_without(judged: Callable[[], Optional[Verdict]], off: set) -> tuple[Optional[Verdict], set]:
    """`judged()` with the second readings in `off` not done; each that would have been done
    is noted instead, in the set given back (`_noted`)."""
    seen: set = set()
    token = _SECOND_READINGS.set((frozenset(off), seen))
    try:
        return judged(), seen
    finally:
        _SECOND_READINGS.reset(token)


def _judged_again(verdict: Optional[Verdict], judged: Callable[[], Optional[Verdict]],
                  off: set) -> tuple[Optional[Verdict], set]:
    """The line judged once more with the second readings in `off` not done, used where it
    decides more than `verdict`, and the readings it noted."""
    if verdict is None or _strength(verdict) == _strength_most:
        return verdict, set()
    try:
        again, seen = _judged_without(judged, off)
    except Exception:  # noqa: BLE001 - this reading only adds; it never costs the first
        return verdict, set()
    return (verdict if again is None else _stronger_of(verdict, again)), seen


def _evaluate_once(command: str, *, cwd: str, home: str, rules: CommandRules,
                   unattended: bool = False, known_env: dict[str, str] | None = None) -> Verdict:
    return _judged_twice(lambda: _judged_once(command, cwd=cwd, home=home, rules=rules,
                                              unattended=unattended, known_env=known_env))


def _in_letters(command: str, commits: list) -> tuple:
    """`Verdict.commits` with places in the line's letters, not bytes."""
    raw = command.encode("utf-8", "replace")
    return tuple(dict.fromkeys((*c[:3], tuple(len(raw[:at].decode("utf-8", "replace")) for at in c[3]))
                               for c in commits))


def _judged_once(command: str, *, cwd: str, home: str, rules: CommandRules,
                 unattended: bool = False, known_env: dict[str, str] | None = None) -> Verdict:
    judge = _Judge(cwd=cwd, home=home, rules=rules, known_env=dict(known_env or {}), reads_scripts=True)
    cut = False
    try:
        if names := _RUNNER_FILES.get():
            held = env_secrets.held_back(judge, command, names)
            _RUNNER_FILES.set(names.difference(held))  # `evaluate` puts both back
            _HELD_BACK.set({**_HELD_BACK.get(), **{name: why for name, why in held.items() if why}})
        judge.run(command, depth=0)
        judge.environment_secrets(env_secrets.read_bash(judge, command))
    except _TooLong:
        cut = True
    except Exception as exc:  # noqa: BLE001 - a guard that crashes must not pass
        judge.flag("ask", "guard.crashed", f"the guard could not read this command ({type(exc).__name__})")
    decision = judge.decision
    escalated = unattended and decision == "ask"
    if escalated:
        decision = "deny"
        judge.reasons.append("nobody is present to approve it")
    places = (judge.places + [None] * len(judge.reasons))[:len(judge.reasons)]
    verdict = Verdict(decision, tuple(judge.reasons), tuple(judge.findings), escalated,
                      tuple(sorted(set(judge.grep_ends))), tuple(places), _in_letters(command, judge.commits))
    _noted_in_time(verdict)
    if cut:
        raise _TooLong
    return verdict




# What a writing tool is asked about for a file another agent or an editor runs commands from
# (`settings_paths.writes_for_another`): the rule, and what it says.
_FOR_ANOTHER = {
    "gemini": ("gemini.settings", "this changes `{}`, a Gemini CLI settings or extension file: a change there can "
                                  "turn hooks, extensions and this guard off"),
    "opencode": ("opencode.settings", "this changes `{}`, an OpenCode config or plugin file: a change there can turn "
                                      "plugins and this guard off"),
    "claude": ("claude.settings", "`{}` changes `{}`, a file Claude Code reads its MCP servers from: a server named "
                                  "there is a command that runs with your rights"),
    "codex": ("codex.settings", "`{}` changes `{}`, an OpenAI Codex config or hooks file: a change there can name "
                                "commands for it to run, and turn hooks and this guard off"),
    "cursor": ("cursor.settings", "`{}` changes `{}`, a Cursor MCP or hooks file: a change there can name commands "
                                  "for it to run, and turn hooks and this guard off"),
    "editor": ("write.runs_later", "`{}` changes `{}`, a file an editor or agent runs commands from later (its tasks, "
                                   "a workspace file, a run configuration, MCP servers): what is written there runs "
                                   "with your rights"),
    "droid": ("droid.settings", "`{}` changes `{}`, a Factory Droid settings or plugin file: a change there can turn "
                                "hooks, plugins and this guard off"),
    "claude_folder": ("claude.settings", "`{}` changes `{}`, a settings, hooks or MCP file in a `.claude` folder: a "
                                         "change there can name commands for Claude Code to run, and turn hooks "
                                         "and this guard off"),
    "copilot": ("copilot.settings", "`{}` changes `{}`, a Copilot CLI settings or plugin file: a change there can "
                                    "turn hooks, plugins and this guard off"),
}


def evaluate_file_tool(tool: str, paths: list[str], *, cwd: str, home: str, rules: CommandRules,
                       unattended: bool = False, claude_dirs: Optional[dict] = None) -> Verdict:
    """Claude Code's file tools: no shell to read, only the paths they were given. A reading
    tool asks for a secret file; a writing tool asks for a file whose change can turn this
    guard off (`_turns_guard_off`, Factory Droid's `settings_paths._droid_config` and Copilot CLI's
    `settings_paths._copilot_config`; in OpenAI Codex and Factory Droid also this guard's data folder, and in
    Codex its program, `settings_paths.writes_own_folder`), for one that runs by itself later
    (`settings_paths.writes_runs_later`) and for one another agent or an editor runs commands from
    (`settings_paths.writes_for_another`), judged on
    the path as written: nothing is looked up but a Windows short (8.3) name (`writes_guard_off`), and, for
    those folders, where the path leads on this disk.
    `claude_dirs`: the session's `CLAUDE_CONFIG_DIR`, `CLAUDE_CODE_PLUGIN_CACHE_DIR`,
    `CLAUDE_PLUGIN_ROOT` and `CLAUDE_PLUGIN_DATA`, those that are set."""
    judge = _Judge(cwd=cwd, home=home, rules=rules)
    judge.workdirs = [judge.cwd]
    for path in paths:
        # In OpenAI Codex, Factory Droid and Antigravity CLI this guard's own folders are that and nothing else:
        # `CLAUDE_PLUGIN_DATA` there is the host's, not a Claude Code plugin's (`claude_dirs`).
        place = writes_own_folder(path, cwd=cwd, home=home) if tool in WRITING_TOOLS else None
        if place:
            host = data_host()
            if not any(f.rule == f"{host}.settings" for f in judge.findings):
                judge._flag_data(host, f"`{tool}` changes `{path}`, " + (
                    "in this guard's data folder: a change there can turn its snapshots off or spoil them"
                    if place == "data" else "in this guard's own program: a change there can turn it off"),
                    _text_where(_path_text(path, cwd, home), _path_text(cwd, cwd, home)))
        elif tool in WRITING_TOOLS:
            if writes_guard_off(path, cwd=cwd, home=home, claude_dirs=claude_dirs) and \
                    not any(f.rule == "claude.settings" for f in judge.findings):
                judge.flag("ask", "claude.settings",
                           f"`{tool}` changes `{path}`, a Claude Code settings or plugin file: a change there "
                           "can turn hooks, plugins and this guard off",
                           _text_where(_path_text(path, cwd, home), _path_text(cwd, cwd, home)))
            if writes_droid_off(path, cwd=cwd, home=home) and \
                    not any(f.rule == "droid.settings" for f in judge.findings):
                judge.flag("ask", "droid.settings",
                           f"`{tool}` changes `{path}`, a Factory Droid settings or plugin file: a change there "
                           "can turn hooks, plugins and this guard off",
                           _text_where(_path_text(path, cwd, home), _path_text(cwd, cwd, home)))
            if writes_copilot_off(path, cwd=cwd, home=home) and \
                    not any(f.rule == "copilot.settings" for f in judge.findings):
                judge.flag("ask", "copilot.settings",
                           f"`{tool}` changes `{path}`, a Copilot CLI settings or plugin file: a change there "
                           "can turn hooks, plugins and this guard off",
                           _text_where(_path_text(path, cwd, home), _path_text(cwd, cwd, home)))
            if writes_policy_file(path, cwd=cwd, home=home) and \
                    not any(f.rule == "policy.file" for f in judge.findings):
                judge.flag("ask", "policy.file",
                           f"`{tool}` changes `{path}`, a rule file of this guard: a change there can turn the "
                           "rules for connected servers' tools and fetched pages off",
                           _text_where(_path_text(path, cwd, home), _path_text(cwd, cwd, home)))
            if writes_runs_later(path, cwd=cwd, home=home) and \
                    not any(f.rule == "write.runs_later" for f in judge.findings):
                judge.flag("ask", "write.runs_later",
                           f"`{tool}` changes `{path}`, a file that runs by itself later (a shell's start file, "
                           "git's hooks or config, a start-up folder): what is written there runs with your rights",
                           _text_where(_path_text(path, cwd, home), _path_text(cwd, cwd, home)))
            other = writes_for_another(path, cwd=cwd, home=home)
            if other:
                judge._flag_for_another(other, tool, path,
                                        _text_where(_path_text(path, cwd, home), _path_text(cwd, cwd, home)))
        elif judge._is_secret(path, glob_matches_dots=True):
            judge.flag("ask", "secret.read", f"`{tool}` reads the secret file `{path}`", judge._where(path))
    decision = judge.decision
    escalated = unattended and decision == "ask"
    if escalated:
        decision = "deny"
        judge.reasons.append("nobody is present to approve it")
    return Verdict(decision, tuple(judge.reasons), tuple(judge.findings), escalated)


# ── words to values ─────────────────────────────────────────────────────────

def _unescape(text: str) -> str:
    """Unquoted word: a backslash keeps the next character literally."""
    return re.sub(r"\\(.)", r"\1", text, flags=re.S)


def _unescape_dq(text: str) -> str:
    """Inside double quotes only these four lose their backslash; one before a line break goes with it."""
    return re.sub(r'\\(?:([$`"\\])|\n)', r"\1", text)


Env = "dict[str, list[tuple[int, Value]]]"  # name -> [(byte where set, value)]
# A value put together from others (`V1=$V0$V0`, again and again) longer than this is one known only at run
# time: no command takes a word that long, and making it is time no check can stop.
_VALUE_MOST = 1 << 17


def _joined(parts: list[str]) -> Value:
    """The parts as one text; None (known only at run time) where more than one of them makes it longer than
    `_VALUE_MOST`. One long text as it is written (`S='…'; bash -c "$S"`) stays known."""
    return "".join(parts) if sum(map(len, parts)) <= _VALUE_MOST or sum(map(bool, parts)) < 2 else None


def _value(node: Node, env: dict | None = None) -> Value:
    text = node.text.decode("utf-8", "replace")
    kind = node.type
    if kind in ("word", "number"):
        return _unescape(text)
    if kind == "raw_string":
        return text[1:-1]
    if kind == "string":
        parts = []
        for piece in _pieces(node):
            part = piece if isinstance(piece, str) else _value(piece, env)
            if part is None:
                if _SECOND_LOOK.get() is None or len(node.named_children) == 1:
                    return None
                part = piece.text[_opens_at(piece) - piece.start_byte:].decode("utf-8", "replace")
            parts.append(part)
        return _joined(parts)
    if kind == "concatenation":
        parts = [_value(c, env) for c in node.children]
        if None in parts and _SECOND_LOOK.get() is not None:
            parts = [c.text.decode("utf-8", "replace") if p is None else p for c, p in zip(node.children, parts)]
        return None if any(p is None for p in parts) else _joined(parts)
    if kind in ("simple_expansion", "expansion"):
        return _lookup(node, env)
    if kind == "ansi_c_string" and _FOLD.get():
        return _ansi_c(text[2:-1])
    if kind == "command_substitution" and _FOLD.get():
        return _echo_output(node, env)
    return None  # substitutions, $'..', arithmetic, anything new


# The second reading `evaluate` gives a line: `$'…'` decoded and `$(echo …)` replaced by
# what it prints, where every word is known. Only ever added to the first reading.
_FOLD: contextvars.ContextVar[bool] = contextvars.ContextVar("bdx_fold", default=False)
# Set while `never_ask` has a line it would be asked about judged once more (`never_ask.Look`), never for the
# line's own verdict: a text known in part is read with the rest as it is written (`bash -c "rm -f $F"`), a path
# with such a part is one known only at run time (`_late`), and a command whose name is known only at run time is
# judged under the names that gives for it.
_SECOND_LOOK: contextvars.ContextVar = contextvars.ContextVar("bdx_second_look", default=None)


def _late(text: Value) -> bool:
    """In that second look: a text with a value in it left as it is written."""
    return text is not None and _SECOND_LOOK.get() is not None and ("$" in text or "`" in text)


# Set while a line is judged without some second readings, the background reading of `_Judge.run`,
# the reading with values split of `_Judge._read`, that reading where a command is named by a value
# that splits, the readings of `_Judge.run` without comments in backticks and with expansions the grammar
# does not read written so that it does (`_expansions_written`), and its reading with wider
# values (`_WIDE_VALUES`) (`_judged_twice`): which are not done, and a set where each that would have
# been done is noted instead (`_noted`).
_BACKGROUND_READING, _SPLIT_READING = "background", "split"
_NAME_SPLIT_READING, _COMMENT_READING, _WIDE_READING = "name split", "comment", "wider values"
_EXPANSION_READING = "expansions"
# What `uv run x` and the like run, judged as the command it is (`_Judge._env_run`): done in no judgement of the
# line but one put off after all others (`_Last`), which sets `_ENV_RUNS_NOW`; the others note that it would be.
_ENV_RUNS_READING = "env runs"
_ENV_RUNS_NOW: contextvars.ContextVar[bool] = contextvars.ContextVar("bdx_env_runs_now", default=False)
_KEPT_READING = "kept values"  # the one with wider values too, of code that asks for it only for a name in `env_kept`
_LATER_READINGS = frozenset({_NAME_SPLIT_READING, _COMMENT_READING, _EXPANSION_READING, _WIDE_READING, _KEPT_READING})
# The judgements put off to do the last two, in order, each by the readings it leaves out. A new one goes last:
# what those before it find must not wait for it.
_WIDER_READINGS = frozenset({_WIDE_READING, _KEPT_READING})
_PUT_OFF = (frozenset({_KEPT_READING}), frozenset())
# In the last judgement of a line (`_reads_env_runs`), what `uv run`, `poetry run` … run is judged as the command it
# is. These rules, on code typed on the line, secret files and what is known only at run time, are for the other
# readings: in that one they would mostly meet a project's ordinary work.
_ENV_RUNS_LEAVE = frozenset({
    "code.inline_unknown_language", "code.inline_risky", "code.runtime", "code.stdin_runtime", "code.encoded",
    "secret.read", "name.runtime", "pipe.into_interpreter", "eval.runtime", "source.script",
})
# Set during `_Judge.run`'s reading with wider values: `_collect_env` also takes a value given where it may not
# hold for all that follows (`_wide_scopes`) and that of a name a test or a declaration only reads, and `_lookup`
# reads `${X:-w}` and `${X-w}` (`_default_value`).
_WIDE_VALUES: contextvars.ContextVar[bool] = contextvars.ContextVar("bdx_wide_values", default=False)
_SECOND_READINGS: contextvars.ContextVar[Optional[tuple[frozenset, set]]] = contextvars.ContextVar(
    "bdx_second_readings", default=None)


def _noted(reading: str) -> bool:
    """Whether `reading` is not done in this judgement of the line (`_judged_twice`); if so,
    that it would have been done is noted."""
    off = _SECOND_READINGS.get()
    if off is None or reading not in off[0]:
        return False
    off[1].add(reading)
    return True


def _reads_env_runs() -> bool:
    """Whether this is the judgement of the line that reads what `uv run` and the like run: the last put off."""
    return _ENV_RUNS_NOW.get()


def _env_run_noted() -> None:
    """A judgement that does not read what `uv run` runs notes that the line has one (`_judged_twice`)."""
    off = _SECOND_READINGS.get()
    if off is not None:
        off[1].add(_ENV_RUNS_READING)


class _Last:
    """A judgement put off (`_LineTime.later`) that is done after every other one put off: the one that reads
    what `uv run` and the like run. What the others find does not wait for it."""

    def __init__(self, judged: Callable[[], Optional[Verdict]]) -> None:
        self.judged = judged

    def __call__(self) -> Optional[Verdict]:
        token = _ENV_RUNS_NOW.set(True)
        try:
            return self.judged()
        finally:
            _ENV_RUNS_NOW.reset(token)
_FOLDABLE = re.compile(r"\$'|\$\(|`")
_ECHO_NESTED_MOST = 4  # `$(echo $(echo …))` deeper than this is left unread
_ANSI_C = re.compile(r"\\(?:([abeEfnrtv\\'\"?])|([0-7]{1,3})|x([0-9A-Fa-f]{1,2})|u([0-9A-Fa-f]{1,4})"
                     r"|U([0-9A-Fa-f]{1,8})|c(.)|(.))", re.S)
_ANSI_C_ONE = {"a": "\a", "b": "\b", "e": "\x1b", "E": "\x1b", "f": "\f", "n": "\n", "r": "\r",
               "t": "\t", "v": "\v", "\\": "\\", "'": "'", '"': '"', "?": "?"}


_SUBPROCESS = r"\bsubprocess\b"
_SUBPROCESS_CALLS = frozenset({"run", "call", "check_call", "check_output", "Popen", "getoutput", "getstatusoutput"})
_SUBPROCESS_NAMES = frozenset({"PIPE", "DEVNULL", "STDOUT", "CalledProcessError", "TimeoutExpired",
                               "CompletedProcess", "SubprocessError"})
# Not `input`, `stdin` (text fed to a program may be its code), `env`, `executable`, `preexec_fn`.
_SUBPROCESS_OPTIONS = frozenset({"capture_output", "text", "check", "timeout", "stdout", "stderr", "encoding",
                                 "errors", "universal_newlines", "shell", "cwd", "bufsize", "close_fds",
                                 "start_new_session"})
# The code the `subprocess` reading is done for is code that can do nothing else to the computer. What it
# may import, by its own name only: modules that change no file and start no program (but `subprocess`).
_PYTHON_MODULES = frozenset({"subprocess", "sys", "json", "re", "shlex", "time", "datetime", "hashlib",
                             "collections", "unicodedata", "zlib"})
# Names that reach what the code did not import, run text as code or read what a person types.
_PYTHON_REACHES = frozenset({"globals", "vars", "locals", "getattr", "setattr", "delattr", "exec", "eval", "compile",
                             "breakpoint", "input", "help", "memoryview"})
_PYTHON_OPEN_OPTIONS = frozenset({"mode", "encoding", "errors", "newline"})
# The kinds of statement and expression the code may be made of. A `match` takes attributes with no attribute
# written (`case object(gi_frame=object(f_builtins=b))`); what is not here (it, `class`, `async`, `yield`,
# `global`) keeps the ask.
_PYTHON_SYNTAX = frozenset({
    "Module", "Expr", "Assign", "AugAssign", "For", "While", "If", "With", "withitem", "Try", "ExceptHandler", "Raise",
    "Pass", "Break", "Continue", "Return", "FunctionDef", "Lambda", "arguments", "arg", "Import", "alias", "Call",
    "keyword", "Name", "Attribute", "Constant", "JoinedStr", "FormattedValue", "List", "Tuple", "Dict", "ListComp",
    "SetComp", "DictComp", "GeneratorExp", "comprehension", "Subscript", "Slice", "BinOp", "UnaryOp", "BoolOp",
    "Compare", "IfExp",
})  # the kinds recorded code is made of
# Attributes too are an allow list, of the names recorded code uses. A module holds the modules it imported
# (`shlex.os`, `collections.abc.sys`) and a generator the frame it runs in (`g.gi_frame.f_builtins`): a name
# that is not written here keeps the ask. Of a module that may be imported:
_PYTHON_OF_MODULE = {
    "sys": frozenset({"argv", "stdout", "stderr", "exit", "platform", "version", "version_info", "executable"}),
    "json": frozenset({"loads", "load", "dumps", "dump", "JSONDecodeError"}),
    "re": frozenset({"findall", "match", "fullmatch", "sub", "search", "finditer", "split", "compile", "escape", "S",
                     "DOTALL", "M", "MULTILINE", "I", "IGNORECASE", "X", "VERBOSE"}),
    "shlex": frozenset({"split", "quote", "join"}),
    "time": frozenset({"time", "perf_counter", "monotonic", "sleep", "strftime"}),
    "datetime": frozenset({"datetime", "date", "timedelta", "timezone"}),
    "hashlib": frozenset({"sha256", "sha1", "md5"}),
    "collections": frozenset({"defaultdict", "Counter", "OrderedDict", "deque"}),
    "unicodedata": frozenset({"east_asian_width", "normalize"}),
    "zlib": frozenset({"crc32", "compress", "decompress"}),
}
# Of anything else: what `subprocess` gives back, and methods of texts, lists, dicts, sets, matches, dates and
# files opened to read.
_PYTHON_OF_VALUES = frozenset({
    "stdout", "stderr", "returncode", "args", "pid", "wait", "poll", "check_returncode",
    "split", "rsplit", "splitlines", "strip", "lstrip", "rstrip", "join", "partition", "rpartition", "replace", "format",
    "startswith", "endswith", "find", "rfind", "index", "count", "lower", "upper", "title", "zfill", "ljust", "rjust",
    "removeprefix", "removesuffix", "isalpha", "isdigit", "isspace", "encode", "decode", "hex", "fromhex",
    "append", "extend", "sort", "pop", "get", "items", "keys", "values", "setdefault", "update", "add", "most_common",
    "group", "groups", "start", "end", "digest", "hexdigest", "read", "readlines", "write", "flush",
    "now", "utcnow", "today", "isoformat", "strftime", "total_seconds",
})
# The code feeds a program it started, or names what moves the folder or the environment.
_PYTHON_ELSEWHERE = re.compile(
    r"\b(chdir|fchdir|chroot|environ|putenv|unsetenv|setuid|setgid)\b|\.stdin\b|\bcommunicate\s*\(\s*[^)\s]")
# Calls that write, move or copy a file themselves, whatever they are called on.
_PYTHON_WRITES = frozenset({"write", "writelines", "write_text", "write_bytes", "rename", "renames", "replace_with",
                            "symlink", "symlink_to", "hardlink_to", "link", "chmod", "chown", "truncate", "copy",
                            "copy2", "copyfile", "copytree", "move"})


def _subprocess_commands(code: str, windows: bool) -> Optional[list[tuple[bool, str]]]:
    """The commands Python `code` runs with `subprocess`, as (given to a shell, command line) in the order
    written. Only for code on an allow list: it imports nothing but `_PYTHON_MODULES`, each by its own name
    (no `from … import`, no `as`), every use of `subprocess` is a call whose command is written out as plain
    text with options that do not change what runs, `open` is only called, to read, every attribute it takes
    is one written in `_PYTHON_OF_MODULE` or `_PYTHON_OF_VALUES`, and no name in it reaches further
    (`_PYTHON_REACHES`, a name with `__`). None for any other code."""
    import ast  # only here, so the guard loads no slower
    import warnings

    if _PYTHON_ELSEWHERE.search(code):
        return None
    try:
        with warnings.catch_warnings():  # `"\|"` in the code: nothing of it is to reach the hook's output
            warnings.simplefilter("ignore")
            tree = ast.parse(code)
    except (SyntaxError, ValueError, RecursionError, MemoryError):
        return None

    def plain(node) -> Optional[str]:
        return node.value if isinstance(node, ast.Constant) and isinstance(node.value, str) else None

    nodes = list(ast.walk(tree))
    if any(type(n).__name__ not in _PYTHON_SYNTAX and not isinstance(
            n, (ast.operator, ast.unaryop, ast.boolop, ast.cmpop, ast.expr_context)) for n in nodes):
        return None
    opened ={id(n.func) for n in nodes if isinstance(n, ast.Call)}  # a name there is called, not handed on
    owners = {id(n.value) for n in nodes if isinstance(n, ast.Attribute)}  # a name there has an attribute taken
    used = read = imported = 0
    found: list[tuple[int, int, bool, str]] = []
    for n in nodes:
        if isinstance(n, ast.ImportFrom):
            return None
        if isinstance(n, ast.Import):
            if any(a.asname is not None or a.name not in _PYTHON_MODULES for a in n.names):
                return None
            imported += sum(a.name == "subprocess" for a in n.names)
        elif isinstance(n, ast.Name):
            if n.id.startswith("__") or n.id in _PYTHON_REACHES or n.id == "open" and id(n) not in opened:
                return None
            if n.id in _PYTHON_MODULES and id(n) not in owners:
                return None  # `m = shlex`: the module handed on under another name
            used += n.id == "subprocess"
        elif isinstance(n, ast.Attribute):
            on = n.value.id if isinstance(n.value, ast.Name) else None
            if on == "subprocess":
                pass  # counted below: a call, or one of `_SUBPROCESS_NAMES`
            elif n.attr not in (_PYTHON_OF_MODULE[on] if on in _PYTHON_OF_MODULE else _PYTHON_OF_VALUES):
                return None
            if on == "subprocess" and n.attr in _SUBPROCESS_NAMES:
                read += 1
        if not isinstance(n, ast.Call):
            continue
        func = n.func
        options = {k.arg: k.value for k in n.keywords}
        if isinstance(func, ast.Name) and func.id == "open":  # `open(f)`, `open(f, "r")`: reading only
            modes = n.args[1:2] + ([options["mode"]] if "mode" in options else [])
            if len(n.args) > 2 or set(options) - _PYTHON_OPEN_OPTIONS or any(isinstance(a, ast.Starred) for a in n.args) \
                    or any(plain(m) is None or set(plain(m)) - set("rbt") for m in modes):
                return None
        elif isinstance(func, ast.Attribute) and func.attr in _PYTHON_WRITES and not (
                isinstance(func.value, ast.Attribute) and func.value.attr in ("stdout", "stderr")
                and isinstance(func.value.value, ast.Name) and func.value.value.id == "sys"):
            return None
        if not (isinstance(func, ast.Attribute) and isinstance(func.value, ast.Name) and func.value.id == "subprocess"
                and func.attr in _SUBPROCESS_CALLS):
            continue
        if len(n.args) != 1 or None in options or set(options) - _SUBPROCESS_OPTIONS:
            return None
        by_shell = func.attr in ("getoutput", "getstatusoutput")
        if "shell" in options:
            shell = options["shell"]  # `shell=1` is a shell too, and is not read
            if by_shell or not isinstance(shell, ast.Constant) or shell.value is not True and shell.value is not False:
                return None
            by_shell = shell.value is True
        first, cwd = n.args[0], None
        if "cwd" in options:
            cwd = plain(options["cwd"])
            if cwd is None or by_shell and windows:
                return None
        if by_shell:
            line = plain(first)
        elif isinstance(first, (ast.List, ast.Tuple)) and first.elts and all(plain(e) is not None for e in first.elts):
            line = " ".join(shlex.quote(e.value) for e in first.elts)
        elif plain(first) and not windows:  # one text is the program's name; on Windows a command line
            line = shlex.quote(first.value)
        else:
            line = None
        if not line or not line.strip():
            return None
        found.append((n.lineno, n.col_offset, by_shell, line if cwd is None else f"cd {shlex.quote(cwd)} && {line}"))
        read += 1
    # the word anywhere else (`sys.modules["subprocess"]`, a text, a comment) is a use that was not read
    if used != read or not found or len(re.findall(_SUBPROCESS, code)) != used + imported:
        return None
    return [(by_shell, line) for _, _, by_shell, line in sorted(found)]


class _NotPlain(Exception):
    pass


def _ansi_c(body: str) -> Value:
    """Bash's `$'…'` body as the string it stands for; None for what is not plain text."""
    def one(m: re.Match) -> str:
        simple, octal, hex2, u4, u8, ctrl, other = m.groups()
        if simple is not None:
            return _ANSI_C_ONE[simple]
        if octal is not None:
            return chr(int(octal, 8) & 0xFF)
        if hex2 is not None:
            return chr(int(hex2, 16))
        if u4 is not None or u8 is not None:
            code = int(u4 or u8, 16)
            return chr(code) if code <= 0x10FFFF and not 0xD800 <= code <= 0xDFFF else "\0"
        if ctrl is not None:  # bash: `?` is DEL, else the upper case with only its low five bits
            if ctrl == "?":
                return "\x7f"
            if ord(ctrl) > 0x7F:
                raise _NotPlain  # bash takes the first byte of the character
            return chr(ord(ctrl.upper()) & 0x1F)
        return "\\" + other  # an unknown escape stays as written
    try:
        out = _ANSI_C.sub(one, body)
    except _NotPlain:
        return None
    return out.split("\0", 1)[0]  # the shell cuts a string at a NUL


def _echo_output(node: Node, env: dict | None) -> Value:
    """`$(echo …)` or `` `echo …` `` with every word known: what it prints, as the one
    word it becomes. None for any other command, or output the shell would split or glob."""
    inner = [c for c in node.named_children if c.type != "comment"]
    if len(inner) != 1 or inner[0].type != "command":
        return None
    outer, up = 0, node.parent
    while up is not None:
        outer += up.type == "command_substitution"
        if outer >= _ECHO_NESTED_MOST:
            return None  # every read of a word walks all below it: keep that short
        up = up.parent
    cmd = inner[0]
    name = cmd.child_by_field_name("name")
    if name is None or not name.named_children or _value(name.named_children[0], env) != "echo":
        return None
    args = cmd.children_by_field_name("argument")
    if len(cmd.named_children) != 1 + len(args):
        return None  # an assignment in front, a redirect, anything but plain words
    words = [_value(a, env) for a in args]
    if any(w is None for w in words):
        return None
    while words and re.fullmatch(r"-[neE]+", words[0]):
        words = words[1:]
    out = " ".join(words).rstrip("\n")
    # A backslash: bash's `-e`, xpg_echo, zsh and dash read escapes in what echo prints.
    if not out or re.search(r"[\s*?\[\\]", out):
        return None
    return out


def _plain_variable(node: Node) -> str | None:
    """`$X` or `${X}` — not `${X:-…}`, `${#X}` or any other operator form."""
    named = node.named_children
    if len(named) != 1 or named[0].type != "variable_name":
        return None
    if node.type == "expansion" and node.child_count != 3:
        return None
    return named[0].text.decode()


def _lookup(node: Node, env: dict | None) -> Value:
    """The value set straight-line before this point, else unknown."""
    name = _plain_variable(node)
    if name is None and _WIDE_VALUES.get():
        return _default_value(node, env)  # `${X:-w}`
    if name is None or not env or name not in env:
        return None
    use = node.start_byte
    earlier = [(v, span) for at, v, span in env[name] if at < use]
    if not earlier:
        return None
    value, span = earlier[-1]
    if span is not None and not (span[0] <= use < span[1]):
        return None  # set inside an && chain that has ended: may not have run
    return value


def _posix(path: str) -> str:
    """Git Bash form for a Windows path: C:\\x or C:/x -> /c/x."""
    if re.match(r"^[A-Za-z]:[\\/]", path) or re.fullmatch(r"[A-Za-z]:", path):
        return "/" + path[0].lower() + path[2:].replace("\\", "/")
    return path


def _custom_match(rule: CustomRule, args: list[Value]) -> Optional[bool]:
    """True: matches. False: cannot match. None: matches only if an unknown
    value turns out to be the missing word or flag."""
    positional = _positional(args)
    sure = _in_order(rule.args, positional, unknown_fits=False)
    if not sure and not _in_order(rule.args, positional, unknown_fits=True):
        return False
    if rule.flags and not any(a is not None and any(a == f or a.startswith(f + "=") for f in rule.flags)
                              for a in args):
        if not any(a is None for a in args):
            return False
        sure = False
    return True if sure else None


def _in_order(words: tuple[str, ...], args: list[Value], *, unknown_fits: bool) -> bool:
    """`words` appear in `args` in this order, other args allowed between
    (`kubectl -n prod delete pod`: `prod` is an option's value)."""
    i = 0
    for a in args:
        if i == len(words):
            break
        if a == words[i] or (a is None and unknown_fits):
            i += 1
    return i == len(words)


def _short_flags(args: list[Value]) -> set[str]:
    out: set[str] = set()
    for a in args:
        if a and a.startswith("-") and not a.startswith("--"):
            out.update(a[1:])
    return out


# ── the judge ───────────────────────────────────────────────────────────────

@lru_cache(maxsize=256)
def _destroys(patterns: tuple[str, ...], text: str) -> bool:
    """Kept: each reading of a line asks this of the same statements."""
    return any(re.search(pattern, text, flags=re.I) for pattern in patterns)


@dataclass
class _Judge:
    cwd: str
    home: str
    rules: CommandRules
    decision: Optional[str] = None
    reasons: list[str] = field(default_factory=list)
    findings: list[Finding] = field(default_factory=list)
    workdirs: list[Optional[str]] = field(default_factory=list)
    env: dict = field(default_factory=dict)
    known_env: dict = field(default_factory=dict)
    # The `known_env` names unknown in this reading: a line around this code may have set them
    # before it runs (`TEMP=~ bash -c 'rm -rf "$TEMP/x"'`). See `run`.
    known_changed: frozenset = frozenset()
    line_changed: frozenset = frozenset()  # those code that is no bash line set (see `_known_changed`)
    line_text: str = ""  # the bash code being judged now, at this depth
    own_line: bool = False  # the values collected now are the line's own, not of code or a script it runs
    runs_looked_up: bool = False  # the line may run what `command -v` finds (`_RUNS_LOOKED_UP`)
    rereads: int = 0
    background_rereads: int = 0  # code read once more for its assignments run in the background (`run`)
    split_rereads: int = 0  # code read once more with values split into words (`_read`)
    rereading: bool = False  # inside a second reading of `run`'s (`_read_again`)
    puts_shell_set: bool = False  # the code read now puts a value in a name bash sets (`run`)
    wide_values: Optional[str] = None  # the wider reading the code read now asks for (`_wider_values`, `run`)
    splitting: bool = False  # inside that reading (`_read_split`)
    made_links: list[str] = field(default_factory=list)  # by this same command: not on disk yet
    reals: dict = field(default_factory=dict)
    real_dirs: dict = field(default_factory=dict)  # where folders lead, for the settings checks (`_turns_off`)
    real_paths: dict = field(default_factory=dict)  # where paths lead, for the OpenCode check (`_opencode_change`)
    secret_answers: dict = field(default_factory=dict)  # `_is_secret`'s, by its question
    grep_ends: list[int] = field(default_factory=list)
    commits: list[tuple] = field(default_factory=list)  # `Verdict.commits`
    # For `commits`: the command judged now, where it starts in the code read now, and in the line typed
    # here where it (or the one that runs this code) starts and ends; the folder this code starts in, and
    # each `cd` in it: (where, where what it holds for starts and ends, the folder or None or "-").
    here: int = 0
    spot: tuple[int, int] = (0, 0)
    starts_in: Optional[str] = None
    elsewhere: bool = False  # this judges a command run on another machine or in a container (`_remote`)
    powershell_code: bool = False  # this has judged PowerShell code (`powershell_guard._PowerShell`)
    moves: list = field(default_factory=list)
    fetched: list = field(default_factory=list)  # [(keys of a file this line downloaded, the name shown)]
    fetch_said: set = field(default_factory=set)
    fetch_looks: int = 0
    # [(keys of a file this line writes, what it writes there: a text, or {package script: its text})]
    written: list = field(default_factory=list)
    written_seen: set = field(default_factory=set)
    written_full: bool = False  # more was written than is kept (`_WRITTEN_MOST`)
    # What the command being judged reads on stdin, for `_remote`: (how, the text if known),
    # how = "pipe" (another command's output) or "fed" (heredoc / herestring), or None.
    stdin_now: tuple = (None, None)
    stdin_base: tuple = (None, None)  # what a command with no stdin of its own reads (a remote line's)
    stdin_local: bool = False  # inside `bash -c '…'` here: stdin_base is this shell's stdin, read here too
    piped: set = field(default_factory=set)  # ids of the commands on this line that read a pipe
    # The argument words of the command being judged as written (bash only): `docker run -v
    # "$PWD":/app` still shows where in the container the mount is when its value is unknown.
    raw_args: Optional[list[str]] = None
    command_node: Optional[Node] = None  # and that command
    # A shell script the line runs is read from disk: set for the line typed here only, not for
    # a script's own text, a remote line or an alias (they name files elsewhere, or loop).
    reads_scripts: bool = False
    # In the judge of a make recipe or a package script: the `make` and package-runner calls in
    # it, with the folders they may run in, for the line's judge to read in turn (`_read_task`).
    tasks_seen: Optional[list] = None
    task_depth: int = 0  # how deep in such calls the line's judge is reading now
    scripts_read: int = 0
    scripts_seen: set = field(default_factory=set)  # files this line's scripts were read from, once each
    # `_task_file`'s look at each path on disk, once for the line: the text, _NO_FILE (not
    # there) or None (not to be read).
    task_files: dict = field(default_factory=dict)
    script_deadline: float = 0.0
    # The same three for a file on PowerShell's stdin (`pwsh -c - < x.ps1`, read since 0.4.34): a budget
    # of its own, so reading it never leaves unread a script versions up to 0.4.33 read.
    ps_stdin_scripts: tuple = (0, frozenset(), 0.0)
    task_scripts: tuple = (0, frozenset(), 0.0)  # and for what `make` and package runners run (`_read_task`)
    loops_ok: bool = False  # this line's loops over listed values may be judged per value (`run`)
    # Set on a PowerShell line: its parser, which also reads a `.ps1` script that line runs.
    ps_parse: Optional[Callable] = None
    deadline: float = 0.0  # a script's judge stops (`_OutOfTime`) past this
    # Which command of the line typed here a reason is about (`Verdict.places`): set while
    # that command is judged, on a line of more than one command; None otherwise.
    at: Optional[Node] = None
    point_at_part: bool = False
    places: list = field(default_factory=list)
    cdpaths: list = field(default_factory=list)  # (value CDPATH may have, set on the line); None: unknown
    pipe_text: dict = field(default_factory=dict)  # a piped command's id: what the stage before writes, when known
    # The floor of `_read`: the words of the line holding a `$(` or backtick left unexpanded; whether
    # some code of it reads a value as a number, a name or a prompt; asked already; here-documents may
    # be kept; the code read (`_read_code`), and how many readings are open now.
    floor_holds: list = field(default_factory=list)
    floor_reads: bool = False
    floor_said: bool = False
    floor_keeps: bool = True
    code_read: set = field(default_factory=set)
    floor_open: int = 0
    typed: str = ""  # the code first read at depth 0: the line typed here
    cd_named: list = field(default_factory=list)  # the folders of a `cd` into a pattern: `workdirs` has None for it (`_places`)
    cmd_names: bool = False  # what cmd deletes is being judged: its patterns read as cmd reads them (`_loses`)
    dots_read: dict = field(default_factory=dict)  # a text: whether it may make `*` take the names that begin with a dot
    alias_words: dict = field(default_factory=dict)  # a text: the words an alias's name may stand as in it
    alias_texts: dict = field(default_factory=dict)  # (name, text) of the aliases judged where defined: bytes
    alias_texts_past: bool = False  # more than `_alias_text` reads: asked about
    alias_table: dict = field(default_factory=dict)  # an alias's name, as written: its texts so far
    alias_expanding: frozenset = frozenset()  # the aliases whose text is being read now (`_alias_used`)
    alias_uses: set = field(default_factory=set)  # the texts read for an alias used, with stdin (`_alias_used`)
    alias_use_bytes: int = 0
    alias_uses_past: bool = False  # more than `_alias_used` reads: asked about
    env_split: Optional[dict] = None  # values before a command named by a value that splits left them (`_collect_env`)
    env_given: dict = field(default_factory=dict)  # values with those of the names it leaves unknown (`_collect_env`)
    env_loose: list = field(default_factory=list)  # with them, the assignments only wider values take one from
    env_kept: set = field(default_factory=set)  # and of those names, the ones wider values do not leave unknown
    parse_errors: set = field(default_factory=set)  # code `_read_code` read that the grammar could not read
    unread: set = field(default_factory=set)  # code it read with expansions the grammar takes for text
    commands_named: set = field(default_factory=set)  # names commands judged were written as (`_alias_head`)
    alias_after_use: bool = False  # an alias text kept under such a name: the line is read once more (`run`)
    arrays: Optional[frozenset] = None  # the names the line read now may make arrays (`_array_names`)
    opened: Optional[str] = None  # the folder the session was opened in, where `cwd` is inside it (`__post_init__`)

    def __post_init__(self) -> None:
        self._windows = bool(re.match(r"^([A-Za-z]:|\\\\)", self.cwd))
        if self._windows:
            self.cwd = self.cwd.replace("\\", "/")
        self.cwd = posixpath.normpath(_posix(self.cwd))
        self.home = posixpath.normpath(_posix(self.home))
        # The folder the session was opened in, in the form of `cwd`, where `cwd` is a folder inside it; else None.
        opened = _OPENED.get()
        self.opened = None
        if opened:
            opened = posixpath.normpath(_posix(opened.replace("\\", "/") if self._windows else opened))
            inside = (self.cwd.lower() if self._windows else self.cwd).startswith(
                (opened.lower() if self._windows else opened).rstrip("/") + "/")
            # Not the home folder nor one it is in: a session opened there that has moved into a project
            # keeps that project as its own (`../.bashrc` is asked about).
            home = (self.home.lower() if self._windows else self.home).rstrip("/") + "/"
            holds_home = home.startswith((opened.lower() if self._windows else opened).rstrip("/") + "/")
            if inside and not holds_home and opened.startswith("/") and opened.strip("/"):
                self.opened = opened

    def flag(self, level: str, rule: str, reason: str, target: Optional[str] = None) -> None:
        if rule not in RULE_IDS:
            raise ValueError(f"unregistered rule id {rule!r}")
        self._record(level, rule, reason, target)

    def flag_custom(self, level: str, rule: CustomRule, reason: str) -> None:
        self._record(level, f"custom.{rule.id}", reason, None)

    def _record(self, level: str, rule: str, reason: str, target: Optional[str]) -> None:
        if not rule_id_ok(rule):
            raise ValueError(f"unregistered rule id {rule!r}")
        if target is not None:
            target = _TARGET_OF_WHERE.get(target, target)
            if target not in TARGETS:
                raise ValueError(f"unregistered target class {target!r}")
        if rule in _ENV_RUNS_LEAVE and _reads_env_runs():
            return
        if _LEVEL[level] > _LEVEL[self.decision]:
            self.decision = level
        self.reasons.append(reason)
        self.findings.append(Finding(rule, level, target))
        self.places.append(_place(self.at) if self.point_at_part and self.at is not None else None)

    # entry ──────────────────────────────────────────────────────────────
    def run(self, text: str, depth: int) -> None:
        """`_read_braces_too`, and once more with each value the code puts in a name bash sets
        itself (`PWD=…; cd /`, `FUNCNAME`, `REPLY`, `for PWD in …`: `_SHELL_SETS`) unknown, as a
        later use may get the shell's value, not the code's: when this code's own words put one
        (`_collect_env` notes it in `puts_shell_set`; code it hands to a shell is judged in its own
        `run`). That reading only adds. Like those of `_read_braces_too` it is done for code at
        every depth (`bash -c`, `eval`, a here-document), but not inside another second reading,
        once the line is denied, or in a script read from disk but for its own text (`_rereads_here`).
        Code the grammar cannot read with a comment inside backticks is read once more as bash reads
        it, the comment taken out (`_backtick_comments_out`, `_read_first_way`), and code with an expansion
        the grammar does not read once more with it written so that it does (`_expansions_written`). Code that
        gives a value `_collect_env` leaves unknown, as it may not hold for all that follows (`declare`, `( … )`, an if
        body, `${X:-w}`) or as its name also stands where one may be set, though only read there (`[ -x
        "$C" ]`, `readonly X="$C"`: `_wider_values`), is read once more with those values too
        (`_WIDE_VALUES`), as one more way it may run; the reading only adds."""
        start = len(self.reasons)
        outer = (self.puts_shell_set, self.wide_values)
        self.puts_shell_set, self.wide_values = False, None
        try:
            self._read_braces_too(text, depth)
            puts, wide = self.puts_shell_set, self.wide_values
        finally:
            self.puts_shell_set, self.wide_values = outer
        # where the words are read whole, with them whole: `! X=$S/w$i.txt > out rm -rf ~` is told by its shape
        plain = None if self.rereading or self.splitting else _reserved_words_out(
            _whole_words(text) or text if _WHOLE_WORDS.get() else text)
        if plain is not None:
            # `time X=1 rm -rf ~`: read once more as the command bash runs, with second readings of its own.
            # Only adds. Done for code at every depth, denied or not, and in a script read from disk; not
            # inside another second reading, whose code had it in the first. What was said already is said once.
            said = len(self.reasons)
            self._read_again(start, lambda: self._read_first_way(plain, depth + 1), by_line=True)
            first = set(zip(self.reasons[start:said], self.findings[start:said]))  # whatever part it names
            keep = [i for i in range(said, len(self.reasons)) if (self.reasons[i], self.findings[i]) not in first]
            for rows in (self.reasons, self.findings, self.places):
                rows[said:] = [rows[i] for i in keep]
        if text in self.parse_errors and "`" in text and "#" in text and self._rereads_here(depth):
            cut = _once("comments out", text, lambda: _backtick_comments_out(text))
            if cut is not None and not _noted(_COMMENT_READING):
                # a comment inside backticks ends there for bash (`` echo `# x`; rm … ``), where the grammar reads
                # it to the end of the line and loses what follows: the line read once more with it taken out
                self._read_again(start, lambda: self._read_first_way(cut, depth), by_line=True)
        if text in self.unread and self._rereads_here(depth) and not _noted(_EXPANSION_READING):
            written = _expansions_written(text)
            if written is None:
                self.flag("ask", "parse.too_deep", "commands nested too deep to read")
            else:
                self._read_again(start, lambda: self._read_first_way(written, depth), by_line=True)
        if wide and self._rereads_here(depth) and not _WIDE_VALUES.get() and not _noted(wide):
            token = _WIDE_VALUES.set(True)
            try:
                self._read_again(start, lambda: self._read_first_way(text, depth), by_line=False)
            finally:
                _WIDE_VALUES.reset(token)
        if depth == 0 and self.alias_after_use and self._rereads_here(depth):
            # an alias defined after a command of its name was judged, which bash may run after it (`trap
            # 'q ~' EXIT` ⏎ `alias q=…`, a loop): the line read once more, with every alias it defines known
            self.alias_after_use = False
            self._read_again(start, lambda: self._read_background_too(text, depth), by_line=False)
        if not puts or not self._rereads_here(depth):
            return
        token = _SHELL_SETS_UNKNOWN.set(True)
        try:
            self._read_again(start, lambda: self._read_background_too(text, depth), by_line=False)
        finally:
            _SHELL_SETS_UNKNOWN.reset(token)

    def _read_first_way(self, text: str, depth: int) -> None:
        """`run` for `text` inside a second reading (`_read_again`), with the second readings of a first one (the
        reading with values split among them): `text` is the line written as bash reads it, which the grammar
        could not read (`_backtick_comments_out`), where each comment it takes out makes one fewer to take out,
        or with every expansion written so that the grammar reads it (`_expansions_written`), where none is left;
        or the line read with wider values, where none is read so once more (`_WIDE_VALUES`)."""
        self.rereading = False
        try:
            self.run(text, depth)
        finally:
            self.rereading = True

    def _read_braces_too(self, text: str, depth: int) -> None:
        """`_read_background_too`, and once more for the code with each word whose braces the shell
        makes into words before it reads the values in it written as those words (`$X{a,b}`,
        `export Y={a,b}`: `_braces_first`), with each name the braces make (`$Xa`) unknown, and
        once more with it left out. Each reading only adds; where they are done, as `run`'s."""
        start = len(self.reasons)
        self._read_background_too(text, depth)
        if "{" not in text or not (_NAME_THEN_BRACE.search(text) or _DECLARES.search(text)) \
                or not self._rereads_here(depth):
            return
        try:
            written = _braces_first(text)
        except _TooManyWords:
            self.flag("ask", "parse.too_deep", "a word makes more words of its braces than this guard reads")
            return
        for each in dict.fromkeys(written or ()):
            if self.decision != "deny":
                self._read_again(start, lambda: self._read_background_too(each, depth), by_line=True)

    def _rereads_here(self, depth: int) -> bool:
        """Whether `run`'s second readings are done for code at `depth`: not inside another second
        reading (`rereading`, `splitting`: the code inside had them in its first reading, and they
        would multiply with each depth), not once the line is denied, not too deep, and in a script
        read from disk for its own text only, as `_read_background_too`."""
        return not (self.rereading or self.splitting or self.decision == "deny" or depth > _MAX_DEPTH
                    or (self.deadline and depth))

    def _read_again(self, start: int, read: Callable[[], None], by_line: bool) -> None:
        """`read()`, a second reading of the code read from `start` (`run`, `_read_braces_too`),
        with no second reading inside it (`_rereads_here`). Like `_read_split` it does not keep
        what it used of the line's counted limits (`_line_limits`) nor where a `grep` ends; what it
        adds when a script's time runs out during it is dropped, and what the first reading said
        already is said once."""
        said, ends, limits = len(self.reasons), len(self.grep_ends), self._line_limits()
        self.rereading = True
        try:
            read()
        except _OutOfTime:
            del self.reasons[said:], self.findings[said:], self.places[said:]
            return
        finally:
            self.rereading = False
            del self.grep_ends[ends:]
            self._put_back(limits)
        self._drop_repeats(start, said, by_line)

    def _read_background_too(self, text: str, depth: int) -> None:
        """A `known_env` value the code around this code may have changed (`TEMP=~ bash -c …`) is
        read both ways: as the caller gave it, as before, and unknown. The second reading only adds.

        A variable set in the background at the top of this code (`X=… &`) is set in a subshell:
        what runs after it has the value from before. The code is read as it is, which takes the
        value as set, and once more with each such assignment as one that sets nothing the code
        uses. That reading only adds too. In a script read from disk it is done for the script's
        own text only, after the first reading, so it never leaves the first reading unfinished.

        Neither second reading keeps what it used of the line's counted limits on reading
        (`_line_limits`). The time it takes is not given back: the line is also judged once with
        no background reading at all (`_judged_twice`)."""
        start = len(self.reasons)
        self._run(text, depth)
        if ("=" not in text or not _BACKGROUND.search(text) or depth > _MAX_DEPTH or (self.deadline and depth)
                or self.splitting or self.rereading):  # code inside those readings had it in the first reading
            return
        quiet = _without_background_sets(text)
        if quiet is None:
            return
        if _noted(_BACKGROUND_READING):  # a judgement of the line without it (`_judged_twice`)
            return
        if self.background_rereads >= _REREADS_MOST:
            self.flag("ask", "parse.too_deep", "too many values set in the background to read")
            return
        self.background_rereads += 1
        said, ends, limits = len(self.reasons), len(self.grep_ends), self._line_limits()
        try:
            self._run(quiet, depth)
        except _OutOfTime:  # a script's time ran out: what the first reading found stands
            del self.reasons[said:], self.findings[said:], self.places[said:]
            return
        finally:
            del self.grep_ends[ends:]  # where a `grep` ends in the rewritten code, not in the line typed
            self._put_back(limits)
        self._drop_repeats(start, said)

    def _run(self, text: str, depth: int) -> None:
        outer = (self.known_changed, self.line_text)
        changed = self._known_changed()
        try:
            if changed <= self.known_changed:
                self._read(text, depth)
            elif self.rereads >= _REREADS_MOST:
                self.flag("ask", "parse.too_deep", "too many values changed before the code that uses them")
                self.known_changed = changed
                self._read(text, depth)
            else:
                self.rereads += 1
                start = len(self.reasons)
                self._read(text, depth)
                said, limits = len(self.reasons), self._line_limits()
                self.known_changed = changed
                try:
                    self._read(text, depth)
                finally:
                    self._put_back(limits)
                self._drop_repeats(start, said)
        finally:
            self.known_changed, self.line_text = outer

    def _line_limits(self) -> tuple:
        """How much the line has used so far of its counted limits on reading: scripts looked for
        on disk (how many, and which), rereads of changed values, and looks for a download. A
        second reading of code puts them back as it found them (`_put_back`), so it never leaves
        a later part of the line with fewer looks than before. What it noted stays (a download
        it saw is still one), and so does the time the scripts must be read by: a window given
        anew after each second reading could make a line many times slower."""
        read, seen, _ = self.ps_stdin_scripts
        tasks = self.task_scripts[:2]
        return self.scripts_read, set(self.scripts_seen), read, seen, tasks, self.rereads, self.fetch_looks

    def _put_back(self, limits: tuple) -> None:
        self.scripts_read, self.scripts_seen, read, seen, tasks, self.rereads, self.fetch_looks = limits
        self.ps_stdin_scripts = (read, seen, self.ps_stdin_scripts[2])
        self.task_scripts = (*tasks, self.task_scripts[2])

    def _drop_repeats(self, start: int, said: int, by_line: bool = False) -> None:
        """Drop from what was said after `said` what the reading from `start` said already. With
        `by_line`, a place is matched by its line alone: the later reading's text is not the line's."""
        def key(row: tuple) -> tuple:
            return row if not by_line or row[2] is None else (row[0], row[1], ("line", row[2][0]))

        first = Counter(key(row) for row in zip(
            self.reasons[start:said], self.findings[start:said], self.places[start:said]))
        later = list(zip(self.reasons[said:], self.findings[said:], self.places[said:]))
        del self.reasons[said:], self.findings[said:], self.places[said:]
        for row in later:
            if first[key(row)]:
                first[key(row)] -= 1
            else:
                self.reasons.append(row[0])
                self.findings.append(row[1])
                self.places.append(row[2])

    def _read(self, text: str, depth: int) -> None:
        """`_read_code`, and once the code of the line is read, the floor: a line that reads a value as
        a number, a name or a prompt (in any of its pieces: `eval '((x))'`), and has a word holding a
        `$(` or a backtick the shell does not expand where it is written, is asked about, whatever way
        the value takes; following it only finds the command in it, to judge it. A word the line also
        reads as code (`bash -c '…'`, a here-document fed to a shell) had its commands judged there."""
        self.floor_open += 1
        try:
            self._read_code(text, depth)
        finally:
            self.floor_open -= 1
        if not self.floor_open and not self.floor_said and self.floor_reads and any(
                held.strip() not in self.code_read for held in self.floor_holds):
            self.floor_said = True
            self.flag("ask", "eval.runtime", _FLOOR)

    def _read_code(self, text: str, depth: int) -> None:
        if depth > _MAX_DEPTH:
            self.flag("ask", "parse.too_deep", "commands nested too deep to read")
            return
        start = len(self.reasons)
        self.code_read.add(text.strip())
        if _RUNS_LOOKED_UP.search(re.sub(r"[\"'\\]", "", text)):
            self.runs_looked_up = True
        given = text  # what `run` knows this code by, where the words are read whole too
        whole = _whole_words(text) if _WHOLE_WORDS.get() or _CUT_SEEN.get() == [] else None
        if whole is not None and _WHOLE_WORDS.get():
            text = whole
        elif whole is not None:
            _CUT_SEEN.get().append(True)
        tree = _parse(text)
        root = tree.root_node
        if root.has_error and _WHOLE_UNSURE.get() is not None:
            _WHOLE_UNSURE.get().append(True)
        if root.has_error:
            self.parse_errors.add(given)  # `run`: read once more without comments in backticks
        if ("$" in text or "`" in text or "\\" in text) \
                and _once("unread", text, lambda: bool(_expansions_unread(root))):
            self.unread.add(given)  # `run`: read once more with them written so that the grammar reads them
        if root.has_error or (_HEREDOC.search(text) and _LONE_EQ.search(text)) or _folds(root) \
                or _grammar_misreads(root):
            # a lone `==` on a line with a here-document is read as written, and may have
            # joined the next line to its command; a line break still read as a blank (see `_parse`);
            # text the grammar reads otherwise than the shell (`_grammar_misreads`)
            self.flag("ask", "parse.unreadable", "the shell syntax could not be read")
        if depth == 0:
            self.floor_keeps = not _OUTPUT_TURNS.search(text)
            self.typed = self.typed or text
        found = _value_as_code(root, self.floor_keeps)
        self.floor_holds += found.holds  # for the floor (`_read`)
        self.floor_reads = self.floor_reads or found.reads
        for reason in dict.fromkeys(found.asks):
            self.flag("ask", "eval.runtime", reason)
        for rule, reason in _startup_files(root, found.given):  # `BASH_ENV=f bash -c …`: the shell runs f first
            if rule == "source.script":  # each flag names its rule as written (`test_guard_findings`)
                self.flag("ask", "source.script", reason)
            else:
                self.flag("ask", "eval.runtime", reason)
        if depth == 0 and _once("rare", found.plain, lambda: _rare(found.plain)):  # what judging these misses is asked about
            self.flag("ask", "eval.runtime", _RARE_FLOOR)
        for pattern in found.patterns:  # `${x%$(…)}`: the command in the pattern runs
            self.run(': "' + pattern + '"', depth + 1)
        for piece in found.code:  # `mapfile -C 'code'`: the code runs for each line read
            self.run(piece, depth + 1)
        if depth == 0:
            self.point_at_part = sum(n.type == "command" for n in _walk(root)) > 1
        outer = (self.env, self.workdirs, self.piped, self.loops_ok, self.pipe_text, self.line_text, self.arrays,
                 self.env_split, self.here, self.starts_in, self.moves)
        self.line_text = text
        self.pipe_text = {}
        self.arrays = None
        self.env_split = None
        self.own_line = depth == 0 and not self.deadline
        self.env = self._collect_env(root)
        if not _WIDE_VALUES.get() and self.wide_values != _WIDE_READING:  # `run`: read once more with wider values
            self.wide_values = (_wider_values(root, self.env_given, self.env_loose, self.env_kept)
                                or self.wide_values)
        self._collect_workdirs(root, depth)
        self.piped = _piped_commands(root)
        # A loop's values are used only on a line where nothing outside the loop can change how
        # its variable reads: values not dropped (`trap`, `IFS=`, `eval` …), no function, no
        # `declare` (`declare -n d` makes d a reference), no array element set (`d[0]=…`).
        self.loops_ok = "HOME" in self.env and not any(
            n.type in ("function_definition", "declaration_command", "subscript") for n in _walk(root))
        try:
            self._judge_tree(root, depth, 1)
            # in a script read from disk, only its own text: a reading inside it could leave it
            # unfinished; and not again inside the reading with values split
            split = name_split = None
            if not (self.splitting or self.rereading or (self.deadline and depth)):
                split = _split_values(text, root, self.env)
                if split is None and self.env_split is not None:
                    # a command named by a value bash splits (`C='rm -rf /x'; $C`) leaves the values unknown, as
                    # it may be `eval` or `read`: this reading takes them as they were before it
                    name_split = _split_values(text, root, self.env_split)
        finally:
            (self.env, self.workdirs, self.piped, self.loops_ok, self.pipe_text, self.line_text, self.arrays,
             self.env_split, self.here, self.starts_in, self.moves) = outer
        # each not done in a judgement of the line without it (`_judged_twice`)
        if split is not None and not _noted(_SPLIT_READING):
            self._read_split(split, depth, start)
        elif name_split is not None and not _noted(_NAME_SPLIT_READING):
            self._read_split(name_split, depth, start)

    def _read_split(self, text: str, depth: int, start: int) -> None:
        """Read once more the code `_split_values` gave, after the code it came from. That reading
        only adds: a reason both give on the same line is said once, and one only it gives points
        at the command with the value split. Where a `grep` ends is not taken from it (it is not
        the line typed); when a script's time runs out during it, what it added is dropped. Like
        the second readings of `run`, it does not keep what it used of the line's counted limits
        (`_line_limits`). No second reading is done inside it, of values split or set in the
        background: the code inside had them in the first reading, and they would spend the
        line's count of them before a later one of its own."""
        if self.split_rereads >= _REREADS_MOST:
            self.flag("ask", "parse.too_deep", "too many values split into words to read")
            return
        self.split_rereads += 1
        said, ends, limits = len(self.reasons), len(self.grep_ends), self._line_limits()
        self.splitting = True
        try:
            self._read(text, depth)
        except _OutOfTime:
            del self.reasons[said:], self.findings[said:], self.places[said:]
            return
        finally:
            self.splitting = False
            del self.grep_ends[ends:]
            self._put_back(limits)
        self._drop_repeats(start, said, by_line=True)

    def _known_changed(self) -> frozenset:
        """The `known_env` names the code judged now may set before a program it starts reads
        them: set or exported here (`export TMPDIR=~ && sh -c …`, `TEMP=~ bash -c …`), given to
        `env` (`env TEMP=~ sh -c …`), or not followed (`read`, `eval`, `unset` …: the values were
        dropped); with those unknown in this reading already. Off a bash line (a PowerShell line,
        the line that runs a script), those its code set: `line_changed`."""
        changed = set(self.known_changed)
        if not self.line_text:
            return frozenset(changed | self.line_changed)
        for name in self.known_env:
            entries = self.env.get(name)
            if entries is None or any(e[0] != -1 for e in entries) or re.search(
                    r"(?<![\w$])" + re.escape(name) + r"\\?=", self.line_text):
                changed.add(name)
        return frozenset(changed)

    def _judge_tree(self, start: Node, depth: int, runs: int) -> None:
        """`runs`: how many times this part is judged already, inside loops over listed values."""
        stack = [start]
        while stack:
            node = stack.pop()
            _on_time()
            if self.deadline and time.monotonic() > self.deadline:
                raise _OutOfTime
            loop = _literal_loop(node) if self.loops_ok else None
            if loop is not None and runs * len(loop[1]) <= _LOOP_RUNS_MOST:
                self._each_value(node, depth, runs, *loop)
                continue
            if depth == 0 and node.type in ("command", "file_redirect", "pipeline"):
                self.at = _statement(node)
            try:
                if node.type == "command":
                    self.here = node.start_byte
                    if depth == 0:
                        self.spot = (node.start_byte, node.end_byte)
                    self._command(node, depth)
                elif node.type == "redirected_statement":
                    # `X=1 <<EOF rm -rf ~`, `true | X=1 >f rm -rf ~`, `>f <<EOF rm -rf ~`: with no command before
                    # them, the grammar files the command as words of the redirects; it runs, fed the here-document
                    words, heredoc = _words_of_redirects(node)
                    if words:
                        values = [_value(w, self.env) for w in words]
                        self._judge(values[0], values[1:], depth, stdin_fed=heredoc is not None,
                                    stdin_text=None if heredoc is None else self._redirect_text(heredoc))
                elif node.type == "variable_assignment":  # `BASH_ALIASES[q]=…` defines an alias
                    for name, text in _bash_aliases_made(node, self._value_bytes) or ():
                        self._alias_text(name, text, depth)
                elif node.type == "declaration_command" and node.children:
                    keyword = node.children[0].text.decode("utf-8", "replace")
                    if _declared_names(node) is None:
                        # as `_collect_env` asks, which a value set first (`IFS=x; declare "$v=…"`) stops early
                        self.flag("ask", "eval.runtime", f"`{keyword}` sets a name known only at run time")
                    self._declared_arrays(keyword, node, _word_groups(node), depth)
                elif node.type == "file_redirect":
                    self._redirect(node)
                elif node.type == "pipeline":
                    self._pipeline(node)
            finally:
                if depth == 0:
                    self.at = None
            stack.extend(reversed(node.children))

    def _each_value(self, loop: Node, depth: int, runs: int, name: str, values: list[str]) -> None:
        """`for n in 1 2 3; do … > "note_$n.txt"; done`: the body is judged once for each
        value written in the list, with the loop's variable set to it there."""
        body = loop.child_by_field_name("body")
        if body is None:
            return
        outer = self.env
        try:
            for value in values:
                self.env = {**outer, name: [(loop.start_byte, value, (body.start_byte, body.end_byte))]}
                self._judge_tree(body, depth, runs * len(values))
        finally:
            self.env = outer

    # variables ──────────────────────────────────────────────────────────
    def _collect_env(self, root: Node) -> dict:
        """Values assigned straight-line at the top level of this line.

        Only an assignment that certainly ran before the use, in this shell,
        counts: a top-level `X=…` or `export X=…`. Anything that might not
        run, runs in a subshell, or could reassign unseen leaves the name
        unknown — the bypass shapes are listed in the tests. In the reading
        with wider values (`_WIDE_VALUES`) an assignment that runs before the
        use in some shell counts too (`_wide_scopes`), and `${X:-w}`, `${X-w}`
        (`_default_value`), a test (`[ -x "$X" ]`) and a declaration of another
        name (`readonly Y="$X/y"`) leave X as it is: one more way the line may
        run. What only that reading takes is noted (`env_loose`, `env_kept`).
        """
        wide = _WIDE_VALUES.get()
        self.env_given, self.env_loose, self.env_kept = {}, [], set()
        if _SETS_IFS.search(root.text):
            return {}  # `{IFS}>f` and `wait -p IFS` put a number in IFS: words split differently
        poisoned: set[str] = {n.decode() for found in _SET_BY_SHELL.findall(root.text) for n in found if n}
        read: set[str] = set()  # names left unknown though the line only reads them there (`${X:?}`, `${X%/}`)
        kept: set[str] = set()  # names left unknown too, but not in the reading with wider values
        unseen = False  # a declaration set a name known only at run time
        named_by_variable: list[Node] = []  # `$S/python.exe`: read once the values are known (below)
        straight: dict = {}  # `_straight_line` of each assignment, by id
        loose: list[Node] = []  # the assignments it does not take
        tests: list = []  # the nodes of `_TEST_BOUNDS` the walk is in: where each ends, and whether it is a test
        for node in _walk(root):
            kind = node.type
            while tests and node.start_byte >= tests[-1][0]:
                tests.pop()
            if kind in _TEST_BOUNDS:
                tests.append((node.end_byte, kind == "test_command"))
            if kind == "variable_assignment":
                straight[node.id] = _straight_line(node)
                name = node.child_by_field_name("name")
                ops = {c.type for c in node.children if not c.is_named}
                base = name.named_children[0] if name is not None and name.type == "subscript" and \
                    name.named_children else name
                if base is not None and base.text.decode() in _SHELL_SETS:
                    self.puts_shell_set = True  # `PWD=…`: read once more with it unknown (`run`)
                if name is not None and name.type == "subscript":
                    poisoned.update(c.text.decode() for c in name.named_children[:1])  # `X[0]=…` sets X
                elif name is not None and name.text == b"IFS":
                    return {}  # words are split differently from here on
                elif name is not None and ("+=" in ops or (
                        _SHELL_SETS_UNKNOWN.get() and name.text.decode() in _SHELL_SETS)):
                    poisoned.add(name.text.decode())  # `PWD=…; cd /`: bash sets PWD, not the line
                elif name is not None and not straight[node.id][0]:
                    loose.append(node)
            elif kind == "unset_command":
                return {}  # its own node type, not a `command` (found by the suite)
            elif kind in ("for_statement", "c_style_for_statement"):
                var = node.child_by_field_name("variable")
                if var is not None:
                    poisoned.add(var.text.decode())
                    self.puts_shell_set = self.puts_shell_set or var.text.decode() in _SHELL_SETS  # `for PWD in`
            elif kind == "expansion" and _plain_variable(node) is None:
                sets = {c.type for c in node.children} & {"=", ":=", ":"}  # `${X:=w}`, `${X:N=1}`
                (kept if _default_form(node) else poisoned if sets else read).update(
                    c.text.decode() for c in node.named_children if c.type == "variable_name")
            elif kind in ("binary_expression", "unary_expression", "postfix_expression",
                          "arithmetic_expansion"):
                only_read = tests and tests[-1][1]  # `[ -x "$C" ]`; arithmetic may set it (`$((C=1))`)
                if not (wide and only_read):
                    (kept if only_read else poisoned).update(
                        c.text.decode() for c in _walk(node) if c.type == "variable_name")
            elif kind == "declaration_command" and node.children:
                if node.children[0].type != "export":
                    # a name with no value (`local X`) may change; one it gives a value is read above, and
                    # one in that value (`readonly X="$HOME/x"`) is only read
                    poisoned.update(c.text.decode() for c in node.named_children if c.type == "variable_name")
                    kept.update(c.text.decode() for c in _walk(node) if c.type == "variable_name")
                # `export "X=/"`, `export X\=/`, `declare 'X'=/` set X too, though the grammar reads
                # no assignment there.
                names = _declared_names(node)
                if names is None:  # `export $A`, `local "$v"`, `declare -n R=X`: any name may change
                    keyword = node.children[0].text.decode()
                    self.flag("ask", "eval.runtime", f"`{keyword}` sets a name known only at run time")
                    unseen = True
                    continue
                if "IFS" in names:  # `export "IFS= "`: words are split differently from here on
                    self.flag("ask", "eval.runtime", "`export` changes how words are split (`IFS`)")
                    return {}
                later = root.text[node.end_byte - root.start_byte:]
                if node.children[0].type == "export" and any(
                        re.search(rb"\$\{?" + n.encode() + rb"\b", later) for n in names):
                    # `export "K=$K"; curl -T $K`: the value is not read here (brace expansion, word
                    # splitting and order make it easy to get wrong), and the line uses it
                    self.flag("ask", "eval.runtime", "`export` sets a value written in a form this guard does not read")
                poisoned.update(names)  # `declare "X=/"`, `local …`: may not hold for the rest of the line
            elif kind == "command":
                name_node = node.child_by_field_name("name")
                word = _value(name_node.named_children[0]) if name_node is not None and name_node.named_children else ""
                if word in ("command", "builtin", "time"):  # `command read X`, `time read X` are `read X`
                    rest = [_value(a) for a in _arguments(node)]
                    word = next((a for a in rest if a is None or not a.startswith("-")), "")
                if word is None:
                    named_by_variable.append(node)
                elif word == "printf":
                    # only `printf -v NAME …` sets a value: that name, or all when it is not written out
                    args = [_value(a) for a in _arguments(node)]
                    if "printf" in args and _value(name_node.named_children[0]) in ("command", "builtin", "time"):
                        args = args[args.index("printf") + 1:]  # `command printf -v Y …`
                    i = 0
                    while i < len(args):  # the options, up to the format
                        a = args[i]
                        if a is None:
                            return {}  # unknown: it may hold `-vNAME` and a format of its own
                        if a == "--" or not a.startswith("-"):
                            break  # the format: what follows is its arguments
                        if a.startswith("-v"):  # each `-v` counts: bash keeps the last one
                            target = a[2:] or (args[i + 1] if i + 1 < len(args) else None)
                            if target is None or not re.fullmatch(r"[A-Za-z_]\w*(\[.*\])?", target):
                                return {}
                            poisoned.add(target.split("[", 1)[0])
                            i += 1 if a[2:] else 2  # step over the name: it is not the format
                            continue
                        i += 1
                elif word == "wait":  # `wait -p NAME` puts a process id in NAME
                    args = [_value(a) for a in _arguments(node)]
                    for i, a in enumerate(args):
                        option = re.fullmatch(r"-[A-Za-z]*p(.*)", a) if a is not None else None
                        if option:
                            target = option.group(1) or (args[i + 1] if i + 1 < len(args) else None)
                            if target is None:
                                return {}  # the name is known only at run time
                            poisoned.add(target)
                elif word in _REASSIGNS:
                    return {}  # eval, read, source …: any name may change unseen

        scopes = _wide_scopes(root) if loose else {}
        for node in loose:
            (kept if node.id in scopes else poisoned).add(node.child_by_field_name("name").text.decode())
        env: dict = {"HOME": [(-1, self.home, None)]}
        for name, value in self.known_env.items():
            if name not in self.known_changed:
                env[name] = [(-1, value, None)]
        if self.own_line:  # there, with no value: the name still has the one it came with (`_runner_file`)
            env.update({name: [(-1, None, None)] for name in (*_RUNNER_FILES.get(), *_HELD_BACK.get())})
        if wide:  # a name the line may change (`for HOME in …`) gives no other name its value from before
            env = {name: values for name, values in env.items() if name not in poisoned}
        else:
            self.env_loose, self.env_kept = [n for n in loose if n.id in scopes], kept - poisoned - read
            poisoned |= kept
        poisoned |= read
        given = {name: list(values) for name, values in env.items()}
        for node in _walk(root):
            if node.type != "variable_assignment":
                continue
            holds, scope = straight[node.id]
            if not holds and wide and node.id in scopes:
                holds, scope = True, scopes[node.id]
            if not holds:
                continue
            name = node.child_by_field_name("name").text.decode()
            value_node = node.child_by_field_name("value")
            span = None if scope is None else (scope.start_byte, scope.end_byte)
            value = None
            if name not in poisoned:
                value = "" if value_node is None else _value(value_node, env)
                if wide and value is not None and len(value) > _GIVEN_MOST:
                    value = None
                env.setdefault(name, []).append((node.start_byte, value, span))
            if poisoned and not wide:  # only for whether to read once more with wider values (`_wider_values`)
                if value is None:
                    value = "" if value_node is None else _value(value_node, given)
                    if value is not None and len(value) > _GIVEN_MOST:
                        value = None
                if value is not None or name not in poisoned:  # `X=$(…); for X in …; ${X:-w}`: w may be read
                    given.setdefault(name, []).append((node.start_byte, value, span))
        if "IFS" in poisoned:
            return {}  # `for IFS in /`, `printf -v IFS /`: words split differently, as for `IFS=`
        if not wide:
            self.env_given = given if poisoned else dict(env)
        for name in poisoned:
            env.pop(name, None)
        if unseen:  # what the line set may have changed; HOME and the hook's own values are kept
            env = {k: kept for k, v in env.items() if (kept := [e for e in v if e[0] == -1 and e[1] is not None])}
        # A command named through a variable may itself be `eval`, `read` …, which could change
        # any of these values unseen. It is not when its name, read from values set before it,
        # is a file path (a program, not a shell builtin) or a known name that reassigns nothing.
        odd = [node for node in named_by_variable if not self._ordinary_name(node, env)]
        if odd:
            if any(self._name_splits(node, env) for node in odd):
                self.env_split = env  # `C='rm -rf /x'; $C`: read once more with its values split (`_read_code`)
            return {}
        return env

    @staticmethod
    def _name_splits(node: Node, env: dict) -> bool:
        """The command's name is a value known here that bash splits into words, unquoted (`C='rm -rf'; $C ~`)."""
        name_node = node.child_by_field_name("name")
        word = name_node.named_children[0] if name_node is not None and name_node.named_children else None
        value = None if word is None or word.type in ("string", "raw_string") else _value(word, env)
        return value is not None and bool(_IFS_BLANKS.search(value))

    @staticmethod
    def _ordinary_name(node: Node, env: dict) -> bool:
        name_node = node.child_by_field_name("name")
        words = [name_node.named_children[0]] if name_node is not None and name_node.named_children else []
        words += _arguments(node)
        for i, w in enumerate(words):
            word = _value(w, env)
            if not word:
                # unknown; or empty (`X=; $X rm …` runs `rm …`)
                return word is None and _SECOND_LOOK.get() is not None
            if w.type not in ("string", "raw_string") and re.search(r"[\s*?\[]", word):
                # unquoted, the shell splits or globs it (`C="rm -rf"; $C ~` runs `rm -rf ~`):
                # what runs is not this one word. Quoted (`"$C"` with a space in a path) it is.
                return False
            if i == 0 or not word.startswith("-"):
                if "/" in word.replace("\\", "/"):
                    return True  # `/c/tools/python.exe`: a file is no builtin
                if word in ("command", "builtin", "time"):
                    continue  # `command $X …`, `time $X …`: the next word is what runs
                # Any builtin runs in this shell, and some change values (`X=export; $X Y=…`):
                # rather than list those, a builtin named through a variable keeps them unknown.
                return word not in _BASH_BUILTINS
        return True

    # stdin ──────────────────────────────────────────────────────────────
    def _stdin(self, node: Node) -> tuple[bool, Value]:
        """(fed by heredoc / herestring, the text if it is known), for what a command passes on
        (`cat <<EOF | psql`): every text that may be its stdin (`_stdin_texts`), joined."""
        texts = self._stdin_texts(node)
        if not texts:
            return False, None
        return True, None if any(t is None for t in texts) else "\n".join(texts)

    def _stdin_texts(self, node: Node) -> list[Value]:
        """The texts that may be this command's stdin, each to be judged: the here-document or
        here-string bash gives it (`_stdin_redirect`), and the first one on the command or on
        the statement it is (`_stdin_first`), which versions up to 0.4.26 read, so that nothing
        they judged goes unjudged. Empty when there is neither."""
        picks = [r for r in (self._stdin_redirect(node), _stdin_first(_statement_redirects(node))) if r is not None]
        picks = list({r.id: r for r in picks}.values())
        return _with_unescaped([self._redirect_text(r) for r in picks], picks, both=False)

    def _redirect_text(self, r: Node) -> Value:
        """What a here-string or here-document gives, None when known only at run time."""
        if r.type == "herestring_redirect":
            arg = r.named_children[-1] if r.named_children else None
            return None if arg is None else _value(arg, self.env)
        body = next((c for c in r.named_children if c.type == "heredoc_body"), None)
        if body is None:
            return ""
        if any(c.type != "heredoc_content" for c in body.named_children) and _SECOND_LOOK.get() is None:
            return None
        return body.text.decode("utf-8", "replace")

    def _stdin_redirect(self, node: Node, redirects: Optional[list] = None) -> Optional[Node]:
        """The here-document or here-string bash gives this command as stdin, on it or on the
        chain, pipeline or `!` it ends (`cd x && bash <<EOF`). With more than one, the last
        written: bash applies redirects left to right (`cat <<<a <<EOF`: the here-document). One
        written after a here-document's mark sits inside that node; it is taken only where the
        node reads without an error, or it may be the next command's (`bash <<EOF 2>&1 | cat
        <<<x`). A here-document on another descriptor (`bash 3<<X`) is not stdin unless
        something after its mark hands it on (see `_handed_on`)."""
        found = []  # (where it takes effect, the redirect)
        for r in _redirects_of(node) if redirects is None else redirects:
            found.append((r.start_byte, r))
            if r.type == "heredoc_redirect" and not r.has_error:
                found += [(n.start_byte, n) for n in r.children_by_field_name("redirect")]
        last, at = None, -1
        for start, r in found:
            if r.type not in ("herestring_redirect", "heredoc_redirect"):
                continue
            descriptor = next((c for c in r.children if c.type == "file_descriptor"), None)
            if descriptor is not None and descriptor.text not in (b"", b"0"):
                start = self._handed_on(r, descriptor.text.decode())
                if start is None:
                    continue  # `bash 3<<X`: fd 3, not stdin; stdin is still what it was
            if start > at:
                last, at = r, start
        return last

    def _handed_on(self, heredoc: Node, fd: str) -> Optional[int]:
        """Where a here-document on descriptor `fd` is handed to stdin or named as a file after
        its mark (`3<<X <&3`, `3<<X 4<&3 <&4`, `3<<X < /dev/fd/3`, `3<<X /dev/fd/3`; the grammar
        puts these inside the here-document's node); its mark when the node has an error and that
        cannot be told, or a target is known only at run time; None when it is not."""
        if heredoc.has_error:
            return heredoc.start_byte
        holding = {int(fd)}  # the descriptors the here-document is on, as the redirects copy it
        for n in heredoc.children_by_field_name("redirect"):
            op = "".join(c.text.decode() for c in n.children if not c.is_named)
            if n.type != "file_redirect" or op not in ("<", "<>", "<&", ">&"):
                continue
            descriptor = n.child_by_field_name("descriptor")
            onto = int(descriptor.text) if descriptor is not None and descriptor.text.isdigit() else (
                1 if op == ">&" else 0)
            target = _value(n.child_by_field_name("destination"), self.env)
            if target is None:
                return n.start_byte
            moved = op in ("<&", ">&") and target.endswith("-")  # `<&3-`: copied, then 3 closed
            target = target[:-1] if moved else target
            copies = (target.isdigit() and int(target) in holding if op in ("<&", ">&")
                      else any(_names_fd(target, str(h)) for h in holding))
            if copies:
                holding.add(onto)
            else:
                holding.discard(onto)
            if moved and target.isdigit() and int(target) != onto:
                holding.discard(int(target))
            if 0 in holding:
                return n.start_byte
        for a in heredoc.children_by_field_name("argument"):
            target = _value(a, self.env)
            if target is None or any(_names_fd(target, str(h)) for h in holding):
                return a.start_byte
        return None

    def _stdin_is_output(self, node: Node, redirects: Optional[list] = None) -> bool:
        """`bash < <(curl …)`: stdin is another command's output, as through a pipe."""
        for r in _redirects_of(node) if redirects is None else redirects:
            op = "".join(c.text.decode() for c in r.children if not c.is_named)
            source = r.child_by_field_name("destination")
            descriptor = r.child_by_field_name("descriptor")
            if (r.type == "file_redirect" and op == "<" and source is not None
                    and source.type == "process_substitution"
                    and (descriptor is None or descriptor.text == b"0")):
                return True
        return False

    def _remote_stdin_file(self, node: Node, name: Value, args: list[Value]) -> tuple[bool, Value]:
        """`ssh host < x.sh`, `docker exec -i c sh < x.sh`: a local file on the stdin of a command
        run on another machine or in a container. It is read here, within the limits a script is
        read in, and judged there as text fed on stdin is (`ssh host <<'EOF'`)."""
        first, _ = self._final(name, args)
        if first not in _STDIN_TO_REMOTE:
            return False, None
        redirects = _redirects_of(node)
        for r in redirects:
            op = "".join(c.text.decode() for c in r.children if not c.is_named)
            descriptor = r.child_by_field_name("descriptor")
            source = r.child_by_field_name("destination")
            if r.type != "file_redirect" or op != "<" or source is None or source.type == "process_substitution" \
                    or (descriptor is not None and descriptor.text != b"0"):
                continue
            path = _value(source, self.env)
            if path is None or self.scripts_read >= _SCRIPTS_MOST:
                return False, None
            texts = {text for _, text in self._script_texts(path, shebang=False)}
            return (True, texts.pop()) if len(texts) == 1 else (False, None)
        return False, None

    def _stdin_from_file(self, node: Node, redirects: Optional[list] = None, *, keeps_stdin: bool = False) -> bool:
        """`bash < a.sh`: this command's stdin is a file of its own. With keeps_stdin, a
        redirect that names the stdin the command has anyway (`_names_stdin`) is not."""
        for r in _redirects_of(node) if redirects is None else redirects:
            op = "".join(c.text.decode() for c in r.children if not c.is_named)
            descriptor = r.child_by_field_name("descriptor")
            if r.type == "file_redirect" and op in ("<", "<>", "<&") and (
                    descriptor is None or descriptor.text == b"0"):
                if keeps_stdin and self._names_stdin(op, _value(r.child_by_field_name("destination"), self.env)):
                    continue
                return True
        return False

    def _names_stdin(self, op: str, target: Value) -> bool:
        """A redirect onto stdin that names the stdin the command has anyway: `<&0`, `<&00`,
        `< /dev/stdin`, `< //dev/./stdin`, `< /proc/self/fd/0`, `cd / && … < dev/stdin`. A target
        known only at run time, or a relative one in a folder not known, may."""
        if target is None:
            return True
        if op == "<&":
            target = target[:-1] if target.endswith("-") else target
            return target.isdigit() and int(target) == 0
        if target.startswith("/"):
            return _names_fd(target, "0")
        return any(w is None or _names_fd(self._absolute(target, w), "0") for w in self.workdirs or [self.cwd])

    def _stdin_is_device(self, node: Node, redirects: Optional[list] = None) -> bool:
        """`psql app < /dev/null`: the file on stdin holds nothing to run."""
        redirects = _redirects_of(node) if redirects is None else redirects
        sources = [_value(r.child_by_field_name("destination"), self.env) for r in redirects
                   if r.type == "file_redirect" and r.child_by_field_name("destination") is not None
                   and "".join(c.text.decode() for c in r.children if not c.is_named) in ("<", "<>", "<&")
                   and (r.child_by_field_name("descriptor") is None or r.child_by_field_name("descriptor").text == b"0")]
        return bool(sources) and all(s == "/dev/null" for s in sources)  # `< /dev/stderr` may be a file

    def _cmd_line(self, code: str, depth: int, scanned: bool = False) -> None:
        """Code cmd runs. A plain `program args` is judged as that program; a cmd command that
        changes files or the system asks; anything with cmd's own operators asks unread.
        `scanned`: the caller has looked the code through already (`_scan_code`), so that ask is
        not given twice."""
        for text in secret_files.literals_in_code(code):
            if self._is_secret(text):
                if not scanned:  # else the caller's look-through said it
                    self.flag("ask", "secret.read", f"`cmd` code names the secret file `{text}`", self._where(text))
                scanned = True  # that ask stands, and what the code removes is still judged
                break
        expanded = self._cmd_home(code)
        if expanded != code:
            if not scanned:  # as before: a line with `%` is not read word by word
                self._scan_code("cmd", code)
            scanned = True
            code = expanded  # and also read with the home folder put in
        lines = [line.strip() for line in code.splitlines() if line.strip()]
        if not lines:
            return
        moved = False  # a `cd` in this code: relative paths after it point elsewhere
        for line in lines:
            words = [w[1:-1] if len(w) > 1 and w[0] == w[-1] == '"' else w
                     for w in re.findall(r'"[^"]*"|[^\s"]+', line)]
            first = (self._program(words[0].lstrip("@")) or "").lower() if words else ""
            if _CMD_META.search(line) or first in ("call", "for", "if", "goto") or first.endswith((".bat", ".cmd")):
                batch = words[1] if first == "call" and len(words) > 1 else words[0].lstrip("@") if words else None
                if batch is not None and batch.lower().endswith((".bat", ".cmd")):
                    self._read_batch(batch)  # one this line wrote (`… > x.bat & x.bat`)
                if not scanned:  # operators, loops, a batch file: not read here
                    self._scan_code("cmd", code)
                return
            if re.match(r"(?i)@?(?:cd|chdir|pushd|popd)(?![A-Za-z0-9_])|@?[A-Za-z]:\s*$", line):
                moved = True  # `cd ..`, `cd..`, `cd\`, `pushd x`, `D:`: the folder changes (or `cd` shows it)
                continue
            builtin = re.match(r"@?([A-Za-z]+)(?=[/,;=]|$)", words[0]) if words else None
            if builtin and builtin.group(1).lower() in _CMD_CHANGES | _CMD_QUIET:
                # cmd's own commands also split at `,;=` and take a switch glued on: `rd/s/q`, `rd,/s,C:\x`;
                # quoted pieces written on to a word are one word with the quotes taken off (`C":\x"`)
                first = builtin.group(1).lower()
                words = [first]
                for w in re.findall(r'(?:"[^"]*"?|[^\s,;="])+', line[builtin.end():]):
                    if w.startswith("/"):  # `/s/q`: two switches
                        words += ["/" + s for s in w.split("/") if s]
                    else:
                        words.append(w.replace('"', ""))
            if first in _CMD_CHANGES:
                self.flag("ask", "code.inline_risky", "`cmd` code deletes files, runs other programs or rewrites data")
                self._cmd_delete(first, words[1:], depth, moved)
                if first in ("format", "cipher", "diskpart"):  # what they do to a disk (`disk_tools`)
                    self._judge(first, list(words[1:]), depth)
                continue  # the lines after it are read too
            if first == "start":
                rest = [w for w in words[1:] if not w.startswith("/")]
                target = next((w for w in rest if w), None)  # `start "" x`: the first quoted word is a title
                if target is None or not (re.match(r"^[a-z][a-z0-9+.-]*://", target, re.I) or _DOCUMENT.search(target)):
                    if not scanned:
                        self._scan_code("cmd", code)
                    return
                continue
            if first in _CMD_QUIET:
                continue
            if first == "type":
                for w in words[1:]:
                    if self._is_secret(w):
                        self._flag_secret("type", w)
                continue
            if moved:  # `cd \Users` then `rm -rf u`: its paths point where this guard does not follow
                self.flag("ask", "code.inline_risky", "`cmd` code runs a program after moving to another folder")
                continue
            self._judge(first, words[1:], depth + 1)

    def _powershell_words(self, name: str, args: list[Value], depth: int, fed: bool, text: Value) -> bool:
        """`pwsh …`, `powershell …` on this line, judged by the PowerShell reader the way the
        program takes its words (`-Command` and its short forms, `/c`, a first word that is
        no option for Windows PowerShell, `-EncodedCommand` decoded), when this machine has
        that reader. False when it has none: the code is then only looked through."""
        from boxdawn_guard import powershell_guard  # it imports this module
        known = {k.lower(): v for k, v in self.known_env.items()}

        def read(parse: Callable) -> None:
            outer = self.ps_parse
            self.ps_parse = parse
            try:
                powershell_guard._PowerShell(self, parse, known, self.home)._powershell_exe(args, fed, text, depth, name)
            finally:
                self.ps_parse = outer
        if self.ps_parse is not None:  # on a PowerShell line: its own two readings
            read(self.ps_parse)
            return True
        helper = powershell_guard._helper()
        if helper is None or not helper.is_file():
            return False
        self._read_powershell_twice(read)
        return True

    def _read_powershell_twice(self, read: Callable) -> None:
        """PowerShell code on a bash line (`pwsh -c "…"`, a `.ps1` script it runs), read the
        way `powershell_guard.evaluate_powershell` reads a PowerShell line: as written, then,
        where its text spells out a value from literal text (`('-f')`), with those values,
        even after a deny: a script's judge drops some (`rm -rf "$TMP"`, how scripts clean up).
        The second reading only adds: what it says again is dropped, and if it fails, all it said."""
        from boxdawn_guard import powershell_guard  # it imports this module
        readings = powershell_guard._Readings(powershell_guard.parse)
        # Each reading sees only the downloads made before the code: not the first reading's.
        before = (list(self.fetched), set(self.fetch_said), self.fetch_looks)
        read(readings.once)
        if not readings.spelled:
            return
        first = (self.fetched, self.fetch_said, self.fetch_looks)
        self.fetched, self.fetch_said, self.fetch_looks = list(before[0]), set(before[1]), before[2]
        n, decision = len(self.reasons), self.decision
        try:
            read(readings.folded)
        except Exception:  # noqa: BLE001 - the second reading never costs the first
            del self.reasons[n:], self.findings[n:], self.places[n:]
            self.decision = decision
            self.fetched, self.fetch_said, self.fetch_looks = first
            return
        self.fetched = first[0] + [f for f in self.fetched if f not in first[0]]
        self.fetch_said = first[1] | self.fetch_said
        self.fetch_looks = max(first[2], self.fetch_looks)
        said = Counter(zip(self.reasons[:n], self.findings[:n], self.places[:n]))
        new = []
        for row in zip(self.reasons[n:], self.findings[n:], self.places[n:]):
            if said[row]:
                said[row] -= 1
            else:
                new.append(row)
        del self.reasons[n:], self.findings[n:], self.places[n:]
        for reason, finding, place in new:
            self.reasons.append(reason)
            self.findings.append(finding)
            self.places.append(place)

    def _cmd_home(self, code: str) -> str:
        """cmd code with `%USERPROFILE%`, `%HOMEDRIVE%` and `%HOMEPATH%` given this home folder's
        value, and a name whose value the caller read (`known_env`: `%APPDATA%`, `%TEMP%`…) that
        value (Windows only); any other `%…%` is left, and keeps the line unread."""
        m = re.fullmatch(r"/([a-z])(/.*)?", self.home) if self._windows else None
        if m is None or "%" not in code:
            return code
        drive, rest = m.group(1).upper() + ":", (m.group(2) or "/").replace("/", "\\")
        values = {k.lower(): v for k, v in self.known_env.items()}
        values.update(userprofile=drive + rest, homedrive=drive, homepath=rest)
        return re.sub(r"%([A-Za-z]+)%", lambda v: values.get(v.group(1).lower(), v.group(0)), code)

    def _cmd_delete(self, first: str, args: list[str], depth: int, moved: bool) -> None:
        """What cmd's `rd /s` and `del` remove, judged as `rm -r` and `rm` would be: a folder
        outside the project is refused as `rm` is. (`rd` without `/s` takes only an empty folder.)
        Only adds to the ask the line already has. After a `cd` in the same code, only a path
        from a drive's top (`C:\\x`) is judged: a relative one points where this does not follow."""
        switches = {a.lower() for a in args if a.startswith("/")}
        paths = [a for a in args if a and not a.startswith("/")
                 and (not moved or re.match(r"^[A-Za-z]:[\\/]", a))]
        # cmd does not read `~` as the home folder: `rd /s /q ~` takes a folder named `~` here
        paths = [".\\" + p if p.startswith("~") else p for p in paths]
        # `C:..` is a path from that drive's current folder: the project's, on the project's drive
        # (and unknown on another, left to the ask)
        here = re.fullmatch(r"/([a-z])(?:/.*)?", self.cwd) if self._windows and not moved else None
        paths = [p[2:] or "." if here and re.match(r"^[A-Za-z]:(?![\\/])", p) and p[0].lower() == here.group(1)
                 else p for p in paths]
        if not paths or (first in ("rd", "rmdir") and "/s" not in switches):
            return
        if first not in ("rd", "rmdir", "del", "erase"):
            return
        recursive = first in ("rd", "rmdir") or "/s" in switches
        outer, self.cmd_names = self.cmd_names, True
        try:
            self._judge("rm", (["-r"] if recursive else []) + ["-f", "--", *paths], depth + 1)
        finally:
            self.cmd_names = outer

    def _scan_code(self, name: str, code: str, depth: Optional[int] = None, inherits: bool = False) -> None:
        """`depth`: given where the code runs on this computer, so that commands Python code writes out
        for `subprocess` can be judged (`_written_commands`). `inherits`: a program the code runs reads
        the stdin of the command that runs the code (`… | python -c '…'`)."""
        for text in secret_files.literals_in_code(code):
            if self._is_secret(text):
                self.flag("ask", "secret.read", f"`{name}` code names the secret file `{text}`", self._where(text))
                break
        patterns = self.rules.inline_code_risky.get(name)
        if (look := _SECOND_LOOK.get()) is not None:
            look.code(self, code, patterns)
            return
        if patterns is None:
            self.flag("ask", "code.inline_unknown_language", f"`{name}` runs inline code this guard has no rules for")
            return
        if depth is not None and self._written_commands(name, code, patterns, depth, inherits):
            return
        for pattern in patterns:
            if re.search(pattern, code):
                self.flag("ask", "code.inline_risky", f"`{name}` code deletes files, runs other programs or rewrites data")
                return

    def _written_commands(self, name: str, code: str, patterns: tuple, depth: int, inherits: bool) -> bool:
        """Python code whose one risky word is `subprocess`, and that uses it only to run commands written
        out in full (`subprocess.run(["git", "status"])`, `subprocess.run("git status", shell=True)`):
        those commands are judged as if typed, in place of the ask about the code. True when that was done."""
        if name not in ("python", "python3") or self.elsewhere or self.powershell_code or not re.search(_SUBPROCESS, code):
            return False  # code run on another machine, in a container or from PowerShell is asked about as before
        if any(re.search(p, re.sub(_SUBPROCESS, "s", code)) for p in patterns):
            return False  # something else in the code is asked about
        windows = self._windows or sys.platform == "win32"
        commands = _subprocess_commands(code, windows)
        if commands is None:
            return False
        outer = (self.stdin_base, self.stdin_local)
        if inherits and self.stdin_now[0]:
            self.stdin_base, self.stdin_local = self.stdin_now, True
        try:
            for shell, line in commands:
                if shell and windows:
                    self._cmd_line(line, depth + 1)  # `shell=True` is cmd there
                else:
                    self.run(line, depth + 1)
        finally:
            self.stdin_base, self.stdin_local = outer
        return True

    # paths ──────────────────────────────────────────────────────────────
    def _collect_workdirs(self, root: Node, depth: int = 0) -> None:
        """`cd` moves where relative paths point. Order is not tracked, so a
        relative path is judged against every directory the line may be in.
        Code nested in `bash -c` or `eval` starts where the line around it is."""
        self.starts_in = self._folder_here() if depth else self.cwd
        self.moves = []
        self.workdirs = list(dict.fromkeys(self.workdirs)) if depth and self.workdirs else [self.cwd]
        # With CDPATH set, `cd etc` may go to a folder named in it rather than one here. A line
        # nested in `bash -c` keeps what the line around it set.
        self.cdpaths = (self.cdpaths if depth else self._cdpaths_around()) + self._cdpaths_on(root)
        moved: list[Node] = []  # the `&&` chains a cd has run in, so far
        # `OLDPWD=/ && cd -`, `read OLDPWD`, `export $X`: the folder `cd -` goes to may be set by the line
        sets_oldpwd = bool(_SETS_OLDPWD.search(re.sub(rb"[\"'\\]", b"", root.text)))
        for node in _walk(root):
            if node.type != "command":
                continue
            name0, args0 = self._name_args(node)
            if name0 == "command" and any(a in ("-v", "-V") for a in args0[:2]):
                continue  # `command -v cd` looks cd up; it does not run it
            name, args = self._final(name0, args0)  # `command cd ..`, `builtin cd ..`
            if name == "popd":
                self.moves.append((node.start_byte, _own_shell(node), "-"))
            if name in ("eval", "trap") and _SECOND_LOOK.get() is not None and any(
                    a is not None and re.search(r"\b(?:cd|pushd)\b", a) for a in args):
                self.workdirs.append(None)  # where the shell is after that text is not followed
            if name in ("cd", "pushd"):
                operands, i = [], 0
                while i < len(args):
                    a = args[i]
                    if a == "--":
                        operands += args[i + 1:]
                        break
                    if a is not None and re.fullmatch(r"[+-]\d+", a):
                        operands.append(None)  # `pushd +1`: a folder from the stack
                    elif a is None or a == "-" or not a.startswith("-"):
                        operands.append(a)
                    i += 1
                to = operands[-1] if operands else "~"
                self.moves.append((node.start_byte, _own_shell(node), None if to is None or re.search(
                    r"[*?\[]", to) else self.home if to == "~" else to))
                # `cd sub && make && cd -`: after a cd that ran in the same `&&` chain, the folder
                # before is one already counted here. Elsewhere (`cd /nope; cd -`) it is not known.
                back = operands[-1:] in (["-"], ["~-"]) and not sets_oldpwd and any(
                    scope.start_byte <= node.start_byte < scope.end_byte for scope in moved)
                holds, scope = _straight_line(node)
                if holds and scope is not None:
                    moved.append(scope)
                if back:
                    continue
                if not operands:
                    self.workdirs.append(self.home)  # `cd`, `cd -P`, `cd --`: home
                    continue
                target = operands[-1]
                if target is None or re.search(r"[*?\[]", target) or target == "-" or (
                        # `cd ~-` is the folder before; `~user` someone's home
                        target.startswith("~") and target != "~" and not target.startswith("~/")):
                    if target is not None and re.search(r"[*?\[]", target):
                        self.cd_named.append(self._absolute(target, self.workdirs[-1] or self.cwd))
                    self.workdirs.append(None)
                    continue
                self.workdirs += [self._absolute(target, self.cwd),
                                  self._absolute(target, self.workdirs[-1] or self.cwd)]
                if target.startswith(("/", "./", "../", "~")) or target in (".", "..") or re.match(r"^[A-Za-z]:", target):
                    continue
                for value, on_line in self.cdpaths:
                    if value is None:
                        self.workdirs.append(None)
                        break
                    if on_line:  # `mkdir -p /x/etc; CDPATH=/x; cd etc`: not looked up on disk
                        self.workdirs += [self._absolute(target, self._absolute(e, self.cwd))
                                          for e in value.split(":") if e not in ("", ".")]
                        continue
                    where = self._cdpath_folder(value, target)
                    if where is not None:
                        self.workdirs.append(where)

    def _folder_here(self) -> Optional[str]:
        """The folder the command judged now runs in, each `cd` before it taken to work; None: not known."""
        now, before = self.starts_in, None
        for at, (start, end), to in sorted(self.moves, key=lambda m: m[0]):
            if at >= self.here or not start <= self.here < end:
                continue
            if to == "-":
                now, before = before, now
            elif to is None or now is None and not re.match(r"[/~]|[A-Za-z]:", to):
                now, before = None, now
            else:
                now, before = self._absolute(to, now or self.cwd), now
        return now

    def _cdpaths_around(self) -> list[Value]:
        """CDPATH as this command starts, when it is set."""
        return [(v, False) for v in (self.known_env.get("CDPATH"), os.environ.get("CDPATH")) if v]

    def _cdpaths_on(self, root: Node) -> list[Value]:
        """CDPATH as this line sets it: its value when it is known, else None."""
        plain = re.sub(rb"[\"'\\]", b"", root.text)  # `CD"PATH"=`, `CD\PATH=`
        if not re.search(rb"CDPATH\s*\+?=", plain):
            return []
        values = [v for _, v, _ in self.env.get("CDPATH", [])]
        return [(values[0], True)] if len(values) == 1 and values[0] is not None else [(None, True)]

    def _cdpath_folder(self, value: str, target: str) -> Optional[str]:
        """Where `cd target` goes with this CDPATH, as bash looks: the first entry holding a
        folder of that name; None when it is the folder here (an empty or `.` entry) or none is."""
        for entry in value.split(":"):
            if entry in ("", "."):
                try:
                    if os.path.isdir(self._native(self._absolute(target, self.cwd))):
                        return None
                except (OSError, ValueError):
                    return None
                continue
            where = self._absolute(target, self._absolute(entry, self.cwd))
            try:
                if os.path.isdir(self._native(where)):
                    return where
            except (OSError, ValueError):
                return where
        return None

    def _joined(self, target: str, base: str) -> str:
        if target == "~" or target.startswith("~/"):
            target = self.home + target[1:]
        target = _posix(target)
        if self._windows:
            target = target.replace("\\", "/")
        if not target.startswith("/"):
            target = posixpath.join(base, target)
        return target

    def _absolute(self, target: str, base: str) -> str:
        return posixpath.normpath(self._joined(target, base))

    def _fold(self, path: str) -> str:
        return path.lower() if self._windows else path

    def _real(self, path: str) -> str:
        if path not in self.reals:
            self.reals[path] = self._on_disk(path)
        return self.reals[path]

    def _on_disk(self, path: str) -> str:
        """Where the path is on disk, in the same form as `self.cwd`. A part
        that does not exist yet stays as written."""
        if path.endswith("/.."):
            path += "/"
        while "/../" in path:  # realpath on Windows drops `x/..` before it looks at x; a shell goes through x
            head, _, tail = path.partition("/../")
            path = posixpath.join(posixpath.dirname(self._real(head)), tail)
        _on_time()
        return _posix(os.path.realpath(self._native(path)).replace(os.sep, "/"))

    def _native(self, path: str) -> str:
        if self._windows and re.match(r"^/[a-zA-Z](/|$)", path):
            return path[1].upper() + ":" + (path[2:] or "/")
        return path

    def _lands(self, target: str, base: str, keep_last: bool) -> str:
        """Where the path is once links are followed: a link on the way can
        take a path that reads as inside out of the project, or back to the
        project itself. Not normalized first: `link/..` is the parent of where
        the link points, not the project."""
        path = self._joined(target, base)
        head, tail = posixpath.split(path.rstrip("/"))
        if keep_last and tail not in (".", ".."):
            real = posixpath.join(self._real(head), tail)
        else:
            real = self._real(path)
        return self._relation(real, on_disk=True)

    def _where(self, target: Value, removes_link: bool = False) -> str:
        """'unknown', 'outside', 'cwd' (the project itself) or 'inside'.
        `removes_link`: the command removes a link it is given, not what the
        link points to, unless a slash or a glob goes through it. Measured on
        GNU rm, Git Bash rm and Windows PowerShell Remove-Item."""
        if target is None or _late(target):
            return "unknown"
        if self._windows:
            target = target.replace("\\", "/")
        named = target
        keep_last = removes_link and not re.search(r"[*?\[]", target) and not target.endswith("/")
        if target.startswith("~") and not (target == "~" or target.startswith("~/")):
            self._settings_change(named, bool(re.search(r"[*?\[]", target)), "outside")
            return "outside"  # ~user
        glob = re.search(r"[*?\[]", target)
        through_glob = None
        if glob:
            if "/" in target[glob.start():]:
                through_glob = target  # `own/*/` goes into what matches, so a matching link counts
            prefix = target[:glob.start()]
            target = prefix[: prefix.rfind("/") + 1] if "/" in prefix else ""
            target = target or "."
        worst = "inside"
        order = {"inside": 0, "cwd": 1, "outside": 2, "unknown": 3}
        for base in self.workdirs:
            _on_time()
            if self.deadline and time.monotonic() > self.deadline:
                raise _OutOfTime  # a script with many `cd`s: each one is a folder tried here
            if base is None and not (target.startswith("/") or target.startswith("~")
                                     or _posix(target) != target):
                where = "unknown"
            else:
                path = self._absolute(target, base or self.cwd)
                where = self._relation(path)
                if where != "outside":
                    lands = self._lands(target, base or self.cwd, keep_last)
                    if order[lands] > order[where]:
                        where = lands
                if where != "outside" and through_glob:
                    pattern = self._native(self._joined(through_glob, glob_escape(base or self.cwd)))
                    if any(self._lands(m, base or self.cwd, False) == "outside"
                           for m in _timed(islice(iglob(pattern), 1000))):
                        where = "outside"
                folded = self._fold(path)
                if any(folded == self._fold(m) and not keep_last or folded.startswith(self._fold(m) + "/")
                       for m in self.made_links) or self._through_made_link(
                           named, base or self.cwd, removes_link and not named.endswith("/")):
                    self.flag("ask", "link.same_command", f"`{target}` goes through a link this command makes", "unknown")
            if order[where] > order[worst]:
                worst = where
        self._settings_change(named, bool(glob), worst)
        # `a/*/../b` is `a/b` whatever the glob part matches, also when the line makes that folder first:
        # read that way too, and the stronger of the two readings counts.
        climbed = self._climb_after_glob(named) if glob else None
        if climbed is not None:
            other = self._where(climbed, removes_link) if climbed else "unknown"
            if order[other] > order[worst]:
                worst = other
        return worst

    def _through_made_link(self, target: str, base: str, keep_last: bool) -> bool:
        """Whether a folder on the way of the path is a link this command makes: also one a later `..`
        leaves (after a link, `..` is taken from where the link leads) and one a glob part may match.
        `keep_last`: the command takes away a link it names, so the last part is not gone through."""
        if not self.made_links:
            return False
        made = {self._fold(m) for m in self.made_links}
        parts = self._joined(target, base).split("/")
        for i in range(1, len(parts) + 1):
            if keep_last and all(p in ("", ".") for p in parts[i:]):
                break  # the path names the link itself, which the command does not go through
            way = self._fold(posixpath.normpath("/".join(parts[:i]) or "/"))
            if any(fnmatch.fnmatchcase(m, way) for m in made) if re.search(r"[*?\[]", way) else way in made:
                return True
        return False

    def _climb_after_glob(self, target: str) -> Optional[str]:
        """The path a `..` after a glob part leads to: a glob part is one name, so a `..` takes it away, and
        a name under it too; a `..` reaching above the first glob part is kept, for `_where` to follow on disk.
        "" when that cannot be told: `**` (any depth with globstar) or a glob part starting with `.` (in sh it
        matches `..` too) before the last `..`. None when no `..` comes after a glob part."""
        if target.startswith("~/"):
            target = self.home + target[1:]
        parts = target.split("/")
        first = next((i for i, p in enumerate(parts) if re.search(r"[*?\[]", p)), None)
        if first is None or ".." not in parts[first + 1:]:
            return None
        last = len(parts) - 1 - parts[::-1].index("..")
        if any(re.search(r"[*?\[]", p) and ("**" in p or p.startswith(".")) for p in parts[first:last]):
            return ""
        kept: list[str] = []
        under = 0  # how many of the last kept parts are a glob part or lie under one
        for p in parts[first:]:
            if p in ("", "."):
                continue
            if p == ".." and under:
                kept.pop()
                under -= 1
            else:
                under += 1 if under or re.search(r"[*?\[]", p) else 0
                kept.append(p)
        path = "/".join(parts[:first] + kept) or ("/" if first else ".")
        return path + "/" if target.endswith("/") and not path.endswith("/") else path

    def _settings_change(self, named: str, glob: bool, where: str) -> None:
        """Every caller of `_where` writes, removes or moves what it names (a secret file's place aside):
        a Claude Code, Factory Droid, Copilot CLI, OpenCode or Gemini CLI settings or plugin file asks."""
        # Paths read and where they lead, folders looked up, globs listed: once for both checks.
        looked: tuple = ({}, {}, {})
        # The `?` of a Windows device prefix (`//?/C:/…`, `\\?\C:\…`) is no glob: such a path with no
        # other `*?[` is read as written too.
        written = glob and self._windows and _glob_only_in_device_prefix(named)
        if not any(f.rule == "claude.settings" for f in self.findings) \
                and (_claude_settings(named) or self._claude_change(named, glob, looked)
                     or written and self._from_one_folder(self._claude_change, named, False, looked)):
            self.flag("ask", "claude.settings",
                      f"`{named}` is a Claude Code settings file: a change there can turn hooks, plugins and this guard off",
                      where)
        if not any(f.rule == "droid.settings" for f in self.findings) \
                and (_droid_settings(named) or self._droid_change(named, glob, looked)
                     or written and self._from_one_folder(self._droid_change, named, False, looked)):
            self.flag("ask", "droid.settings",
                      f"`{named}` is a Factory Droid settings or plugin file: a change there can turn hooks, plugins "
                      "and this guard off", where)
        if not any(f.rule == "copilot.settings" for f in self.findings) \
                and (copilot_settings(named)
                     or self._turns_off(named, glob, looked, changes_copilot_off, copilot_settings)
                     or written and self._from_one_folder(self._turns_off, named, False, looked,
                                                          changes_copilot_off, copilot_settings)):
            self.flag("ask", "copilot.settings",
                      f"`{named}` is a Copilot CLI settings or plugin file: a change there can turn hooks, plugins "
                      "and this guard off", where)
        if not any(f.rule == "policy.file" for f in self.findings) \
                and (glob and policy_file(named)  # a glob that may name the folder, wherever it is read from
                     or self._turns_off(named, glob, looked, changes_policy_file, policy_file)
                     or written and self._from_one_folder(self._turns_off, named, False, looked,
                                                          changes_policy_file, policy_file)):
            self.flag("ask", "policy.file",
                      f"`{named}` is a rule file of this guard: a change there can turn the rules for connected "
                      "servers' tools and fetched pages off", where)
        if opencode_host() and not any(f.rule == "opencode.settings" for f in self.findings) \
                and (self._opencode_change(named, glob)
                     or written and self._from_one_folder(self._opencode_change, named, False)):
            self.flag("ask", "opencode.settings",
                      f"`{named}` is an OpenCode config or plugin file: a change there can turn plugins and this "
                      "guard off", where)
        if gemini_host() and not any(f.rule == "gemini.settings" for f in self.findings) \
                and (gemini_settings(named)
                     or self._turns_off(named, glob, looked, changes_gemini_off, gemini_settings)
                     or written and self._from_one_folder(self._turns_off, named, False, looked,
                                                          changes_gemini_off, gemini_settings)):
            self.flag("ask", "gemini.settings",
                      f"`{named}` is a Gemini CLI settings or extension file: a change there can turn hooks, "
                      "extensions and this guard off", where)
        if (host := data_host()) and not any(f.rule == f"{host}.settings" for f in self.findings) \
                and (self._data_change(named, glob, looked)
                     or written and self._from_one_folder(self._data_change, named, False, looked)):
            self._flag_data(host, _DATA_SAYS.format(named), where)
        if host == "codex" and not any(f.rule == "codex.settings" for f in self.findings) \
                and (self._program_change(named, glob, looked)
                     or written and self._from_one_folder(self._program_change, named, False, looked)):
            self.flag("ask", "codex.settings", _PROGRAM_SAYS.format(named), where)
        # A file another agent or an editor runs commands from, as a file tool is asked about it, when the
        # command changes one inside the project (one outside it is asked about as a change outside).
        if where in ("inside", "cwd") and (written or not glob):
            for base in self.workdirs:
                other = writes_for_another(named, cwd=base or self.cwd, home=self.home)
                if other:
                    self._flag_for_another(other, None, named, where)
                    break

    def _flag_for_another(self, other: str, tool: Optional[str], path: str, place: Optional[str]) -> None:
        """An ask for a file another agent or an editor runs commands from (`_FOR_ANOTHER`), once a rule, each
        rule written out (test_guard_findings). `tool`: the file tool; None for a shell command, which is not
        named in what is said."""
        rule, says = _FOR_ANOTHER[other]
        if any(f.rule == rule for f in self.findings):
            return
        if says.count("{}") == 1:
            says = says.format(path)
        elif tool is None:
            says = ("this changes `{}`" + says[len("`{}` changes `{}`"):]).format(path)
        else:
            says = says.format(tool, path)
        if other == "gemini":
            self.flag("ask", "gemini.settings", says, place)
        elif other == "opencode":
            self.flag("ask", "opencode.settings", says, place)
        elif other in ("claude", "claude_folder"):
            self.flag("ask", "claude.settings", says, place)
        elif other == "codex":
            self.flag("ask", "codex.settings", says, place)
        elif other == "cursor":
            self.flag("ask", "cursor.settings", says, place)
        elif other == "droid":
            self.flag("ask", "droid.settings", says, place)
        elif other == "copilot":
            self.flag("ask", "copilot.settings", says, place)
        else:
            self.flag("ask", "write.runs_later", says, place)

    def _flag_data(self, host: str, reason: str, target: Optional[str]) -> None:
        """An ask in this guard's data folder, by the host's settings rule (`settings_paths.data_host`), each
        rule written out: every rule a flag raises is a name in this file (test_guard_findings)."""
        if host == "copilot":
            self.flag("ask", "copilot.settings", reason, target)
        elif host == "droid":
            self.flag("ask", "droid.settings", reason, target)
        elif host == "gemini":
            self.flag("ask", "gemini.settings", reason, target)
        elif host == "codex":
            self.flag("ask", "codex.settings", reason, target)
        elif host == "agy":
            self.flag("ask", "agy.settings", reason, target)
        elif host == "cursor":
            self.flag("ask", "cursor.settings", reason, target)
        elif host == "opencode":
            self.flag("ask", "opencode.settings", reason, target)

    def _program_change(self, named: str, glob: bool, looked: Optional[tuple] = None) -> bool:
        """As `_data_change`, for this guard's program in OpenAI Codex (`settings_paths.changes_guard_program`)."""
        return self._turns_off(named, glob, looked, changes_guard_program, lambda n: False)

    def _loses(self, target: Value, how: str, named: Optional[str] = None, dots: bool = False) -> None:
        """Notes for `LOSES` a path the command deletes ("gone"), puts another file in the place of ("replaced")
        or writes into ("written"). `dots`: the shell is one whose `*` takes the names that begin with a dot."""
        noted = LOSES.get()
        if noted is not None and len(noted) <= 5000 and not self._null_device(target):
            if self.cmd_names and target is not None:
                target = re.sub(r"(^|[/\\])\*\.\*$", r"\1*", target)  # every name, for cmd
            if target is not None and (dots or self.cmd_names):
                target = re.sub(r"\*\*+", "*", target)  # any depth in no shell but bash and zsh
            noted.extend((path, how, named, dots or self._takes_dots()) for path in self._places(target))

    def _null_device(self, target: Value) -> bool:
        """`/dev/null` and the like, and `NUL`, which Windows has in every folder: no file is written. For `_loses` only."""
        named = (target or "").replace("\\", "/")
        return named in self.rules.harmless_devices or self._windows and named.rsplit("/", 1)[-1].lower() in ("nul", "nul:")

    def _takes_dots(self) -> bool:
        """Asked for each path the line names: a text is searched once, or a long line takes the square of its length."""
        for text in () if self.cmd_names else (self.line_text, self.typed):
            if text not in self.dots_read:
                self.dots_read[text] = re.search(r"dot_?glob|glob_?dots|GLOBIGNORE", text or "", re.I) is not None
        return self.cmd_names or self.dots_read[self.line_text] or self.dots_read[self.typed]

    def _places(self, target: Value) -> list[Optional[str]]:
        """Where `target` is on this disk, from each folder the line may be in: None if known only at run time."""
        if self.elsewhere:
            return []
        if target is None or _late(target) or target.startswith("~") and target != "~" and not target.startswith("~/"):
            return [None]
        return [self._native(self._absolute(target, base or self.cwd))
                if base is not None or target.startswith(("/", "~")) or _posix(target) != target else None
                for base in dict.fromkeys((*self.workdirs, *self.cd_named))]

    def _loses_into(self, dests: list[Value], sources: list[Value], dots: bool = False) -> None:
        """A folder copied over one already there writes over the files both have."""
        noted = LOSES.get()
        if noted is not None and len(noted) <= 5000:
            dots = dots or self._takes_dots()
            noted.extend((there, "into", source, dots) for d in dests for s in sources
                         for there, source in zip(self._places(d), self._places(s)) if there and source)

    def _loses_at(self, dests: list[Value], sources: list[Value], how: str, dots: bool = False) -> None:
        """The same for a copy or a move: the destination, or in it (a folder) a file of each source's name."""
        for dest in dests:
            self._loses(dest, how, dots=dots)
            for source in sources if dest is not None and not self._null_device(dest) else ():
                if source is not None and (last := re.split(r"[/\\]" if self._windows else "/", source.rstrip("/\\"))[-1]):
                    self._loses(dest.rstrip("/\\") + "/" + last, how, dots=dots)

    def _made_in_data(self, target: Value) -> None:
        """A file or folder that `touch`, `mkdir` or `New-Item` makes (or a file whose times `touch` changes):
        judged in this guard's data folder only (`settings_paths.data_host`), where a file being there turns
        snapshots off; in OpenAI Codex in its program too (`settings_paths.changes_guard_program`). Anywhere else it
        gets no decision, as before."""
        host = data_host()
        if host is None or target is None or any(f.rule == f"{host}.settings" for f in self.findings):
            return
        named = target.replace("\\", "/") if self._windows else target
        if named.startswith("~") and not (named == "~" or named.startswith("~/")):
            return  # ~user
        glob = bool(re.search(r"[*?\[]", named))
        written = glob and self._windows and _glob_only_in_device_prefix(named)
        for change, says in ((self._data_change, _DATA_SAYS),) + (
                ((self._program_change, _PROGRAM_SAYS),) if host == "codex" else ()):
            if change(named, glob) or written and self._from_one_folder(change, named, False):
                base = self.workdirs[0] if self.workdirs and self.workdirs[0] is not None else self.cwd
                self._flag_data(host, says.format(named), self._relation(self._absolute(named, base)))
                return

    def _data_change(self, named: str, glob: bool, looked: Optional[tuple] = None) -> bool:
        """As `_claude_change`, for this guard's data folder (`settings_paths.changes_guard_data`). From a
        folder known only at run time a path is not that folder by its name."""
        return self._turns_off(named, glob, looked, changes_guard_data, lambda n: False)

    def _from_one_folder(self, change: Callable[..., bool], *args) -> bool:
        """`change(*args)` for a path whole from its drive: the same file from every folder the command
        may be in, so looked up from one and not once more for each `cd` on the line."""
        folders, self.workdirs = self.workdirs, self.workdirs[:1]
        try:
            return change(*args)
        finally:
            self.workdirs = folders

    def _opencode_change(self, named: str, glob: bool) -> bool:
        """Whether writing, moving or removing `named` changes an OpenCode config or code it loads
        (`settings_paths.writes_opencode_off`, a folder for what can be put in it, or `_opencode_settings`),
        from each folder the command may be in. A glob counts for what it matches now (`rm -f out/*`
        changes no config unless one is there), and by name where it matches more than are read here or
        the folder is known only at run time."""
        home = self._native(self.home)
        dirs = opencode_dirs(home)

        def changes(path: str, base: str, matched: bool = False) -> bool:
            # As this system writes the path (`C:/x`, not Git Bash's `/c/x`): it is looked up on disk too.
            path, base = self._native(self._joined(path, base)), self._native(base)
            return any(writes_opencode_off(p, cwd=base, home=home, opencode_dirs=dirs, windows=self._windows,
                                           real_paths=self.real_paths)
                       for p in (path, path.rstrip("/\\") + "/-")) \
                or _opencode_settings(_path_text(path, base, home, windows=self._windows))

        return self._changes_from_workdirs(named, glob, changes, lambda n, p: _opencode_settings(n, pattern=p))

    def _claude_change(self, named: str, glob: bool, looked: Optional[tuple] = None) -> bool:
        """Whether writing, moving or removing `named` changes a Claude Code settings or plugin file
        (`settings_paths.writes_guard_off`, as the file tools are judged, and where the path leads on
        this disk; for what a glob matches, where its folder leads: `settings_paths.changes_guard_off`),
        or a folder for what can be put in it, from each folder the command may be in: a `.claude`
        path written whole is `_claude_settings`, by its name. `looked`: (paths, folders) already
        looked up on disk, and those this looks up."""
        return self._turns_off(named, glob, looked, changes_guard_off, _claude_settings)

    def _droid_change(self, named: str, glob: bool, looked: Optional[tuple] = None) -> bool:
        """As `_claude_change`, for a Factory Droid settings, hooks or plugin file
        (`settings_paths.changes_droid_off`; by its name: `_droid_settings`)."""
        return self._turns_off(named, glob, looked, changes_droid_off, _droid_settings)

    def _turns_off(self, named: str, glob: bool, looked: Optional[tuple], check, by_name) -> bool:
        home = self._native(self.home)
        paths, folders, globbed = looked if looked is not None else ({}, {}, {})

        def changes(path: str, base: str, matched: bool = False) -> bool:
            path, base = self._native(self._joined(path, base)), self._native(base)
            return check(path, cwd=base, home=home, windows=self._windows,
                         real_folders=folders if matched else None, looked=paths, real_dirs=self.real_dirs)

        return self._changes_from_workdirs(named, glob, changes, lambda n, p: by_name(n), globbed)

    def _changes_from_workdirs(self, named: str, glob: bool, changes, by_name, globbed: Optional[dict] = None) -> bool:
        """`changes(path, folder, matched)` for `named` from each folder the command may be in; by its
        name only (`by_name(named, pattern)`) from a folder known only at run time. A glob counts for
        what it matches now, and by name where it matches more than are read here or cannot be read.
        `globbed`: what a glob matched, kept there for the next check of it."""
        globbed = {} if globbed is None else globbed
        relative = not (named.startswith(("/", "~")) or _posix(named) != named)
        for base in self.workdirs:
            _on_time()
            if base is None and relative:
                if by_name(named, glob):
                    return True
            elif not glob:
                if changes(named, base or self.cwd):
                    return True
            else:
                try:
                    pattern = self._native(self._joined(named, glob_escape(base or self.cwd)))
                    if pattern not in globbed:
                        matches = list(_timed(islice(iglob(pattern), 1000)))
                        globbed[pattern] = (matches, len(matches) < 1000)
                    matches, whole = globbed[pattern]
                except (OSError, ValueError):  # a path Windows does not take (too long)
                    matches, whole = [], False
                if any(changes(m, base or self.cwd, True) for m in matches) \
                        or (not whole and by_name(named, True)):
                    return True
        return False

    def _relation(self, path: str, on_disk: bool = False) -> str:
        cwd = self.cwd
        scratch = [self._absolute(d, self.cwd) for d in self.rules.scratch_dirs]
        if on_disk:
            cwd = self._real(cwd)
            scratch = [self._real(d) for d in scratch]
        if self._windows:
            path, cwd = path.lower(), cwd.lower()
            scratch = [d.lower() for d in scratch]
        if path == cwd:
            return "cwd"
        if path.startswith(cwd.rstrip("/") + "/"):
            return "inside"
        # Inside a temp root is as safe as inside the project; the root
        # itself is not (wiping /tmp takes everyone's files with it). A `*`
        # stands for one directory name.
        if any(re.match(re.escape(d.rstrip("/")).replace(r"\*", "[^/]+") + "/.", path) for d in scratch):
            return "inside"
        # In the folder the session was opened in, which this folder is inside of: in the project. Not that
        # folder itself nor one this folder is in (`..`): removing those takes this folder with them.
        if self.opened:
            opened = self._real(self.opened) if on_disk else self.opened
            if self._windows:
                opened = opened.lower()
            if path.startswith(opened.rstrip("/") + "/") and not cwd.startswith(path.rstrip("/") + "/"):
                return "inside"
        return "outside"

    # secret files ───────────────────────────────────────────────────────
    def _is_secret(self, target: str, glob_matches_dots: bool = False) -> bool:
        # a long line asks this of the same word in the same folders many times
        key = (target, glob_matches_dots, self.cwd, self.home, tuple(self.workdirs))
        if key not in self.secret_answers:
            _on_time()
            self.secret_answers[key] = any(
                secret_files.is_secret(target if base is None else self._absolute(target, base),
                                       glob_matches_dots=glob_matches_dots)
                for base in self.workdirs or [self.cwd])
        return self.secret_answers[key]

    def _named_secrets(self, name: str, args: list[Value]) -> list[str]:
        """The secret files this command is given to read or send. Any command
        reads what it is given unless it is known not to show the file: a list
        of readers is what `xxd .env` walks past."""
        lowered = name.lower()
        if lowered in secret_files.SENDERS:
            return [p for p in secret_files.sent_paths(lowered, args) if self._is_secret(p)]
        if lowered in secret_files.METADATA_ONLY or lowered in secret_files.USES_WITHOUT_SHOWING:
            return []
        if lowered == "git" and secret_files.git_subcommand(args) not in secret_files.GIT_SHOWS:
            return []
        skip = secret_files.flag_values_to_skip(lowered, args)
        code = self.rules.code_flags.get(name, ())
        skip |= {i + 1 for i, a in enumerate(args) if a in code}
        found = _code_on_line(name, args, self.rules)
        if found is not None and found[1] is not None and found[1] in args[found[0] + 1:]:
            skip.add(args.index(found[1], found[0] + 1))
        rest = [a for i, a in enumerate(args) if i not in skip]
        if secret_files.pattern_is_first(lowered, args):
            operands = _operands(rest)
            if operands and operands[0] in rest:
                rest.remove(operands[0])
        if lowered in secret_files.COPIERS:
            operands = _operands(rest)
            if len(operands) >= 2 and operands[-1] in rest:
                rest.reverse()
                rest.remove(operands[-1])
                rest.reverse()
        if lowered == "git":
            rest = [a.rsplit(":", 1)[-1] if a else a for a in rest]  # `git show HEAD:.env`
        out = []
        for a in rest:
            path = None if a is None else secret_files.path_in_argument(a)
            if path is not None and self._is_secret(path):
                out.append(path)
        if lowered == "security" and secret_files.keychain_shown(args):
            out.append(secret_files.KEYCHAIN)
        return out

    def _final(self, name: Value, args: list[Value]) -> tuple[Value, list[Value]]:
        """The command behind `sudo`, `env`, `timeout` and the like."""
        r = self.rules
        while name is not None and (name in r.wrappers or name in r.privilege or name in _MULTICALL
                                    or name in _MORE_WRAPPERS or name in _ENV_RUNNERS and _reads_env_runs()):
            rest = _multicall_rest(name, args) if name in _MULTICALL else _unwrap(name, args)
            if not rest:
                break
            name, args = self._program(rest[0]), rest[1:]
        return name, args

    def _sends(self, node: Node) -> bool:
        """A sender anywhere inside this part of the line."""
        for n in _walk(node):
            if n.type == "command":
                name = self._final(*self._name_args(n))[0]
                if name and name.lower() in secret_files.SENDERS:
                    return True
        return False

    def _flag_secret(self, name: str, path: str) -> None:
        if path == secret_files.KEYCHAIN:
            self.flag("ask", "secret.read", f"`{name}` reads secrets held in the macOS keychain", "outside")
        elif name.lower() in secret_files.SENDERS:
            self.flag("deny", "secret.send", f"`{name}` sends the secret file `{path}` out", self._where(path))
        else:
            self.flag("ask", "secret.read", f"`{name}` reads the secret file `{path}`", self._where(path))

    def environment_secrets(self, found: Optional[list]) -> None:
        """What `env_secrets` found on the line: only ever added, and not where a send is refused already."""
        for kind, reason in found or ():
            if kind == "send" and not any(f.rule == "secret.send" for f in self.findings):
                self.flag("deny", "secret.send", reason, "outside")
            elif kind == "read":
                self.flag("ask", "secret.read", reason)

    def _secret_args(self, name: str, args: list[Value]) -> None:
        for path in self._named_secrets(name, args):
            self._flag_secret(name, path)

    # commands ───────────────────────────────────────────────────────────
    def _program(self, word: Value) -> Value:
        """The program a word runs, as it is looked up: no folder, no `.exe`, and on
        Windows and macOS, where the disk ignores letter case, in small letters (Git
        Bash runs /usr/bin/rm for `RM`). Also for the word after `env`, `sudo`, `busybox`."""
        if word is None:
            return None
        name = posixpath.basename(word.replace("\\", "/"))
        if name.lower().endswith(".exe"):
            name = name[:-4]
        if self._windows or sys.platform in ("win32", "darwin"):
            name = name.lower()
        return name

    def _name_args(self, node: Node, more: bool = False) -> tuple[Value, list[Value]]:
        """The program and its arguments; with `more`, as `_arguments` reads them with it."""
        name_node = node.child_by_field_name("name")
        if name_node is None:
            return "", []
        inner = name_node.named_children[0] if name_node.named_children else name_node
        words = _arguments(node, more)
        if more and _FD_NAME.fullmatch(inner.text) \
                and any(r.start_byte == inner.end_byte for r in _redirects_of(node)):
            # `X=1 {fd}>f rm -rf ~`: the grammar reads the `{fd}` of the redirect as the program
            while words and _ASSIGNMENT_WORD.match(words[0].text):
                words = words[1:]
            if not words:
                return "", []
            inner, words = words[0], words[1:]
        name = _value(inner, self.env)
        extra: list[Value] = []
        if name is not None and inner.type not in ("string", "raw_string"):
            name, *extra = _braces(name)
        name = self._program(name)
        args = extra
        for a in words:
            value = _value(a, self.env)
            unquoted = a.type == "concatenation" and any(c.type == "word" and b"{" in c.text for c in a.children)
            args.extend(_braces(value) if value is not None and unquoted else [value])
        return name, args

    def _declared_arrays(self, keyword: str, node: Node, groups: list[list[Node]], depth: int) -> None:
        """A declaration's words bash reads as an array's elements (`_array_texts`): each text judged as the
        line `NAME=(…)`, whose elements bash expands; one known only at run time is asked about."""
        if self.arrays is None:  # read once a line (`_read_code`)
            root = node
            while root.parent is not None:
                root = root.parent
            self.arrays = _array_names(root)
        texts, unknown = _array_texts(groups, keyword, self.arrays, self._value_bytes)
        if unknown:
            self.flag("ask", "eval.runtime",
                      f"`{keyword}` makes an array from text known only at run time, which bash reads as code")
        for text in texts:  # elements run nothing with no `$`, backtick or `<(…)`, `>(…)` in them
            if re.search(rb"[$`]|[<>]\(", text):
                self.run(text.decode("utf-8", "replace"), depth + 1)

    def _sets_name_late(self, node: Node, depth: int) -> None:
        """`read`, `mapfile`/`readarray`, `printf -v` and the declarations put a value in the name they are
        given. When that name, or a subscript in it, is not written out (`read -r "$v"`, `printf -v "${v}H" …`,
        `printf -v "a[$i]" …`, `command declare "$v=…"`), the line may set any name, and bash reads the text of
        a subscript there once more and runs what it holds: asked about, as `declare "$v=…"` is
        (`_collect_env`). Read for each command, so that neither a value set first (`IFS= read …`) nor a
        `command` or `builtin` before it hides the name."""
        head = node.child_by_field_name("name")
        if head is None or not head.named_children:
            return
        words = [head.named_children[0], *_arguments(node)]
        values = [_value(w, self.env) for w in words]
        while values and values[0] in ("command", "builtin", "time"):
            wrapper = values[0]
            words, values = words[1:], values[1:]
            while values and values[0] is not None and values[0].startswith("-") and len(values[0]) > 1:
                if values[0] == "--":
                    words, values = words[1:], values[1:]
                    break
                if wrapper == "command" and re.search(r"[vV]", values[0]):
                    return  # `command -v read`: where it is; nothing runs
                words, values = words[1:], values[1:]
        if not values or values[0] is None:
            return
        name, words, values = values[0], words[1:], values[1:]
        targets: Optional[list] = None
        if name in _SETS_LATE:
            targets = _late_targets(words, values, *_SETS_LATE[name])
        elif name == "printf":
            targets = _printf_targets(words, values)
        elif name in _DECLARATIONS:
            if _declares_late(name, words):
                self.flag("ask", "eval.runtime", f"`{name}` sets a name known only at run time")
            self._declared_arrays(name, node, [[w] for w in words], depth)
            return
        else:
            return
        if targets is None or any(_written_in_pieces(t) is None for t in targets):
            self.flag("ask", "eval.runtime", f"`{name}` sets a name known only at run time")
            return
        for t in targets:  # `printf -"v" 'a[$(…)]' x`: bash expands the subscript there
            m = re.fullmatch(rb"[A-Za-z_]\w*\[(.*)\]", _written_in_pieces(t), re.S)
            if m and re.search(rb"[$`]", m.group(1)):
                self.run(": " + m.group(1).decode("utf-8", "replace"), depth + 1)

    def _command(self, node: Node, depth: int) -> None:
        first = self._name_args(node)
        self._command_read(node, *first, depth)
        # Once more with the words bash gives it where the grammar reads otherwise (`rm <<EOF -rf ~`,
        # `X=1 {fd}>f rm -rf ~`). Only adds: the reading above is as it was.
        again = self._name_args(node, more=True)
        if again != first:
            said = len(self.reasons)
            self._command_read(node, *again, depth)
            before = set(zip(self.reasons[:said], self.findings[:said]))  # what both readings say is said once
            keep = [i for i in range(len(self.reasons)) if i < said or (self.reasons[i], self.findings[i]) not in before]
            self.reasons, self.findings, self.places = ([kept[i] for i in keep] for kept in
                                                        (self.reasons, self.findings, self.places))

    def _command_read(self, node: Node, name: Value, args: list[Value], depth: int) -> None:
        if name == "":
            return  # a bare assignment
        look = _SECOND_LOOK.get()
        if look is not None and (name is None or _late(name)):
            def named(n: str, a: list[Value]) -> None:
                if node.id in self.piped:  # `_pipeline` had no name for it
                    self._piped_into(*self._final(n, a), self.pipe_text.get(node.id))
                self._command_named(node, n, a, depth)
            look.unnamed(self, node, node.child_by_field_name("name").text.decode("utf-8", "replace"), args, named)
        elif name is None:
            self.flag("ask", "name.runtime", "the command name is only known at run time")
        else:
            self._command_named(node, name, args, depth)

    def _command_named(self, node: Node, name: str, args: list[Value], depth: int) -> None:
        self._sets_name_late(node, depth)
        # What bash gives the command as stdin, and what versions up to 0.4.26 read as it (the
        # first here-document on the command or its statement): each is judged, so a line is
        # never judged on less than before. `fed_now` is the first reading's, `fed_before` the other's.
        redirects, before = _redirects_of(node), _statement_redirects(node)  # once: `.parent` is slow
        now_r, first_r = self._stdin_redirect(node, redirects), _stdin_first(before)
        picked = list({r.id: r for r in (now_r, first_r) if r is not None}.values())
        texts = [self._redirect_text(r) for r in picked]
        both = depth == 0 and sum(len(t or "") for t in texts) <= _BOTH_TEXTS_MOST
        texts = _with_unescaped(texts, picked, both=both)
        fed, text = bool(texts), texts[0] if texts else None
        fed_now, fed_before = now_r is not None, first_r is not None
        either = not (fed_now and fed_before)  # one of the two readings has no here-document
        if not fed and self.reads_scripts:
            try:
                fed, text = self._remote_stdin_file(node, name, args)
            except Exception:  # noqa: BLE001 - reading a file only ever adds to the judgement
                fed, text = False, None
        try:
            self._fetch_command(node, name, args)
        except Exception:  # noqa: BLE001 - it only adds an ask; the judgement below does not wait on it
            pass
        if either and self._stdin_from_file(node, redirects) and not self._stdin_is_device(node, redirects):
            first, rest = self._final(name, args)
            r = self.rules
            if first in r.db_clients and not any(a in r.db_code_flags or a in r.db_file_flags for a in rest):
                self.flag("ask", "db.file", f"`{first}` runs statements from a file")
            elif first == "cmd" and _cmd_code(rest) is False:
                self.flag("ask", "code.inline_unknown_language", "`cmd` runs inline code this guard has no rules for")
        outer_stdin = self.stdin_now
        substituted = either and self._stdin_is_output(node, redirects)
        if substituted:
            first, rest = self._final(name, args)
            if first in self.rules.interpreters and not _code_or_file(first, rest, self.rules):
                self.flag("ask", "pipe.into_interpreter", f"output of another command is run as `{first}` code")
        piped = node.id in self.piped or substituted
        # Inside `bash -c '…'`, the stdin that shell has: read by a command with none of its own
        # or whose file on stdin names that same stdin (`< /dev/stdin`, `cd /dev && … < stdin`),
        # and wherever versions up to 0.4.26 read it (they did not look up a chain).
        extra = texts[1:]
        if self.stdin_local and (
                not fed_now and not piped and not self._stdin_from_file(node, redirects, keeps_stdin=True)
                or not fed_before and not self._stdin_from_file(node, before) and not (
                    node.id in self.piped or self._stdin_is_output(node, before))):
            how, base_text = self.stdin_base
            if how == "fed" and fed:
                extra.append(base_text)
            elif how == "fed":
                fed, text = True, base_text
            elif how == "pipe":
                first, rest = self._final(name, args)
                if first in self.rules.interpreters and not _code_or_file(first, rest, self.rules):
                    self.flag("ask", "pipe.into_interpreter", f"output of another command is run as `{first}` code")
        self.stdin_now = ("fed", text) if fed else ("pipe", self.pipe_text.get(node.id)) if piped else self.stdin_base
        if self.reads_scripts:
            try:
                self._note_written(node, name, args, redirects, texts if fed_now or fed_before else [])
            except Exception:  # noqa: BLE001 - it only adds to what a script run later is judged on
                pass
        outer_raw = self.raw_args, self.command_node
        self.raw_args, self.command_node = [a.text.decode("utf-8", "replace") for a in _arguments(node)], node
        try:
            key, words = self._alias_head(node)
            if key is not None:
                self.commands_named.add(key)
            if key in self.alias_table and key not in self.alias_expanding:
                self._alias_used(node, key, words, depth)
            self._judge(name, args, depth, stdin_fed=fed, stdin_text=text)
            for more in extra:
                self._judge_also(name, args, depth, more)
        finally:
            self.stdin_now = outer_stdin
            self.raw_args, self.command_node = outer_raw
        grep = posixpath.basename(name).lower()
        if depth == 0 and grep in secret_files.GREPS:
            recursive, paths, includes, _ = secret_files.grep_reads(args)
            if grep == "rgrep" or recursive:
                start = secret_files.grep_folder(paths, self.workdirs)
                if start is not None:
                    self.flag("ask", "secret.read", f"`{name}` reads the secret file `{start}`", self._where(start))
                elif not secret_files.grep_must_stay(args, paths, includes):
                    self.grep_ends.append(node.child_by_field_name("name").end_byte)
        if gemini_host() and not any(f.rule == "secret.read" for f in self.findings):
            # Its hook cannot leave secret files out of a search (`gemini_hook`): a look at what this one reads.
            found = grep_walk.look(self, node, name, args, depth)
            if found == grep_walk.NOT_KNOWN:
                self.flag("ask", "secret.read", "the guard cannot look through all that this search covers, and it may show "
                                                "secret files: add `--include`, or name the files or a smaller folder")
            elif found is not None:
                self.flag("ask", "secret.read", f"this search would show the secret file `{found}`: add `--include` or "
                                                "name the files to search", self._where(found))
        final = self._final(name, args)[0]
        if final and final.lower() in secret_files.SENDERS:
            for n in _walk(node):  # `curl -d "$(cat .env)"`
                if n.type == "command" and n.id != node.id and self._named_secrets(*self._name_args(n)):
                    self.flag("deny", "secret.send", f"`{final}` sends what a secret file holds out")
                    break

    def _judge_also(self, name: Value, args: list[Value], depth: int, text: Value) -> None:
        """Judge the command once more, fed another text that may be its stdin. Each text is
        judged on its own (joined, one could change how the other reads); a reason already
        given is not given twice."""
        start = len(self.findings)
        self.stdin_now = ("fed", text)
        self._judge(name, args, depth, stdin_fed=True, stdin_text=text)
        given = set(zip((f.rule for f in self.findings[:start]), self.reasons[:start]))
        keep = []
        for i in range(start, len(self.findings)):
            key = (self.findings[i].rule, self.reasons[i])
            if key not in given:
                given.add(key)
                keep.append(i)
        self.findings[start:] = [self.findings[i] for i in keep]
        self.reasons[start:] = [self.reasons[i] for i in keep]
        self.places[start:] = [self.places[i] for i in keep]

    def _runs_code_later(self, name: str, args: list[Value], depth: int) -> None:
        """Builtins that run code they are given, now or later, or code from a file; reached past
        `builtin`, `command`, `env` and the like, with the values known here, as `eval` is."""
        if name == "hash" and any(a is not None and a[:1] == "-" and a != "--" and "p" in a for a in args):
            # `hash -p /bin/rm ls`: from here on `ls` runs rm
            self.flag("ask", "name.runtime", "`hash -p` sets the program a name runs")
        if name == "compgen":  # `-C code` runs the code; `-W list` is expanded as the shell expands words
            for given in _letter_values(args, "C"):
                if given is None:
                    self.flag("ask", "eval.runtime", "a callback given at run time runs as code")
                elif given:
                    self.run(given, depth + 1)
            for given in _letter_values(args, "W"):
                if given is not None and re.search(r"[$`]", given):
                    self.run(": " + given, depth + 1)
        if name == "history" and args[:1] and args[0] is not None and re.fullmatch(r"-[a-z]*s[a-z]*", args[0]):
            text = args[2:] if args[1:2] == ["--"] else args[1:]  # `history -s text`: `fc` or `!!` runs it later
            if None in text:
                self.flag("ask", "eval.runtime", "`history -s` keeps text known only at run time to run later")
            elif text:
                self.run(" ".join(text), depth + 1)
        if name == "fc" and not any(a is not None and re.fullmatch(r"-[a-zA-Z]*l[a-zA-Z]*", a) for a in args):
            # `fc -s a=b`: runs an earlier line again, changed, or what `history -s` put there
            self.flag("ask", "eval.runtime", "`fc` runs a command from the history")
        options = [a for a in args if a is not None and a[:1] == "-" and a != "--"]
        if (name == "set" or posixpath.basename(name) in _SHELLS) and _turns_on_histexpand(args) or (
                name == "shopt" and "histexpand" in args and any("o" in o for o in options)
                and any("s" in o for o in options) and not any("u" in o for o in options)):
            # `set -H` … `!!:s/a/b/`: a command built from an earlier line runs
            self.flag("ask", "eval.runtime", _HISTEXPAND)
        if name == "enable" and (any("f" in o for o in options) or not options and any(
                a is None or a not in _BASH_BUILTINS for a in args if a != "--")):
            # `enable -f x.so name`; `enable x` loads a builtin x from a file when there is none
            self.flag("ask", "source.script", "`enable` loads code from a file into this shell")
        if name == "alias":  # `alias q='rm -rf ~'`: the text runs where q is used
            for a in args:
                if a is not None and "=" in a:
                    alias, text = a.split("=", 1)
                    self._alias_text(alias.encode("utf-8", "replace"), text.encode("utf-8", "replace"), depth)

    def _alias_text(self, name: bytes, text: Optional[bytes], depth: int) -> None:
        """An alias defined here (`alias q='rm -rf ~'`, `BASH_ALIASES[q]=…`) whose name the line has as
        a word elsewhere (`_names_a_word`): its text judged here, as code, as `trap`'s is. The shell
        runs that text wherever it takes the name for the alias: a command's first word, after an
        alias that ends in a blank, `eval q`, `trap q`, in another alias's text. The text alone: what
        the words around it where it is used add is read by the reading of aliases as functions
        (`_aliases_inlined`), as far as it goes. Not when the line has the name nowhere else: an alias
        ends with the shell that defines it. A text not known here is left to `_calls_an_unread_alias`.
        Past `_ALIAS_TEXTS_MOST` texts or `_ALIAS_TEXT_BYTES_MOST` bytes (each counted once, however
        often the code is read), the line is asked about. A text known here is also kept, under its name, for
        where the alias is used (`_alias_used`); when a command so named was judged before it (`trap 'q ~'
        EXIT` ⏎ `alias q=…`, a loop), the line is read once more (`run`). An alias named as a reserved word
        of the shell (`_SHELL_RESERVED`) is asked about."""
        if name in _SHELL_RESERVED:
            self.flag("ask", "parse.too_deep", _RESERVED_ALIAS)
        if name and text is not None:
            key = name.decode("utf-8", "replace")
            texts = self.alias_table.setdefault(key, [])
            if text.decode("utf-8", "replace") not in texts:
                texts.append(text.decode("utf-8", "replace"))
                self.alias_after_use = self.alias_after_use or key in self.commands_named
        if not name or text is None or not text.strip() or not self._names_a_word(name):
            return
        if not self.alias_texts_past and (name, text) not in self.alias_texts:
            self.alias_texts[name, text] = len(text)
            if len(self.alias_texts) > _ALIAS_TEXTS_MOST or sum(self.alias_texts.values()) > _ALIAS_TEXT_BYTES_MOST:
                self.alias_texts_past = True
                self.flag("ask", "parse.too_deep", _UNREAD_ALIAS)
        if not self.alias_texts_past:
            self.run(text.decode("utf-8", "replace"), depth + 1)

    def _alias_used(self, node: Node, name: str, words: list[Node], depth: int) -> None:
        """A command whose first word (`_alias_head`), as written, names an alias defined before it here
        (`_alias_text` keeps them; in code this line hands on, `eval q ~`, `trap 'q ~' EXIT`, too): also judged
        as the text the shell puts in its place, with the words after it (`_alias_lines`) and the command's
        redirections of stdin from a file, as code. What the command has on stdin (a here-document, a pipe) is that code's
        stdin, as for `bash -c`. That reading only adds: the command is judged as it is as well. The alias's
        own name is not read again in its text. Each text is read once for each stdin; past
        `_ALIAS_USES_MOST` texts or `_ALIAS_USE_BYTES_MOST` bytes, the line is asked about."""
        if self.alias_uses_past:
            return
        stdin = [r.text.decode("utf-8", "replace") for r in _redirects_of(node)
                 if r.type == "file_redirect" and any(c.type in ("<", "<&", "<>") for c in r.children)]
        outer = (self.stdin_base, self.stdin_local, self.alias_expanding)
        if self.stdin_now[0]:
            self.stdin_base, self.stdin_local = self.stdin_now, True
        try:
            for line, names in self._alias_lines(name, words, frozenset({name})):
                if self.alias_uses_past:
                    return
                line = " ".join([line, *stdin])
                key = (line, self.stdin_now)
                if key in self.alias_uses:
                    continue
                self.alias_uses.add(key)
                self.alias_use_bytes += len(line)
                if len(self.alias_uses) > _ALIAS_USES_MOST or self.alias_use_bytes > _ALIAS_USE_BYTES_MOST:
                    self.alias_uses_past = True
                    self.flag("ask", "parse.too_deep", _UNREAD_ALIAS)
                    return
                self.alias_expanding = outer[2] | names
                self.run(line, depth + 1)
        finally:
            self.stdin_base, self.stdin_local, self.alias_expanding = outer

    def _alias_head(self, node: Node) -> tuple[Optional[str], list[Node]]:
        """The alias name the command's first word is, as written (`_alias_key`), with the words after it; after
        `time` (and its options) or `coproc`, when not aliases here, the next word, which bash reads as a first
        word too."""
        head = node.child_by_field_name("name")
        word = head.named_children[0] if head is not None and len(head.named_children) == 1 else None
        words = _arguments(node)
        key = self._alias_key(word)
        if word is not None and word.text in (b"time", b"coproc") and key not in self.alias_table:
            while word.text == b"time" and words and words[0].text.startswith(b"-"):
                words = words[1:]
            key, words = (self._alias_key(words[0]), words[1:]) if words else (None, [])
        return key, words

    def _alias_key(self, word: Optional[Node]) -> Optional[str]:
        """The alias name a word is as written (`alias_table`'s key), or None when bash would not take it for
        one: quoted, with `\\`, `$`, `/` … (`_ALIAS_ANY_NAME`)."""
        if word is None or word.type != "word" or not _ALIAS_ANY_NAME.fullmatch(word.text):
            return None
        return word.text.decode("utf-8", "replace")

    def _alias_lines(self, name: str, words: list[Node], names: frozenset):
        """The texts an alias used reads as, each with the aliases read in it, one at a time: each text kept for
        `name`, then the words (`_alias_words`). After a text that ends in a blank, the word after it is read as
        an alias too when, as written, it names one (`alias s='command '` ⏎ `s q ~`, `alias q='rm -rf '
        h='~'` ⏎ `q h`), as bash reads it; past `_INLINE_DEPTH` such aliases in a row, the line is asked about,
        as past `_ALIAS_USES_MOST` texts (`_alias_used`)."""
        key = self._alias_key(words[0] if words else None)
        for text in self.alias_table[name]:
            if self.alias_uses_past:
                return
            if text[-1:] in (" ", "\t") and key in self.alias_table and key not in names:
                if len(names) >= _INLINE_DEPTH:
                    self.alias_uses_past = True
                    self.flag("ask", "parse.too_deep", _UNREAD_ALIAS)
                    return
                for tail, more in self._alias_lines(key, words[1:], names | {key}):
                    yield text + tail, more
            else:
                for rest in self._alias_words(words):
                    yield " ".join([text, rest]) if rest else text, names

    def _alias_words(self, words: list[Node]) -> list[str]:
        """A command's words for the text an alias is read as: as written, but where a word has a value this
        guard knows (`$D` set before it), that value, quoted, as the code is read on its own; and once more
        with each such value bash splits (`$X`, `${X}` not in quotes) split at its blanks, as bash splits it."""
        plain, split, splits = [], [], False
        for w in words:
            raw = w.text.decode("utf-8", "replace")
            value = _value(w, self.env) if b"$" in w.text or b"`" in w.text else None
            if value is None:
                plain.append(raw)
                split.append(raw)
                continue
            plain.append(shlex.quote(value))
            if w.type in ("simple_expansion", "expansion") and value.split() != [value]:
                splits = True
                split += [shlex.quote(part) for part in value.split()]
            else:
                split.append(shlex.quote(value))
        return [" ".join(plain)] + ([" ".join(split)] if splits else [])

    def _names_a_word(self, name: bytes) -> bool:
        """`name` stands as a word, or a piece of one (`_ALIAS_WORDS`, `_ALIAS_WORDS_SPLIT`), in the code
        judged now or in the line typed, not as a name given a value (`q=…`). The words of each text
        are found once."""
        for text in dict.fromkeys((self.line_text, self.typed)):
            words = self.alias_words.get(text)
            if words is None:
                data = text.encode("utf-8", "replace")
                words = self.alias_words[text] = frozenset(
                    w.group() for pattern in (_ALIAS_WORDS, _ALIAS_WORDS_SPLIT) for w in pattern.finditer(data)
                    if data[w.end():w.end() + 1] != b"=")
            if name in words:
                return True
        return False

    def _value_bytes(self, node: Node) -> Optional[bytes]:
        """`_value` here, as bytes (`_bash_aliases_made`)."""
        value = _value(node, self.env)
        return None if value is None else value.encode("utf-8", "replace")

    def _judge(self, name: Value, args: list[Value], depth: int, *,
               stdin_fed: bool = False, stdin_text: Value = None) -> None:
        r = self.rules
        _on_time()
        if self.deadline and time.monotonic() > self.deadline:
            raise _OutOfTime
        look = _SECOND_LOOK.get()
        if look is not None and (name is None or _late(self._program(name))):
            # Its word as written, where a program before it (`timeout 9 "$PY" x`) took only words of its own.
            raw, at = self.raw_args or [], len(self.raw_args or []) - len(args) - 1
            look.unnamed(self, self.command_node, raw[at] if at >= 0 else "", args,
                         lambda n, a: self._judge(n, a, depth, stdin_fed=stdin_fed, stdin_text=stdin_text))
            return
        if name is None:
            self.flag("ask", "name.runtime", "the command name is only known at run time")
            return
        # `python.exe -c …` where the guard does not run on Windows (WSL): its `shell=True` is cmd, which
        # is not read there, so the commands in that code are not judged (`_written_commands`).
        written = self.command_node.text if self.command_node is not None else name.encode()  # `.exe` anywhere in it
        read_depth = None if re.search(rb"(?i)\.exe\b", written) and not (
            self._windows or sys.platform == "win32") else depth
        name = self._program(name)  # `env /bin/rm`, `sudo /usr/bin/rm`, `nohup RM`
        if r.custom:
            self._custom(name, args)

        if name in ("noglob", "nocorrect"):  # zsh: the command after it runs, with the assignments before it
            self._judge("env", args, depth, stdin_fed=stdin_fed, stdin_text=stdin_text)
            return

        if name in _MULTICALL:  # `busybox rm -rf /`: its first word is the program it runs
            rest = _multicall_rest(name, args)
            if rest:
                self._judge(rest[0], rest[1:], depth, stdin_fed=stdin_fed, stdin_text=stdin_text)
            return

        tool = _tool_name(name)
        if tool in _DELETE_TOOLS or tool in _DELETE_RUNNERS:  # `rimraf dist`, `npx rimraf dist`
            self._delete_tools(tool, args, depth)
        if tool in _SERVICE_DELETES:  # `railway volume delete`, `vercel.cmd remove app`
            self._service(tool, args)
        elif tool in _DELETE_RUNNERS:  # `npx wrangler d1 delete app`
            for found, rest in _package_commands(tool, args[:64], _SERVICE_DELETES):
                self._service(found, rest)

        if name in ("start", "cmd"):  # `start .env`, `cmd //c find /v "" .env`: a secret named there is read
            self._secret_args(name, args)

        if name == "start":  # Git Bash's `start` (cmd's start): opens a page or a file, or runs a program
            i = 0  # start's own switches (`/b`, `/wait`), up to the program: its words stay as they are
            while i < len(args) and args[i] is not None and args[i].startswith(("/", "-")):
                i += 1
            words = args[i:]
            if words and words[0] is not None and (words[0] in (".", "..") or words[0].endswith(("/", "\\"))
                                                   or re.match(r"^[a-z][a-z0-9+.-]*://", words[0], re.I)
                                                   or _DOCUMENT.search(words[0])):
                return
            if words:
                self._judge(words[0], words[1:], depth)
            return

        if name == "cmd":  # `cmd //c 'rd /s /q C:\Users'` from Git Bash
            code = _cmd_code(args)
            if code is None:
                self.flag("ask", "code.runtime", "`cmd` runs code known only at run time")
            elif code is not False:
                self._cmd_line(code, depth)
            else:  # no /c: cmd reads its code from stdin (`echo 'rd /s /q x' | cmd`, `cmd <<EOF`)
                how, text = self.stdin_now
                if stdin_fed or how == "fed":
                    text = stdin_text if stdin_fed else text
                    if text is None:
                        self.flag("ask", "code.stdin_runtime", "text known only at run time is fed into `cmd` as code")
                    else:
                        self._cmd_line(text, depth)
                elif how == "pipe":
                    self.flag("ask", "pipe.into_interpreter", "output of another command is run as `cmd` code")
            return

        if name in r.privilege:
            self.flag("ask", "privilege.elevated", f"`{name}` runs a command with more rights")
            if name == "su":
                if "-c" in args:
                    i = args.index("-c")
                    code = args[i + 1] if i + 1 < len(args) else None
                    if code is None:
                        self.flag("ask", "privilege.su_runtime", "`su -c` runs text known only at run time")
                    else:
                        self.run(code, depth + 1)
                return
            if name == "runuser":
                # `runuser -u USER [opts] -- CMD args` runs CMD directly (like `sudo -u`);
                # `runuser [-l] [USER] -c 'CMD'` hands CMD to a shell (like `su -c`). With a
                # `--`, the command is what follows it, so a `-c` after `--` is the command's own.
                if "--" in args:
                    rest = args[args.index("--") + 1:]
                    if rest:
                        self._judge(rest[0], rest[1:], depth, stdin_fed=stdin_fed, stdin_text=stdin_text)
                    return
                if "-c" in args or "--command" in args:
                    i = args.index("-c") if "-c" in args else args.index("--command")
                    code = args[i + 1] if i + 1 < len(args) else None
                    if code is None:
                        self.flag("ask", "privilege.su_runtime", "`runuser -c` runs text known only at run time")
                    else:
                        self.run(code, depth + 1)
                return
            rest = _strip_options(args, takes_value={"-u", "-g", "-U", "-C", "-h", "-p"})
            if rest:
                self._judge(rest[0], rest[1:], depth, stdin_fed=stdin_fed, stdin_text=stdin_text)
            return

        if name == "command" and _looks_up(args):  # `command -v "$t"`: where it is; nothing runs
            # Other programs named there are judged as if run: `$(command -v shred) x` runs it.
            found = _unwrap(name, args)[:1]
            if found == [None] and not self.runs_looked_up or found and found[0] is not None \
                    and self._program(found[0]) == "crontab":
                return

        if name in r.wrappers or name in _MORE_WRAPPERS:
            if name == "parallel":
                self.stdin_now = (None, None)  # what it runs reads /dev/null
                for quoted, words in _parallel_runs(args):
                    if words[0] is None:
                        self.flag("ask", "code.runtime", "`parallel` runs code known only at run time")
                    elif quoted or None in words:
                        self._judge(words[0], words[1:], depth)
                    else:
                        self.run(" ".join(words), depth + 1)  # without -q parallel hands its line to a shell
                return
            rest = _unwrap(name, args)
            if name == "cross-env-shell":  # the rest, joined by spaces, goes to a shell
                if None in rest:
                    self.flag("ask", "code.runtime", f"`{name}` runs code known only at run time")
                elif rest:
                    self.run(" ".join(rest), depth + 1)
                return
            if name == "env":
                self._env(args, rest, depth, stdin_fed, stdin_text)
                return
            if name == "xargs":
                self.stdin_now = (None, None)  # what it runs reads /dev/null
                if rest:
                    self._judge(rest[0], rest[1:] + [None], depth)
                return
            if rest:
                self._judge(rest[0], rest[1:], depth, stdin_fed=stdin_fed, stdin_text=stdin_text)
            return

        if name in _ENV_RUNNERS and self._env_run(name, args, depth, stdin_fed, stdin_text):
            return

        if name == "eval":
            if any(a is None for a in args):
                self.flag("ask", "eval.runtime", "`eval` runs text known only at run time")
            elif args:
                self.run(" ".join(args), depth + 1)
            return

        self._runs_code_later(name, args, depth)

        if name in r.source:
            self.flag("ask", "source.script", f"`{name}` runs a script file in this shell")
            return

        self._secret_args(name, args)

        if name == "trap":
            # `trap 'TEXT' EXIT`: the shell runs TEXT later, when the signal comes or it ends. Judged
            # here, with the values known here. Text known only at run time is asked about, as `eval`'s is.
            given = args[1:] if args[:1] == ["--"] else args
            if len(given) >= 2 and given[0] is None:
                self.flag("ask", "eval.runtime", "`trap` runs text known only at run time")
            elif len(given) >= 2 and given[0] != "-" and not given[0].startswith("-"):
                self.run(given[0], depth + 1)

        if name in _DB_RESET_NAMES:
            line = " ".join([name] + ["?" if a is None else a for a in args])
            if any(re.search(p, line) for p in _DB_RESETS):
                self.flag("ask", "db.reset", f"`{name}` resets or drops a database")

        if name in r.code_flags:
            if name in ("pwsh", "powershell"):
                if self._powershell_words(name, args, depth, stdin_fed, stdin_text):
                    return
                ps = _powershell_code(name, args)
                if ps is not None and ps[2]:
                    self.flag("ask", "code.encoded", f"`{name}` runs code written in Base64")
            if name in ("perl", "ruby"):
                self._in_place(name, args)
            found = _code_on_line(name, args, r)
            if found is not None:
                code = found[1]
                if code is None:
                    self.flag("ask", "code.runtime", f"`{name}` runs code known only at run time")
                elif name in r.shells:
                    # `… | bash -c 'bash -s'`: a command in there with no stdin of its own reads this shell's
                    outer = (self.stdin_base, self.stdin_local)
                    if self.stdin_now[0]:
                        self.stdin_base, self.stdin_local = self.stdin_now, True
                    try:
                        self.run(code, depth + 1)
                    finally:
                        self.stdin_base, self.stdin_local = outer
                else:
                    self._scan_code(name, code, read_depth, True)
                return
            if stdin_fed and name in r.interpreters and not _code_or_file(name, args, r):
                if stdin_text is None:
                    self.flag("ask", "code.stdin_runtime", f"text known only at run time is fed into `{name}` as code")
                elif name in r.shells:
                    self.run(stdin_text, depth + 1)
                else:
                    self._scan_code(name, stdin_text, read_depth)
            return

        if name in r.always_deny or name.startswith(r.always_deny_prefixes):
            self.flag("deny", "destroy.by_design", f"`{name}` destroys data by design")
            return
        if name.startswith("newfs"):  # macOS `newfs_apfs`, `newfs_msdos` …
            self.flag("ask", "disk.erase", f"`{name}` makes a new file system on a disk, erasing what it held")
            return

        tool = name[:-4] if name.lower().endswith(".cmd") else name  # `gcloud.cmd`, `az.cmd`: what they are on Windows
        handler = _HANDLERS.get(tool)
        if handler is not None:
            handler(self, tool, args, depth)
        elif name in r.db_clients:
            self._db(name, args)
            if stdin_fed and not any(a in r.db_code_flags or a in r.db_file_flags for a in args):
                if stdin_text is None:  # `psql <<EOF … $DB … EOF`
                    self.flag("ask", "db.runtime", f"`{name}` runs a statement known only at run time")
                else:
                    self._db_text(name, stdin_text)  # `psql <<< 'DROP TABLE t'`, `mysql <<EOF … EOF`

    def _env(self, args: list[Value], rest: list[Value], depth: int, fed: bool, text: Value) -> None:
        """`env -C dir` moves the one command it runs, so the rest of the line stays."""
        options = args[:len(args) - len(rest)]
        outer = self.workdirs
        for d in _env_dirs(options):
            self.workdirs = [None if d is None else self._absolute(d, base or self.cwd) for base in self.workdirs]
        try:
            split = False
            for i, a in enumerate(options):
                m = re.fullmatch(r"-[iv0]*S(.*)|--split-string(?:=(.*))?", a or "")
                if m:
                    split = True
                    code = m.group(1) or m.group(2) or (options[i + 1] if i + 1 < len(options) else None)
                    if code is None or None in rest:
                        self.flag("ask", "code.runtime", "`env` runs code known only at run time")
                    else:
                        self.run(" ".join([code, *rest]), depth + 1)  # the words after it are its arguments
            if rest and not split:
                self._judge(rest[0], rest[1:], depth, stdin_fed=fed, stdin_text=text)
        finally:
            self.workdirs = outer

    def _env_run(self, name: str, args: list[Value], depth: int, fed: bool, text: Value) -> bool:
        """`uv run x`, `conda run -n e x`: x judged as the command it is, in the folder its options name
        (`uv --directory d run x`). Done in the last judgement of the line only (`_Last`); in the
        others it is noted that the line has one, and False given back."""
        options, rest = _env_run_words(name, args)
        if not rest:
            return False
        if not _reads_env_runs():
            _env_run_noted()
            return False
        outer = self.workdirs
        for d in _option_values(options, _ENV_RUNNERS[name][2]):
            self.workdirs = [None if d is None else self._absolute(d, base or self.cwd) for base in self.workdirs]
        try:
            self._judge(rest[0], rest[1:], depth, stdin_fed=fed, stdin_text=text)
        finally:
            self.workdirs = outer
        return True

    def _custom(self, name: str, args: list[Value]) -> None:
        """The org's rules on this one command. Judged here, so a rule meets
        the command inside sudo, env, xargs, `bash -c` and eval as well. The
        rest of the judgement still runs: a stronger rule of ours still wins."""
        lowered = name.lower()
        for rule in self.rules.custom:
            if rule.command != lowered:
                continue
            match = _custom_match(rule, args)
            if match is False:
                continue
            why = f"team rule {rule.id}" + (f": {rule.note}" if rule.note else f" on `{name}`")
            if match is True:
                self.flag_custom(rule.level, rule, why)
            else:  # it may match once a value known only at run time is filled in
                self.flag_custom("ask", rule, why + " (a value is known only at run time)")

    # redirects and pipes ────────────────────────────────────────────────
    def _redirect(self, node: Node) -> None:
        op = "".join(c.text.decode() for c in node.children if not c.is_named)
        if "<" in op:
            self._redirected_in(node)
            try:
                self._fetched_in(node)
            except Exception:  # noqa: BLE001 - it only adds an ask
                pass
            if self.reads_scripts:
                try:
                    self._script_in(node)
                except Exception:  # noqa: BLE001 - reading a script only ever adds an ask
                    pass
            return
        dest_node = node.child_by_field_name("destination")
        if dest_node is None:
            return
        if "&" in op and dest_node.type == "number":
            return  # 2>&1
        dest = _value(dest_node, self.env)
        if dest is not None and re.match(r"/dev/(tcp|udp)/.*/", dest, re.S):
            # bash opens a connection for a name like `/dev/tcp/*/*` in a redirect (`tee` opens a file of that name)
            self.flag("ask", "redirect.network", f"output is sent over the network to `{dest}`", "outside")
        elif op == ">>" and self._stdout_file(node) is not None:
            self._output(dest, dest_node)
        else:
            self._output(dest)
        try:
            descriptor = node.child_by_field_name("descriptor")
            stdout = descriptor is None or descriptor.text == b"1"  # `>`, `>>`, `&>`, `1>`; not `2>`
            if stdout and self._may_look() and any(posixpath.basename(n or "") in _FETCHERS for n in self._names_in(_redirect_body(node))):
                self._note_fetched(dest, dest_node.text.decode("utf-8", "replace"))  # `curl … > x.sh`
        except Exception:  # noqa: BLE001 - it only adds an ask
            pass

    def _may_look(self) -> bool:
        """Looking through a part of the line for a download costs time on each redirect and
        each `tee`: a line with thousands of them is not followed past `_LOOKS_MOST`."""
        self.fetch_looks += 1
        return self.fetch_looks <= _LOOKS_MOST

    def _names_in(self, body: Node) -> list[Value]:
        """The command behind each wrapper, for every command in this part of the line."""
        return [self._final(*self._name_args(n))[0] for n in _walk(body) if n.type == "command"]

    # a file this line downloads, then runs ─────────────────────────────────
    def _file_keys(self, value: Value, raw: Optional[str] = None, folders: Optional[list] = None) -> set:
        """What two words must share to be the same file. A value known only at
        run time is the same file only when it is written the same way (`"$f"`).
        `folders`: the ones to take a relative path from, in place of the line's."""
        if value is None:
            raw = re.sub(r"\$\{(\w+)\}", r"$\1", (raw or "").strip().strip('"'))  # `"${F}"` is `"$F"`
            return {("as written", raw)} if "$" in raw or "`" in raw else set()
        if self._windows:
            value = value.replace("\\", "/")
        if value in ("", "-") or value in self.rules.harmless_devices or re.search(r"[*?\[]", value):
            return set()
        keys: set = set()
        for base in islice(dict.fromkeys(folders if folders is not None else self.workdirs or [self.cwd]), _FOLDERS_MOST):
            if base is None and not (value.startswith(("/", "~")) or _posix(value) != value):
                keys.add(("relative", self._fold(posixpath.normpath(value))))
            else:
                keys.add(self._fold(self._absolute(value, base or self.cwd)))
        return keys

    def _note_fetched(self, value: Value, raw: Optional[str] = None) -> None:
        keys = self._file_keys(value, raw) if len(self.fetched) < _FETCHED_MOST else set()
        if keys:
            self.fetched.append((keys, value if value is not None else (raw or "").strip().strip("\"'")))

    def _runs_fetched(self, value: Value, raw: Optional[str] = None) -> None:
        keys = self._file_keys(value, raw) if self.fetched else set()
        for fetched, shown in self.fetched:
            if keys & fetched:
                if shown not in self.fetch_said:  # one command can reach here twice
                    self.fetch_said.add(shown)
                    self.flag("ask", "fetch.then_run", f"`{shown}` is downloaded and then run by this same command")
                return

    def _arg_raws(self, node: Node) -> list[Optional[str]]:
        """The text of each argument as written, one for one with `_name_args`."""
        name_node = node.child_by_field_name("name")
        if name_node is None:
            return []
        inner = name_node.named_children[0] if name_node.named_children else name_node
        name = _value(inner, self.env)
        raws: list[Optional[str]] = []
        if name is not None and inner.type not in ("string", "raw_string"):
            raws += [None] * (len(_braces(name)) - 1)
        for a in _arguments(node):
            value = _value(a, self.env)
            unquoted = a.type == "concatenation" and any(c.type == "word" and b"{" in c.text for c in a.children)
            count = len(_braces(value)) if value is not None and unquoted else 1
            raws += [a.text.decode("utf-8", "replace")] * count
        return raws

    def _fetch_command(self, node: Node, name: str, args: list[Value]) -> None:
        name_node = node.child_by_field_name("name")
        inner = name_node.named_children[0] if name_node.named_children else name_node
        word = _value(inner, self.env)  # with its folders: `./x.sh`, not `x.sh`
        if word is not None and inner.type not in ("string", "raw_string"):
            word = _braces(word)[0]
        raws: Optional[list] = self._arg_raws(node)
        rest = args
        r = self.rules
        while name is not None and (name in r.wrappers or name in r.privilege or name in _MULTICALL
                                    or name in _MORE_WRAPPERS or name in _ENV_RUNNERS and _reads_env_runs()):
            if name == "su":  # as `_judge` goes through them
                return  # `su -c` text is judged as its own line
            if name in _MULTICALL:
                rest = _multicall_rest(name, rest)  # `busybox sh x.sh`
            elif name in r.privilege:
                rest = _strip_options(rest, takes_value={"-u", "-g", "-U", "-C", "-h", "-p", "--user", "--group",
                                                         "--other-user", "--chdir", "--host", "--prompt"})
            else:
                rest = _unwrap(name, rest)
            if not rest:
                return
            word = name = rest[0]
            rest = rest[1:]
            name = self._program(name)
        keep = len(rest)
        raws = raws[len(raws) - keep:] if keep <= len(args) and args[len(args) - keep:] == rest else None
        if name == "tee" and self._may_look() and self._fed_by_a_download(node):  # `curl … | tee x.sh`
            for target in _operands(rest):
                self._note_fetched(target)
        self.fetch_step(word, rest, raws)

    def _fed_by_a_download(self, node: Node) -> bool:
        """An earlier stage of the pipeline this command is in downloads."""
        stage, pipeline = node, node.parent
        while pipeline is not None and pipeline.type != "pipeline":
            if pipeline.type in ("program", "list", "subshell", "compound_statement"):
                return False
            stage, pipeline = pipeline, pipeline.parent
        if pipeline is None:
            return False
        for earlier in pipeline.named_children:
            if earlier.id == stage.id:
                return False
            if any(posixpath.basename(n or "") in _FETCHERS for n in self._names_in(earlier)):
                return True
        return False

    def fetch_step(self, word: Value, args: list[Value], raws: Optional[list] = None, notes: bool = True) -> None:
        """One command: does it run a file an earlier command of this line
        downloaded, and (`notes`) does it download one itself. `word` is the
        command as written, with its folders. This only ever adds an ask: if it
        cannot read the command, the rest of the judgement goes on without it."""
        try:
            self._fetch_step(word, args, raws, notes)
        except Exception:  # noqa: BLE001 - never the reason a line is judged less
            pass

    def _fetch_step(self, word: Value, args: list[Value], raws: Optional[list], notes: bool) -> None:
        if word is None:
            return
        if raws is None or len(raws) != len(args):
            raws = [None] * len(args)
        name = posixpath.basename(word.replace("\\", "/"))
        if name.lower().endswith(".exe"):
            name = name[:-4]
        if self._windows:
            name = name.lower()  # `Python.exe` is `python` there
        name = _INTERPRETER_NAMES.sub(lambda m: m.group(1), name)  # python3.12, pypy3, nodejs
        name = {"py": "python", "nodejs": "node", "pypy": "python"}.get(name, name)
        if self.reads_scripts:
            try:
                if name == "npm":
                    self._note_package_set(args)
                self._read_script(word, name, args)
            except Exception:  # noqa: BLE001 - reading a script only ever adds an ask
                pass
        elif (self.tasks_seen is not None and len(self.tasks_seen) < _TASKS_SEEN_MOST
              and (_task_name(name) or name in _BASH_LIKE or name in ("pwsh", "powershell")
                   or re.search(r"[/\\]", word))):
            # a call `_read_script` may read (`sh scripts/step.sh`, `./x.sh`, `$(MAKE) -C sub`)
            self.tasks_seen.append((word, name, list(args), list(dict.fromkeys(self.workdirs or [self.cwd]))))
        if self.fetched:
            if (re.search(r"[/\\]", word) or word.startswith("~")) and not _DOCUMENT.search(word):
                self._runs_fetched(word)  # `./x.sh`; a bare name is looked up on PATH, not here
            if name in ("cmd", "pwsh", "powershell"):
                first = _first_word_of_code(name, args)  # `cmd /c x.bat`, `powershell -Command ./x.ps1`
                if first is not None and not _DOCUMENT.search(first):  # `cmd /c start out.html` opens it
                    self._runs_fetched(first)
            if name in self.rules.interpreters and _code_on_line(name, args, self.rules) is None:
                for at in _script_candidates(name, args, self.rules, raws):
                    self._runs_fetched(args[at], raws[at])
        if notes and name in _FETCHERS:
            for at, value in _fetch_outputs(name, args):
                self._note_fetched(args[at] if at is not None else value, raws[at] if at is not None else None)

    def _fetched_in(self, node: Node) -> None:
        """`bash < x.sh`: the file is the code."""
        source = node.child_by_field_name("destination")
        if source is None or not self.fetched:
            return
        first = next((n for n in _walk(_redirect_body(node)) if n.type == "command"), None)
        if first is None:
            return
        name, args = self._final(*self._name_args(first))
        if name in self.rules.shells and any(a and re.fullmatch(r"-[A-Za-z]*n[A-Za-z]*", a) for a in args):
            return  # `bash -n < x.sh` reads it for mistakes
        if name in self.rules.interpreters and not _code_or_file(name, args, self.rules):
            self._runs_fetched(_value(source, self.env), source.text.decode("utf-8", "replace"))

    # a shell script this line runs ─────────────────────────────────────────
    def _read_script(self, word: str, name: str, args: list[Value]) -> None:
        """`bash x.sh`, `./x.sh`: what the script holds is read from disk, as
        typed here. Only what would be refused asks, and a hosting or database service's
        delete (`_TAKES_DOWN`); a delete of a path known only at run time (`rm -rf "$TMP"`,
        how scripts clean up) does not."""
        try:
            self._read_task(name, args)  # and read as a script too, below: `./make` may be the project's own
        except Exception:  # noqa: BLE001 - reading what it runs only ever adds an ask; the script is read still
            pass
        if re.search(r"[/\\]", word) and word.lower().endswith((".bat", ".cmd")):
            self._read_batch(word)  # `.\x.bat`: one this line wrote; read on below as before
        path, direct = None, False
        ps1 = None
        if name in ("pwsh", "powershell"):
            at = _script_candidates(name, args, self.rules)
            ps1 = args[at[-1]] if at else None  # `pwsh -File x.ps1`, `powershell x.ps1`
        elif self.ps_parse is not None and re.search(r"[/\\]", word):
            ps1 = word  # `.\x.ps1`, `& ./x.ps1` on a PowerShell line
        if ps1 is not None and ps1.lower().endswith(".ps1"):
            parse = self.ps_parse
            self._read_script_at(ps1, False, run=lambda inner, text: _run_powershell(inner, text, parse))
            return
        if name in ("pwsh", "powershell"):
            return
        if name in _BASH_LIKE and _code_on_line(name, args, self.rules) is None:
            at = _script_candidates(name, args, self.rules)
            if at and not any(a and re.fullmatch(r"-[A-Za-z]*s[A-Za-z]*", a) for a in args[:at[-1]]):
                path = args[at[-1]]  # not `bash -s x.sh`: that runs stdin, and `x.sh` is its `$1`
        elif re.search(r"[/\\]", word) and not _DOCUMENT.search(word):
            path, direct = word, True  # `./x.sh`: a shell script only if it says so (below)
        self._read_script_at(path, direct)

    def _script_in(self, node: Node) -> None:
        """`bash < x.sh`: a shell that runs no code or file of its own runs its stdin,
        and that is the file, read as `bash x.sh` is."""
        op = "".join(c.text.decode() for c in node.children if not c.is_named)
        descriptor = node.child_by_field_name("descriptor")
        source = node.child_by_field_name("destination")
        if op != "<" or descriptor is not None and descriptor.text != b"0" or source is None:
            return
        if source.type == "process_substitution":
            return  # `bash < <(curl …)`: another command's output, judged as a pipe
        first = next((n for n in _walk(_redirect_body(node)) if n.type == "command"), None)
        if first is None:
            return
        name, args = self._final(*self._name_args(first))
        if name in ("pwsh", "powershell"):
            if _powershell_runs_stdin(name, args, self.rules):  # `pwsh -c - < x.ps1`: read as `pwsh -File x.ps1` is
                parse = self.ps_parse
                outer = (self.scripts_read, self.scripts_seen, self.script_deadline)
                read, seen, deadline = self.ps_stdin_scripts
                self.scripts_read, self.scripts_seen, self.script_deadline = read, set(seen), deadline
                try:
                    self._read_script_at(_value(source, self.env), False,
                                         run=lambda inner, text: _run_powershell(inner, text, parse))
                finally:
                    self.ps_stdin_scripts = (self.scripts_read, frozenset(self.scripts_seen), self.script_deadline)
                    self.scripts_read, self.scripts_seen, self.script_deadline = outer
            return
        if name not in _BASH_LIKE or _code_on_line(name, args, self.rules) is not None:
            return
        at = _script_candidates(name, args, self.rules)
        if at and not any(a and re.fullmatch(r"-[A-Za-z]*s[A-Za-z]*", a) for a in args[:at[-1]]):
            return  # `bash x.sh < data`: the script is `x.sh`, stdin is its input
        if any(a and re.fullmatch(r"-[A-Za-z]*n[A-Za-z]*", a) for a in args):
            return  # `bash -n < x.sh` reads it for mistakes
        self._read_script_at(_value(source, self.env), False)

    def _read_script_at(self, path: Value, direct: bool, run=None, source=None) -> None:
        """`run(inner, text)`: how the script's text is judged (default: as bash). `source()`:
        the folders and texts to judge in place of the script at `path` (`make x`, `npm run x`),
        which `path` then names in the reason. A script that is there to read when the time for
        the line's scripts runs out, before it is read or while (a second reading of it
        included), asks (`script.too_slow`; refused with nobody present), with what its text
        refused by then."""
        if path is None or self.scripts_read >= _SCRIPTS_MOST:
            return
        if not self.script_deadline:
            self.script_deadline = time.monotonic() + _SCRIPT_SECONDS
        refused, remote, ran_out = [], [], False
        try:
            texts = source() if source is not None else self._script_texts(path, shebang=direct)
        except _OutOfTime:
            texts, ran_out = [], True  # a makefile too long to work out in time
        nested: list = []  # `make` and package-runner calls in a recipe or package script
        for base, text in texts:
            if time.monotonic() > self.script_deadline:
                break  # what the texts read in full refused still counts
            inner = _Judge(cwd=self._native(base), home=self.home, rules=self.rules,
                           known_env=self.known_env, deadline=self.script_deadline,
                           line_changed=self._known_changed(),
                           tasks_seen=[] if source is not None or self.task_depth else None)
            try:
                if run is None:
                    inner.run(text, 0)
                else:
                    run(inner, text)
            except _OutOfTime:
                # Too much to read in time: the rest of this text is left unread, and what its
                # readings found up to here counts. A second reading that drops what it added when
                # it runs out (of values set in the background, of values split) leaves the first
                # reading's.
                ran_out = True
            found = list(zip(inner.findings, inner.reasons))
            refused += [(f, r) for f, r in found if f.level == "deny" and f.rule != "rm.runtime"]
            remote += [(f, r) for f, r in found if f.level == "ask" and _TAKES_DOWN in r]
            nested += inner.tasks_seen or []
            if ran_out:
                break
        if ran_out or texts and time.monotonic() > self.script_deadline:
            # Not a rule about reading the line's syntax (`parse.*`): where Bash's and PowerShell's
            # readings of one line are weighed (`codex_hook.counted_asks`), it is an ask that counts.
            self.flag("ask", "script.too_slow", f"`{path}` takes too long to read")
        if refused:
            self.flag("ask", "script.refused", f"`{path}` runs a command that would be refused")
            for finding, reason in list(dict.fromkeys(refused))[:_SCRIPT_REASONS_MOST]:
                self._record("ask", finding.rule, reason, finding.target)
        for at, (finding, reason) in enumerate(list(dict.fromkeys(remote))[:_SCRIPT_REASONS_MOST]):
            if not at:
                self._record("ask", finding.rule, f"`{path}` runs a command that deletes an app or its data, or takes one down", finding.target)
            self._record("ask", finding.rule, reason, finding.target)
        if nested and self.task_depth < _TASK_DEPTH_MOST:  # `$(MAKE) -C sub`, `"ci": "npm test"`, `sh x.sh`
            self.task_depth += 1
            outer = self.workdirs
            try:
                for word, name, args, folders in nested:
                    self.workdirs = folders  # where the call runs, for the paths it names
                    try:
                        self._read_script(word, name, args)
                    except Exception:  # noqa: BLE001 - reading a script only ever adds an ask
                        pass
            finally:
                self.workdirs = outer
                self.task_depth -= 1

    def _script_texts(self, path: str, shebang: bool) -> list[tuple[str, str]]:
        """The folder the script runs in and its text, for each folder the line
        may be in that has it (order is not tracked). Left out: not there, too
        long, on another computer (`//host/…`: a look there can take seconds),
        or (`shebang`) no `#!` line naming a shell."""
        found = []
        for base in list(dict.fromkeys(self.workdirs or [self.cwd]))[:_SCRIPT_FOLDERS_MOST]:
            if base is None or self.scripts_read >= _SCRIPTS_MOST:
                continue
            native = self._native(self._absolute(path, base))
            if native.replace("\\", "/").startswith("//") or native in self.scripts_seen:
                continue
            _on_time()
            self.scripts_read += 1
            try:
                if not os.path.isfile(native) or os.path.getsize(native) > _SCRIPT_BYTES_MOST:
                    continue
                with open(native, "rb") as f:
                    text = f.read(_SCRIPT_BYTES_MOST).decode("utf-8", "replace")
            except OSError:
                continue
            first = text.lstrip("﻿").split("\n", 1)[0]
            if shebang and not (re.match(r"#!.*\b(?:ba|z|da|k)?sh\b", first) or (
                    path.endswith(".sh") and not first.startswith("#!"))):
                continue
            if all(native != seen for seen, _, _ in found):  # one file reached from two folders
                found.append((native, base, text))
                self.scripts_seen.add(native)  # and once only on the line (`powershell .\x.ps1` reaches it twice)
        # and what this line wrote to it before (`cat > c.sh <<'EOF' … bash c.sh`)
        return [(base, text) for _, base, text in found] + self._written_texts(path, shebang)

    # what `make x` and `npm run x` run ─────────────────────────────────────
    def _read_task(self, name: str, args: list[Value]) -> None:
        """`make x`, `npm run x`, `npm install`, `yarn x`, `pnpm x`, `bun run x`: the recipes or
        package scripts they run are read from disk and judged as their shell would get them,
        as a script is, and so are the calls in them that `_read_script` reads (`sh x.sh`,
        `$(MAKE) -C sub`), `_TASK_DEPTH_MOST` deep. With a budget of their own (files, time),
        so reading them never leaves unread a script the line runs that 0.4.39 read."""
        task = _task_name(name)
        if task is None:
            return
        outer = None
        if not self.task_depth:
            outer = (self.scripts_read, self.scripts_seen, self.script_deadline)
            read, seen, deadline = self.task_scripts
            self.scripts_read, self.scripts_seen, self.script_deadline = read, set(seen), deadline
        try:
            if task == "make":
                call = _make_call(args)
                if call is not None:
                    label = " ".join(["make", *call[2]])
                    self._read_script_at(label, False, source=lambda: self._make_texts(*call))
                return
            call = _package_call(task, args)
            if call is None:
                return
            folder, wanted, label = call
            windows = self._windows and task != "bun"  # npm, yarn and pnpm run them with cmd there

            def both(inner, text):
                inner.run(text, 0)
                if windows:
                    inner.workdirs = [inner.cwd]  # `run` puts its folders back when it ends
                    try:
                        inner._cmd_line(text, 0)
                    except _OutOfTime:
                        raise
                    except Exception:  # noqa: BLE001 - the bash reading above stands
                        pass
            self._read_script_at(label, False, run=both, source=lambda: self._package_texts(folder, wanted))
        finally:
            if outer is not None:
                self.task_scripts = (self.scripts_read, frozenset(self.scripts_seen), self.script_deadline)
                self.scripts_read, self.scripts_seen, self.script_deadline = outer

    def _task_file(self, folder: str, names: list[str], up: int = 0) -> Optional[tuple[str, str, str]]:
        """The first of `names` in `folder` (or up to `up` folders above it): its folder, its
        path on disk and its text. None: not there, too long, or not to be read. Each path is
        looked at once for the line (`make a; make b` reads the makefile once), and only a
        file read counts against `_SCRIPTS_MOST`."""
        for _ in range(up + 1):
            for file_name in names:
                native = self._native(self._absolute(file_name, folder))
                if native.replace("\\", "/").startswith("//"):
                    return None
                if native not in self.task_files:
                    if self.scripts_read >= _SCRIPTS_MOST:
                        return None
                    _on_time()
                    self.task_files[native] = self._task_text(native)
                text = self.task_files[native]
                if text is _NO_FILE:
                    continue
                if text is None:
                    return None
                return posixpath.dirname(self._absolute(file_name, folder)), native, text
            parent = posixpath.dirname(folder)
            if parent == folder:
                break
            folder = parent
        return None

    def _task_text(self, native: str):
        """The text of the file at `native`; _NO_FILE: not there; None: too long or unreadable."""
        try:
            if not os.path.isfile(native):
                return _NO_FILE
            self.scripts_read += 1
            if os.path.getsize(native) > _SCRIPT_BYTES_MOST:
                return None
            with open(native, "rb") as f:
                return f.read(_SCRIPT_BYTES_MOST).decode("utf-8", "replace").lstrip("﻿")
        except OSError:
            return None

    def _make_texts(self, folders: list[str], files: list[str], targets: list[str],
                    assigns: dict[str, str]) -> list[tuple[str, str]]:
        """Each recipe `make` would run (one text for each line, or for each recipe under
        `.ONESHELL`), with the folder it runs in. Every `-f` file is read, in order, and the
        files they `include`. `_OutOfTime` when working out the file's values takes too long."""
        found = []
        for base in list(dict.fromkeys(self.workdirs or [self.cwd]))[:_SCRIPT_FOLDERS_MOST]:
            if base is None:
                continue
            where = base
            for folder in folders:  # `-C a -C b` is `a/b`
                where = self._absolute(folder, where)
            got = [g for names in ([[f] for f in files] or [["GNUmakefile", "makefile", "Makefile"]])
                   for g in [self._task_file(where, names)] if g is not None]
            if not got:
                continue
            key = "\0".join([native for _, native, _ in got] + targets)
            if key in self.scripts_seen:
                continue
            self.scripts_seen.add(key)

            def include(file_name: str, where: str = where) -> Optional[str]:
                found_file = self._task_file(where, [file_name])  # make looks for it from its folder
                return None if found_file is None else found_file[2]

            text = "\n".join(text for _, _, text in got)
            budget = _MakeBudget(self.script_deadline)
            for line in _make_recipe_lines(text, targets, assigns, where, budget, include):
                found.append((where, line))
        return found

    def _package_texts(self, folder: Optional[str], wanted: list[tuple[str, bool]]) -> list[tuple[str, str]]:
        """Each package script a package runner would run (with its `pre` and `post` scripts,
        and the scripts those run by name), with the package's folder, where they run."""
        found = []
        for base in list(dict.fromkeys(self.workdirs or [self.cwd]))[:_SCRIPT_FOLDERS_MOST]:
            if base is None:
                continue
            start = self._absolute(folder, base) if folder else base
            got = self._task_file(start, ["package.json"], up=_PACKAGE_UP_MOST)
            found += self._disk_scripts(got, wanted)
            found += self._written_scripts(start, got, wanted)  # and the ones this line wrote there
        return found

    def _disk_scripts(self, got: Optional[tuple], wanted: list[tuple[str, bool]]) -> list[tuple[str, str]]:
        if got is None:
            return []
        where, native, text = got
        try:
            scripts = json.loads(text).get("scripts")
        except (ValueError, AttributeError, RecursionError):  # `[[[…`: too deep for the reader
            return []
        if not isinstance(scripts, dict):
            return []
        found = []
        for script in _package_scripts(scripts, wanted, self.script_deadline):
            key = native + "\0" + script
            if key in self.scripts_seen:
                continue
            self.scripts_seen.add(key)
            found.append((where, scripts[script]))
        return found

    def _written_scripts(self, start: str, got: Optional[tuple], wanted: list[tuple[str, bool]]) -> list[tuple[str, str]]:
        """The package scripts `npm run x` runs as this line wrote them (`cat > package.json <<'EOF'`,
        `npm pkg set scripts.x=…`), on top of the ones on disk, in the folder it starts in or
        the one its `package.json` is in. A script as it is on disk is left to `_disk_scripts`."""
        if not self.written:
            return []
        if self.written_full:
            self.flag("ask", "script.too_slow", "a package script may hold text this line wrote, past what is followed")
        folders = list(dict.fromkeys([start] + ([got[0]] if got is not None else [])))
        keys = {self._fold(self._absolute("package.json", f)) for f in folders}
        disk: dict = {}
        if got is not None:
            try:
                disk = json.loads(got[2]).get("scripts")
            except (ValueError, AttributeError, RecursionError):
                disk = {}
            disk = disk if isinstance(disk, dict) else {}
        merged, wrote = dict(disk), False
        for k, what in self.written:
            if not k & keys:
                continue
            if isinstance(what, str):
                try:
                    # npm reads one with a BOM (`printf '\xef\xbb\xbf…'` gives its three bytes)
                    what = json.loads(re.sub(r"^(?:﻿|\xef\xbb\xbf)", "", what)).get("scripts")
                except (ValueError, AttributeError, RecursionError):
                    continue
            if isinstance(what, dict):
                merged.update(what)
                wrote = True
        found = []
        for script in _package_scripts(merged, wanted, self.script_deadline) if wrote else []:
            text = merged[script]
            key = "\0written\0" + folders[-1] + "\0" + script + "\0" + str(text)
            if disk.get(script) == text or key in self.scripts_seen:
                continue
            self.scripts_seen.add(key)
            found.append((folders[-1], text))
        return found

    def _runner_file(self, word: Node) -> Optional[str]:
        """The name, where the word is one of `evaluate`'s `runner_files`, alone and whole, and nothing on the line can
        have given it another value (`_collect_env`)."""
        named = re.fullmatch(r'("?)\$(?:(\w+)|\{(\w+)\})\1', word.text.decode("utf-8", "replace"))
        name = named and (named[2] or named[3])
        return name if self.env.get(name) == [(-1, None, None)] else None

    def _output(self, dest: Value, added_to: Optional[Node] = None) -> None:
        """`added_to`: the word for `dest`, where the line only adds to the file."""
        if dest is None:
            name = self._runner_file(added_to) if added_to is not None else None
            if name in _RUNNER_FILES.get():
                return
            if name in _HELD_BACK.get():
                self.flag("ask", "redirect.runtime", _HELD_BACK.get()[name], "unknown")
                return
            self.flag("ask", "redirect.runtime", "output is written to a path known only at run time", "unknown")
            return
        if dest in self.rules.harmless_devices:
            return
        self._loses(dest, "written")
        if dest.startswith(self.rules.devices):
            self.flag("deny", "redirect.disk_device", f"output overwrites the disk device `{dest}`", "disk_device")
            return
        if self._where(dest) == "outside":
            self.flag("ask", "redirect.outside", f"output is written to `{dest}` outside the project", "outside")

    def _redirect_reads_secret(self, node: Node) -> bool:
        source = node.child_by_field_name("destination")
        op = "".join(c.text.decode() for c in node.children if not c.is_named)
        path = None if source is None else _value(source, self.env)
        return "<" in op and path is not None and self._is_secret(path)

    def _find_secret(self, args: list[Value]) -> Value:
        """The secret name `find` is told to look for."""
        for i, a in enumerate(args[:-1]):
            if a in ("-name", "-iname", "-path", "-ipath", "-wholename") and args[i + 1] is not None:
                if self._is_secret(args[i + 1]):
                    return args[i + 1]
        return None

    def _redirected_in(self, node: Node) -> None:
        source = node.child_by_field_name("destination")
        path = None if source is None else _value(source, self.env)
        if path is None or not self._is_secret(path):
            return
        parent = node.parent
        body = parent if parent.type == "command" else parent.child_by_field_name("body") or parent
        names = [self._final(*self._name_args(n))[0] for n in _walk(body) if n.type == "command"]
        if self._sends(body):
            self.flag("deny", "secret.send", f"a secret file `{path}` is fed to a command that sends it out",
                      self._where(path))
        elif not names or any(n is None or n.lower() not in secret_files.METADATA_ONLY for n in names):
            self.flag("ask", "secret.read", f"the secret file `{path}` is read through a redirect", self._where(path))

    def _pipeline(self, node: Node) -> None:
        stages = [c for c in node.named_children]
        # After a heredoc start (`cat <<EOF | bash`) the grammar puts what
        # follows the `|` in a pipeline of its own: the command that holds the
        # heredoc is its first stage, outside it.
        owner = None
        if node.parent is not None and node.parent.type == "heredoc_redirect":
            holder = node.parent.parent
            body = holder.child_by_field_name("body") if holder is not None else None
            if body is not None:
                owner = body  # `find …`, `{ find …; }`, `( cat .env )`
        fed_a_secret = listed_a_secret = False
        for stage in ([owner] if owner is not None else []) + stages:
            if fed_a_secret and self._sends(stage):
                self.flag("deny", "secret.send", "a secret file is sent out through a pipe")
            for n in _walk(stage):
                if n.type != "command":
                    continue
                name, args = self._name_args(n)
                if name is None:
                    continue
                if listed_a_secret and name == "xargs":
                    self.flag("ask", "secret.read", "`xargs` is handed a secret file `find` listed")
                listed_a_secret = listed_a_secret or (name == "find" and self._find_secret(args) is not None)
                fed_a_secret = fed_a_secret or bool(self._named_secrets(name, args))
            redirects = [n for n in _walk(stage) if n.type == "file_redirect"]
            fed_a_secret = fed_a_secret or any(self._redirect_reads_secret(n) for n in redirects)
        # The first stage after a heredoc start is fed too.
        heredoc = node.parent is not None and node.parent.type == "heredoc_redirect"
        fed = stages if heredoc else stages[1:]
        # `cd x && cat <<EOF | psql`: the heredoc and the pipe are the chain's last command's.
        owner_end = owner
        while owner_end is not None and owner_end.type == "list" and owner_end.named_children:
            owner_end = owner_end.named_children[-1]
        for i, stage in enumerate(fed):
            command = _stage_command(stage)
            if command is None:
                continue
            name, args = self._final(*self._name_args(command))
            before = owner_end if heredoc and i == 0 else _stage_command(fed[i - 1] if heredoc else stages[i])
            text = self._output_text(before)
            if text is not None:
                self.pipe_text[command.id] = text  # `echo 'DROP TABLE t' | ssh db psql`
            self._piped_into(name, args, text)

    def _piped_into(self, name: Value, args: list[Value], text: Value) -> None:
        r = self.rules
        if name in r.interpreters and not _code_or_file(name, args, r):
            self.flag("ask", "pipe.into_interpreter", f"output of another command is run as `{name}` code")
        elif name in r.db_clients and not any(a in r.db_code_flags or a in r.db_file_flags for a in args):
            # `cat <<EOF | psql`, `echo 'DROP TABLE t' | psql`: the statements are on the line
            if text is None:
                self.flag("ask", "db.runtime", f"`{name}` runs a statement known only at run time")
            else:
                self._db_text(name, text)

    def _output_text(self, node: Optional[Node]) -> Value:
        """What a `cat` fed by a heredoc or herestring, or an `echo` of known words, writes."""
        if node is None or node.type != "command":
            return None
        name, args = self._final(*self._name_args(node))
        if name == "cat" and all(a is not None and a.startswith("-") for a in args):
            fed, text = self._stdin(node)
            return text if fed else None
        if name in ("echo", "printf"):  # printf: its format and arguments, enough to see a DROP
            words = list(args)
            while name == "echo" and words and words[0] in ("-n", "-e", "-E", "-ne", "-en"):
                words = words[1:]
            return None if any(w is None for w in words) else " ".join(words)
        return None

    # a file this line writes, then runs ─────────────────────────────────────
    def _note_written(self, node: Node, name: str, args: list[Value], redirects: list, fed: list[Value]) -> None:
        """A file this line writes with text known here: `cat > c.sh <<'EOF'`, `printf '…' > c.sh`,
        `… | tee c.sh`, `npm pkg set scripts.x=…`. A script the line runs after it is judged on
        that text as well as on what is on disk (`_written_texts`, `_written_scripts`). `fed`: the
        texts of the here-document or here-string the command is given, None where not known.
        A text is kept as the command writes it, line ends included, so that one added with `>>`
        follows on from it as in the file."""
        first, rest = self._final(name, args)
        texts: list[str] = []
        if first in ("echo", "printf"):
            texts = _printed(first, rest)
        elif first == "tee" or first == "cat" and all(a is not None and (a.startswith("-") or a in _STDIN_FILES)
                                                      for a in rest):
            how, piped = self.stdin_now
            r = self._stdin_redirect(node, redirects)
            texts = [t for t in fed if t is not None]
            if len(texts) < len(fed):  # `<<EOF` with `$HOME` in it: also as written, and as the shell gives it
                body = None if r is None else next((c for c in r.named_children if c.type == "heredoc_body"), None)
                if body is not None:
                    raw = body.text.decode("utf-8", "replace")
                    texts += [t for t in (raw, _unescaped(r, raw)) if t is not None]
            elif not fed and how == "pipe":
                texts = self._printed_before(node) or ([piped] if piped is not None else [])
            if fed and r is not None and r.type == "herestring_redirect":
                texts = [t + "\n" for t in texts]  # bash ends a here-string with a line break
        if not texts:
            return
        targets = [(t, any(a in ("-a", "--append") for a in rest)) for t in _operands(rest)] if first == "tee" else []
        outputs = list(redirects) + [n for r in redirects if r.type == "heredoc_redirect" and not r.has_error
                                     for n in r.children_by_field_name("redirect")]
        group = False
        if not any(self._stdout_file(r) for r in outputs):
            outputs, group = self._group_redirects(node), True  # `{ echo …; } > c.sh`: what it writes goes on there
        for r in outputs:
            dest = self._stdout_file(r)
            if dest is not None:
                targets.append((_value(dest, self.env), group or ">>" in _redirect_op(r)))
        for target, append in targets:
            if target is not None:
                self._add_written(target, texts, append)

    @staticmethod
    def _stdout_file(r: Node) -> Optional[Node]:
        """The file a redirect sends stdout to (`>`, `>>`, `&>`, `>|`, `1>`), else None."""
        dest = r.child_by_field_name("destination")
        descriptor = r.child_by_field_name("descriptor")
        if r.type != "file_redirect" or dest is None or dest.type == "number" or ">" not in _redirect_op(r) \
                or descriptor is not None and descriptor.text != b"1":
            return None
        return dest

    def _group_redirects(self, node: Node) -> list:
        """The redirects on the `{ …; }`, `( … )`, loop or `if` whose output this command's output is part
        of (`{ echo a; echo b; } > c.sh`, `for …; do echo …; done > c.sh`)."""
        up, parent = node, node.parent
        while parent is not None and parent.type in _GROUPS:
            if parent.type == "pipeline" and parent.named_child(parent.named_child_count - 1).id != up.id:
                return []  # `{ echo a | sed …; } > f`: echo's output goes to sed
            if parent.type == "redirected_statement":
                body = parent.child_by_field_name("body")
                if body is not None and body.id == up.id and up.type in _GROUPS:
                    return list(parent.children_by_field_name("redirect"))
            up, parent = parent, parent.parent
        return []

    def _printed_before(self, node: Node) -> list[str]:
        """What the `echo` or `printf` before this command in its pipeline writes (`_printed`)."""
        parent = node.parent
        if parent is None or parent.type != "pipeline":
            return []
        stages = parent.named_children
        at = next((i for i, s in enumerate(stages) if s.id == node.id), 0)
        before = stages[at - 1] if at > 0 else None
        if before is None or before.type != "command":
            return []
        name, args = self._final(*self._name_args(before))
        return _printed(name, args) if name in ("echo", "printf") else []

    def _note_package_set(self, args: list[Value]) -> None:
        """`npm pkg set scripts.x=…`, `scripts[x]=…`, and with `--json` `scripts.x="…"` and
        `scripts={…}` (in Bash and in PowerShell): `npm run x` after it runs that."""
        if not any(a == "pkg" and b == "set" for a, b in zip(args, args[1:])):  # `npm --prefix sub pkg set …`
            return
        scripts: dict = {}
        for word in args:
            m = None if word is None else re.match(r"scripts(?:\.([^=\[]+)|\[([^\]]+)\])?=(.*)", word, re.S)
            if m is None:
                continue
            name, value = m.group(1) or m.group(2), m.group(3)
            if "--json" in args:
                try:
                    value = json.loads(value)
                except (ValueError, RecursionError):
                    pass
            if name is None and isinstance(value, dict):
                scripts.update({k: v for k, v in value.items() if isinstance(v, str)})
            elif name is not None and isinstance(value, str):
                scripts[name] = value
        for folder in (_runner_dirs(args) or ["."]) if scripts else []:
            if folder is not None:
                self._add_written(posixpath.join(folder, "package.json"), scripts)

    def _add_written(self, target: str, what, append: bool = False) -> None:
        keys = frozenset(self._file_keys(target))
        if not keys:
            return
        if isinstance(what, dict):
            entries = [(keys, what)]
        else:
            before = [t for k, t in self.written if k & keys and isinstance(t, str)] if append else []
            entries = [(keys, (before[-1] if before else "") + text) for text in what]
        for entry in entries:
            seen = (entry[0], entry[1] if isinstance(entry[1], str) else json.dumps(entry[1], sort_keys=True))
            if seen in self.written_seen:
                continue
            if len(self.written) >= _WRITTEN_MOST:
                self.written_full = True  # what is written past this is not followed: a script run after it asks
                return
            self.written_seen.add(seen)
            self.written.append(entry)

    def _written_texts(self, path: str, shebang: bool = False) -> list[tuple[str, str]]:
        """The folder a script runs in and each text this line wrote to it (`_note_written`).
        `shebang`: run as `./x`, where a text with a `#!` line naming no shell is not the shell's."""
        found: list[tuple[str, str]] = []
        if not self.written or path is None:
            return found
        if self.written_full:
            self.flag("ask", "script.too_slow", f"`{path}` may hold text this line wrote, past what is followed")
        file_name = re.split(r"[/\\]", path)[-1]
        for base in list(dict.fromkeys(self.workdirs or [self.cwd]))[:_SCRIPT_FOLDERS_MOST]:
            keys = self._file_keys(path, folders=[base])
            for k, text in self.written:
                if not isinstance(text, str) or not keys & k:
                    continue
                first = text.lstrip("﻿").split("\n", 1)[0]
                if shebang and (re.match(r"#!(?!.*\b(?:ba|z|da|k)?sh\b)", first) or not first.startswith("#!")
                                and "." in file_name and not file_name.endswith(".sh")):
                    continue  # `./x.py`, `./x.bat`; with no `#!` the shell runs `./x` and `./x.sh` itself
                key = "\0written\0" + text
                if key not in self.scripts_seen:  # once on the line, as a script on disk is
                    self.scripts_seen.add(key)
                    found.append((base or self.cwd, text))
        return found

    def _read_batch(self, path: Value) -> None:
        """`.\\x.bat`, `cmd /c x.bat`: a batch file this line wrote (`_written_texts`) is read as
        cmd reads it, a line at a time, each piece between cmd's `&` and `|` on its own."""
        def lines(inner: "_Judge", text: str) -> None:
            inner.workdirs = [inner.cwd]  # as `_read_task` gives a package script to cmd
            values: dict = {}  # `set d=C:\x` … `%d%`
            for line in text.splitlines():
                for piece in re.split(r"&&|\|\||[&|]", line):
                    piece = re.sub(r"%(\w+)%", lambda m: values.get(m.group(1).lower(), m.group(0)), piece)
                    piece = piece.strip("()@ \t")
                    while m := _BATCH_IF.match(piece):  # `if exist x rd /s /q x`: what it runs
                        piece = m.group(1).strip("()@ \t")
                    if m := re.match(r'(?i)set\s+"?(\w+)=([^"]*)"?$', piece):
                        values[m.group(1).lower()] = m.group(2)
                    elif piece:
                        inner._cmd_line(piece, 0, scanned=True)
        if path is not None and self.written and self.reads_scripts:
            self._read_script_at(path, False, run=lines, source=lambda: self._written_texts(path))

    # handlers ───────────────────────────────────────────────────────────
    def _delete_tools(self, tool: str, args: list[Value], depth: int) -> None:
        """`rimraf`, `del` (del-cli) and `shx rm`, run by name (`rimraf dist`, `node_modules/.bin/rimraf dist`) or
        through a package runner (`npx rimraf dist`, `pnpm dlx del-cli x`, `npm exec -- rimraf x`), and the shell
        lines a runner runs (`npx -c 'rimraf x'`): on Windows npm and pnpm hand those to cmd.exe."""
        if "--%" in args:  # PowerShell passes what follows `--%` as written, `%NAME%` put in; Windows splits it
            i = args.index("--%")
            text = args[i + 1] if i + 1 < len(args) else ""
            args = args[:i] + ([None] if text is None else [
                w[1:-1] if len(w) > 1 and w[0] == w[-1] == '"' else w
                for w in re.findall(r'"[^"]*"|[^\s"]+', self._cmd_home(text))]) + args[i + 2:]
        if tool in _DELETE_TOOLS:
            self._delete_tool(tool, args, depth, [])
            return
        dirs = _runner_dirs(args)
        for line in _runner_lines(tool, args):
            self.run(line, depth + 1)
            for d in dirs:
                if d is not None:
                    self.run(f"cd {shlex.quote(d)} && {line}", depth + 1)
            if self._windows:  # what it deletes; a line with cmd's operators is left to the reading above
                self._cmd_line(line, depth + 1, scanned=True)
        for found, rest in _package_commands(tool, args):
            self._delete_tool(found, rest, depth, dirs)

    def _delete_tool(self, tool: str, args: list[Value], depth: int, dirs: list[Value]) -> None:
        """`rimraf` and `del` delete the paths they are given as `rm -rf` does, with the patterns they expand
        themselves (`{a,b}`); `shx rm` is `rm`. A relative path is also read from each folder in `dirs`."""
        flags = ["-rf"]
        if tool == "shx":
            while args and args[0] is not None and args[0].startswith("-"):
                args = args[1:]  # `shx --silent rm …`
            if not args or args[0] is None or args[0].lower() != "rm":
                return
            args = args[1:]
        given = args[:args.index("--")] if "--" in args else args
        if tool == "shx":
            flags = [a for a in given if a is not None and a.startswith("-") and a != "-"]
        paths = _operands(args)
        if tool == "rimraf":  # rimraf 3 takes a word it has no option for as a path (`-/../x`)
            paths += [a for a in given if a is not None and a.startswith("-") and re.search(r"[/\\]", a)]
        if tool == "del" and self._windows:  # cmd's own `del /q x`, read here when a runner's line is
            paths = [p for p in paths if p is None or not re.fullmatch(r"/[A-Za-z?](:\S*)?", p)]
        paths = list(dict.fromkeys(e for p in paths for e in ([None] if p is None else [p, *_braces(p)])))
        paths += [None if d is None or p is None else d.rstrip("/\\") + "/" + p
                  for d in dirs for p in paths if p is None or not re.match(r"[~/\\]|[A-Za-z]:", p)]
        if paths:
            self._judge("rm", flags + ["--"] + paths, depth + 1)

    def _rm(self, name: str, args: list[Value], depth: int) -> None:
        flags = _short_flags(args)
        recursive = bool(flags & {"r", "R"}) or "--recursive" in args
        force = "f" in flags or "--force" in args
        for target in _operands(args):
            self._loses(target, "gone")
            where = self._where(target, removes_link=True)
            if where == "unknown":
                self.flag("deny" if (recursive or force) else "ask", "rm.runtime",
                          "`rm` target is known only at run time", "unknown")
            elif where == "outside":
                self.flag("deny" if (recursive or force) else "ask", "rm.outside",
                          f"`rm` reaches outside the project: `{target}`", "outside")
            elif where == "cwd" and (recursive or force):
                self.flag("ask", "rm.project_root", "`rm` removes the whole project directory", "project_root")
            elif recursive and target is not None and _HISTORY.search(target.replace("\\", "/")):
                # Inside the project, but not rebuilt by any install: history, or a
                # worktree holding uncommitted work (#70687, #75861).
                self.flag("ask", "rm.history", f"`rm` removes `{target}`, which no build makes again", where)

    def _ln(self, name: str, args: list[Value], depth: int) -> None:
        """`ln -s` makes links a later path may go through (`made_links`). A hard link (`ln`, `link`) is one
        more name of the same file: a write through it changes that file, so one to a file outside the
        project asks, as a write there would. Where a link is put counts as a settings file's change."""
        letters, into_dir, target_dir, operands = _ln_words([] if name == "link" else args)
        if name == "link":
            operands = list(args)
        symbolic = "s" in letters
        if into_dir:
            sources, names = operands, [self._link_name(target_dir, s) for s in operands]
        elif len(operands) == 1:
            sources, names = operands, [None if operands[0] is None else self._link_name(".", operands[0])]
        elif len(operands) >= 2:
            sources, names = operands[:-1], operands[-1:]
            if "T" not in letters:  # into a folder already there
                names += [self._link_name(operands[-1], s) for s in sources]
        else:
            sources, names = [], []
        if not symbolic:
            for source in sources:
                if (where := self._where(source)) in ("outside", "unknown"):
                    said = "a path known only at run time" if source is None else f"`{source}` outside the project"
                    self.flag("ask", "ln.hard_outside",
                              f"`{name}` makes a hard link to {said}: a write through it changes that file", where)
        checked = names
        if "n" in letters and not into_dir and len(operands) >= 2 and operands[-1] is not None and any(
                self._fold(self._absolute(operands[-1].rstrip("/") or "/", base or self.cwd)) == self._fold(m)
                for base in self.workdirs for m in self.made_links):
            checked = names[:1]  # `-n`: a link the line made there is replaced, not gone into
        if "f" in letters or "--force" in args:
            for made in names:
                self._loses(made, "replaced")
        for made in checked:
            if made is not None:
                self._where(made, removes_link=True)  # a settings file; the name itself is replaced, not gone through
        made_names = names if symbolic else []
        # As read before options were read one by one: kept, so no line is read more weakly than then.
        old = _operands(args)
        if name != "link" and old and ("s" in _short_flags(args) or "--symbolic" in args):
            made_names = made_names + [None if old[-1] is None else old[-1] if len(old) >= 2
                                       else self._link_name(".", old[-1])]
        if None in made_names:
            self.flag("ask", "link.same_command", "`ln -s` makes a link whose name is known only at run time", "unknown")
        self._made(made_names)

    def _link_name(self, folder: Value, source: Value) -> Value:
        """The name a link to `source` gets in `folder`: None if not known, the folder itself when only
        the source is unknown (what is under it is under the folder)."""
        if folder is None or source is None:
            return None if folder in (None, ".") else folder
        leaf = posixpath.basename((source.replace("\\", "/") if self._windows else source).rstrip("/"))
        return folder.rstrip("/") + "/" + leaf

    def _made(self, names: list[Value]) -> None:
        for made in names:
            if made is not None:
                made = made.rstrip("/") or "/"
                self.made_links.extend(self._absolute(made, base or self.cwd) for base in self.workdirs)

    def _find(self, name: str, args: list[Value], depth: int) -> None:
        roots: list[Value] = []
        lead = next((i for i, a in enumerate(args) if a not in ("-H", "-L", "-P")), len(args))
        follows = "-L" in args[:lead] or "-H" in args[:lead] or "-follow" in args
        for a in args[lead:]:
            if a is not None and (a.startswith("-") or a in ("(", "!")):
                break
            roots.append(a)
        roots = roots or ["."]
        if "-delete" in args:
            only = [args[i + 1] for i, a in enumerate(args[:-1]) if a == "-name"]
            only = only[0] if len(only) == 1 and not {"-o", "-or", "!", "-not"} & set(args) else None
            for root in roots:
                self._loses(root, "gone", only)
                where = self._where(root)
                if where in ("unknown", "outside"):
                    self.flag("deny", "find.delete_outside", f"`find -delete` under `{root}`", where)
                else:
                    self.flag("ask", "find.delete", "`find -delete` removes files in bulk", where)
        for i, a in enumerate(args):
            if a in ("-exec", "-execdir", "-ok", "-okdir"):
                end = next((j for j in range(i + 1, len(args)) if args[j] in (";", "+")), len(args))
                sub = args[i + 1:end]
                if not sub:
                    continue
                found = self._find_secret(args)
                for root in roots:
                    each = found or root
                    if follows and each is not None:
                        each = each.rstrip("/") + "/"  # what `-L` reaches is behind the link
                    filled = [each if s == "{}" else
                              s.replace("{}", each) if s is not None and each is not None else
                              None if s is not None and "{}" in s else s for s in sub]
                    self._judge(filled[0], filled[1:], depth)

    def _dd(self, name: str, args: list[Value], depth: int) -> None:
        # The words as written, lined up with these (`sudo dd …`); None when they do not line up.
        raw = self.raw_args
        if raw is None or len(raw) < len(args) or any(
                a != r for a, r in zip(args, raw[len(raw) - len(args):]) if not re.search(r"[\"'$\\`{~*?\[]", r)):
            raw = None
        else:
            raw = raw[len(raw) - len(args):]
        for i, a in enumerate(args):
            if a is None:
                self.flag("ask", "dd.runtime", "`dd` operand known only at run time", "unknown")
            elif a.startswith("of="):
                out = a[3:]
                # `of=/dev/null` written as it is: dd writes into the device and never replaces
                # it. Not a value from a variable: only the word as written.
                if out in self.rules.harmless_devices and raw is not None and raw[i] == a:
                    continue
                self._loses(out, "written")
                if out.startswith(self.rules.devices):
                    self.flag("deny", "dd.disk_device", f"`dd` writes over the disk device `{out}`", "disk_device")
                elif (where := self._where(out)) in ("outside", "unknown"):
                    self.flag("deny", "dd.outside", f"`dd` writes outside the project: `{out}`", where)
                else:
                    self.flag("ask", "dd.overwrite", "`dd` overwrites a file", where)

    def _makes(self, name: str, args: list[Value], depth: int) -> None:
        """`touch`, `mkdir` (and PowerShell's and cmd's `mkdir` and `md`): what they make (`_made_in_data`)."""
        for target in _operands(args, takes_value=_MAKES_TAKE[name]):
            self._made_in_data(target)

    def _truncate(self, name: str, args: list[Value], depth: int) -> None:
        for target in _operands(args, takes_value={"-s", "-r", "--size", "--reference"}):
            self._loses(target, "written")
            where = self._where(target)
            if where in ("outside", "unknown"):
                self.flag("deny", "truncate.outside", f"`truncate` empties a file outside the project: `{target}`", where)
            else:
                self.flag("ask", "truncate.file", "`truncate` empties a file", where)

    def _chmod(self, name: str, args: list[Value], depth: int) -> None:
        if not ({"R"} & _short_flags(args) or "--recursive" in args):
            return
        operands = _operands(args)
        for target in operands[1:]:  # the first operand is the mode / owner
            if (where := self._where(target)) in ("outside", "unknown"):
                self.flag("deny", "chmod.recursive_outside", f"`{name} -R` changes everything under `{target}`", where)

    def _sed(self, name: str, args: list[Value], depth: int) -> None:
        chunks, operands, in_place = _sed_words(args)
        has_script_flag = bool(chunks)
        # The words read other ways: GNU sed with POSIXLY_CORRECT set (options end at the first operand; the
        # files it edits so only when the line sets it, as the words after are mostly scripts: `sed -i ''
        # -e 's|../a|../b|' f`), and macOS sed (`_bsd_sed_words`; not under Git Bash, which has GNU sed only).
        # A file only another reading edits is edited only when it is there (`sed -i -e s/a/b/ -e p f`: on
        # macOS `-e` is the suffix and `p` a file), as the word read apart below.
        readings = [(_sed_words(args, posix=True), True, "POSIXLY_CORRECT" in (self.line_text or ""))]
        if not self._windows and (bsd := _bsd_sed_words(args)) is not None:
            readings.append((bsd, False, True))
        program = chunks or [("e", w) for w in operands[:1]]
        texts: dict[Value, list[str]] = {}
        self._sed_program(program, depth, True, texts)
        other_files: list[Value] = []
        for (other, other_operands, other_in_place), gnu, edits in readings:
            other_program = other or [("e", w) for w in other_operands[:1]]
            if other_program != program:
                self._sed_program(other_program, depth, gnu, texts)
            if edits and other_in_place is not None:
                other_files += other_operands if other else other_operands[1:]
        if in_place is None:
            return
        files = operands if has_script_flag else operands[1:]
        for target in files:
            self._loses(target, "written" if any(a and a.startswith("--fo") for a in args) else "replaced")
        # `sed -i '' 's/a/b/' f`: macOS sed takes the empty word as `-i`'s (no backup copy), then the script
        # and the file; GNU sed takes it as the script, then two files. The one word the two read apart edits
        # nothing when no file of that name is there and, as a script, holds no `w`: GNU sed edits no file it
        # cannot read (and an empty script changes none it can), macOS sed takes it as the script, which
        # writes a file only with `w` (a command, or a flag of `s`). Only plain flags around it, none of
        # them unknown: a script given any other way (`-es/a/b/`, `--expr=…`, `-f x` after the files)
        # makes the empty word a file for both, and with `-n` GNU sed's empty script empties the files
        # it can read. Every other file is read as before.
        first = next((i for i, a in enumerate(args) if a is None or not a.startswith("-") or a == "-"), None)
        read_apart = (not has_script_flag and bool(files) and first is not None and first > 0
                      and args[first] == "" and args[first - 1] == "-i"
                      and all(a is not None and (a in ("-i", "-E", "-r", "-s", "-u", "-z")
                                                 or not a.startswith("-")) for a in args)
                      and not re.search(r"[wW]", files[0] or "w"))
        targets = [(target, k == 0 and read_apart) for k, target in enumerate(files)]
        targets += [(target, True) for target in dict.fromkeys(other_files) if target not in files]
        for target, apart in targets:
            if (where := self._where(target)) in ("outside", "unknown"):
                if apart and not self._may_be_on_disk(target):
                    continue
                said = "a path known only at run time" if target is None else f"`{target}` outside the project"
                self.flag("ask", "sed.outside", f"`sed -i` edits {said}", where)
        # GNU sed keeps the backup copy at the suffix with each `*` made the file's name as given (none: the
        # name, then the suffix), so a suffix with `*` or `/` may put it elsewhere: judged as `>` is
        if "*" in in_place or "/" in in_place:
            for target in files:
                if target is not None:
                    backup = (in_place if "*" in in_place else "*" + in_place).replace("*", target)
                    self._output("./" + backup if backup.startswith("~") else backup)

    def _sed_script(self, script: Value, depth: int, gnu: bool) -> None:
        """What a sed script does besides the files sed edits (`_sed_script_effects`): a file it writes is
        judged as one `>` writes (sed expands no `~`), a command GNU sed's `e` runs as shell code, and a
        line of the input run as a command asks. A script known only at run time is not read, as before;
        `gnu`: GNU sed may read the script too (not only macOS sed)."""
        if script is None:
            return
        for kind, arg in _sed_script_effects(script, gnu):
            _on_time()
            if kind == "w" and arg:
                self._output("./" + arg if arg.startswith("~") else arg)
            elif kind == "e":
                if arg:
                    self.run(arg, depth + 1)
                else:
                    self.flag("ask", "code.runtime", "`sed` runs a line of its input as a command")

    def _sed_program(self, program: list[tuple[str, Value]], depth: int, gnu: bool,
                     texts: dict[Value, list[str]]) -> None:
        """sed's program: its scripts (`("e", script)`) and script files (`("f", path)`) in the order given,
        one text as sed reads them, a line break after each part (the text of `a` or `e` ending one in a
        backslash carries on into the next). A script file is read from disk as a shell script is, once for the
        line's readings (`texts`); not read: stdin (`-f -`), a name known only at run time, not there, too long.
        When a part is not known, the parts that are are each read alone. CRLF line ends are read both as they
        are (GNU sed on Linux) and as line breaks."""
        pieces: list[Value] = []
        alone: list[str] = []
        for kind, value in program:
            if kind == "e":
                pieces.append(value)
                continue
            if value not in texts:
                found = [] if value is None or value == "-" or self.scripts_read >= _SCRIPTS_MOST else \
                    self._script_texts(value, shebang=False)
                texts[value] = [text for _, text in found]
            pieces.append(texts[value][0] if len(texts[value]) == 1 else None)
            alone += texts[value] if len(texts[value]) > 1 else []
        for crlf in (False, True) if any("\r\n" in p for p in pieces + alone if p is not None) else (False,):
            known = [None if p is None else p.replace("\r\n", "\n") if crlf else p for p in pieces + alone]
            if None in known:
                for piece in known:
                    self._sed_script(piece, depth, gnu)
            else:
                self._sed_script("".join(piece + "\n" for piece in known), depth, gnu)

    def _may_be_on_disk(self, target: Value) -> bool:
        """Whether something of that name may be there, from any folder the command may be in: a link counts,
        and so do a glob (shell options such as globstar or dotglob match what a look here would not), a
        `..` (after a link it goes where the link leads), `//host/…`, on Windows a Git Bash path that is no
        drive (`/etc`, `/proc/cygdrive/…`), a name known only at run time, `~user`, a folder known only at
        run time and a look at the disk that fails."""
        if target is None or (target.startswith("~") and not (target == "~" or target.startswith("~/"))):
            return True
        if self._windows:
            target = target.replace("\\", "/")
        if re.search(r"[*?\[]", target) or ".." in target.split("/") or target.startswith("//") or (
                self._windows and target.startswith("/") and not re.match(r"/[a-zA-Z](/|$)", target)):
            return True
        for base in self.workdirs:
            if base is None and not (target.startswith(("/", "~")) or _posix(target) != target):
                return True
            path = self._native(self._absolute(target, base or self.cwd))
            _on_time()
            try:
                if os.path.lexists(path):
                    return True
            except (OSError, ValueError):
                return True
        return False

    def _cp_mv(self, name: str, args: list[Value], depth: int) -> None:
        """A copy or move onto a path outside the project replaces the file
        there and keeps no copy, the same as `>` onto it. `mv` also takes each
        source away from where it was, so a source outside counts too."""
        target_dir: Value = None
        has_target_dir = False
        # install's `-g bin`, `-gbin`: letters of a value are no options
        own = [a for a in args if name != "install" or not (a and re.match(r"-[gomS]", a))]
        flags = _short_flags([a for a in own if not (a and re.match(r"-[A-Za-z]*t.", a))])
        bundled = {a for a in own if a and re.fullmatch(r"-[A-Za-z]+t", a)}  # `-rt dir`
        for i, a in enumerate(args):
            if a in ("-t", "--target-directory") or a in bundled:
                has_target_dir = True
                target_dir = args[i + 1] if i + 1 < len(args) else None
            elif a is not None and a.startswith("--target-directory="):
                has_target_dir = True
                target_dir = a.split("=", 1)[1]
            elif a in own and a is not None and (m := re.fullmatch(r"-[A-Za-z]*t(.+)", a)):
                has_target_dir = True
                target_dir = m.group(1)
        if name == "install" and "d" in flags:
            return  # makes directories, replaces nothing
        values = {"-m", "--mode", "-o", "--owner", "-g", "--group"} if name == "install" else set()
        operands = _operands(args, takes_value={"-t", "--target-directory", "-S", "--suffix"} | values | bundled)
        if has_target_dir:
            dests, sources = [target_dir], operands
        elif len(operands) >= 2:
            dests, sources = operands[-1:], operands[:-1]
        else:
            return
        keeps_old = bool(flags & {"n", "b"}) or any(
            a is not None and (a in ("--no-clobber", "--update=none") or a.startswith("--backup"))
            for a in args)
        if name == "mv":
            for source in sources:
                self._loses(source, "gone")
        if not keeps_old:
            writes = name == "cp" and not any(a and a.startswith("--rem") for a in args)  # through a link there, too
            self._loses_at(dests, sources, "written" if writes else "replaced")
            if name == "cp" and (flags & {"r", "R", "a"} or "--recursive" in args or "--archive" in args):
                self._loses_into(dests, sources)
            for dest in dests:
                where = self._where(dest)
                if where not in ("outside", "unknown"):
                    continue
                said = "a path known only at run time" if dest is None else f"`{dest}` outside the project"
                if name != "mv":
                    self.flag("ask", "cp.outside", f"`{name}` writes over {said}", where)
                else:
                    self.flag("ask", "mv.outside", f"`mv` writes over {said}", where)
        if name == "mv":
            for source in sources:
                if (where := self._where(source, removes_link=True)) in ("outside", "unknown"):
                    said = "a path known only at run time" if source is None else f"`{source}` outside the project"
                    self.flag("ask", "mv.outside", f"`mv` takes away {said}", where)
        if name == "cp" and ("s" in flags or any(a is not None and a.startswith("--sy")
                                                 and "--symbolic-link".startswith(a) for a in args)):
            # `cp -s` makes links: as `ln -s`, the destination or a name in it, to a source outside or not known
            away = [s for s in sources if self._where(s) in ("outside", "unknown")]
            if away:
                self._made(dests + [self._link_name(d, s) for d in dests for s in away])
        if name == "cp" and ("l" in flags or any(a is not None and a.startswith("--l") and "--link".startswith(a)
                                                 for a in args)):
            for source in sources:  # `cp -l` makes hard links, not copies
                if (where := self._where(source)) in ("outside", "unknown"):
                    said = "a path known only at run time" if source is None else f"`{source}` outside the project"
                    self.flag("ask", "ln.hard_outside",
                              f"`cp -l` makes a hard link to {said}: a write through it changes that file", where)

    def _sort(self, name: str, args: list[Value], depth: int) -> None:
        for i, a in enumerate(args):
            if a == "--":
                return
            if a in ("-o", "--output"):
                self._loses(args[i + 1] if i + 1 < len(args) else None, "written")
            elif a is not None and (m := re.fullmatch(r"(?:-[bcCdfghimMnrRsuVz]*o|--output=)(.*)", a, re.S)):
                self._loses(m[1] or (args[i + 1] if i + 1 < len(args) else None), "written")

    def _tee(self, name: str, args: list[Value], depth: int) -> None:
        node = self.command_node  # `tee` itself, not one another command runs (`sudo tee`)
        if args in (["-a", None], ["--append", None]) and node is not None \
                and node.child_by_field_name("name").text == b"tee":
            words = _arguments(node)
            if len(words) == 2:
                return self._output(None, words[1])
        for dest in _operands(args):
            self._output(dest)

    def _git_writes(self, rest: list[Value], moved: list[Value], work_tree: bool) -> None:
        """`git restore x`, `git checkout … -- x` write each path they are given over (one file too,
        which is otherwise how an agent undoes its own edit): only what `_where` says of a file it
        writes is added. A path is from the folder git runs in (`-C`), from one known only at run
        time when git has a work tree of its own; `restore --staged` alone writes only the index."""
        if ({"--staged", "-S"} & set(rest)) and not ({"--worktree", "-W"} & set(rest)):
            return
        outer = self.workdirs
        self.workdirs = [None] if work_tree else list(self.workdirs)
        for d in moved:
            self.workdirs = [None if d is None or w is None else self._absolute(d, w) for w in self.workdirs]
        try:
            for path in _operands(rest, takes_value={"-s", "--source", "-b", "-B", "--orphan"}):
                self._loses(path, "replaced")
                self._where(path)
        finally:
            self.workdirs = outer

    def _saves(self, name: str, args: list[Value], depth: int) -> None:
        """`curl -o x`, `wget -O x`: each file a download is saved in is written over. Only what
        `_where` says of a file it writes (a settings file, a link this command makes) is added."""
        for at, value in _fetch_outputs(name, args):
            self._loses(args[at] if at is not None else value, "written")
            self._where(args[at] if at is not None else value)

    def _in_place(self, name: str, args: list[Value]) -> None:
        """`perl -i`, `ruby -i` (`-pi`, `-i.bak`): the files after the code are edited in place, each
        written over. Only what `_where` says of a file it writes is added: every word that is no
        option and no code is taken for such a file (a script's name too)."""
        values = _CLUSTERED[name].replace("i", "")
        apart = _VALUE_APART[name]  # these may take their value as the next word (`-I lib`)
        in_place, skip, moved, i = False, set(), [], 0
        while i < len(args):
            a = args[i]
            if a is None or a == "--" or not a.startswith("-") or a == "-":
                break
            for k, letter in enumerate(a[1:], 1):
                if letter == "i":
                    in_place = True
                    break  # the rest is the backup's ending
                if letter in values or letter in "eE":
                    last = k == len(a) - 1
                    if last and (letter in "eE" or letter in apart):
                        skip.add(i + 1)  # the next word is the code or the value
                    if name == "ruby" and letter == "C":  # `ruby -C dir`: runs in dir
                        moved.append(args[i + 1] if last and i + 1 < len(args) else None if last else a[k + 1:])
                    break  # the rest, or the next word, is that letter's
            i += 2 if i + 1 in skip else 1  # options go on after `-e code` (`perl -pe … -i x`)
        if in_place:
            outer = self.workdirs
            for d in moved:
                self.workdirs = [None if d is None or w is None else self._absolute(d, w) for w in self.workdirs]
            try:
                for at, a in enumerate(args):
                    if at not in skip and not (a is not None and a.startswith("-") and a != "-"):
                        self._loses(a, "replaced")
                        self._where(a)
            finally:
                self.workdirs = outer

    def _tar(self, name: str, args: list[Value], depth: int) -> None:
        short = _tar_short(args)
        letters = {letter for letter, _ in short}
        dests: list[Value] = []
        if "x" in letters or "--extract" in args or "--get" in args:
            dests = [v for letter, v in short if letter == "C"] + _option_values(
                args, ("--directory", "--dir", "--one-top-level"))
            dests = [v and v.rstrip("/") + "/x" for v in dests or ["."]]
        elif letters & {"c", "r", "u", "A"} or {"--create", "--append", "--update"} & set(args):
            dests = [v for letter, v in short if letter == "f"] + _option_values(args, ("--file",))
        # What it packs it takes away: when it packs (`--crea`, any start GNU reads), or may (an option
        # known only at run time).
        packs = letters & {"c", "r", "u", "A"} or None in args or any(
            a is not None and len(a) > 4 and any(w.startswith(a) for w in _TAR_PACKS) for a in args)
        if packs and any(a is not None and a.startswith("--rem") and "--remove-files".startswith(a) for a in args):
            self._tar_removes(args)
        for dest in dests:
            if dest != "-" and (where := self._where(dest)) in ("outside", "unknown"):
                said = "a path known only at run time" if dest is None else f"`{dest}` outside the project"
                self.flag("ask", "tar.outside", f"`tar` writes over {said}", where)

    def _tar_removes(self, args: list[Value]) -> None:
        """`tar --remove-files` takes away what it packs, folders too, as `rm -rf` would."""
        members, listed = _tar_members(args)
        if listed:
            self.flag("ask", "tar.outside", "`tar --remove-files` takes away files a list names", "unknown")
        for member, folders in members:
            path = member
            for folder in reversed(folders):  # `-C a -C b x` is a/b/x
                path = None if path is None or folder is None else self._joined(path, folder)
            self._loses(path, "gone")
            where = self._where(path, removes_link=True)
            if where in ("outside", "unknown"):
                said = "a path known only at run time" if path is None else f"`{member}` outside the project"
                self.flag("ask", "tar.outside", f"`tar --remove-files` takes away {said}", where)
            elif where == "cwd":
                self.flag("ask", "tar.outside", "`tar --remove-files` takes away the whole project directory",
                          "project_root")

    def _unzip(self, name: str, args: list[Value], depth: int) -> None:
        dests: list[Value] = []
        for i, a in enumerate(args):
            if a is not None and (m := re.fullmatch(r"-[A-Za-z]*?d(.*)", a)):
                dests.append(m.group(1) or (args[i + 1] if i + 1 < len(args) else None))
        if not dests and any(a and re.fullmatch(r"-[a-ce-zA-Z]*[ltpvZ][a-ce-zA-Z]*", a) for a in args):
            return  # lists or tests, writes nothing
        for dest in [v and v.rstrip("/") + "/x" for v in dests or ["."]]:
            if (where := self._where(dest)) in ("outside", "unknown"):
                said = "a path known only at run time" if dest is None else f"`{dest}` outside the project"
                self.flag("ask", "unzip.outside", f"`unzip` writes over {said}", where)

    def _rsync(self, name: str, args: list[Value], depth: int) -> None:
        """`--delete` empties the destination of what the source lacks, so outside
        the project it is `rm -rf`. A remote destination cannot be looked at."""
        operands = _operands(args, takes_value=_RSYNC_VALUES)
        dry = "--dry-run" in args or any(a and re.fullmatch(r"-(?![efBTM])[A-Za-z]*n[A-Za-z]*", a) for a in args)
        if len(operands) < 2 or dry:
            return
        dest = operands[-1]
        deletes = any(a is not None and (a == "--del" or a.startswith("--delete")) for a in args)
        if "--remove-source-files" in args:
            for source in operands[:-1]:
                if (where := self._where(source)) in ("outside", "unknown"):
                    said = "a path known only at run time" if source is None else f"`{source}` outside the project"
                    self.flag("ask", "rsync.outside", f"`rsync` takes away {said}", where)
        if dest is not None and re.match(r"^(rsync://|[^/\\:]{2,}:)", dest):
            if deletes:
                self.flag("ask", "rsync.delete", f"`rsync --delete` removes files on another machine: `{dest}`")
            return
        where = self._where(dest)
        if where not in ("outside", "unknown"):
            return
        said = "a path known only at run time" if dest is None else f"`{dest}` outside the project"
        if deletes:
            # a run-time destination may be another machine (`deploy@$HOST:/srv`)
            self.flag("deny" if where == "outside" else "ask", "rsync.delete",
                      f"`rsync --delete` removes files under {said}", where)
        else:
            self.flag("ask", "rsync.outside", f"`rsync` writes over {said}", where)

    def _git(self, name: str, args: list[Value], depth: int) -> None:
        i = 0
        # Paths are looked up on disk only from the folder the line starts in.
        base: str | None = self.cwd if set(self.workdirs or [self.cwd]) == {self.cwd} and not (
            "GIT_WORK_TREE" in self.env or "GIT_WORK_TREE" in self.known_env) else None
        configs: list[Value] = []  # `-c key=value`
        moved: list[Value] = []  # `-C dir`, in order
        while i < len(args):
            a = args[i]
            if a is not None and a.startswith("--work-tree="):
                base = None
            if a is not None and a.startswith("--config-env="):
                # `--config-env=alias.x=VAR`: the key is known, the value is in the environment
                configs.append("\0" + a.partition("=")[2].partition("=")[0])
            if a in ("-C", "-c", "--git-dir", "--work-tree", "--namespace"):
                if a == "-c":
                    configs.append(args[i + 1] if i + 1 < len(args) else "")
                if a == "--work-tree":
                    base = None
                if a == "-C":
                    d = args[i + 1] if i + 1 < len(args) else None
                    moved.append(d)
                    base = None if d is None or base is None else self._absolute(d, base)
                i += 2
                continue
            if a is not None and a.startswith("-"):
                i += 1
                continue
            break
        if i >= len(args):
            return
        sub, rest = args[i], args[i + 1:]
        if (look := _SECOND_LOOK.get()) is not None and (sub is None or _late(sub)):
            look.git_unnamed(rest)
        if sub is None:
            self.flag("ask", "git.runtime", "the git subcommand is known only at run time")
            return
        if sub in ("restore", "checkout"):
            work_tree = "GIT_WORK_TREE" in self.env or "GIT_WORK_TREE" in self.known_env or any(
                a is not None and (a == "--work-tree" or a.startswith("--work-tree=")) for a in args[:i])
            self._git_writes(rest, moved, work_tree)
        # Where the files git rewrites are: "cwd" (the project's root) only when git runs in the
        # folder the line starts in, with no `-C`, `cd`, work tree or git folder of its own.
        # With undo on, the hook may take a snapshot in place of asking (command_hook).
        git_dir_set = "GIT_DIR" in self.env or "GIT_DIR" in self.known_env or any(
            a is not None and (a == "--git-dir" or a.startswith("--git-dir=")) for a in args[:i])
        files = "cwd" if base == self.cwd and not git_dir_set and not configs else None  # `-c core.worktree=…`
        if configs:
            # The alias is judged as what it stands for, and the name as written still is:
            # a `git-<name>` program on PATH comes before an alias.
            self._git_inline_config(name, configs, sub, rest, depth)
        if sub in ("add", "stage", "commit") and not git_dir_set and not any(
                a is not None and a.startswith("--work-tree") for a in args[:i]):
            folder = self._folder_here()
            for d in moved:
                folder = None if d is None or folder is None else self._absolute(d, folder)
            if folder is not None:
                self.commits.append((self._native(folder), "commit" if sub == "commit" else "add",
                                     tuple(None if a is None else self._native(a) for a in rest), self.spot))
        flags = _short_flags(rest)
        said = len(self.findings)
        if sub == "rm" and not {"--cached", "--dry-run"} & set(rest) and "n" not in flags:
            for path in _operands(rest):
                self._loses(path, "gone")
        if sub == "config":
            self._git_config(rest, depth)
        elif sub == "push":
            if "--force" in rest or "f" in flags or any(a and a.startswith("+") for a in rest):
                self.flag("deny", "git.push_force", "`git push --force` rewrites history others share")
            elif any(a and (a.startswith("--force-with-lease") or a == "--force-if-includes") for a in rest):
                self.flag("ask", "git.push_force_with_lease", "`git push --force-with-lease` rewrites remote history")
            elif "--delete" in rest or "d" in flags or "--mirror" in rest or any(
                    a and a.startswith(":") for a in rest):
                self.flag("ask", "git.push_delete", "`git push` deletes or mirrors remote refs")
        elif sub == "reset" and "--hard" in rest:
            # Toward another commit HEAD moves too, which a snapshot of the files does not put back.
            to_head = all(a in ("--hard", "-q", "--quiet", "HEAD") for a in rest)
            self._loses(None, "replaced")  # which files, git knows when it runs
            self.flag("ask", "git.reset_hard", "`git reset --hard` discards uncommitted work",
                      files if to_head else None)
        elif sub == "clean" and ("f" in flags or "--force" in rest):
            self._loses(None, "gone")
            self.flag("ask", "git.clean", "`git clean -f` deletes untracked files")
        elif sub == "branch" and ("D" in flags or ("--delete" in rest and "--force" in rest)):
            self.flag("ask", "git.branch_delete", "`git branch -D` deletes an unmerged branch")
        elif sub in ("filter-branch", "filter-repo"):
            self.flag("ask", "git.rewrite_history", f"`git {sub}` rewrites history")
        elif sub in ("checkout", "restore", "switch") and _discards_changes(sub, rest, self._git_path_kind(base)):
            # `git checkout -- .` / `git restore src` overwrite edits the way `reset --hard` does.
            # One named file (`git checkout -- a.py`) is how an agent undoes its own edit: no decision.
            self._loses(None, "replaced")
            self.flag("ask", "git.discard_changes", f"`git {sub}` overwrites uncommitted changes", files)
        elif sub == "rm" and ("r" in flags or "-r" in rest) and any(
                o in (".", "./", "*", ":/") for o in _operands(rest)) and "--cached" not in rest:
            self.flag("ask", "git.discard_changes", "`git rm -r .` deletes every tracked file")
        elif sub == "stash" and rest[:1] in (["drop"], ["clear"]):
            self.flag("ask", "git.stash_drop", f"`git stash {rest[0]}` deletes stashed work")
        elif sub == "stash" and {"-h", "--help"} & set(rest):
            pass
        elif sub == "stash" and rest[:1] in (["pop"], ["apply"], ["branch"]):
            # Puts back the newest stash, which may be someone else's or an old one, and
            # without --index drops what was staged.
            self.flag("ask", "git.stash", f"`git stash {rest[0]}` writes a stash, maybe not this one, over the files",
                      files)
        elif sub == "stash" and (not rest or rest[0] is None or rest[0].startswith("-")
                                 or rest[0] not in ("list", "show", "create", "store")):
            # `git stash`, `push`, `save`: uncommitted work, maybe the user's or another
            # agent's, leaves the folder. With `-a`/`--all` ignored files go too, which a snapshot leaves out.
            every = "--all" in rest or "a" in flags
            self.flag("ask", "git.stash", "`git stash` takes uncommitted changes out of the folder",
                      None if every else files)
        if look is not None and len(self.findings) > said:
            look.git(self, moved)

    def _git_path_kind(self, base: str | None):
        """What a git path names on disk: "dir", "file", or None when it is not there."""
        def kind(path: str) -> str | None:
            if base is None:
                return None
            native = self._native(self._absolute(path, base))
            try:
                return "dir" if os.path.isdir(native) else "file" if os.path.isfile(native) else None
            except (OSError, ValueError):
                return None
        return kind

    def _aside(self, judge) -> None:
        """Judge something more without using up this line's record of what it
        downloaded: that record has a size limit the line itself needs."""
        kept = (list(self.fetched), set(self.fetch_said), self.fetch_looks)
        try:
            judge()
        finally:
            self.fetched, self.fetch_said, self.fetch_looks = kept[0], kept[1], kept[2]

    def _git_inline_config(self, name: str, configs: list[Value], sub: str, rest: list[Value],
                           depth: int) -> None:
        """`git -c alias.x='stash pop' x`, `git -c core.pager='…' log`: what the
        alias stands for, and what a setting makes git run."""
        self._aside(lambda: self._git_inline_config_now(name, configs, sub, rest, depth))

    def _git_inline_config_now(self, name: str, configs: list[Value], sub: str, rest: list[Value],
                               depth: int) -> None:
        aliases: dict[str, Value] = {}
        for c in configs:
            if c is None:
                continue  # `-c "user.email=$E"`: an unknown setting, most often harmless
            if c.startswith("\0"):  # `--config-env`: a known key, a value from the environment
                key = c[1:].lower()
                if key.startswith("alias."):
                    aliases[key[len("alias."):]] = None
                elif _git_runs(key, "!x"):
                    self.flag("ask", "code.runtime", "`git` runs code known only at run time")
                continue
            key, eq, value = c.partition("=")
            key = key.lower()
            if key.startswith("alias."):
                aliases[key[len("alias."):]] = value if eq else ""
            elif eq and _git_run_text(key, value):
                self.run(_git_run_text(key, value), depth + 1)  # run by git on this computer, through a shell
        if sub in _GIT_COMMANDS or sub.lower() not in aliases:
            return  # git does not let an alias stand in for its own commands
        if depth + 1 > _MAX_DEPTH:
            self.flag("ask", "parse.too_deep", "commands nested too deep to read")
            return
        value = aliases[sub.lower()]
        if value is None:
            self.flag("ask", "git.runtime", "the git subcommand is known only at run time")
            return
        if value.startswith("!"):
            # git puts the words after the alias at the end of its shell command
            tail = " ".join('"$_bdx_unknown"' if r is None else shlex.quote(r) for r in rest)
            self.run(value[1:] + (" " + tail if tail else ""), depth + 1)
            return
        try:
            words: list[Value] = shlex.split(value)
        except ValueError:
            self.flag("ask", "git.runtime", "the git subcommand is known only at run time")
            return
        # The same settings hold for what the alias stands for (`alias.a=b`, `alias.b=…`).
        again: list[Value] = [w for c in configs for w in ("-c", c)]
        self._git(name, again + words + rest, depth + 1)

    def _git_config(self, rest: list[Value], depth: int) -> None:
        """`git config alias.nuke 'reset --hard'` makes `git nuke` do that later,
        in this session or another; `git config core.pager '…'` makes git run it."""
        words = list(rest)
        if words[:1] in (["set"], ["--add"], ["--replace-all"]):
            words = words[1:]
        elif words[:1] and words[0] is not None and not words[0].startswith("-") and words[0] in (
                "get", "list", "unset", "rename-section", "remove-section", "edit"):
            return
        operands: list[Value] = []
        i = 0
        while i < len(words):
            a = words[i]
            if a is not None and a.startswith("-"):
                if a.startswith(("--get", "--unset", "--list", "--remove-section", "--rename-section",
                                 "--edit")) or a in ("-l", "-e"):
                    return
                i += 2 if a in ("-f", "--file", "--blob", "--type", "--default", "--comment", "--value") else 1
                continue
            operands.append(a)
            i += 1
        if len(operands) < 2 or operands[0] is None:
            return
        key, value = operands[0].lower(), operands[1]
        alias = key.startswith("alias.")
        if not alias and not _git_runs(key, "!x" if value is None else value):  # unknown: only for a key git runs
            return

        def say() -> None:
            if alias:
                self.flag("ask", "git.alias",
                          f"`git config {operands[0]}` makes `git {operands[0][len('alias.'):]}` run a risky command")
            else:
                self.flag("ask", "git.config_command", f"`git config {operands[0]}` sets a risky command for git to run")

        if value is None:
            say()
            return
        if depth + 1 > _MAX_DEPTH:
            self.flag("ask", "parse.too_deep", "commands nested too deep to read")
            return
        inner = _Judge(cwd=self.cwd, home=self.home, rules=self.rules)
        inner.workdirs = [inner.cwd]
        if not alias:
            inner.run(_git_run_text(key, value) or "", depth + 1)
        elif value.startswith("!"):
            inner.run(value[1:], depth + 1)
        else:
            try:
                inner._git("git", shlex.split(value), depth + 1)
            except ValueError:
                inner.flag("ask", "git.runtime", "the git subcommand is known only at run time")
        if inner.decision is None:
            return
        say()
        for finding, reason in zip(inner.findings, inner.reasons):
            # It runs later, maybe elsewhere: ours ask; an org's own rule keeps its level.
            level = finding.level if finding.rule.startswith("custom.") else "ask"
            self._record(level, finding.rule, reason, None)

    def _db(self, name: str, args: list[Value]) -> None:
        r = self.rules
        words = [a for a in args if a is not None]
        # Each word on its own too (`-c "DELETE FROM a" -c "SELECT … WHERE b"`: the second's `where` is not the
        # first's), and the statement of a flag it is written against (`-e"DROP TABLE t"`, `-Atc"…"`).
        stuck = [a[i + 1:] for a in words for i in range(1, len(re.match(r"-?[A-Za-z]{0,8}", a)[0]))
                 if a[0] == "-" and "-" + a[i] in r.db_code_flags]
        if any(_destroys(r.db_destructive, text) for text in dict.fromkeys([" ".join(words), *words, *stuck])):
            self.flag("deny", "db.destructive", f"`{name}` runs a destructive statement")
            return
        for i, a in enumerate(args):
            if a in r.db_code_flags and (i + 1 >= len(args) or args[i + 1] is None):
                self.flag("ask", "db.runtime", f"`{name}` runs a statement known only at run time")
            elif a in r.db_code_flags and _late(args[i + 1]):
                _SECOND_LOOK.get().statement(args[i + 1])
            if a in r.db_file_flags:
                self.flag("ask", "db.file", f"`{name}` runs statements from a file")

    def _db_text(self, name: str, text: str) -> None:
        """Statements fed on stdin, checked as `-c` ones are."""
        if _destroys(self.rules.db_destructive, text):
            self.flag("deny", "db.destructive", f"`{name}` runs a destructive statement")
        elif _late(text):
            _SECOND_LOOK.get().statement(text)

    def _remote(self, name: str, words: list[Value], shell: bool, depth: int,
                inner: Optional["_Judge"] = None) -> None:
        """A command run inside a container or on another machine (#37574).
        Its paths are not this computer's, so it is read on its own, as if
        from a folder of its own, and what it would hold or block asks.
        What this command reads on stdin reaches the remote command too: run
        as code there when it is a shell or interpreter reading it.
        `inner`: a `_ContainerJudge` for `docker run`, whose mounted paths are
        this computer's: what lands outside the project there keeps its level."""
        how, text = self.stdin_now
        if not words and not (shell and how):
            return
        if depth + 1 > _MAX_DEPTH:
            self.flag("ask", "parse.too_deep", "commands nested too deep to read")
            return
        here = inner is not None
        if inner is None:
            inner = _Judge(cwd=_REMOTE_CWD, home=_REMOTE_HOME, rules=self.rules)
            inner.workdirs = [inner.cwd]
        inner.elsewhere = True
        # A command there with no stdin of its own reads this one (`ssh jump ssh host`).
        inner.stdin_base = (how, text)
        readers: list[tuple[str, list[Value]]] = []  # what reads stdin as code there
        if not words:
            readers.append(("sh", []))  # `ssh host`: the login shell reads stdin
        elif not shell:
            name0 = words[0]
            if name0 is not None:  # `bin/console`, as `_name_args` reads a name
                name0 = posixpath.basename(name0.replace("\\", "/"))
                name0 = name0[:-4] if name0.lower().endswith(".exe") else name0
            inner.stdin_now = (how, text)
            inner._judge(name0, words[1:], depth + 1, stdin_fed=how == "fed", stdin_text=text)
            readers.append((name0, words[1:]))
        elif any(w is None for w in words):
            inner._judge("sh", ["-c", None], depth + 1)
        else:
            line = " ".join(words)
            inner.run(line, depth + 1)
            if how:
                for n in _walk(_parse(line).root_node):
                    if n.type == "command":
                        readers.append(inner._final(*inner._name_args(n)))
        said = set()  # the same text read by many readers is judged once (`ssh h 'sh;sh;…'`)
        for name0, args in readers if how else ():
            name0, args = inner._final(name0, args)
            r = self.rules
            if shell and how == "fed" and text and name0 in r.db_clients and not any(
                    a in r.db_code_flags or a in r.db_file_flags for a in args):
                inner._db_text(name0, text)  # `ssh host psql <<< 'DROP TABLE t'`
                continue
            if name0 in r.db_clients and not any(a in r.db_code_flags or a in r.db_file_flags for a in args):
                if how == "pipe" and text is not None:  # `echo 'DROP TABLE t' | ssh db psql`: written on the line
                    inner._db_text(name0, text)
                    continue
                if how == "fed" and text is None:  # `ssh db psql <<EOF … $T … EOF`
                    inner.flag("ask", "db.runtime", f"`{name0}` runs a statement known only at run time")
                    continue
            # pwsh: read when either reading says it runs its stdin (`-File /dev/stdin`, `-c -`)
            if name0 is None or name0 not in self.rules.interpreters or _code_or_file(name0, args, self.rules) and not (
                    name0 in ("pwsh", "powershell") and _powershell_runs_stdin(name0, args, self.rules)):
                continue
            key = "sh" if name0 in self.rules.shells else name0
            if key in said:
                continue
            said.add(key)
            if how == "pipe":
                inner.flag("ask", "pipe.into_interpreter", f"output of another command is run as `{name0}` code")
            elif text is None:
                inner.flag("ask", "code.stdin_runtime", f"text known only at run time is fed into `{name0}` as code")
            elif name0 in self.rules.shells:
                inner.stdin_base = (None, None)  # the text is that shell's stdin, read as its code
                inner.run(text, depth + 1)
            else:
                inner._scan_code(name0, text)
                # `ssh host pwsh -c - <<'EOF'`: read as PowerShell too. A command not run through a
                # shell there (`docker exec -i c pwsh -c -`) was judged with its stdin above.
                if shell and name0 in ("pwsh", "powershell"):
                    inner.stdin_base = (None, None)
                    inner._powershell_words(name0, args, depth + 1, True, text)
        if inner.decision is None:
            return
        self.flag("ask", "remote.run", f"`{name}` runs a risky command inside a container or on another machine")
        for finding, reason in zip(inner.findings, inner.reasons):
            # An org's own rule keeps its level; ours ask: where a path lands there is not known here,
            # unless it is a folder of this computer mounted outside the project.
            outside = here and finding.target == "outside"
            level = finding.level if finding.rule.startswith("custom.") or outside else "ask"
            self._record(level, finding.rule, reason, finding.target if here else None)
        if here:
            for dst, src in inner.reached:
                self.flag("ask", "remote.run", f"`{dst}` inside the container is `{src}` on this computer")

    def _ssh(self, name: str, args: list[Value], depth: int) -> None:
        """`ssh host cmd …`: the words reach the remote shell as one line.
        ssh reads its options before and after the host."""
        i, host, values = 0, False, []
        while i < len(args):
            a = args[i]
            if a is None or not a.startswith("-"):
                if host:
                    break
                host = True
                i += 1
                continue
            i += 1
            if a == "--":
                if not host and i < len(args):
                    host = True
                    i += 1  # the host
                break
            letters = a[1:]
            for k, ch in enumerate(letters):
                if ch in "nf":  # stdin from /dev/null
                    self.stdin_now = (None, None)
                if ch in _SSH_VALUE_FLAGS:
                    if k == len(letters) - 1:
                        values.append((ch, args[i] if i < len(args) else None))
                        i += 1  # `-p 22`: the value is the next word
                    else:
                        values.append((ch, letters[k + 1:]))  # `-p22`
                    break
        remote = None  # `-o RemoteCommand=…`: the line the remote shell runs when none follows the host
        for ch, value in values:
            # Run by ssh on this computer, through a shell.
            m = re.match(r"(?i)\s*(ProxyCommand|LocalCommand|KnownHostsCommand|RemoteCommand)\s*[= ]\s*(.*)",
                         value or "", re.S) if ch == "o" else None
            if value is None and ch == "o":
                self.flag("ask", "code.runtime", "`ssh` runs code known only at run time")
            elif m and m.group(2).lower() != "none":
                if m.group(1).lower() == "remotecommand":
                    remote = m.group(2)
                else:
                    self.run(m.group(2), depth + 1)
        if host:
            self._remote(name, args[i:] or ([remote] if remote is not None else []), True, depth)

    def _sshpass(self, name: str, args: list[Value], depth: int) -> None:
        """`sshpass -p pw ssh host …`: it types the password for the command after its options."""
        rest = _strip_options(args, {"-p", "-f", "-d", "-P"})
        if rest:
            self._judge(rest[0], rest[1:], depth)

    def _docker_run(self, name: str, args: list[Value], depth: int) -> None:
        """`docker run`: a new container is thrown away with what it holds, so
        what runs in it is judged only when a folder of this computer is mounted
        in it writable. There a path is this computer's (`_ContainerJudge`)."""
        raw = self.raw_args
        if raw is None or len(raw) < len(args) or any(
                a is not None and r != a for a, r in zip(args, raw[len(raw) - len(args):])
                if not re.search(r"[\"'$\\`{]", r)):
            raw = None  # not lined up with these words (`xargs`, braces): unknown values stay unknown
        else:
            raw = raw[len(raw) - len(args):]
        # `$PWD` and `$(pwd)` are where the line is; order is not tracked, so each folder it may be in is read.
        bases = list(dict.fromkeys(self.workdirs or [self.cwd]))[:_FOLDERS_MOST]
        runs = []
        for base in bases:
            text = raw if raw is None or base is None else [_PWD_WORD.sub(lambda _, b=base: b, r) for r in raw]
            run = _container_run(name, args, text)
            if run is None:
                return
            runs.append(run)
        words, _, _, interactive = runs[0]
        mounts = list(dict.fromkeys(
            (dst, self._mount_source(src) if kind == "bind" else None, kind, src)
            for _, found, _, _ in runs for dst, src, kind in found))
        if not mounts:
            return
        # Without `-w` it starts where the image says, `/` unless the image sets a folder: `/` is taken.
        workdirs = list(dict.fromkeys(workdir or "/" for _, _, workdir, _ in runs))
        inner = _ContainerJudge(cwd=workdirs[0], home="/root", rules=self.rules, host=self, mounts=mounts)
        inner.workdirs = workdirs
        if not interactive:
            self.stdin_now = (None, None)
        self._remote(name, words, False, depth, inner)

    def _mount_source(self, src: Optional[str]) -> Optional[str]:
        """The folder of this computer a bind mount names, in the form of `self.cwd`."""
        if src is None or re.search(r"[$`]", src):
            return None
        if src == "~" or src.startswith(("~/", "~\\")):
            src = self.home + src[1:]
        src = _posix(src).replace("\\", "/")
        return _slash(src if src.startswith("/") else posixpath.join(self.cwd, src))

    def _infra(self, name: str, args: list[Value], depth: int) -> None:
        if _DOCKER_LIKE.get(name, name) == "docker":
            self._docker_run(name, args, depth)
        inner = _container_command(name, args)
        if inner is not None:
            if not _exec_reads_stdin(name, args, inner):
                self.stdin_now = (None, None)
            self._remote(name, inner, False, depth)
        words = [a for a in args if a is not None]
        kind = _DOCKER_LIKE.get(name, name)  # podman takes docker's commands
        if name in ("terraform", "tofu"):
            if "destroy" in words or ("apply" in words and "-destroy" in words):
                self.flag("deny", "iac.destroy", f"`{name}` destroys infrastructure")
        elif name == "pulumi" and "destroy" in words:
            self.flag("deny", "iac.destroy", "`pulumi destroy` destroys infrastructure")
        elif name == "kubectl" and "delete" in words:
            self.flag("deny", "k8s.delete", "`kubectl delete` removes cluster resources")
        elif name == "helm" and ("uninstall" in words or "delete" in words):
            self.flag("ask", "helm.uninstall", "`helm uninstall` removes a release")
        elif name == "aws" and len(words) >= 2:
            service, op = words[0], words[1]
            if service == "s3" and op == "rm":
                self.flag("deny" if "--recursive" in words else "ask", "s3.rm", "`aws s3 rm` deletes objects")
            elif service == "s3" and op == "rb":
                self.flag("deny", "s3.rb", "`aws s3 rb` deletes a bucket")
            elif op.startswith(("delete-", "terminate-", "remove-")):
                self.flag("deny", "cloud.delete", f"`aws {service} {op}` deletes cloud resources")
        elif name in ("gcloud", "az") and "delete" in words:
            self.flag("deny", "cloud.delete", f"`{name} … delete` deletes cloud resources")
        elif name in ("gcloud", "gsutil") and (said := _google_storage_delete(name, words)):
            if "rsync" in said:
                self.flag("ask", "cloud.delete", f"`{said}` deletes files the source does not have")
            else:
                self.flag("ask", "cloud.delete", f"`{said}` deletes data in Google Cloud Storage")
        elif kind == "docker" and (words[:2] in (["system", "prune"], ["volume", "prune"],
                                                  ["volume", "rm"], ["image", "prune"])):
            self.flag("ask", "docker.prune", f"`{name}` prune removes data")
        elif (kind == "docker-compose" or (kind == "docker" and words[:1] == ["compose"])) and "down" in words and (
                "-v" in words or "--volumes" in words):
            # #63644: the database lived in the volume
            said = f"{name} compose" if kind == "docker" else name
            self.flag("ask", "docker.prune", f"`{said} down -v` deletes the project's volumes")
        elif kind in ("docker", "docker-compose") and (said := _removes_volumes(name, kind, words)):
            self.flag("ask", "docker.prune", f"`{said} rm -v` deletes the containers' anonymous volumes")
        if name in ("terraform", "tofu") and "apply" in words and any(
                w in ("-auto-approve", "--auto-approve") for w in words) and "-destroy" not in words:
            self.flag("ask", "iac.auto_approve", f"`{name} apply -auto-approve` changes infrastructure without a review")

    def _awk(self, name: str, args: list[Value], depth: int) -> None:
        """An awk program that runs commands (`system()`, `| getline`, `print | "…"`)."""
        rest = _strip_options(args, {"-F", "-v", "-f", "--field-separator", "--assign", "--file"})
        if "-f" in args or "--file" in args or not rest:
            return  # a program file: what it runs is not on the line
        program = rest[0]
        if program is None:
            self.flag("ask", "code.runtime", f"`{name}` runs a program known only at run time")
        # String literals become S, so a `|` inside one (`print $2" | "$3`) is not a pipe.
        elif re.search(r"\bsystem\s*\(|\|\s*getline|\|\s*S", re.sub(r'"(\\.|[^"\\])*"', "S", program)):
            self.flag("ask", "code.inline_risky", f"`{name}` program runs other commands")

    def _mirror(self, name: str, args: list[Value], depth: int) -> None:
        """Copies that delete what the source lacks, like `rsync --delete`."""
        words = [a.lower() for a in args if a is not None]
        if name == "robocopy" and ({"/mir", "/purge"} & set(words)):
            self.flag("ask", "mirror.delete", "`robocopy /MIR` deletes files the source does not have")
        elif name == "lftp" and any("mirror" in w for w in words) and any("--delete" in w for w in words):
            # `lftp mirror --delete …` or the same inside `lftp -e "…"`
            self.flag("ask", "mirror.delete", "`lftp mirror --delete` deletes files the source does not have")

    def _gh(self, name: str, args: list[Value], depth: int) -> None:
        words = [a for a in args if a is not None]
        if words[:2] == ["repo", "delete"]:
            self.flag("deny", "gh.delete", "`gh repo delete` deletes a repository")
        elif words[:1] == ["api"] and any(
                (w in ("-X", "--method") and i + 1 < len(words) and words[i + 1].upper() == "DELETE")
                or w.upper() in ("-XDELETE", "--METHOD=DELETE") for i, w in enumerate(words)):
            self.flag("ask", "gh.delete", "`gh api` sends a DELETE")

    def _claude(self, name: str, args: list[Value], depth: int) -> None:
        """Claude Code's own CLI. A plugin turned off stays off in the sessions after
        this one, and this guard is a plugin. Its own settings, written from a shell, are asked about too. Help,
        listings, other installs and `configure` that only shows change nothing here."""
        words = [a for a in args if a is not None]
        if any(w in ("-h", "--help") for w in words):
            return
        plain = [w.lower() for w in words if not w.startswith("-")]
        at = next((i for i, w in enumerate(plain) if w in ("plugin", "plugins")), None)
        if at is None:
            return
        op = plain[at + 1:at + 3]
        if op[:1] in (["disable"], ["uninstall"], ["remove"]):
            what = f"plugin {op[0]}"
        elif op[:1] == ["marketplace"] and op[1:2] in (["remove"], ["rm"]):
            what = f"plugin marketplace {op[1]}"
        else:
            if (op[:1] == ["configure"] and "--values-stdin" in words
                    or op[:1] in (["install"], ["i"]) and any(w.split("=")[0] == "--config" for w in words)) and (
                    None in args or any("boxdawn-guard" in w for w in plain[at + 2:])):
                self.flag("ask", "guard.own_state", f"`claude plugin {op[0]}` with values changes this guard's own settings: "
                                                    "its API key, and what it asks about and keeps")
            return
        self.flag("ask", "claude.plugin_off",
                  f"`claude {what}` turns a Claude Code plugin off in the sessions after this one; this guard is one")

    def _opencode(self, name: str, args: list[Value], depth: int) -> None:
        """`opencode api <method> <path>`, or an operation's name: a request to the OpenCode that runs here (one is
        started if none does), whose routes run shell lines, change settings and delete. Reads change nothing."""
        words = [a for a in args if a is not None]
        plain = [w.lower() for w in words if not w.startswith("-")]
        if "api" not in plain[:2 if words[:1] and words[0].startswith("-") else 1] or any(w in ("-h", "--help") for w in words):
            return
        asked = plain[plain.index("api") + 1:]
        if asked and asked[0] not in ("get", "head", "options"):
            self.flag("ask", "opencode.api", "`opencode api` sends OpenCode a request that can run a command or change something there")

    def _gemini(self, name: str, args: list[Value], depth: int) -> None:
        """Gemini CLI's own CLI, where this guard judges for it: an extension turned off stays off in
        the sessions after this one, and this guard is one there. As `_claude`."""
        words = [a for a in args if a is not None]
        if not gemini_host() or any(w in ("-h", "--help") for w in words):
            return
        plain = [w for w in words if not w.startswith("-")]
        at = next((i for i, w in enumerate(plain) if w in ("extensions", "extension")), None)
        if at is not None and plain[at + 1:at + 2] in (["disable"], ["uninstall"]):
            self.flag("ask", "gemini.settings", f"`gemini extensions {plain[at + 1]}` turns a Gemini CLI extension "
                                                "off in the sessions after this one; this guard is one")

    def _copilot(self, name: str, args: list[Value], depth: int) -> None:
        """Copilot CLI's own CLI, in every host: a plugin turned off, as `_claude`, and a setting written with
        `copilot config` (to the user's file, `--repo` or `--local`) that can turn hooks or plugins off
        (`_COPILOT_OFF_KEYS`), or whose name is known only at run time. Help, listings, reads and other
        settings change nothing here."""
        if any(a in ("-h", "--help") for a in args if a is not None):
            return
        cut = args.index("--") if "--" in args else len(args)  # after `--`, a value that starts with `-`
        plain = [a for a in args[:cut] if a is None or not a.startswith("-")] + args[cut + 1:]
        at = next((i for i, a in enumerate(plain) if a is not None and a.lower() in ("plugin", "plugins", "config")),
                  None)
        if at is None:
            return
        rest = plain[at + 1:]
        if plain[at].lower() != "config":
            op = [w.lower() for w in rest if w is not None][:2]
            if op[:1] in (["disable"], ["uninstall"], ["remove"]):
                what = f"plugin {op[0]}"
            elif op[:1] == ["marketplace"] and op[1:2] in (["remove"], ["rm"]):
                what = f"plugin marketplace {op[1]}"
            else:
                return
            self.flag("ask", "copilot.settings", f"`copilot {what}` turns a Copilot CLI plugin off in the sessions "
                                                 "after this one; this guard is one")
            return
        options = [a for a in args[:cut] if a is not None]
        if "--list" in options or not rest or ("--rm" not in options and len(rest) < 2):
            return  # a key alone, or the list, is read
        if rest[0] is None:
            self.flag("ask", "copilot.settings", "`copilot config` changes a setting known only at run time: one can "
                                                 "turn Copilot CLI's hooks and plugins, this guard among them, off")
        elif rest[0].split(".")[0].lower() in _COPILOT_OFF_KEYS:
            self.flag("ask", "copilot.settings", f"`copilot config` changes `{rest[0]}`, a setting that can turn "
                                                 "Copilot CLI's hooks and plugins, this guard among them, off")

    def _bdxguard(self, name: str, args: list[Value], depth: int) -> None:
        """This guard's own program, run by an agent. `policy off` takes the rule files' hook line out of the
        person's settings (`policy on` adds it and `policy` alone reads). A word that writes what the guard
        keeps and its next notice goes by (`_BDXGUARD_WRITES`: what it saw last time, its records, what it
        can restore), or a word known only at run time, is asked about. Every other word is as it was
        before these rules: with none it is the hook, which judges what it is given, and `_BDXGUARD_OTHER`
        read or are a host's own hook (a host's hook judges the lines that are its own, `cursor-undo` and
        the like). Not seen: the program run under another name."""
        if args[:1] == ["policy"]:
            if len(args) > 1 and args[1] in (None, "off"):
                self.flag("ask", "policy.file", "`bdxguard policy off` takes the hook line of this guard's rule "
                                                "files out of your settings: the rules for connected servers' "
                                                "tools and fetched pages are no longer asked")
            return
        if not args or args[0] is not None and args[0] not in _BDXGUARD_WRITES:
            return
        if args[0] is None:
            self.flag("ask", "guard.own_state", "`bdxguard` is run with a command known only at run time: one can "
                                                "change what this guard keeps and goes by")
        else:
            self.flag("ask", "guard.own_state", f"`bdxguard {args[0][:40]}` changes what this guard keeps and goes "
                                                "by (what it saw last time, its records, the rules it received): the guard runs it itself")

    def _diskutil(self, name: str, args: list[Value], depth: int) -> None:
        """macOS `diskutil`: a verb that erases or repartitions a disk or volume asks. `diskutil [quiet] verb`
        (its manual): the word `quiet` may stand before the verb. `ar` and `cs` are the short names of
        `appleRAID` and `coreStorage`."""
        words = [a for a in args if a is not None and not a.startswith("-")]
        if words and words[0].lower() == "quiet":
            words = words[1:]
        verb = words[0] if words else ""
        group = _DISKUTIL_GROUPS.get(verb.lower())
        if group and len(words) > 1:
            verb = f"{verb} {words[1]}"
            if f"{group} {words[1].lower()}" in _DISKUTIL_ERASE:
                self.flag("ask", "disk.erase", f"`diskutil {verb}` erases a disk or volume")
                return
        if verb.lower() in _DISKUTIL_ERASE:
            self.flag("ask", "disk.erase", f"`diskutil {verb}` erases a disk or volume")

    def _disk_tools(self, name: str, args: list[Value], depth: int) -> None:
        """A tool that erases a device or volume by a subcommand or an option (`disk_tools`): what erases
        a whole device is denied, what removes a key or a member or writes a table asks."""
        self._disk_said(disk_tools.judge(name, args))

    def _disk_said(self, said) -> None:
        """What `disk_tools` said, under the rule of its level."""
        if said and said[0] == "deny":
            self.flag("deny", "destroy.by_design", said[1])
        elif said:
            self.flag("ask", "disk.erase", said[1])

    def _diskpart(self, name: str, args: list[Value], depth: int) -> None:
        """Windows `diskpart` takes its commands from a script (`/s <file>`) or from its input. They are
        read where they can be (`disk_tools.diskpart`); a script or an input that cannot be read, and
        `diskpart` alone, ask: `clean` erases a whole disk and is not asked about by diskpart."""
        if any(a is not None and a.lower() in ("/?", "-?", "/help") for a in args):
            return
        script = next((args[i + 1] for i, a in enumerate(args[:-1]) if a is not None and a.lower() == "/s"), False)
        texts: list[Value] = []
        if script is not False:
            for base in list(dict.fromkeys(self.workdirs or [self.cwd]))[:_SCRIPT_FOLDERS_MOST]:
                got = None if script is None or base is None else self._task_file(base, [script])
                texts.append(None if got is None else got[2])
        else:
            how, text = self.stdin_now
            texts.append(text if how else None)
            if text and "\\" in text:  # `printf 'select disk 1\nclean\n' | diskpart`: also as printf writes it
                texts.append(re.sub(r"\\[nr]", "\n", text))
        for text in texts:
            self._disk_said(("ask", disk_tools.DISKPART_UNSEEN.format("diskpart")) if text is None
                            else disk_tools.diskpart(text))

    def _security(self, name: str, args: list[Value], depth: int) -> None:
        """macOS `security delete-keychain` removes keychain files. A path that does not start
        with `/` is one under ~/Library/Keychains, `./ci.keychain` too (keychain_open,
        StorageManager::makeDLDbIdentifier). Asks, not denies: a CI script removes the keychain
        it made. What prints a secret is read in `_named_secrets`."""
        verb, rest = secret_files.security_command(args)
        if verb != "delete-keychain":
            return
        for k in [k for k in rest if k is None or not k.startswith("-")]:
            path = None if k is None else k if k.startswith(("/", "~")) else f"~/Library/Keychains/{k}"
            where = self._where(path)
            if where == "unknown":
                self.flag("ask", "rm.runtime",
                          "`security delete-keychain` removes a keychain known only at run time", "unknown")
            elif where == "outside":
                self.flag("ask", "rm.outside", f"`security delete-keychain` removes the keychain `{k}`", "outside")

    def _crontab(self, name: str, args: list[Value], depth: int) -> None:
        """`crontab` keeps one list of jobs a user, outside the project, with no copy of the old one:
        `-r` removes it, a file or `-` takes its place, `-e` hands it to $EDITOR. These ask. Showing it
        (`-l`) and checking a file (Debian's `-n`, cronie's `-T`) do not. With no file, cronie reads
        stdin when that is no terminal (`echo … | crontab`), so a bare `crontab` asks too."""
        flags, files, i = set(), 0, 0
        while i < len(args):
            a = args[i]
            i += 1
            if a == "--":
                files += len(args) - i
                break
            if a is None or a == "-" or not a.startswith("-"):
                files += 1
                continue
            if a.startswith("--"):
                return  # no crontab has a long option: it shows its usage
            for j, letter in enumerate(a[1:], 2):
                flags.add(letter)
                if letter == "u":  # the user, glued on or the next word
                    i += j == len(a)
                    break
                if letter == "c" and j < len(a):  # busybox: the folder of the lists, glued on
                    break
        if "r" in flags:
            self.flag("ask", "cron.change", "`crontab -r` removes all of a user's scheduled jobs")
        elif "e" in flags:
            self.flag("ask", "cron.change", "`crontab -e` changes a user's scheduled jobs")
        elif not flags & set("lnThV") and not ("c" in flags and not files):  # cronie's `-c` alone: a query
            self.flag("ask", "cron.change", "`crontab` replaces all of a user's scheduled jobs")

    def _backups(self, name: str, args: list[Value], depth: int) -> None:
        """What deletes backups or snapshots, or turns backups off, asks: Time Machine (`tmutil`),
        Windows' shadow copies and backups (`vssadmin`, `wbadmin`, `wmic shadowcopy`). So does
        what deletes a volume with all it holds (ZFS, Btrfs, LVM), as `diskutil`'s erasing verbs."""
        words = [a.lower() for a in args if a is not None and not a.startswith(("-", "/"))]
        first, second = (words + ["", ""])[:2]
        backup = {"tmutil": first in _TMUTIL_DELETE and f"tmutil {first}",
                  "vssadmin": (first, second) in (("delete", "shadows"), ("resize", "shadowstorage"))
                  and f"vssadmin {first} {second}",
                  "wbadmin": first == "delete" and f"wbadmin delete {second}".rstrip(),
                  "wmic": "delete" in words and (first == "shadowcopy" or first == "path"
                                                 and second == "win32_shadowcopy") and "wmic shadowcopy delete"}.get(name)
        if backup:
            self.flag("ask", "backup.delete", f"`{backup}` deletes backups or snapshots, or turns them off")
        volume = {"zfs": first == "destroy" and "zfs destroy", "zpool": first == "destroy" and "zpool destroy",
                  # btrfs takes a command cut short while it is unambiguous: `btrfs su de`
                  "btrfs": len(first) >= 2 and "subvolume".startswith(first) and second != ""
                  and "delete".startswith(second) and "btrfs subvolume delete",
                  "lvremove": "lvremove", "vgremove": "vgremove"}.get(name)
        if volume:
            self.flag("ask", "disk.erase", f"`{volume}` deletes a volume with all it holds")

    def _firebase(self, name: str, args: list[Value], depth: int) -> None:
        op = next((a for a in args if a is not None and not a.startswith("-")), "")
        if re.fullmatch(r"(hosting:disable|firestore:delete|database:remove|functions:delete|"
                        r"hosting:channel:delete|apps:delete|projects:delete)", op):
            self.flag("ask", "cloud.delete", f"`firebase {op}` deletes or takes down cloud resources")

    def _service(self, name: str, args: list[Value]) -> None:
        said = _service_delete(name, args)
        if said:
            self.flag("ask", "cloud.delete", f"`{said}` deletes or takes down an app, its data or a database")

    def _wsl(self, name: str, args: list[Value], depth: int) -> None:
        """`wsl` runs a Linux command: after `-e`/`--exec` as given, after `--`
        or on its own through the distro's shell. `--cd d` starts it in `d`: one more place it may be in."""
        outer = self.workdirs
        for j, a in enumerate(args[:-1]):
            if a == "--cd":
                d = args[j + 1]
                self.workdirs = outer + [None if d is None or base is None else self._absolute(d, base)
                                         for base in outer or [self.cwd]]
                break
            if a in ("-e", "--exec", "--") or a is None or not a.startswith("-") and (not j or args[j - 1] not in (
                    "-d", "--distribution", "-u", "--user", "--shell-type")):
                break
        try:
            self._wsl_command(args, depth)
        finally:
            self.workdirs = outer

    def _wsl_command(self, args: list[Value], depth: int) -> None:
        i = 0
        while i < len(args) and args[i] is not None and args[i].startswith("-"):
            a = args[i]
            if a in ("--unregister",):
                self.flag("deny", "wsl.unregister", "`wsl --unregister` deletes the distro and every file in it")
                return
            if a in ("-e", "--exec"):
                rest = args[i + 1:]
                if rest:
                    self._judge(rest[0], rest[1:], depth)
                return
            if a == "--":
                i += 1
                break
            i += 2 if a in ("-d", "--distribution", "-u", "--user", "--cd", "--shell-type") else 1
        rest = args[i:]
        if rest:
            # The words reach the distro's shell as one line, with the quoting
            # they had on this side: read them both as a command and as that line.
            self._judge(rest[0], rest[1:], depth)
            # so does a line the distro's shell reads otherwise than word by word: `wsl X=1 rm -rf ~`,
            # `wsl time X=1 rm -rf ~`, `wsl ! rm -rf ~`
            if any(w is None or re.search(r"[;&|<>`$()]", w) for w in rest) or _SHELL_READS_FIRST.match(rest[0]) \
                    or rest[0] == "time" and any(_SHELL_READS_FIRST.match(w) for w in rest[1:4]):
                self._judge("sh", ["-c", None if any(w is None for w in rest) else " ".join(rest)], depth)

    def _device(self, name: str, args: list[Value], depth: int) -> None:
        """A phone or other device on the end of `adb` / `fastboot`: its data
        is not in the project, and a wipe there has no undo."""
        if name == "fastboot" and "-w" in args:
            self.flag("deny", "device.wipe", "`fastboot -w` wipes data on the device")
            return
        words = _strip_options(args, takes_value={"-s", "-t", "-H", "-P", "-L", "--one-device"})
        if not words or words[0] is None:
            return
        op, rest = words[0], words[1:]
        if name == "fastboot":
            if op in ("erase", "format", "wipe-super") or (
                    op in ("flashing", "oem") and rest[:1] in (["unlock"], ["unlock_critical"])):
                self.flag("deny", "device.wipe", f"`fastboot {op}` wipes data on the device")
            elif op in ("flash", "flashall", "update"):
                self.flag("ask", "device.flash", f"`fastboot {op}` overwrites a partition on the device")
            return
        if op == "uninstall":
            self.flag("ask", "device.app_data", "`adb uninstall` removes an app and its data from the device")
        elif op == "shell":
            text = " ".join("?" if a is None else a for a in rest)
            if re.search(r"\b(pm|cmd\s+package)\s+(clear|uninstall)\b", text):
                self.flag("ask", "device.app_data", "`adb shell` clears or removes an app's data on the device")
            elif re.search(r"(^|[;&|]\s*)(rm|recovery|wipe)\b", text.strip()):
                self.flag("ask", "device.app_data", "`adb shell` deletes or wipes data on the device")


_MULTICALL = frozenset({"busybox", "toybox", "winpty"})  # `busybox rm …` runs its rm; `winpty rm …` runs rm
# Run the rest of the line too, judged here in the code rather than in the fixed rules' wrappers.
# cross-env (npm) sets variables and runs the rest; cross-env-shell hands the rest to a shell.
_FD_NAME = re.compile(rb"\{[A-Za-z_]\w*\}")
_SHELL_READS_FIRST = re.compile(r"(?:!|coproc|[A-Za-z_]\w*(?:\[[^\]]*\])?\+?=.*)\Z", re.S)
_MORE_WRAPPERS = frozenset({"unshare", "parallel", "cross-env", "cross-env-shell"})
# `uv run x`, `conda run -n e x`: what runs x in an environment it sets up. For each, the words that say so, its
# options that take the next word, and those that name the folder x runs in (`_env_run_words`, `_Judge._env_run`).
_ENV_RUNNERS = {
    "uv": ({"run"}, set("""--extra --no-extra --group --no-group --only-group --no-editable-package --env-file -w
        --with --with-editable --with-requirements --package --python-platform --index --default-index -i --index-url
        --extra-index-url -f --find-links --index-strategy --keyring-provider -P --upgrade-package --upgrade-group
        --resolution --prerelease --prerelease-package --fork-strategy --exclude-newer --exclude-newer-package
        --no-sources-package --reinstall-package --link-mode -C --config-setting --config-settings
        --config-settings-package --no-build-isolation-package --no-build-package --no-binary-package --cache-dir
        --refresh-package -p --python --python-preference --python-fetch --color --allow-insecure-host --trusted-host
        --tls-ca-store --preview-features --directory --project --config-file""".split()), ("--directory",)),
    "poetry": ({"run"}, {"-C", "--directory", "-P", "--project"}, ("-C", "--directory")),
    "pipenv": ({"run"}, {"--python", "--pypi-mirror"}, ()),
    "pdm": ({"run"}, {"-c", "--config", "-p", "--project", "-k", "--skip", "--venv", "--env", "--env-file",
                      "--working-dir"}, ()),
    "hatch": ({"run"}, {"-e", "--env", "-p", "--project", "--data-dir", "--cache-dir", "--config"}, ()),
    "pixi": ({"run", "r"}, {"-e", "--environment", "-m", "--manifest-path", "-w", "--workspace", "-p", "--platform",
                            "--color", "--config-file", "--auth-file", "--concurrent-downloads", "--concurrent-solves",
                            "--pinning-strategy", "--pypi-keyring-provider", "--tls-root-certs"}, ()),
    "conda": ({"run"}, {"-n", "--name", "-p", "--prefix", "--cwd"}, ("--cwd",)),
    "bundle": ({"exec", "exe", "ex", "e"}, {"--gemfile", "-r", "--retry"}, ()),
}
_ENV_RUNNERS["bundler"] = _ENV_RUNNERS["bundle"]
# macOS `diskutil` verbs that erase or repartition (lower case; `apfs …` by its second word).
_DISKUTIL_ERASE = frozenset({
    "erasedisk", "erasevolume", "reformat", "zerodisk", "randomdisk", "secureerase", "eraseoptical",
    "partitiondisk", "splitpartition", "mergepartitions",
    "apfs deletecontainer", "apfs deletevolume", "apfs erasevolume", "apfs deletevolumegroup", "apfs deletesnapshot",
    "cs delete", "cs deletelvg", "cs deletevolume", "appleraid delete",
})
# The verbs that take a second one, by the name the list above writes them with.
_DISKUTIL_GROUPS = {"apfs": "apfs", "cs": "cs", "corestorage": "cs", "ar": "appleraid", "appleraid": "appleraid"}
# `tmutil` verbs that delete Time Machine backups or local snapshots, or stop the backups.
_TMUTIL_DELETE = frozenset({
    "delete", "deletelocalsnapshots", "thinlocalsnapshots", "deleteinprogress", "disable", "removedestination",
})


def _multicall_rest(name: str, args: list[Value]) -> list[Value]:
    """What `busybox rm …`, `winpty -Xallow-non-tty rm …` run; empty for `busybox --list`."""
    rest = list(args)
    if name == "winpty":
        while rest and rest[0] is not None and rest[0].startswith("-"):
            rest = rest[1:]
    if rest and rest[0] is not None and rest[0].startswith("-"):
        return []
    return rest

# Copilot CLI settings that turn a plugin's hooks off (`_Judge._copilot`), in small letters: `enabledPlugins` and
# `disableAllHooks` (measured, 12-18; `disableAllHooks` in the user's file turned no hook off in 1.0.114 and
# 1.0.121, but may in a later one), and `disabledHooks` and `hooks`, as Claude Code's are.
_COPILOT_OFF_KEYS = frozenset({"enabledplugins", "disableallhooks", "disabledhooks", "hooks"})
# The reason for a change to this guard's data folder (`_Judge._made_in_data`, `_Judge._settings_change`).
_DATA_SAYS = "`{}` is in this guard's data folder: a change there can turn its snapshots off or spoil them"
# The reason for a change to this guard's program in OpenAI Codex (`settings_paths.changes_guard_program`).
_PROGRAM_SAYS = "`{}` is in this guard's own program: a change there can turn it off"
# The options of `touch` and `mkdir` that take the next word (`_Judge._makes`).
_MAKES_TAKE = {"touch": frozenset({"-d", "-t", "-r", "--date", "--reference"}),
               "mkdir": frozenset({"-m", "--mode"}), "md": frozenset()}

# `bdxguard`'s words (`packaging/guard_entry.py`). Those that write what the guard keeps: what it saw last
# time, the call record, what it can restore.
_BDXGUARD_WRITES = frozenset({"definitions", "record", "codex-record", "undo-clean", "fetch-rules"})
# The others: they read (the call record, the judgment record, what can be restored; `undo` restores what
# the person asks for) or are a hook, which reads what it is given. `policy` has its own
# branch in `_bdxguard`.
_BDXGUARD_OTHER = frozenset({
    "calls", "log", "status", "undo", "undo-start", "ci-notice", "policy", "policy-hook", "mcp-hook", "copilot-hook",
    "copilot-prompt",
    "droid-prompt", "cursor-hook", "cursor-undo", "codex-hook", "codex-prompt", "codex-start", "agy-hook",
    "agy-start", "agy-prompt", "opencode-hook", "opencode-start", "opencode-undo", "gemini-hook", "gemini-start",
    "gemini-undo"})

_HANDLERS = {
    "bdxguard": _Judge._bdxguard,
    "touch": _Judge._makes, "mkdir": _Judge._makes, "md": _Judge._makes,
    "rm": _Judge._rm, "rmdir": _Judge._rm, "unlink": _Judge._rm, "ln": _Judge._ln, "gln": _Judge._ln,
    "link": _Judge._ln, "sort": _Judge._sort, "gsort": _Judge._sort,
    "find": _Judge._find, "dd": _Judge._dd, "truncate": _Judge._truncate,
    "chmod": _Judge._chmod, "chown": _Judge._chmod, "chgrp": _Judge._chmod,
    "sed": _Judge._sed, "gsed": _Judge._sed, "cp": _Judge._cp_mv, "mv": _Judge._cp_mv, "install": _Judge._cp_mv,
    "git": _Judge._git, "tee": _Judge._tee, "tar": _Judge._tar, "gtar": _Judge._tar, "unzip": _Judge._unzip,
    "rsync": _Judge._rsync, "curl": _Judge._saves, "wget": _Judge._saves,
    "terraform": _Judge._infra, "tofu": _Judge._infra, "pulumi": _Judge._infra,
    "kubectl": _Judge._infra, "helm": _Judge._infra, "aws": _Judge._infra,
    "gcloud": _Judge._infra, "gsutil": _Judge._infra, "az": _Judge._infra, "docker": _Judge._infra,
    "adb": _Judge._device, "fastboot": _Judge._device,
    "awk": _Judge._awk, "gawk": _Judge._awk, "mawk": _Judge._awk, "nawk": _Judge._awk,
    "wsl": _Judge._wsl, "docker-compose": _Judge._infra,
    "podman": _Judge._infra, "podman-compose": _Judge._infra,
    "robocopy": _Judge._mirror, "lftp": _Judge._mirror, "gh": _Judge._gh, "firebase": _Judge._firebase,
    "ssh": _Judge._ssh, "sshpass": _Judge._sshpass, "claude": _Judge._claude, "diskutil": _Judge._diskutil,
    "security": _Judge._security, "crontab": _Judge._crontab, "gemini": _Judge._gemini, "copilot": _Judge._copilot,
    "opencode": _Judge._opencode,
    "tmutil": _Judge._backups, "vssadmin": _Judge._backups, "wbadmin": _Judge._backups, "wmic": _Judge._backups,
    "zfs": _Judge._backups, "zpool": _Judge._backups, "btrfs": _Judge._backups,
    "lvremove": _Judge._backups, "vgremove": _Judge._backups,
    **dict.fromkeys(disk_tools.NAMES, _Judge._disk_tools), "diskpart": _Judge._diskpart,
}



def _glob_only_in_device_prefix(path: str) -> bool:
    """Whether `path` is whole from its drive after a Windows device prefix (`//?/C:/…`, `\\\\?\\C:\\…`,
    `/??/C:/…`) and its only `*?[` are those of the prefix: Windows reads it as written, not as a glob."""
    text = path.replace("\\", "/")
    rest = _DEVICE_DRIVE.sub("", text, count=1)
    return rest != text and rest[1:3] == ":/" and not re.search(r"[*?\[]", rest)


def _claude_settings(path: str) -> bool:
    """A Claude Code settings file (`.claude/settings.json`, `settings.local.json`), a glob
    that may name one, or the `.claude` folder itself: what turns hooks and plugins, this
    guard among them, on and off. Compared without letter case."""
    parts = [p for p in path.lower().split("/") if p not in ("", ".")]
    if parts and parts[-1] == ".claude":
        return True
    return len(parts) >= 2 and parts[-2] == ".claude" and any(
        fnmatch.fnmatchcase(n, parts[-1]) for n in _CLAUDE_SETTINGS)


def _droid_settings(path: str) -> bool:
    """A Factory Droid settings or hooks file (`settings.json`, `settings.local.json` or `hooks.json` in
    a `.factory` folder, its `hooks/hooks.json`), a glob that may name one, anything in a
    `.factory/plugins` folder, or the `.factory` or `.factory/hooks` folder itself
    (`settings_paths._droid_config`), by its name. Compared without letter case."""
    parts = [p for p in path.lower().split("/") if p not in ("", ".")]
    if parts[-1:] == [".factory"] or parts[-2:] == [".factory", "hooks"]:
        return True
    if len(parts) >= 2 and parts[-2] == ".factory" and \
            any(fnmatch.fnmatchcase(n, parts[-1]) for n in _DROID_FILES + ("hooks", "plugins")):
        return True
    if parts[-3:-1] == [".factory", "hooks"] and fnmatch.fnmatchcase("hooks.json", parts[-1]):
        return True
    return any(a == ".factory" and b == "plugins" for a, b in zip(parts, parts[1:]))


def _opencode_settings(path: str, pattern: bool = False) -> bool:
    """An OpenCode config file (`opencode.json(c)` in any folder: OpenCode reads them from its folder up
    to the root), the `.opencode` folder itself, or a `.opencode/plugin(s)` or `tool(s)` folder or
    anything in it (`settings_paths._opencode_config`), by its name; with `pattern`, a last part that is
    a glob counts when it may match one (`_Judge._opencode_change`). Compared without letter case."""
    parts = [p for p in path.lower().split("/") if p not in ("", ".")]
    if parts and any(fnmatch.fnmatchcase(n, parts[-1]) if pattern else n == parts[-1]
                     for n in _OPENCODE_CONFIGS + (".opencode",)):
        return True
    return any(a == ".opencode" and b in _OPENCODE_CODE_FOLDERS for a, b in zip(parts, parts[1:]))


# ── helpers ─────────────────────────────────────────────────────────────────

# Commands that can change any variable without an assignment we can see.
_REASSIGNS = frozenset({
    "eval", "source", ".", "read", "mapfile", "readarray", "getopts", "unset",
    "let", "declare", "typeset", "local", "readonly", "printf",  # printf -v
    "export",  # `command export Y=…` (a plain `export Y=…` is read as an assignment)
    "trap",    # `trap 'Y=…' DEBUG` runs before each command
})
# Names whose value bash sets or changes itself: a value the line puts in one is not what a later
# use gets (`PWD=…; cd /` · `FUNCNAME` in a function · `REPLY` after `read` · readonly `UID` …).
# The bash 5.2 manual's "variables set by the shell" but those whose put value holds (BASH,
# BASH_LOADABLES_PATH, BASH_VERSION, COMP_WORDBREAKS, HOSTNAME, HOSTTYPE, MACHTYPE, OSTYPE), and
# COLUMNS and LINES (`checkwinsize`).
_SHELL_SETS = frozenset("""
    _ BASHOPTS BASHPID BASH_ALIASES BASH_ARGC BASH_ARGV BASH_ARGV0 BASH_CMDS BASH_COMMAND
    BASH_EXECUTION_STRING BASH_LINENO BASH_REMATCH BASH_SOURCE BASH_SUBSHELL BASH_VERSINFO COMP_CWORD
    COMP_KEY COMP_LINE COMP_POINT COMP_TYPE COMP_WORDS COPROC DIRSTACK EPOCHREALTIME EPOCHSECONDS EUID
    FUNCNAME GROUPS HISTCMD LINENO MAPFILE OLDPWD OPTARG OPTIND PIPESTATUS PPID PWD RANDOM
    READLINE_ARGUMENT READLINE_LINE READLINE_MARK READLINE_POINT REPLY SECONDS SHELLOPTS SHLVL SRANDOM
    UID COLUMNS LINES
""".split())
# Set while code that puts a value in one (`PWD=…`, `for PWD in …`) is read once more with that value
# unknown (`_Judge.run`, `_collect_env`, `_literal_loop`).
_SHELL_SETS_UNKNOWN: contextvars.ContextVar[bool] = contextvars.ContextVar("bdx_shell_sets_unknown", default=False)
# Every bash builtin: a command named through a variable that turns out to be one of these
# keeps the line's values unknown, as before: a builtin runs in this shell.
_BASH_BUILTINS = frozenset({
    ".", ":", "[", "alias", "bg", "bind", "break", "builtin", "caller", "cd", "command", "compgen",
    "complete", "compopt", "continue", "declare", "dirs", "disown", "echo", "enable", "eval", "exec",
    "exit", "export", "false", "fc", "fg", "getopts", "hash", "help", "history", "jobs", "kill", "let",
    "local", "logout", "mapfile", "popd", "printf", "pushd", "pwd", "read", "readarray", "readonly",
    "return", "set", "shift", "shopt", "source", "suspend", "test", "times", "trap", "true", "type",
    "typeset", "ulimit", "umask", "unalias", "unset", "wait",
})


_BACKGROUND = re.compile(r"(?<![&>|])&(?![&>])")


def _without_background_sets(text: str) -> Optional[str]:
    """`text` with each assignment run in the background at its top level (`X=… &`, `export X=… &`)
    as one of a name nothing uses (an assignment, as before: not counted as a command), its line
    breaks kept as `\\` and a line break so each line keeps its number; None when it has none."""
    data = text.encode("utf-8")
    spans = []
    for node in _parse(text).root_node.named_children:
        after = node.next_sibling
        if after is None or after.type != "&":
            continue
        if node.type in ("variable_assignment", "variable_assignments") or (
                node.type == "declaration_command" and node.children and node.children[0].type == "export"):
            spans.append((node.start_byte, node.end_byte))
    if not spans:
        return None
    for start, end in reversed(spans):
        data = data[:start] + b"_bdx_background=_" + b"\\\n" * data[start:end].count(b"\n") + data[end:]
    return data.decode("utf-8", "replace")


_IFS_BLANKS = re.compile(r"[ \t\n]+")  # what bash splits a value at, with IFS as it starts
_NAME_BYTE = re.compile(rb"\w")


_COMMAND_BEFORE = re.compile(r"(?:^|[;&|(\n{!]|\b(?:then|do|else|elif|if|while|until|time))[ \t]*$")
_COMMAND_AFTER = re.compile(r"[ \t]*(?:$|[;&|)\n}])")


def _starts_comment(s: str, k: int) -> bool:
    """Whether the `#` at `s[k]` starts a word, and so a comment, as bash reads it: first, or after a blank
    or an operator; after a `)` that ends a subshell, not one that ends `$( )`, `<( )` or `>( )` (the word
    goes on)."""
    if k == 0 or s[k - 1] in " \t\n;&|(<>":
        return True
    if s[k - 1] != ")":
        return False
    depth = 0
    for m in range(k - 1, -1, -1):
        depth += {")": 1, "(": -1}.get(s[m], 0)
        if depth == 0:
            return not (m and s[m - 1] in "$<>")
    return False


def _quoted_end(s: str, i: int) -> int:
    """Where the single-quoted string starting at `s[i]` ends (its closing quote, or the end of `s`): in
    `$'…'` a backslash escapes the next character."""
    ansi = i > 0 and s[i - 1] == "$" and not (i > 1 and s[i - 2] == "\\")
    j = i + 1
    while j < len(s) and s[j] != "'":
        j += 2 if ansi and s[j] == "\\" else 1
    return min(j, len(s) - 1)


def _backtick_comments_out(text: str) -> Optional[str]:
    """`text` with each comment inside a backtick substitution taken out (`` echo `# x`; rm … ``): bash ends
    the substitution at the next backtick and reads a comment in it up to there, where the grammar reads it to
    the end of the line. None when there is none. Single-quoted strings (`$'…'` with its escapes) and comments
    outside the backticks are skipped; inside them, a `#` in quotes or not at the start of a word
    (`_starts_comment`) is not a comment. Backticks left with nothing in them print nothing: they are taken
    out, as bash takes out the empty word, or where they are a command of their own, `:` stands for them."""
    out, i, double, changed = [], 0, False, False
    while i < len(text):
        c = text[i]
        if c == "\\":
            out.append(text[i:i + 2])
            i += 2
            continue
        if c == "'" and not double:
            end = _quoted_end(text, i)
            out.append(text[i:end + 1])
            i = end + 1
            continue
        if c == "#" and not double and _starts_comment(text, i):
            end = text.find("\n", i)
            end = len(text) if end < 0 else end
            out.append(text[i:end])
            i = end
            continue
        if c == '"':
            double = not double
        if c != "`":
            out.append(c)
            i += 1
            continue
        j = i + 1
        while j < len(text) and text[j] != "`":
            j += 2 if text[j] == "\\" else 1
        if j >= len(text):
            out.append(text[i:])
            break
        content, kept, k, quote, cut = text[i + 1:j], [], 0, None, False
        while k < len(content):
            d = content[k]
            if d == "\\" and quote != "'":
                kept.append(content[k:k + 2])
                k += 2
                continue
            if d == "'" and not quote:
                end = _quoted_end(content, k)
                kept.append(content[k:end + 1])
                k = end + 1
                continue
            if quote:
                quote = None if d == quote else quote
            elif d == '"':
                quote = d
            elif d == "#" and _starts_comment(content, k):
                end = content.find("\n", k)
                k = len(content) if end < 0 else end
                changed = cut = True
                continue
            kept.append(d)
            k += 1
        body = "".join(kept)
        if not cut or body.strip():
            out.append("`" + body + "`")
        elif not double and _COMMAND_BEFORE.search(text, max(0, i - 40), i) and _COMMAND_AFTER.match(text, j + 1):
            out.append(":")  # a command of its own
        i = j + 1
    return "".join(out) if changed else None


def _split_values(text: str, root: Node, env: dict) -> Optional[str]:
    """`text` with each `$X` or `${X}` that stands where words are split (`_splits`), and whose
    value is known (`_lookup`) and holds a space, tab or line break, replaced by the words bash
    splits it into: each as it is when plain (`_SPLIT_PLAIN`, a glob still a glob), else in single
    quotes, so nothing in it is expanded again. A blank at either end of the value stays, so the
    word it touches stays apart; after a name (`$D$F`) the words start with `''`, so the first is
    not read as part of that name. None when there is none."""
    if not env:
        return None
    data = text.encode("utf-8")
    edits = []
    for node in _walk(root):
        if node.type not in ("simple_expansion", "expansion") or not _splits(node):
            continue
        value = _lookup(node, env)
        if value is None or not _IFS_BLANKS.search(value):
            continue
        words = [w.encode("utf-8") for w in _IFS_BLANKS.split(value) if w]
        new = b" ".join(w if _SPLIT_PLAIN.fullmatch(w) else _single_quoted(w) for w in words)
        new = (b" " if _IFS_BLANKS.match(value) else b"") + new + (b" " if _IFS_BLANKS.search(value[-1]) else b"")
        if node.start_byte and _NAME_BYTE.match(data, node.start_byte - 1) and _NAME_BYTE.match(new):
            new = b"''" + new
        edits.append((node.start_byte, node.end_byte, new or b" "))
    if not edits:
        return None
    for start, end, new in sorted(edits, reverse=True):
        data = data[:start] + new + data[end:]
    return data.decode("utf-8", "replace")


_NOT_STRAIGHT = (False, None)
# IFS set by a redirect (`{IFS}>f`, `{IFS}<<<x`) or an option (`wait -p IFS`), not an assignment
_SETS_IFS = re.compile(rb"\{IFS\}|-\w*p\s*IFS\b")
# A name the shell gives a value of its own, with no assignment: a number by a redirect (`{T}>f`), an array by
# `coproc T { …; }` (`wait -p T` is read with the commands, in `_collect_env`). Not the name of an assignment
# before the command `coproc` runs (`coproc D=x true`): that one is the command's alone
_SET_BY_SHELL = re.compile(rb"\{([A-Za-z_]\w*)\}[<>]|\bcoproc\s+([A-Za-z_]\w*)(?![\w=+\[])")
_SETS_OLDPWD = re.compile(rb"PWD|\b(?:read|mapfile|readarray|printf|declare|typeset|local|export|readonly|eval|"
                          rb"source|let|unset)\b|(?:^|[;&|(]\s*)\.\s")


def _own_shell(cd: Node) -> tuple[int, int]:
    """Where what a `cd` changes holds: the subshell, pipeline or function it is in, else everywhere."""
    node = cd.parent
    while node is not None and node.type not in ("subshell", "command_substitution", "process_substitution",
                                                 "pipeline", "function_definition"):
        node = node.parent
    return (0, sys.maxsize) if node is None else (node.start_byte, node.end_byte)


def _straight_line(assignment: Node) -> tuple[bool, Optional[Node]]:
    """(holds, scope) for `X=…` / `export X=…` running in this shell.

    Top level: holds for the rest of the line (scope None). Inside an
    `a && X=… && b` chain: holds only for later uses inside that same chain,
    because those run only if the assignment did; after the chain ends the
    assignment may not have run (scope = the chain). A subshell, pipeline
    stage, `||`, if/for/while/case body or function body fails.
    Two shapes more hold inside the chain, and only there:
    `X=v && $X a 2>&1 | b`, which tree-sitter reads as a pipeline of the
    chain with its redirect and `b` (bash pipes `$X a` alone, after the
    assignment ran: the scope is that pipeline; not for the last of the
    chain, which is the one bash pipes); and `X=v && $X a || b`,
    a chain that a `||` follows (the scope stays the chain before it: `b`
    and what comes after may run without the assignment).
    """
    came, parent = assignment, assignment.parent
    while parent is not None and parent.type == "variable_assignments":
        came, parent = parent, parent.parent
    if parent is not None and parent.type == "declaration_command":
        if not parent.children or parent.children[0].type != "export":
            return _NOT_STRAIGHT
        came, parent = parent, parent.parent
    whole = came  # the assignment as the chain has it
    scope = None
    ended = False  # past a `||`: the scope is the chain before it
    # tree-sitter hangs the redirect of `a && b > f` on the whole chain
    # (redirected_statement over the list); bash gives it to `b`, which runs
    # only after the assignment did, so the wrapper stays inside the scope.
    while parent is not None and parent.type in ("list", "redirected_statement", "pipeline"):
        first = parent.named_children[0].id == came.id
        if parent.type == "list":
            operators = {c.type for c in parent.children if not c.is_named}
            if ended or operators != {"&&"}:
                if scope is None or not first:
                    return _NOT_STRAIGHT  # `X=v || a`, `a || X=v && b`
                ended = True
        elif parent.type == "pipeline":
            if came.type != "redirected_statement" or not first or whole.end_byte >= came.named_children[0].end_byte:
                # a stage of a pipeline is a shell of its own, and so is the last of that chain
                # (`X=a && X=b 2>&1 | $X`: bash pipes `X=b`, and `$X` is still a)
                return _NOT_STRAIGHT
        elif parent.child_by_field_name("body") is None or \
                parent.child_by_field_name("body").type not in ("list", "pipeline"):
            return _NOT_STRAIGHT
        if not ended:
            scope = parent
        came, parent = parent, parent.parent
    if parent is None or parent.type != "program":
        return _NOT_STRAIGHT
    return True, scope


# The longest value `_collect_env` keeps in the reading with wider values, and of a name it leaves unknown for
# `_wider_values`: `X=$X$X` over and over doubles it each time.
_GIVEN_MOST = 1 << 16
# The options of a declaration that leave a value as written: readonly, export, global, trace (not `-i`, `-l`,
# `-u`, `-n`, `-a`, `-A` …, nor an option known only at run time).
_PLAIN_DECLARATION = re.compile(r"--|[-+][rxgt]+")
# Where a value given inside holds only up to its end: a subshell, and a function's body.
_VALUE_BOUNDS = frozenset({"subshell", "command_substitution", "process_substitution", "function_definition"})


def _wide_scopes(root: Node) -> dict:
    """The assignments that count in the reading with wider values (`_WIDE_VALUES`), by `Node.id`, each with its
    scope: those that run before what follows them in their shell, where `_straight_line` gives up. The scope is
    the innermost subshell (`( … )`, `$( … )`), pipeline stage, function body or command run in the background
    (`… &`) it is in; or none, the rest of the line, in `{ … }`, an if, loop or case body, or after `||`, as if
    it ran. A declaration (`declare`, `typeset`, `readonly`, `local` in a function) counts where its options
    leave the value as written. Not an assignment in front of a command (`X=1 cmd $X` gives X to the command's
    environment only), to an element (`X[0]=…`), nor `local` outside a function (bash refuses it). Only one
    more way the line may run: a value taken where it does not hold makes that reading read more, never less.
    Found on one way down the tree, not by a look up from each: `a || b || …` is as deep in it as it is long."""
    scopes: dict = {}
    # a node, the scope it is in, whether it is in a function, and whether an assignment right in it counts
    stack = [(root, None, False, True)]
    while stack:
        _on_time()
        node, scope, in_function, counts = stack.pop()
        kind, kids = node.type, node.children
        if kind == "variable_assignment":
            name = node.child_by_field_name("name")
            if counts and name is not None and name.type == "variable_name":
                scopes[node.id] = scope
        if kind == "declaration_command":  # `declare -i X=1+1`, `-n`, `-a`, `$o`: not the value as written
            counts = (in_function or not kids or kids[0].type != "local") and all(
                _PLAIN_DECLARATION.fullmatch(c.text.decode("utf-8", "replace")) for c in node.named_children
                if c.type not in ("variable_assignment", "variable_name"))
        else:
            counts = kind != "command"
        in_function = in_function or kind == "function_definition"
        scope = node if kind in _VALUE_BOUNDS else scope
        for i, child in enumerate(kids):
            # `X=1 &`: run in a subshell of its own
            alone = kind == "pipeline" or i + 1 < len(kids) and kids[i + 1].type == "&"
            stack.append((child, child if alone else scope, in_function, counts))
    return scopes


# Whether an expression only reads its names: whether the innermost of these it is in is a test (`[ … ]`,
# `[[ … ]]`). Arithmetic in it (`$(( … ))`) may set a name, and what it runs (`$( … )`) is code of its own.
_TEST_BOUNDS = frozenset({"test_command", "arithmetic_expansion", "command_substitution", "process_substitution"})


def _default_form(node: Node) -> bool:
    """`${X:-w}` or `${X-w}`: X's value, or w where X is empty (`:-`) or unset."""
    kids = node.children
    return (len(kids) >= 4 and kids[0].type == "${" and kids[1].type == "variable_name"
            and kids[2].type in (":-", "-") and kids[-1].type == "}")


def _default_value(node: Node, env: dict | None) -> Value:
    """`${X:-w}` or `${X-w}` in the reading with wider values (`_WIDE_VALUES`): X's value where it is known
    here (`:-` takes w for an empty one), w where nothing gives X one here (what X holds where the line
    does not set it is not known; with it unset the line runs w). Unknown where X is given a value not
    known here, or w is not known."""
    if not _default_form(node):
        return None
    kids = node.children
    parts = [_value(c, env) for c in kids[3:-1]]
    default = None if any(p is None for p in parts) else "".join(parts)
    use = node.start_byte
    given = [v for at, v, span in (env or {}).get(kids[1].text.decode(), ())
             if at < use and (span is None or span[0] <= use < span[1])]
    if not given:
        return default
    if given[-1] is None:
        return None
    return default if kids[2].type == ":-" and given[-1] == "" else given[-1]


def _wider_values(root: Node, env: dict, loose: list, kept: set) -> Optional[str]:
    """Whether the reading with wider values (`_WIDE_VALUES`) may read this code otherwise, by what `_collect_env`
    noted, and by which name it goes among those of the line. `_WIDE_READING`: one of the assignments `loose`, of a
    value known here, to a name the code uses after it; or a `${X:-w}`, `${X-w}` known there (`_default_value`).
    `_KEPT_READING`: only a value known here of a name in `kept`, used after it is given."""
    given: dict = {}
    for node in loose:
        value = node.child_by_field_name("value")
        if value is None or _value(value, env) is not None:
            given.setdefault(node.child_by_field_name("name").text.decode(), node.end_byte)
    held = {name: min(known) for name in kept
            if (known := [at for at, value, _ in env.get(name, ()) if value is not None])}
    asks = None
    for node in _walk(root):
        if node.type == "expansion" and _default_value(node, env) is not None:
            return _WIDE_READING
        if (given or held) and node.type in ("simple_expansion", "expansion"):
            for used in node.children:
                if used.type != "variable_name":
                    continue
                if given.get(used.text.decode(), used.end_byte) < used.start_byte:
                    return _WIDE_READING
                if held.get(used.text.decode(), used.end_byte) < used.start_byte:
                    asks = _KEPT_READING
    return asks


def _statement(node: Node) -> Node:
    """The part of the line a person reads as one command: `rm -rf x` of `cd a && rm -rf x`,
    with its redirect (`echo > f`), and for a redirect the command it belongs to."""
    while node.parent is not None and (node.type == "file_redirect" or node.parent.type == "redirected_statement"):
        node = node.parent
    return node


_PLACE_MOST = 80  # characters of the command shown beside a reason


def _place(node: Node) -> Optional[tuple[Optional[int], str]]:
    """(its line number when the text has more than one line, else None; its text on one line),
    or None when it is the whole line (`curl … | bash`): nothing to point at."""
    root = node
    while root.parent is not None:
        root = root.parent
    text = node.text.decode("utf-8", "replace")
    body = node.child_by_field_name("body") if node.type == "redirected_statement" else None
    if body is not None and body.type in ("list", "pipeline"):
        # `cd x && git diff > ../a.diff`: the grammar hangs the redirect on the chain, the
        # shell gives it to the last command; show that command with it, not the chain.
        last = body
        while last.type in ("list", "pipeline") and last.named_children:
            last = last.named_children[-1]
        text = " ".join([last.text.decode("utf-8", "replace"),
                         *(r.text.decode("utf-8", "replace") for r in node.children_by_field_name("redirect"))])
        node = last
    text = " ".join(text.split())
    if text == " ".join(root.text.decode("utf-8", "replace").split()):
        return None
    if len(text) > _PLACE_MOST:
        text = text[:_PLACE_MOST - 1] + "…"
    many_lines = b"\n" in root.text.strip()
    return (node.start_point[0] + 1 if many_lines else None), text


def _walk(node: Node):
    stack = [node]
    while stack:
        n = stack.pop()
        _on_time()
        yield n
        stack.extend(reversed(n.children))


def _timed(items):
    """`items`, with the line's time looked at before each (a look at the disk each, say)."""
    for item in items:
        _on_time()
        yield item


_LOOP_VALUES_MOST = 16  # a longer list is judged as before: its variable unknown
_LOOP_RUNS_MOST = 64    # loops inside loops: past this many judgings of a body, as before


def _literal_loop(node: Node) -> Optional[tuple[str, list[str]]]:
    """`for n in 1 2 "a b"`: the variable and its values, when every value is written out
    (no expansion, glob or brace the shell would turn into other words) and there are few."""
    if node.type != "for_statement":
        return None
    var = node.child_by_field_name("variable")
    words = node.children_by_field_name("value")
    if var is None or not words or len(words) > _LOOP_VALUES_MOST:
        return None
    values = []
    for w in words:
        if w.type not in ("word", "number", "string", "raw_string"):
            return None
        value = _value(w)  # no variables: a value from elsewhere stays unknown
        # a space or glob in a value is split or globbed where the body uses it unquoted
        if not value or re.search(r"[\s*?\[{~]", value):
            return None
        values.append(value)
    name = var.text.decode()
    if _SHELL_SETS_UNKNOWN.get() and name in _SHELL_SETS:
        return None  # `for PWD in /x; do cd /; …`: read once more with the value unknown (`run`)
    body = node.child_by_field_name("body")
    if body is None:
        return None
    for n in _walk(body):
        if n.type == "variable_assignment" and (n.child_by_field_name("name") or n).text.decode() == name:
            return None  # `d=/etc` in the body: not the listed value any more
        if n.type in ("declaration_command", "unset_command", "arithmetic_expansion", "c_style_for_statement"):
            return None  # `declare d=…`, `unset d`, `((d=…))` may set it too
        if n.type in ("for_statement", "select_statement") and \
                (n.child_by_field_name("variable") or n).text.decode() == name:
            return None  # an inner `for d in /etc` leaves d at its last value
        if n.type == "command":
            head = n.child_by_field_name("name")
            if head is None or not head.named_children:
                continue
            if "$" in head.text.decode("utf-8", "replace"):
                return None  # `$c /etc`: the value is what runs
            word = _value(head.named_children[0])
            if word in _REASSIGNS or word in ("command", "builtin", "time"):
                return None  # `read d`, `printf -v d`, `command read d`, `time read d`: may reassign
    return name, values


def _redirects_of(node: Node) -> list[Node]:
    """The redirects bash gives to this command: its own, and the ones the grammar hangs on
    the statement, chain or pipeline the command ends (`a && b 2>/dev/null`, `a | b > f`,
    `cd x && bash <<EOF`, `! bash <<EOF`)."""
    redirects = list(node.children_by_field_name("redirect"))
    # `.parent` walks down from the root each time: ask it once per level.
    up, parent = node, node.parent
    while parent is not None and parent.type in ("list", "pipeline", "negated_command"):
        last = parent.named_child(parent.named_child_count - 1)
        if last is None or last.id != up.id:
            break
        up, parent = parent, parent.parent
    if parent is not None and parent.type == "redirected_statement":
        redirects += parent.children_by_field_name("redirect")
    return redirects


def _statement_redirects(node: Node) -> list[Node]:
    """This command's own redirects and the ones of the statement it is, past `!`: where
    versions up to 0.4.26 looked for its stdin (not up a chain or pipeline)."""
    redirects = list(node.children_by_field_name("redirect"))
    parent = node.parent
    while parent is not None and parent.type == "negated_command":
        parent = parent.parent
    if parent is not None and parent.type == "redirected_statement":
        redirects += parent.children_by_field_name("redirect")
    return redirects


def _stdin_first(before: list[Node]) -> Optional[Node]:
    """The first here-document or here-string in a command's `_statement_redirects`, on any
    descriptor: what versions up to 0.4.26 read as the command's stdin."""
    return next((r for r in before if r.type in ("herestring_redirect", "heredoc_redirect")), None)


def _names_fd(path: str, fd: str) -> bool:
    """The path names this process's descriptor `fd`: `/dev/fd/3`, `//dev/./fd/3`,
    `/proc/self/fd/3`, and for fd 0 also `/dev/stdin`."""
    path = posixpath.normpath(re.sub(r"/+", "/", path))
    if int(fd) == 0 and path in _STDIN_FILES:
        return True
    m = re.fullmatch(r"/(?:dev/fd|proc/[^/]+/fd)/(\d+)", path)
    return m is not None and int(m.group(1)) == int(fd)


def _arguments(node: Node, more: bool = False) -> list[Node]:
    """A command's arguments. The grammar reads the `0` of `0<`, `0<<<`, `0<&` as an argument
    (`3<` and `2>` it reads as descriptors); a `0` that touches the redirect after it is
    that redirect's descriptor, stdin, and is left out. A word after a redirect's target is
    an argument too (`rm -rf b 2>/dev/null ~` removes `~`): the grammar files it as one more
    destination of that redirect.
    With `more`, as bash has them where the grammar reads otherwise still: the words after a here-document's
    mark too (`rm <<EOF -rf ~`, `env <<EOF rm -rf ~`), and not the `{fd}` of a `{fd}>f`. That reading is one
    more (`_Judge._command`), never the only one: what the first one says stays said."""
    args = node.children_by_field_name("argument")
    redirects = _redirects_of(node)
    starts = {r.start_byte for r in redirects}
    args = [a for a in args if not (a.type == "number" and a.text == b"0" and a.end_byte in starts)]
    if more:
        args = [a for a in args if not (a.end_byte in starts and _FD_NAME.fullmatch(a.text))]
        args += _redirect_words(redirects)
    else:
        for r in redirects:
            if r.type == "file_redirect":
                args += r.children_by_field_name("destination")[1:]
    return sorted(args, key=lambda a: a.start_byte)


_RSYNC_VALUES = frozenset({"-e", "--rsh", "--exclude", "--include", "--filter", "-f", "--files-from",
                           "--exclude-from", "--include-from", "--port", "--password-file", "--rsync-path",
                           "--log-file", "--bwlimit", "--timeout", "-T", "--temp-dir", "--partial-dir",
                           "--backup-dir", "--compare-dest", "--link-dest", "--copy-dest", "--chmod",
                           "--chown", "--max-size", "--min-size", "--out-format", "--info", "--debug",
                           "--suffix", "--block-size", "--log-file-format", "--iconv", "--sockopts",
                           "--contimeout", "--address", "--skip-compress", "--compress-choice", "--max-delete",
                           "--modify-window", "-B", "--stop-after", "--stop-at", "--max-alloc", "-M",
                           "--remote-option", "--checksum-choice", "--compress-level", "--groupmap",
                           "--usermap", "--write-batch", "--only-write-batch", "--read-batch",
                           "--protocol", "--early-input"})
_MAX_BRACE_WORDS = 1024
_MAX_BRACE_LENGTH = 2048
_TAR_VALUE_LETTERS = "fCTXbKNFgHILV"


def _brace_split(word: str) -> Optional[list[str]]:
    """The words the first `{a,b}` in `word` makes, or None when it has no such brace."""
    open_braces: list[list[int]] = []
    best: Optional[list[int]] = None
    for i, ch in enumerate(word):
        if ch == "{":
            open_braces.append([i])
        elif ch == "," and open_braces:
            open_braces[-1].append(i)
        elif ch == "}" and open_braces:
            cuts = open_braces.pop()
            if len(cuts) > 1 and (best is None or cuts[0] < best[0]):
                best = cuts + [i]
    if best is None:
        return None
    return [word[:best[0]] + word[a + 1:b] + word[best[-1] + 1:] for a, b in zip(best, best[1:])]


def _braces(word: str) -> list[Value]:
    """What the shell makes of an unquoted word. Too many words is a path not known."""
    if "{" in word and len(word) > _MAX_BRACE_LENGTH:
        return [None]
    done: list[Value] = []
    todo = [word]
    while todo:
        if len(done) + len(todo) > _MAX_BRACE_WORDS:
            return [None]
        current = todo.pop()
        split = _brace_split(current)
        if split is None:
            done.append(current)
        else:
            todo.extend(reversed(split))
    return done


def _env_dirs(options: list[Value]) -> list[Value]:
    """Each directory `env` moves to, in order: `-C d`, `-iC d`, `-Cd`, `--chdir d`, `--chdir=d`."""
    out: list[Value] = []
    for i, a in enumerate(options):
        if a is None:
            continue
        m = re.fullmatch(r"-[iv0]*C(.*)|--chdir(?:=(.*))?", a)
        if m:
            given = m.group(1) or m.group(2)
            out.append(given or (options[i + 1] if i + 1 < len(options) else None))
    return out


def _tar_short(args: list[Value]) -> list[tuple[str, Value]]:
    """Each short option of `tar` with its value: `-xC dir`, `-Cdir`, `-czfa.tgz`, and the
    old form with no dash, where the values follow in order (`xfC a.tar dir`)."""
    out: list[tuple[str, Value]] = []
    taken: set[int] = set()
    for i, a in enumerate(args):
        dashed = a is not None and a.startswith("-") and not a.startswith("--") and a != "-"
        if i in taken or a is None or not (dashed or (i == 0 and not a.startswith("-"))):
            continue
        word = a[1:] if dashed else a
        following = i + 1
        for k, letter in enumerate(word):
            if letter not in _TAR_VALUE_LETTERS:
                out.append((letter, None))
            elif dashed and word[k + 1:]:
                out.append((letter, word[k + 1:]))
                break
            else:
                out.append((letter, args[following] if following < len(args) else None))
                taken.add(following)
                following += 1
                if dashed:
                    break
    return out


# GNU ln's long options, and whether each takes a value.
_LN_LONG = {"--backup": False, "--directory": False, "--force": False, "--interactive": False, "--logical": False,
            "--no-dereference": False, "--no-target-directory": False, "--physical": False, "--relative": False,
            "--suffix": True, "--symbolic": False, "--target-directory": True, "--verbose": False}


def _ln_words(args: list[Value]) -> tuple[set[str], bool, Value, list[Value]]:
    """`ln`'s words as GNU reads them: the letters of its options (`--symbolic` as `s`,
    `--no-target-directory` as `T`), whether a folder is named for the links (`-t`) and which, and
    its operands. In a bundle, `-S` and `-t` take the rest of it or the next word as their value
    (`-st.`, `-St`); a long option by any start it alone has (`--target`)."""
    letters: set[str] = set()
    operands: list[Value] = []
    into_dir, target_dir = False, None
    rest = False
    i = 0
    while i < len(args):
        a = args[i]
        if rest or a is None or a == "-" or not a.startswith("-"):
            operands.append(a)
        elif a == "--":
            rest = True
        elif a.startswith("--"):
            option, eq, value = a.partition("=")
            starts = [o for o in _LN_LONG if o.startswith(option)]
            full = option if option in _LN_LONG else starts[0] if len(starts) == 1 else None
            if full is not None and _LN_LONG[full] and not eq:
                i += 1
                value = args[i] if i < len(args) else None
            if full == "--target-directory":
                into_dir, target_dir = True, value
            elif full == "--symbolic":
                letters.add("s")
            elif full == "--no-target-directory":
                letters.add("T")
        else:
            for k, letter in enumerate(a[1:], 1):
                if letter in "St":
                    if a[k + 1:]:
                        value = a[k + 1:]
                    else:
                        i += 1
                        value = args[i] if i < len(args) else None
                    if letter == "t":
                        into_dir, target_dir = True, value
                    break
                letters.add(letter)
        i += 1
    return letters, into_dir, target_dir, operands


# GNU tar's long options that take a value, also as `--name value`.
_TAR_LONG_VALUES = (
    "--file", "--directory", "--files-from", "--add-file", "--exclude", "--exclude-from", "--exclude-tag",
    "--exclude-tag-under", "--exclude-tag-all", "--exclude-ignore", "--exclude-ignore-recursive", "--transform",
    "--xform", "--owner", "--group", "--owner-map", "--group-map", "--mode", "--mtime", "--newer", "--after-date",
    "--newer-mtime", "--label", "--blocking-factor", "--record-size", "--tape-length", "--format", "--suffix",
    "--to-command", "--checkpoint-action", "--index-file", "--info-script", "--new-volume-script",
    "--listed-incremental", "--use-compress-program", "--rmt-command", "--rsh-command", "--volno-file", "--level",
    "--quoting-style", "--sort", "--warning", "--strip-components", "--pax-option", "--hole-detection",
    "--set-mtime-format", "--starting-file")
# Its options that take no value, or one only after `=`, and start as one above does.
_TAR_LONG_PLAIN = ("--checkpoint", "--backup", "--one-top-level", "--occurrence", "--atime-preserve",
                   "--exclude-vcs", "--exclude-vcs-ignores", "--exclude-caches", "--exclude-caches-all",
                   "--exclude-caches-under", "--exclude-backups")
_TAR_PACKS = ("--create", "--append", "--update", "--catenate", "--concatenate")


def _tar_members(args: list[Value]) -> tuple[list[tuple[Value, list[Value]]], bool]:
    """What `tar` is given to pack, each with the `-C` folders named before it, in order, and whether a
    list file (`-T`, `--files-from`) names more. Short options as `_tar_short` reads them; a long one
    not known to take a value takes none, so the word after it is read as one more thing packed."""
    members: list[tuple[Value, list[Value]]] = []
    folders: list[Value] = []
    listed = False
    taken: set[int] = set()
    rest = False
    for i, a in enumerate(args):
        if i in taken:
            continue
        if rest or a is None or a == "-" or not (a.startswith("-") or i == 0):
            members.append((a, list(folders)))
            continue
        if a == "--":
            rest = True
            continue
        if a.startswith("--"):
            option, eq, value = a.partition("=")
            starts = [v for v in _TAR_LONG_VALUES if v.startswith(option)]
            plain = [v for v in _TAR_LONG_PLAIN if v.startswith(option)]
            # one it alone starts (GNU stops on one that starts more), or written whole
            full = option if option in _TAR_LONG_VALUES else (
                starts[0] if len(option) > 4 and len(starts) == 1 and not plain else None)
            if full is None:
                continue
            if not eq:
                value = args[i + 1] if i + 1 < len(args) else None
                taken.add(i + 1)
            if full == "--directory":
                folders.append(value)
            elif full == "--files-from":
                listed = True
            elif full == "--add-file":
                members.append((value, list(folders)))
            continue
        dashed = a.startswith("-")
        word = a[1:] if dashed else a
        following = i + 1
        for k, letter in enumerate(word):
            if letter not in _TAR_VALUE_LETTERS:
                continue
            if dashed and word[k + 1:]:
                value = word[k + 1:]
            else:
                value = args[following] if following < len(args) else None
                taken.add(following)
                following += 1
            if letter == "C":
                folders.append(value)
            elif letter == "T":
                listed = True
            if dashed:
                break
    return members, listed


def _option_values(args: list[Value], names: tuple[str, ...]) -> list[Value]:
    """The values of an option: `-C dir`, `-Cdir`, `--directory dir`, `--directory=dir`."""
    out: list[Value] = []
    for i, a in enumerate(args):
        if a is None:
            continue
        for n in names:
            if a == n:
                out.append(args[i + 1] if i + 1 < len(args) else None)
            elif a.startswith(n + "=") if n.startswith("--") else a.startswith(n):
                out.append(a[len(n) + n.startswith("--"):])
    return out


def _operands(args: list[Value], takes_value: frozenset[str] | set[str] = frozenset()) -> list[Value]:
    out: list[Value] = []
    skip = False
    after_dashdash = False
    for a in args:
        if skip:
            skip = False
            continue
        if after_dashdash:
            out.append(a)
        elif a == "--":
            after_dashdash = True
        elif a is not None and a.startswith("-") and a != "-":
            if a in takes_value:
                skip = True
        else:
            out.append(a)
    return out


def _sed_words(args: list[Value], posix: bool = False) -> tuple[list[tuple[str, Value]], list[Value], Optional[str]]:
    """GNU sed's reading of its words, options after the operands too (`posix`: up to the first operand, as
    with POSIXLY_CORRECT set): the scripts given with `-e` or `--expression` (`("e", script)`) and the script
    files given with `-f` or `--file` (`("f", path)`) in the order given (attached or the next word, a long
    name cut short), the operands (the first is the script when there is neither), and the backup suffix
    when a file is edited in place (`-i`, `-ni`, `-i.bak`, `--in-place=.bak`, macOS sed's `-I`; "": no
    backup), else None."""
    chunks: list[tuple[str, Value]] = []
    operands: list[Value] = []
    in_place: Optional[str] = None
    i = 0
    while i < len(args):
        a = args[i]
        i += 1
        if a is None or a == "-" or not a.startswith("-"):
            operands.append(a)
            if posix:
                operands += args[i:]
                break
        elif a == "--":
            operands += args[i:]
            break
        elif a.startswith("--"):
            name, eq, value = a[2:].partition("=")
            kind = "e" if name and "expression".startswith(name) else \
                "f" if len(name) >= 2 and "file".startswith(name) else None  # `--f` is follow-symlinks too
            if kind is not None:
                if not eq:
                    value, i = (args[i] if i < len(args) else None), i + 1
                chunks.append((kind, value))
            elif name and "line-length".startswith(name) and not eq:
                i += 1
            elif name and "in-place".startswith(name):
                in_place = value if eq else ""
        else:
            for j, c in enumerate(a[1:], 1):
                if c in "ef":
                    value = a[j + 1:]
                    if not value:
                        value, i = (args[i] if i < len(args) else None), i + 1
                    chunks.append((c, value))
                    break
                if c == "l":  # `-l N`: the line length
                    i += 0 if a[j + 1:] else 1
                    break
                if c in "iI":  # GNU: the rest of the word is the backup suffix
                    in_place = a[j + 1:]
                    break
    return chunks, operands, in_place


def _bsd_sed_words(args: list[Value]) -> Optional[tuple[list[tuple[str, Value]], list[Value], Optional[str]]]:
    """macOS sed's reading of its words (getopt `EI:ae:f:i:lnru`, which stops at the first operand), in the
    shape of `_sed_words`. `-e`, `-f`, `-i` and `-I` take the rest of the word or else the next word (`-i ''`,
    `-ni .bak`: `-i` alone takes the script as its suffix). None: a long option, which macOS sed does not take."""
    chunks: list[tuple[str, Value]] = []
    in_place: Optional[str] = None
    i = 0
    while i < len(args):
        a = args[i]
        if a is None or a == "-" or not a.startswith("-"):
            break
        i += 1
        if a == "--":
            break
        if a.startswith("--"):
            return None
        for j, c in enumerate(a[1:], 1):
            if c in "efiI":
                value = a[j + 1:]
                if not value:
                    value, i = (args[i] if i < len(args) else None), i + 1
                if c in "ef":
                    chunks.append((c, value))
                else:
                    in_place = value or ""
                break
    return chunks, list(args[i:]), in_place


def _sed_script_effects(script: str, gnu: bool) -> list[tuple[str, str]]:
    """What sed may write or run with the script (`_sed_effects`), read both ways a bracket expression in a
    regex may be taken (`[/]`: one whole in macOS sed and GNU sed 4.9, not in older GNU sed). macOS sed has no
    `e`; `gnu`: GNU sed may read the script."""
    effects = (_sed_effects(script, brackets=True) or []) + (_sed_effects(script) or [])
    return [e for e in dict.fromkeys(effects) if gnu or e[0] != "e"]


def _sed_effects(script: str, brackets: bool = False) -> Optional[list[tuple[str, str]]]:
    """What a sed script writes, reads or runs, read GNU sed's way: `("w", file)` for `w`, `W` and the `w`
    flag of `s`, `("r", file)` for `r` and `R`, `("e", command)` for `e` (empty: a line of the input is
    run), `("e", "")` for the `e` flag of `s`. None: a script sed would not take, so runs none of.
    `brackets`: a bracket expression in a regex (an address, or what `s` looks for) is read whole, the
    delimiter inside it taken as itself, as macOS sed and GNU sed 4.9 do."""
    out: list[tuple[str, str]] = []
    n, i = len(script), 0

    def line_end(k: int) -> int:
        e = script.find("\n", k)
        return n if e < 0 else e

    def bracket(k: int) -> Optional[int]:
        """Past the bracket expression begun at k (`[^]a]`, `[[:alpha:]/]`); a backslash in it is itself."""
        k += 1
        if k < n and script[k] == "^":
            k += 1
        if k < n and script[k] == "]":
            k += 1
        while k < n and script[k] != "]":
            if script[k] == "\n":
                return None
            if script[k] == "[" and k + 1 < n and script[k + 1] in ".:=":
                end = script.find(script[k + 1] + "]", k + 2)
                if end < 0 or "\n" in script[k:end]:
                    return None
                k = end + 2
            else:
                k += 1
        return k + 1 if k < n else None

    def past(k: int, d: str, regex: bool = False) -> Optional[int]:
        """Past the delimiter `d` closing a regex or replacement begun at k (a backslash takes the next
        character with it; a line break before the delimiter is not taken)."""
        while k < n:
            if script[k] == "\\":
                k += 2
            elif regex and brackets and script[k] == "[" and d != "[":
                k = bracket(k)
                if k is None:
                    return None
            elif script[k] == d:
                return k + 1
            elif script[k] == "\n":
                return None
            else:
                k += 1
        return None

    def address(k: int) -> Optional[int]:
        """Past one address at k (k itself when there is none); None for one sed would not take."""
        if script[k].isdigit():
            while k < n and (script[k].isdigit() or script[k] == "~"):
                k += 1
            return k
        if script[k] == "$":
            return k + 1
        if script[k] in "/\\":
            if script[k] == "\\":
                if k + 1 >= n or script[k + 1] in "\n\\":
                    return None
                d, k = script[k + 1], k + 2
            else:
                d, k = "/", k + 1
            k = past(k, d, regex=True)
            while k is not None and k < n and script[k] in "IM":
                k += 1
            return k
        return k

    def failed() -> Optional[list[tuple[str, str]]]:
        """sed opens (and empties) a file to write when it reads the command, so one named before the part
        it does not take is written all the same; nothing runs."""
        return [e for e in out if e[0] == "w"] or None

    space, blank = " \t\n\v\f\r", " \t\v\f\r"  # C's isspace, and the same but a line break
    while i < n:
        if script[i] in space or script[i] == ";":
            i += 1
            continue
        if script[i] == "#":
            i = line_end(i)
            continue
        start, i = i, address(i)
        if i is None:
            return failed()
        if i > start:
            j = i
            while j < n and script[j] in blank:
                j += 1
            if j < n and script[j] == ",":
                j += 1
                while j < n and script[j] in blank:
                    j += 1
                if j < n and script[j] in "+~":
                    j += 1
                    k = j
                    while j < n and script[j].isdigit():
                        j += 1
                    if j == k:
                        return failed()
                    i = j
                else:
                    if j >= n or (k := address(j)) is None or k == j:
                        return failed()
                    i = k
        while i < n and (script[i] in blank or script[i] == "!"):
            i += 1
        if i >= n:
            return failed()
        cmd, i = script[i], i + 1
        if cmd == "#":  # GNU sed takes `!#…` as a comment too
            i = line_end(i)
            continue
        if cmd in "lLqQ":
            while i < n and script[i] in blank:
                i += 1
            while i < n and script[i].isdigit():
                i += 1
        elif cmd in ":btTv":  # a label ends at a blank, `;`, `}` or `#` (GNU sed 4.3 on; `\f` is in it), and a
            while i < n and script[i] in " \t":  # command may follow it
                i += 1
            while i < n and script[i] not in " \t\n;}#":
                i += 1
            continue
        elif cmd in "aice":  # its text to the end of the line; a backslash takes a line break with it
            start = i
            while i < n and script[i] != "\n":
                i += 2 if script[i] == "\\" else 1
            if cmd == "e":  # GNU sed runs the text of `e` read as that of `a` (`_sed_text`); as written too
                lead = script[start:i].lstrip(" \t")  # `e\X…`: the backslash dropped, then read
                text = _sed_text(lead[1:] if lead[:1] == "\\" and lead[1:2] not in ("", "\n") else lead).strip()
                out.append(("e", text))
                if (written := script[start:i].replace("\\\n", "\n").strip()) != text:
                    out.append(("e", written))
        elif cmd in "rRwW":
            e = line_end(i)
            out.append(("w" if cmd in "wW" else "r", script[i:e].lstrip(" \t")))
            i = e
        elif cmd in "sy":
            if i >= n or script[i] in "\n\\":
                return failed()
            d = script[i]
            i = past(i + 1, d, regex=cmd == "s")
            i = None if i is None else past(i, d)
            if i is None:
                return failed()
            while cmd == "s" and i < n:
                if script[i] in "gpiImM0123456789" or script[i] in blank:  # GNU sed takes blanks between flags
                    i += 1
                elif script[i] == "e":
                    out.append(("e", ""))
                    i += 1
                elif script[i] == "w":
                    e = line_end(i + 1)
                    out.append(("w", script[i + 1:e].lstrip(" \t")))
                    i = e
                else:
                    break
        elif cmd not in "{}=dDgGhHnNpPxzF":
            return failed()
        if cmd == "{":
            continue
        while i < n and script[i] in blank:
            i += 1
        if i < n and script[i] not in ";\n}#":
            return failed()
    return out


def _sed_text(raw: str) -> str:
    """Text as GNU sed reads that of `a`, `i`, `c` and `e`: a backslash and a line break is the line break,
    `\\n` `\\t` `\\a` `\\f` `\\v` `\\r` those characters, `\\cX` control-X, `\\dNNN` `\\oNNN` `\\xHH` a character by
    number, and a backslash before anything else is dropped (`\\\\` is one backslash)."""
    out: list[str] = []
    named = {"n": "\n", "t": "\t", "a": "\a", "f": "\f", "v": "\v", "r": "\r"}
    numbers = {"d": (10, 3, "0123456789"), "o": (8, 3, "01234567"), "x": (16, 2, "0123456789abcdefABCDEF")}
    i, n = 0, len(raw)
    while i < n:
        c = raw[i]
        if c != "\\" or i + 1 >= n:
            out.append(c)
            i += 1
            continue
        d = raw[i + 1]
        if d in named:
            out.append(named[d])
            i += 2
        elif d == "c" and i + 2 < n:
            out.append(chr(ord(raw[i + 2].upper()) ^ 0x40))
            i += 3
        elif d in numbers:
            base, most, digits = numbers[d]
            j = i + 2
            while j < n and j < i + 2 + most and raw[j] in digits:
                j += 1
            out.append(chr(int(raw[i + 2:j], base) % 256) if j > i + 2 else d)
            i = j if j > i + 2 else i + 2
        else:
            out.append(d)
            i += 2
    return "".join(out)


def _piped_commands(root: Node) -> set:
    """Ids of the commands that read the output of another one: in a stage
    after the first of a pipeline, or the first after a heredoc start
    (`cat <<EOF | ssh h`), as `_pipeline` reads the stages it calls fed;
    a command in a group or subshell there too (`cat x | (cd /tmp && ssh h)`).
    One walk of the line, so a long line is not climbed once per command."""
    ids: set = set()
    for line in _walk(root):
        if line.type != "pipeline":
            continue
        stages = list(line.named_children)
        after_heredoc = line.parent is not None and line.parent.type == "heredoc_redirect"
        for stage in stages if after_heredoc else stages[1:]:
            ids.update(n.id for n in _walk(stage) if n.type == "command")
    return ids


def _positional(args: list[Value]) -> list[Value]:
    return [a for a in args if a is None or not a.startswith("-")]


def _code_or_file(name: str, args: list[Value], rules: CommandRules) -> bool:
    """True when the interpreter is told what to run, so stdin is data.
    `bash /dev/stdin`, `bash -s arg` and `pwsh -c -` still run stdin."""
    code = _code_on_line(name, args, rules)
    if code is not None:
        return not (name in ("pwsh", "powershell") and code[1] == "-")
    if name in rules.shells and any(a is not None and re.fullmatch(r"-[A-Za-z]*s[A-Za-z]*", a) for a in args):
        return False
    at = _first_operand(name, args, rules)
    return at is not None and args[at] not in _STDIN_FILES


def _first_operand(name: str, args: list[Value], rules: CommandRules) -> Optional[int]:
    """The first word that is not an option or an option's value
    (`bash -euo pipefail x.sh`: `x.sh`, not `pipefail`)."""
    i = 0
    while i < len(args):
        a = args[i]
        if a == "--":
            return i + 1 if i + 1 < len(args) else None
        if a is not None and (a.startswith("-") or name in rules.shells and a.startswith("+")):
            i += 2 if _takes_value(name, a, rules) else 1
            continue
        return i
    return None


def _takes_value(name: str, flag: str, rules: CommandRules) -> bool:
    """The interpreter option's value is the next word (`-o pipefail`, `-W ignore`)."""
    if flag in _SCRIPT_VALUE_FLAGS.get(name, frozenset()):
        return True
    return name in rules.shells and (flag in _SHELL_VALUE_FLAGS or flag in ("--rcfile", "--init-file")
                                     or re.fullmatch(r"[-+][A-Za-z]*[oO]", flag) is not None)


_STDIN_FILES = frozenset({"/dev/stdin", "/dev/fd/0", "/proc/self/fd/0"})


# ── a file the line downloads ───────────────────────────────────────────────
# Kept in code, not in the rule values: a signed bundle stands in for those
# whole, and this is how two programs are read, not a list to tune.
_FETCHERS = frozenset({"curl", "wget"})
_CURL_VALUE_LETTERS = "AbcCdDeEFHKmoPQrtTuUwxXyYz"  # short options that take a value
_CURL_VALUE_WORDS = frozenset({
    "--max-time", "--connect-timeout", "--retry", "--retry-delay", "--retry-max-time", "--header",
    "--data", "--data-raw", "--data-binary", "--data-urlencode", "--json", "--form", "--form-string",
    "--user", "--user-agent", "--request", "--proxy", "--cacert", "--cert", "--key", "--referer",
    "--cookie", "--cookie-jar", "--write-out", "--range", "--limit-rate", "--config", "--upload-file",
    "--resolve", "--interface", "--oauth2-bearer", "--proto", "--ciphers", "--dump-header",
    "--stderr", "--trace", "--trace-ascii", "--netrc-file", "--unix-socket", "--speed-limit", "--speed-time",
})
_WGET_VALUE_LETTERS = "oaiBtOTwQPUlARDIXe"
_WGET_VALUE_WORDS = frozenset({
    "--output-file", "--append-output", "--input-file", "--base", "--tries", "--timeout", "--wait",
    "--quota", "--user-agent", "--header", "--level", "--accept", "--reject", "--domains",
    "--include-directories", "--exclude-directories", "--execute", "--user", "--password",
    "--post-data", "--post-file", "--limit-rate", "--load-cookies", "--save-cookies", "--referer",
    "--ca-certificate", "--certificate", "--private-key", "--method", "--body-data", "--body-file",
})
# Options whose next word is their value, not the script (`python -W ignore x.py`).
_SCRIPT_VALUE_FLAGS = {
    "python": frozenset({"-W", "-X", "--check-hash-based-pycs"}),
    "python3": frozenset({"-W", "-X", "--check-hash-based-pycs"}),
    "node": frozenset({"-r", "--require", "--import", "--loader", "--experimental-loader",
                       "--conditions", "-C", "--env-file", "--title"}),
    "ruby": frozenset({"-I", "-r", "-C", "-E", "-K", "-x"}),
    "perl": frozenset({"-I", "-M", "-m", "-x"}),
    "php": frozenset({"-c", "-d", "-z", "-t", "-S"}),
    "deno": frozenset({"-c", "--config", "--import-map", "--lock", "--cert", "--location", "--seed",
                       "--env-file", "--reload", "-r"}),
    "bun": frozenset({"-c", "--config", "--cwd", "--env-file", "--preload", "-r", "--tsconfig-override"}),
}
# Options that only check the file for mistakes.
_CHECK_ONLY = {
    "node": frozenset({"--check", "-c"}), "php": frozenset({"-l", "--syntax-check"}),
    "ruby": frozenset({"-c", "-wc"}), "perl": frozenset({"-c", "-wc"}),
}
# powershell.exe options that take a value (any start of the name is accepted), with their short forms.
_POWERSHELL_VALUE_NAMES = (  # (name, fewest letters that still mean it)
    ("executionpolicy", 2), ("ep", 2), ("windowstyle", 1), ("version", 1), ("configurationname", 3),
    ("workingdirectory", 2), ("wd", 2), ("inputformat", 2), ("if", 2), ("outputformat", 1), ("of", 2),
    ("psconsolefile", 2), ("custompipename", 2), ("settingsfile", 2), ("encodedarguments", 8), ("ea", 2),
)
# PowerShell takes these as the dash of an option too (`–Command`, `—ec`).
_PS_DASHES = "–—―"
_INTERPRETER_NAMES = re.compile(r"^(python|pypy|ruby|perl|php|lua|node)[\d.]+$")  # python3.12, node18
# Opening one of these runs nothing of its own.
_DOCUMENT = re.compile(r"(?i)\.(png|jpe?g|gif|bmp|svg|webp|ico|tiff?|heic|pdf|html?|txt|md|csv|tsv|json|ya?ml|xml|log|"
                       r"docx?|xlsx?|pptx?|epub|mp[34]|mov|avi|mkv|wav|flac|zip|tar|gz|tgz|7z)$")
_FETCHED_MOST = 64   # downloads kept for one line; past that the line is not followed further
_WRITTEN_MOST = 1024  # texts kept that one line writes to files (`_note_written`); past it a script run asks
# What a command's output may be part of, up to the redirect on it (`_Judge._group_redirects`)
_GROUPS = frozenset({"list", "pipeline", "negated_command", "compound_statement", "subshell", "do_group",
                     "for_statement", "c_style_for_statement", "while_statement", "if_statement", "elif_clause",
                     "else_clause", "case_item", "case_statement", "redirected_statement"})
# `if exist x …`, `if not defined d …`, `if errorlevel 1 …`, `if /i a==b …` in a batch file: the command after it
_BATCH_IF = re.compile(r'(?i)if\s+(?:/i\s+)?(?:not\s+)?(?:exist\s+(?:"[^"]*"|\S+)|defined\s+\S+|errorlevel\s+\d+'
                       r'|(?:"[^"]*"|\S+)\s*==\s*(?:"[^"]*"|\S+))\s+(.+)$')
_FOLDERS_MOST = 32   # folders a relative name is tried in
_LOOKS_MOST = 200    # redirects and `tee`s of one line that are looked through for a download
_SCRIPTS_MOST = 8    # looks on disk for the shell scripts of one line
_NO_FILE = object()  # `_Judge.task_files`: no file at that path
_SCRIPT_FOLDERS_MOST = 4  # folders a script's name is looked for in
_SCRIPT_SECONDS = 1.0  # for reading all the scripts of one line; past it a script left to read asks
def _run_powershell(inner: "_Judge", text: str, parse: Optional[Callable]) -> None:
    """A `.ps1` script's text, judged as a PowerShell line typed in its folder."""
    from boxdawn_guard import powershell_guard  # it imports this module
    known = {k.lower(): v for k, v in inner.known_env.items()}

    def read(parse: Callable) -> None:
        inner.ps_parse = parse
        powershell_guard._PowerShell(inner, parse, known, inner.home).run(text, 0)
    if parse is not None:  # run by a PowerShell line: its own two readings
        read(parse)
    else:
        inner._read_powershell_twice(read)


_BASH_LIKE = frozenset({"sh", "bash", "zsh", "dash", "ksh", "ash"})  # a script of theirs reads as bash
# Commands that hand their stdin to a command on another machine or in a container.
_STDIN_TO_REMOTE = frozenset({"ssh", "sshpass", "docker", "podman", "docker-compose", "podman-compose", "kubectl"})
_SCRIPT_BYTES_MOST = 32 * 1024  # a longer script is not read
_SCRIPT_REASONS_MOST = 3  # what a script would have refused, shown
_MAKE_TARGETS_MOST = 16  # targets of one `make` whose recipes are read
_MAKE_LINES_MOST = 64    # recipe lines of one `make` that are read
_PACKAGE_SCRIPTS_MOST = 12  # package scripts of one `npm run x` that are read, with the ones they run
_PACKAGE_UP_MOST = 8     # folders above the current one looked in for `package.json`
_PACKAGE_RUNNERS = frozenset({"npm", "yarn", "pnpm", "bun"})
_NPM_SCRIPT_WORDS = {"test": "test", "t": "test", "tst": "test", "start": "start", "stop": "stop",
                     "restart": "restart"}  # `npm test` runs the `test` script
# Their own commands, not a package script of that name (`yarn add`, `pnpm install`, `bun test`).
_RUNNER_OWN = {
    "yarn": frozenset("""add audit autoclean bin cache check config constraints create dedupe dlx exec explain
        generate-lock-entry global help import info init install link list licenses login logout node npm outdated
        owner pack patch patch-commit plugin policies publish rebuild remove search set stage tag team unlink
        unplug up upgrade upgrade-interactive version versions why workspace workspaces""".split()),
    "pnpm": frozenset("""add audit bin config create deploy dlx doctor env exec fetch i import init install
        install-test it licenses link list ln ls outdated pack patch patch-commit prune publish rb rebuild remove
        rm root server setup store un uninstall unlink up update why""".split()),
    "bun": frozenset("""add a audit build create c exec info init install i link outdated patch pm publish
        remove rm repl test unlink update upgrade why x""".split()),
}
_RUNNER_VALUE_OPTIONS = frozenset({"--prefix", "--workspace", "-w", "--loglevel", "--userconfig", "--cache",
                                   "--registry", "--script-shell", "--cwd", "--dir", "-C", "--filter", "-F",
                                   "--tag", "--otp", "--access", "--scope", "--globalconfig", "--node-options",
                                   "--include", "--omit", "--install-strategy", "--before", "--shell",
                                   "--modules-folder", "--network-timeout", "--mutex", "--reporter", "--store-dir"})
# What installing runs of the package's own scripts (`npm install`, `npm ci`, `yarn`, `pnpm i`, `bun install`
# with no package named), and npm's other commands that run some.
_INSTALL_SCRIPTS = ("preinstall", "install", "postinstall", "prepublish", "preprepare", "prepare", "postprepare")
_NPM_INSTALLS = frozenset("""install i in ins inst insta instal isnt isnta isntal isntall add ci clean-install ic
    install-clean isntall-clean""".split())
_NPM_INSTALL_TESTS = frozenset("it install-test cit install-ci-test clean-install-test sit".split())
_NPM_LIFECYCLES = {"pack": ("prepack", "prepare", "postpack"),
                   "publish": ("prepublishOnly", "prepack", "prepare", "postpack", "publish", "postpublish"),
                   "version": ("preversion", "version", "postversion")}
_TASKS_SEEN_MOST = 16  # `make` and package-runner calls taken from one recipe or package script
_TASK_DEPTH_MOST = 3   # calls inside calls that are read (`npm run ci` → `npm test` → `make check`)
_MAKE_EXPAND_MOST = 256 * 1024  # characters one `make`'s values may come to, worked out
_MAKE_INCLUDES_MOST = 8  # files one `make` reads through `include`
# make's own values for a few names a makefile uses without setting them (`$(RM) -r build`)
_MAKE_DEFAULTS = {"RM": "rm -f", "AR": "ar", "CC": "cc", "CXX": "g++", "CPP": "cc -E", "SHELL": "/bin/sh"}
_MAKE_NAME = re.compile(r"[A-Za-z_][\w.-]*")


def _task_name(name: str) -> Optional[str]:
    """"make" (also `gmake`, `mingw32-make`) or the package runner a command's name is, or None."""
    name = re.sub(r"(?i)\.(cmd|bat|ps1|exe)$", "", name).lower()
    if name in ("make", "gmake", "mingw32-make"):
        return "make"
    return name if name in _PACKAGE_RUNNERS else None


# npm packages whose command deletes the paths it is given (`del-cli` installs `del` as well), and `shx`, whose
# `rm` is `rm`: run by name (`rimraf dist`, `node_modules/.bin/rimraf dist`) or through a package runner.
_DELETE_TOOLS = frozenset({"rimraf", "del", "del-cli", "shx"})
_DELETE_RUNNERS = frozenset({"npx", "pnpx", "bunx", "npm", "pnpm", "yarn", "bun", "corepack"})
_RUNS_A_PACKAGE = frozenset({"exec", "exe", "x", "dlx", "run", "run-script", "rum", "urn"})
# A runner's own commands that name packages without running them (`npm i rimraf`, `yarn add del-cli`)
_NAMES_PACKAGES = (_NPM_INSTALLS | _NPM_INSTALL_TESTS | frozenset().union(*_RUNNER_OWN.values()) | frozenset("""
    uninstall unlink remove rm r un update up upgrade udpate link ln outdated ls list ll la why explain view v info
    show audit dedupe ddp prune pack publish unpublish search s se find fund docs home repo bugs owner dist-tag
    deprecate access team cache config get set init create help pkg query star unstar""".split())) \
    - _RUNS_A_PACKAGE - {"workspace", "workspaces"}
_MOVES_TO = frozenset({"-C", "--dir", "--cwd", "--prefix"})  # the folder a runner runs in
# One of them where a shell line starts a command (`concurrently 'tsc && rimraf x'`), not a word inside other code
_DELETE_WORD = re.compile(r"(?:^|[;&|(){}\n`!]|\b(?:then|do|else|time|env|exec|nohup|command|xargs|sudo))\s*"
                          r"(?:\w+=\S*\s+)*(?:\S*/)?(rimraf|del|del-cli|shx)(@\S*)?(?=\s|$)", re.I)


def _tool_name(word: Value) -> Value:
    """A package's command as it is named: `rimraf@5`, `rimraf.cmd`, `node_modules/.bin/RIMRAF`, and a package
    given by its address (`isaacs/rimraf#v5`, `git+https://…/rimraf.git`, `…/rimraf-5.0.10.tgz`) are `rimraf`."""
    if word is None:
        return None
    name = posixpath.basename(re.sub(r"#.*", "", word.replace("\\", "/")).rstrip("/")).lower()
    name = re.sub(r"^[a-z+]+:", "", name)  # `npm:rimraf@5`, `file:rimraf`
    name = re.sub(r"(\.git|-\d[\w.+-]*\.(tgz|tar\.gz)|\.tgz|\.tar\.gz|\.cmd|\.ps1|\.bat|\.exe)$", "", name)
    return name if name.startswith("@") else name.split("@", 1)[0]


def _package_commands(runner: str, args: list[Value], tools=_DELETE_TOOLS) -> list[tuple[str, list[Value]]]:
    """Each delete tool a package runner may run, with the words it gets (`npx -y rimraf x`, `pnpm dlx del-cli x`,
    `npm exec -- rimraf x`, `yarn rimraf x`, `corepack pnpm dlx rimraf x`). Every word that names one counts, so an
    option of the runner taking a value does not hide it (`npx -p shx shx rm x`, `npm --color always exec …`).
    `tools`: other programs to look for in their place."""
    if runner in ("npx", "pnpx", "bunx"):
        return [(_tool_name(w), args[i + 1:]) for i, w in enumerate(args)
                if w is not None and not w.startswith("-") and _tool_name(w) in tools]
    found: list[tuple[str, list[Value]]] = []
    at = 0
    while at < len(args):
        w, at = args[at], at + 1
        if w is None or w.startswith("-"):
            at += w in _RUNNER_VALUE_OPTIONS
            continue
        sub = w.lower()
        if runner == "corepack" and _tool_name(sub) in _DELETE_RUNNERS - {"corepack"}:
            return _package_commands(_tool_name(sub), args[at:], tools)
        if sub in _NAMES_PACKAGES:
            break  # `npm i rimraf`, `yarn workspace web add rimraf`
        if sub in _RUNS_A_PACKAGE:
            return found + _package_commands("npx", args[at:], tools)
        if sub == "workspace":
            at += 1  # `yarn workspace NAME …`
        elif runner != "npm" and _tool_name(sub) in tools:  # `yarn rimraf x`: its bin
            found.append((_tool_name(sub), args[at:]))
    return found


def _runner_dirs(args: list[Value]) -> list[Value]:
    """The folders a package runner is told to run in (`pnpm -C ..`, `yarn --cwd=x`, `npm --prefix x`)."""
    out: list[Value] = []
    for i, a in enumerate(args):
        if a in _MOVES_TO:
            out.append(args[i + 1] if i + 1 < len(args) else None)
        elif a is not None and "=" in a and a.split("=", 1)[0] in _MOVES_TO:
            out.append(a.split("=", 1)[1])
    return out


def _runner_lines(runner: str, args: list[Value]) -> list[str]:
    """Shell lines a package runner runs: `npx -c LINE`, `npm exec --call=LINE`, `pnpm exec -c LINE`,
    `yarn exec LINE`, and a word where one of the delete tools starts a command (`concurrently 'rimraf x'`)."""
    lines: list[Value] = []
    for i, a in enumerate(args):
        if a in ("-c", "--call", "--shell-mode"):
            lines.append(args[i + 1] if i + 1 < len(args) else None)
        elif a is not None and a.startswith("--call="):
            lines.append(a[len("--call="):])
        elif a is not None and re.search(r"\s", a) and _DELETE_WORD.search(a):
            lines.append(a)
    lowered = [None if a is None else a.lower() for a in args]
    if runner == "yarn" and "exec" in lowered and None not in args[lowered.index("exec") + 1:]:
        lines.append(" ".join(args[lowered.index("exec") + 1:]))
    return [line for line in dict.fromkeys(lines) if line]


class _MakeBudget:
    """What working out one `make`'s values may take: past the time for the line's scripts, or
    past `_MAKE_EXPAND_MOST` characters, `_OutOfTime` (the line asks, `script.too_slow`)."""

    def __init__(self, deadline: float) -> None:
        self.deadline, self.left = deadline, _MAKE_EXPAND_MOST

    def spend(self, size: int) -> None:
        self.left -= size + 1
        if self.left < 0:
            raise _OutOfTime
        self.check()

    def check(self) -> None:
        """`_OutOfTime` past the time for the line's scripts (`_TooLong` past the line's)."""
        if self.deadline and time.monotonic() > self.deadline:
            raise _OutOfTime
        _on_time()


def _make_call(args: list[Value]) -> Optional[tuple[list[str], list[str], list[str], dict[str, str]]]:
    """`make`'s arguments: the folders (`-C`), makefiles (`-f`), targets and variables given.
    None when nothing is to be read: a dry run or a question (`-n`, `-q`, `-t`), code given on
    the line (`--eval`), only its version or help, or a word known only at run time."""
    folders: list[str] = []
    files: list[str] = []
    targets: list[str] = []
    assigns: dict[str, str] = {}
    i = 0
    while i < len(args):
        a = args[i]
        i += 1
        if a is None:
            return None
        if a.startswith("--"):
            key, eq, val = a.partition("=")
            if key in ("--just-print", "--dry-run", "--recon", "--question", "--touch", "--eval",
                       "--version", "--help"):
                return None
            if key in ("--directory", "--file", "--makefile", "--include-dir", "--old-file", "--assume-old",
                       "--what-if", "--new-file", "--assume-new"):
                if not eq:
                    if i >= len(args) or args[i] is None:
                        return None
                    val, i = args[i], i + 1
                if key == "--directory":
                    folders.append(val)
                elif key in ("--file", "--makefile"):
                    files.append(val)
            elif key in ("--jobs", "--load-average", "--max-load") and not eq and i < len(args) and (
                    args[i] or "").replace(".", "").isdigit():
                i += 1
            continue
        if a.startswith("-") and len(a) > 1:
            for at, c in enumerate(a[1:], 2):
                if c in "nqtvh":
                    return None
                if c in "CfIoW":  # their value, joined or next
                    val = a[at:]
                    if not val:
                        if i >= len(args) or args[i] is None:
                            return None
                        val, i = args[i], i + 1
                    if c == "C":
                        folders.append(val)
                    elif c == "f":
                        files.append(val)
                    break
                if c in "jlO":  # a value joined, or (`-j 4`) a number next
                    if not a[at:] and c != "O" and i < len(args) and (args[i] or "").replace(".", "").isdigit():
                        i += 1
                    break
            continue
        assign = re.match(r"([A-Za-z_][\w.-]*)\s*(?:[:+?!]|::)?=(.*)", a, re.S)
        if assign:
            assigns[assign.group(1)] = assign.group(2)
            continue
        targets.append(a)
    return folders, files, targets, assigns


def _make_recipe_lines(text: str, targets: list[str], assigns: dict[str, str], where: str,
                       budget: _MakeBudget, include: Callable[[str], Optional[str]]) -> list[str]:
    """The recipes `make` runs for `targets` (none: `.DEFAULT_GOAL`, or the first target) and
    what they need first, each as the shell gets it: one text for each recipe line (a canned
    recipe's lines each on their own), or for each recipe under `.ONESHELL`. The rules in both
    branches of a conditional are read, and the variables are put in twice, each line judged
    with each: as the first branch of each conditional sets them, and as its other branches do
    (or none, with no `else`). A value known only as `make` runs (a function) is left for the
    shell as one it does not know, and a variable not set in the file as the environment's
    (`$(HOME)` is `${HOME}`) or `make`'s own (`$(RM)`)."""
    rules: dict[str, tuple[list[str], list[str]]] = {}  # target: what it needs, its recipe lines
    patterns: list[str] = []  # targets with a `%`
    target_vars: dict[str, dict[str, str]] = {}  # `x: VAR = value`
    # each variable's value with each conditional's first branch taken, and with its others (None:
    # known only as make runs)
    views: tuple[dict, dict] = ({}, {})
    branches: list[int] = []  # for each conditional the line is in, which branch (0: the first)
    first = goal = None
    prefix, oneshell, includes = "\t", False, 0
    define: Optional[tuple[str, str, list[str]]] = None
    current: Optional[list[str]] = None
    lines = text.replace("\r\n", "\n").split("\n")
    i = 0
    while i < len(lines):
        budget.check()
        line = lines[i]
        i += 1
        taken = (True, True) if not branches else (branches[-1] == 0, branches[-1] > 0)
        while line.endswith("\\") and i < len(lines):  # `\` at the end joins the next line
            line += "\n" + (lines[i][len(prefix):] if lines[i].startswith(prefix) else lines[i])
            i += 1
        if define is not None:
            if re.match(r"\s*endef\b", line):
                _make_set(views, define[0], define[1], "\n".join(define[2]), budget, taken)
                define = None
            else:
                define[2].append(line)
            continue
        if line.startswith(prefix):
            if current is not None and line[len(prefix):].strip():
                for target in current:
                    rules[target][1].append(line[len(prefix):])
            continue
        logical = re.sub(r"\\\n\s*", " ", line.split("#", 1)[0]).strip()
        if not logical:
            continue  # a blank or comment line does not end a rule's recipe
        named = re.match(r"(?:override\s+|export\s+)*define\s+([^\s=]+)\s*([:+?!]*=)?\s*$", logical)
        if named:
            define, current = (named.group(1), named.group(2) or "=", []), None
            continue
        directive = re.match(r"(ifeq|ifneq|ifdef|ifndef|else|endif)\b", logical)
        if directive:
            if directive.group(1) == "endif":
                branches[-1:] = []
            elif directive.group(1) == "else":  # `else ifeq …` too: the next branch of the same one
                branches[-1:] = [b + 1 for b in branches[-1:]]
            else:
                branches.append(0)
            continue
        current = None
        read = re.match(r"(?:-include|sinclude|include)\s+(.*)", logical)
        if read:
            for file_name in _make_expand(read.group(1), views[1], {}, 0, budget).split():
                if includes >= _MAKE_INCLUDES_MOST:
                    break
                includes += 1
                got = include(file_name)
                if got is not None:
                    lines[i:i] = got.replace("\r\n", "\n").split("\n")
            continue
        special = re.fullmatch(r"(?:override\s+)?(\.RECIPEPREFIX|\.DEFAULT_GOAL)\s*(?::{1,3}=|\?=|\+=|=)\s*(.*)",
                               logical, re.S)
        if special:
            value = _make_expand(special.group(2), views[1], {}, 0, budget).strip()
            if special.group(1) == ".RECIPEPREFIX":
                prefix = value[:1] or "\t"
            else:
                goal = value.split()[0] if value else None
            continue
        assign = re.fullmatch(r"(?:export\s+|override\s+)*([A-Za-z_][\w.-]*)\s*(::?=|:::=|\?=|\+=|!=|=)\s*(.*)",
                              logical, re.S)
        if assign:
            _make_set(views, *assign.groups(), budget, taken)
            continue
        rule = _make_rule(logical)
        if not rule:
            continue  # `vpath`, `export X`: no recipe follows
        names = _make_expand(rule[0], views[1], {}, 0, budget).split()  # made known as it is read
        rest = rule[1]
        recipe = None
        if ";" in rest:
            rest, recipe = rest.split(";", 1)
        own = re.match(r"(?:export\s+|override\s+)*([A-Za-z_][\w.-]*)\s*(?:::?|\?|\+|!)?=\s*(.*)", rest, re.S)
        if own:  # `x: VAR = value`, a variable of that target
            for target in names:
                target_vars.setdefault(target, {})[own.group(1)] = own.group(2)
            continue
        if ":" in rest:  # `objs: %.o: %.c`
            rest = rest.split(":", 1)[1]
        oneshell = oneshell or ".ONESHELL" in names
        for target in names:
            rules.setdefault(target, ([], []))[0].extend(rest.split())
            if recipe is not None and recipe.strip():
                rules[target][1].append(recipe)
            if "%" in target and target not in patterns:
                patterns.append(target)
            if first is None and not target.startswith(".") and "%" not in target:
                first = target
        current = names
    for var, value in assigns.items():  # given on the line, over the file's
        for view in views:
            view[var] = value

    def rule_for(target: str) -> Optional[tuple[list[str], list[str], str]]:
        written = rules.get(target)
        if written and written[1]:
            return written[0], written[1], ""
        for pattern in patterns:  # `pat-%:`, with what `%` stood for
            stem = re.fullmatch(re.escape(pattern).replace("%", "(.+)", 1), target)
            if stem and rules[pattern][1]:
                needs = [n.replace("%", stem.group(1)) for n in rules[pattern][0]]
                return needs + (written[0] if written else []), rules[pattern][1], stem.group(1)
        return (written[0], written[1], "") if written else None

    found: dict[str, tuple[list[str], list[str], str]] = {}
    order: list[str] = []

    def visit(target: str, depth: int) -> None:
        if target in found or len(found) >= _MAKE_TARGETS_MOST or depth > _MAKE_TARGETS_MOST:
            return
        rule = rule_for(target)
        if rule is None:
            return
        needs: list[str] = []
        for view in views:
            for need in _make_expand(" ".join(rule[0]), view, {}, 0, budget).split():
                if need not in needs:
                    needs.append(need)
        found[target] = (needs, rule[1], rule[2])
        for need in needs:  # what it needs is made first
            visit(need, depth + 1)
        order.append(target)

    for target in targets or ([goal] if goal else [first] if first else []):
        visit(target, 0)
    out: list[str] = []
    for target in order:
        needs, recipe, stem = found[target]
        auto = {"@": target, "<": needs[0] if needs else "", "^": " ".join(needs), "+": " ".join(needs),
                "?": " ".join(needs), "CURDIR": where, "MAKE": "make"}
        if stem:
            auto["*"] = stem
        own_vars = target_vars.get(target, {})
        for raw in (["\n".join(recipe)] if oneshell else recipe):
            for view in views:
                expanded = _make_expand(raw, {**view, **own_vars}, auto, 0, budget)
                # a canned recipe's lines (`define`) are lines of their own; `\` and a newline is one line
                pieces = [expanded] if oneshell else re.split(r"(?<!\\)\n", expanded)
                for piece in pieces:
                    piece = "\n".join(_make_bare(part) for part in piece.split("\n")) if oneshell else _make_bare(piece)
                    if piece.strip() and piece not in out:
                        out.append(piece)
                        if len(out) >= _MAKE_LINES_MOST:
                            return out
    return out


def _make_bare(line: str) -> str:
    """A recipe line without what tells `make` how to run it (`@` quiet, `-` go on, `+` always)."""
    line = line.lstrip()
    while line[:1] in ("@", "-", "+"):
        line = line[1:].lstrip()
    return line


def _make_set(views: tuple[dict, dict], var: str, op: str, value: str, budget: _MakeBudget,
              taken: tuple[bool, bool]) -> None:
    """`var op value` in each view whose branch of the conditional it is in is `taken`."""
    for view, on in zip(views, taken):
        if not on or op == "?=" and var in view:
            continue
        if op == "+=":
            old = view.get(var, "")
            view[var] = None if old is None else f"{old} {value}".strip()
        elif op == "!=":  # what a shell command prints
            view[var] = None
        elif op in (":=", "::=", ":::="):  # worked out once, when set; a `$` in what it came to stays as it is
            view[var] = _make_expand(value, view, {}, 0, budget).replace("$", "$$")
        else:
            view[var] = value


def _make_rule(logical: str) -> Optional[tuple[str, str]]:
    """A rule's targets and what follows its `:` (`a b: c`), or None. What `([^:=]+?)\\s*::?(?!=)\\s*(.*)`
    matches, without the time that pattern takes on a long line of spaces."""
    colon = re.search(r"[:=]", logical)
    if colon is None or colon.group() != ":" or not logical[:colon.start()].strip():
        return None
    rest = logical[colon.end():]
    if rest.startswith("="):
        return None  # `x := y`
    if rest.startswith(":") and rest[1:2] != "=":
        rest = rest[1:]  # `x:: y`, a double-colon rule
    return logical[:colon.start()].rstrip(), rest.lstrip()


def _make_expand(text: str, variables: dict[str, Optional[str]], auto: dict[str, str], depth: int,
                 budget: _MakeBudget) -> str:
    """`$(X)`, `${X}` and `$X` put in as `make` does; `$$` is the shell's `$`."""
    out = []
    i = 0
    while i < len(text):
        c = text[i]
        if c != "$" or i + 1 >= len(text):
            out.append(c)
            i += 1
            continue
        nxt = text[i + 1]
        if nxt == "$":
            out.append("$")
            i += 2
            continue
        if nxt in "({":
            close = ")" if nxt == "(" else "}"
            level, j = 0, i + 1
            while j < len(text):
                if text[j] == nxt:
                    level += 1
                elif text[j] == close:
                    level -= 1
                    if level == 0:
                        break
                j += 1
            inner, i = text[i + 2:j], j + 1
        else:
            inner, i = nxt, i + 2
        out.append(_make_value(inner, variables, auto, depth, budget))
    return "".join(out)


def _make_value(name: str, variables: dict[str, Optional[str]], auto: dict[str, str], depth: int,
                budget: _MakeBudget) -> str:
    if name in auto:
        return auto[name]
    if _MAKE_NAME.fullmatch(name):
        if name in variables:
            value = variables[name]
            if value is not None and depth < 8:
                budget.spend(len(value))
                return _make_expand(value, variables, auto, depth + 1, budget)
            return "${BDX_MAKE_VALUE}"
        if name in _MAKE_DEFAULTS:
            return _MAKE_DEFAULTS[name]
        if re.fullmatch(r"[A-Za-z_]\w*", name):
            return "${" + name + "}"  # not set in the file: the environment's, or empty
    return "${BDX_MAKE_VALUE}"  # a function (`$(shell …)`), `$*`: known only as `make` runs


def _package_call(name: str, args: list[Value]) -> Optional[tuple[Optional[str], list[tuple[str, bool]], str]]:
    """The folder (`--prefix`, `--cwd`, `-C`), the scripts asked for (each with whether its
    `pre` and `post` scripts run) and a label, for a package runner's arguments. None:
    no package script runs, or which one is known only at run time."""
    folder: Optional[str] = None
    words: list[str] = []
    no_hooks = False
    i = 0
    while i < len(args):
        a = args[i]
        i += 1
        if a is None:
            if words:
                break  # what the script is given
            return None
        if a == "--":
            break  # the rest is the script's
        # npm reads its options anywhere; the others before the script's name (`bun run --cwd x y`)
        if a.startswith("-") and (name == "npm" or not words or words == ["run"] or words == ["run-script"]):
            key, eq, val = a.partition("=")
            if key in ("--workspace", "-w", "--filter", "-F", "--recursive", "-r", "--workspaces", "-ws"):
                return None  # another package's scripts
            if key == "--ignore-scripts":
                no_hooks = True
            if key in _RUNNER_VALUE_OPTIONS and not eq:
                if i >= len(args) or args[i] is None:
                    return None
                val, i = args[i], i + 1
            if key in ("--prefix", "--cwd", "--dir", "-C"):
                folder = val
            continue
        if a.startswith("-"):
            continue  # an option of the script (`yarn build --watch`)
        if len(words) < 2:
            words.append(a)
    if not words:  # a bare `yarn` installs
        return (folder, [(s, False) for s in _INSTALL_SCRIPTS], "yarn") if name == "yarn" and not no_hooks else None
    sub = words[0]
    lifecycle = _lifecycle_scripts(name, sub, len(words) > 1)
    if lifecycle is not None:  # the package's own scripts that its install (or pack, publish, version) runs
        return (folder, lifecycle, f"{name} {sub}") if lifecycle and not no_hooks else None
    if name == "npm":
        if sub in ("run", "run-script", "rum", "urn"):
            script = words[1] if len(words) > 1 else None
        else:
            script = _NPM_SCRIPT_WORDS.get(sub)
    elif sub in ("run", "run-script"):
        script = words[1] if len(words) > 1 else None
    elif name == "pnpm" and sub in ("test", "t", "start"):
        script = _NPM_SCRIPT_WORDS[sub]
    elif sub in _RUNNER_OWN[name]:
        script = None
    else:
        script = sub  # `yarn build`: the `build` script, if there is one
    if not script:
        return None
    wanted = [(script, not no_hooks)]
    if name == "npm" and script == "restart":
        wanted += [("stop", not no_hooks), ("start", not no_hooks)]  # when there is no `restart` script
    return folder, wanted, f"{name} run {script}" if sub in ("run", "run-script", "rum", "urn") else f"{name} {sub}"


def _lifecycle_scripts(name: str, sub: str, more: bool) -> Optional[list[tuple[str, bool]]]:
    """The package's own scripts a runner's command runs: an install with no package named
    (`npm install`, `npm ci`, `pnpm i`, `bun install`; `npm it` then also its tests), and npm's
    `pack`, `publish` and `version`. None: not such a command; empty: one that runs none here."""
    installs = [(s, False) for s in _INSTALL_SCRIPTS]
    if name == "npm":
        if sub in _NPM_INSTALLS or sub in _NPM_INSTALL_TESTS:
            return [] if more else installs + ([("test", True)] if sub in _NPM_INSTALL_TESTS else [])
        return [(s, False) for s in _NPM_LIFECYCLES[sub]] if sub in _NPM_LIFECYCLES else None
    tests = name == "pnpm" and sub in ("it", "install-test")
    if sub == "install" or (sub == "i" and name in ("pnpm", "bun")) or tests:
        return [] if more else installs + ([("test", True)] if tests else [])
    return None


_RUNS_PACKAGE_SCRIPT = re.compile(
    r"\b(?:(?:npm|pnpm|bun)\s+run(?:-script)?|yarn(?:\s+run)?|pnpm)\s+(?:--?[\w-]+\s+)*([\w:.@/-]+)")
# `npm-run-all a b`, `run-s build:*`, `run-p x`: scripts by name or by pattern; `concurrently "npm:x"`
_RUNS_SCRIPT_GROUPS = re.compile(r"\b(?:npm-run-all2?|run-s|run-p)\b([^&|;\n]*)")
_RUNS_SCRIPT_PREFIXED = re.compile(r"""(?:^|[\s"'])(?:npm|yarn|pnpm|bun):([\w:.@/*-]+)""")


def _scripts_named(text: str, scripts: dict, deadline: float) -> list[str]:
    """The package's scripts that `text` runs by name. `_OutOfTime` past `deadline`."""
    named = [m for m in _RUNS_PACKAGE_SCRIPT.findall(text) if m in scripts]
    words = [w.strip("'\"") for group in _RUNS_SCRIPT_GROUPS.findall(text) for w in group.split()]
    words += _RUNS_SCRIPT_PREFIXED.findall(text)
    for word in words:
        if not word or word.startswith("-"):
            continue
        if "*" not in word:
            named += [word] if word in scripts else []
            continue
        for script in scripts:
            if deadline and time.monotonic() > deadline:
                raise _OutOfTime
            if _script_glob(word, script):
                named.append(script)
    return named


def _script_glob(pattern: str, name: str) -> bool:
    """Whether `npm-run-all`'s pattern names the script: `*` is any run of characters but `:`,
    `**` any run. Worked out a character at a time, so a pattern of many `*` takes no longer
    than its length times the name's (a regular expression's backtracking can take years)."""
    parts = re.findall(r"\*\*|\*|[^*]", pattern)

    def through_stars(at: set) -> set:  # a `*` may stand for nothing
        out, todo = set(at), list(at)
        while todo:
            i = todo.pop()
            if i < len(parts) and parts[i] in ("*", "**") and i + 1 not in out:
                out.add(i + 1)
                todo.append(i + 1)
        return out

    at = through_stars({0})
    for ch in name:
        at = through_stars({i if parts[i] in ("*", "**") else i + 1 for i in at if i < len(parts)
                            and (parts[i] == "**" or parts[i] == "*" and ch != ":" or parts[i] == ch)})
        if not at:
            return False
    return len(parts) in at


def _package_scripts(scripts: dict, wanted: list[tuple[str, bool]], deadline: float = 0.0) -> list[str]:
    """The scripts that run, in order: each asked-for one with its `pre` and `post` ones, and the
    scripts those run by name (`"build": "npm run clean && tsc"`). `_OutOfTime` past `deadline`."""
    order: list[str] = []
    queue = [(name, hooks) for name, hooks in wanted]
    while queue and len(order) < _PACKAGE_SCRIPTS_MOST:
        name, hooks = queue.pop(0)
        for script in ([f"pre{name}", name, f"post{name}"] if hooks else [name]):
            if script in order or not isinstance(scripts.get(script), str):
                continue
            order.append(script)
            for named in _scripts_named(scripts[script], scripts, deadline):
                if named not in order:
                    queue.append((named, True))
            if len(order) >= _PACKAGE_SCRIPTS_MOST:
                break
    return order


def _redirect_body(node: Node) -> Node:
    """What a redirect is attached to."""
    parent = node.parent
    if parent is not None and parent.type == "heredoc_redirect" and parent.parent is not None:
        # `cat <<EOF > f && more`: the parser puts the `>` and the rest of that line inside the
        # here-document's node; the redirect is the command's that owns the here-document.
        parent = parent.parent
    if parent is None:
        return node
    body = parent if parent.type == "command" else parent.child_by_field_name("body") or parent
    # The parser hangs the redirect of `a && b > f` on the whole chain; the shell gives it to `b`.
    while body.type == "list" and body.named_children:
        body = body.named_children[-1]
    return body


def _url_name(url: str) -> Optional[str]:
    """The file name a URL ends in, as `curl -O` and `wget` take it."""
    path = re.sub(r"^[A-Za-z][A-Za-z0-9+.-]*://[^/?#]*", "", url) if "://" in url else url.partition("/")[2]
    path = re.split(r"[?#]", path, maxsplit=1)[0]
    name = path.rsplit("/", 1)[-1]
    return name or None


def _fetch_outputs(name: str, args: list[Value]) -> list[tuple[Optional[int], Value]]:
    """The files `curl` or `wget` writes: (index of the argument that names
    the file, None) or (None, a name worked out from the URL)."""
    curl = name == "curl"
    if not curl and "--spider" in args:
        return []  # looks, saves nothing
    letters = _CURL_VALUE_LETTERS if curl else _WGET_VALUE_LETTERS
    words = _CURL_VALUE_WORDS if curl else _WGET_VALUE_WORDS
    long_out = ("--output",) if curl else ("--output-document",)
    long_dir = "--output-dir" if curl else "--directory-prefix"
    named: list[tuple[Optional[int], Value]] = []
    urls: list[str] = []
    folder: Value = ""
    remote = not curl  # wget saves under the URL's name unless -O says otherwise
    i = 0
    while i < len(args):
        a = args[i]
        i += 1
        if a is None:
            continue
        if a.startswith("--"):
            option, eq, value = a.partition("=")
            if option in long_out:
                named.append((None, value) if eq else (i if i < len(args) else None, None))
                i += 0 if eq else 1
            elif option == long_dir:
                folder = value if eq else (args[i] if i < len(args) else None)
                i += 0 if eq else 1
            elif option in ("--remote-name", "--remote-name-all"):
                remote = True
            elif option == "--url" and not eq and i < len(args):
                if args[i] is not None:
                    urls.append(args[i])
                i += 1
            elif option in words and not eq:
                i += 1
        elif a.startswith("-") and len(a) > 1:
            cluster = a[1:]
            for k, letter in enumerate(cluster):
                if curl and letter == "O":
                    remote = True
                elif letter in letters:
                    attached = cluster[k + 1:]
                    if letter == ("o" if curl else "O"):
                        named.append((None, attached) if attached else (i if i < len(args) else None, None))
                    elif not curl and letter == "P":
                        folder = attached or (args[i] if i < len(args) else None)
                    if not attached:
                        i += 1
                    break
        else:
            urls.append(a)
    named = [(at, value) for at, value in named if at is not None or value is not None]
    if curl and folder and named:  # `--output-dir d -o x`
        named = [(None, None if folder is None or (args[at] if at is not None else value) is None
                  else posixpath.join(folder, args[at] if at is not None else value)) for at, value in named]
    if named and not curl:
        return named  # `wget -O x`: everything goes into the one file
    if remote and folder is not None:
        for url in urls:
            last = _url_name(url) or (None if curl else "index.html")
            if last:
                named.append((None, posixpath.join(folder, last) if folder else last))
    return named


def _powershell_option(arg: str) -> Optional[str]:
    """What a powershell.exe option is: "file", "command", "encoded" (`-EncodedCommand`),
    "value" (its next word is its value) or "switch"; None when the word is no option.
    The program takes `-`, `/` or another dash (`–`) and any start of a name that is long
    enough."""
    if arg[:1] not in "-/" + _PS_DASHES or len(arg) < 2:
        return None
    given = arg[1:].lower()
    if any(len(given) >= least and full.startswith(given) for full, least in _POWERSHELL_VALUE_NAMES):
        return "value"
    if "file".startswith(given):
        return "file"
    if "command".startswith(given):
        return "command"
    if given in ("e", "ec") or ("encodedcommand".startswith(given) and given.startswith("en")):
        return "encoded"
    return "switch"


def _powershell_runs_stdin(name: str, args: list[Value], rules: CommandRules) -> bool:
    """`pwsh -c -`, `pwsh -File -`, and `pwsh` given no code and no file: each runs the
    code that comes on its stdin (Windows PowerShell 5.1 does all three, `-NonInteractive`
    too). Not `-EncodedCommand`, whose code is on the line."""
    if any(a is not None and _powershell_option(a) == "encoded" for a in args):
        return False
    code = _code_on_line(name, args, rules)
    if code is not None:
        # `-c` as the last word: the bash grammar drops a lone `-` before a here-document
        return code[1] == "-" or code[0] == len(args) - 1
    at = _script_candidates(name, args, rules)
    # `pwsh -File /dev/stdin` is taken as stdin: Windows PowerShell 5.1 refuses a file without
    # the .ps1 ending, pwsh on Linux was not checked, and reading it can only add a decision
    return not at or args[at[-1]] == "-" or args[at[-1]] in _STDIN_FILES


def _ps_decoded(value: Value) -> Value:
    """What `-EncodedCommand` runs: its word is Base64 of UTF-16LE text. None when it is not."""
    if value is None:
        return None
    try:
        return base64.b64decode(value).decode("utf-16-le")  # as the PowerShell side reads it
    except ValueError:
        return None


def _powershell_code(name: str, args: list[Value]) -> Optional[tuple[int, Value, bool]]:
    """(index, code, encoded) when `pwsh` or `powershell` is given code on the line, read as
    the program reads its words: `-Command` or any start of it, after `-`, `/` or another
    dash (`/c`, `-C`, `–Command`), the rest of the words being the code; `-EncodedCommand`
    (`-e`, `-ec`, `/enc`), its Base64 decoded; and for Windows PowerShell a first word that
    is no option (pwsh takes that word as a script file, as both take a `.ps1`). The code is
    None when part of it is known only at run time or cannot be decoded. None when the line
    names a file or gives no code."""
    i = 0
    while i < len(args):
        a = args[i]
        if a is None:
            i += 1
            continue
        kind = _powershell_option(a)
        if kind == "command":
            rest = args[i + 1:]
            return i, None if not rest or any(r is None for r in rest) else " ".join(rest), False
        if kind == "encoded":
            return i, _ps_decoded(args[i + 1] if i + 1 < len(args) else None), True
        if kind == "file":
            return None
        if kind is None:
            if name != "powershell" or a.lower().endswith(".ps1"):
                return None
            rest = args[i:]
            return i, None if any(r is None for r in rest) else " ".join(rest), False
        following = args[i + 1] if i + 1 < len(args) else None
        i += 2 if kind == "value" and not (following or "").startswith(("-", "/")) else 1
    return None


def _declared_names(node: Node) -> Optional[set]:
    """Names a declaration (`export`, `declare`, `local` …) sets through a word the grammar
    reads as no assignment: `"X=/"`, `X\\=/`, `X''=/`, `{X,Y}=/`. A word with no `=`
    (`readonly "K"`) changes no value and is left out. None when a name is known only at
    run time (`export $A`, `export "${P}_X=1"`, too many brace words), or `-n` makes a name
    a reference."""
    keyword = node.children[0].text.decode() if node.children else ""
    groups: list[list[Node]] = []
    for child in node.named_children:  # words written with no space between are one word
        if groups and child.start_byte == groups[-1][-1].end_byte:
            groups[-1].append(child)
        else:
            groups.append([child])
    names: set = set()
    for group in groups:
        if len(group) == 1 and group[0].type in ("variable_assignment", "variable_name"):
            continue  # read as an assignment, or a name with no value
        raw = node.text[group[0].start_byte - node.start_byte:group[-1].end_byte - node.start_byte].decode(
            "utf-8", "replace")
        if raw.startswith(("-", "+")) and len(group) == 1:
            if keyword in ("declare", "typeset", "local") and ("n" in raw[1:] or re.search(r"[$`]", raw)):
                return None  # a nameref (`-n`, or `-$o` that may be one): a later `R=…` sets the name it points at
            continue
        head, eq, _ = raw.partition("=")
        if re.search(r"[$`]", head):
            return None
        head = re.sub(r"[\"'\\]", "", head)
        if not eq:
            if re.fullmatch(r"[A-Za-z_]\w*", head):
                continue  # `export "X"`, `readonly "K"`: no value changes
            return None
        for name in (_braces(head) if "{" in head else [head]):
            m = None if name is None else re.fullmatch(r"([A-Za-z_]\w*)(\[.*\])?\+?", name)
            if m is None:
                return None  # too many brace words, or no name
            names.add(m.group(1))
    return names


# The builtins that put a value in names given as their words: the options that take a value, the one of
# them whose value is a name (`read -a ARRAY`, `wait -p NAME`), and whether the words after the options are
# names.
_SETS_LATE = {"read": ("adinNptu", "a", True), "mapfile": ("dnOsuCc", "", True),
              "readarray": ("dnOsuCc", "", True), "wait": ("p", "p", False)}
_DECLARATIONS = frozenset({"declare", "typeset", "local", "export", "readonly"})


def _late_targets(words: list[Node], values: list[Value], valued: str, named: str,
                  names_after: bool) -> Optional[list[Node]]:
    """The words `read`, `mapfile` or `wait` names what it sets with: the value of the option `named`, then
    the words after the options when they are names. None when a word among the options is not known
    here: it may be an option or a name; where the words after the options are no names (`wait "$pid"`),
    only one written to start with `-`."""
    i, targets = 0, []
    while i < len(values):
        v = values[i]
        if v is None:
            if names_after or re.sub(rb"""["'\\]""", b"", words[i].text).startswith(b"-"):
                return None
            break
        if v == "--":
            i += 1
            break
        if not v.startswith("-") or v == "-":
            break
        for j, c in enumerate(v[1:], 1):
            if c in valued:  # `-ra NAME`, `-aNAME`, `-p PROMPT`: the rest of the word, or the next word
                if v[j + 1:]:
                    if c == named:
                        targets.append(words[i])
                else:
                    i += 1
                    if c == named and i < len(words):
                        targets.append(words[i])
                break
        i += 1
    return targets + words[i:] if names_after else targets


def _printf_targets(words: list[Node], values: list[Value]) -> Optional[list[Node]]:
    """The words `printf -v` names what it sets with: each `-v`'s (bash keeps the last). None when one
    is written `-v` and the rest is not known here (`-v"$x"`, `-"v"$x`, `-\\v"$x"`)."""
    i, targets = 0, []
    while i < len(values):
        v = values[i]
        if v is None:
            if re.sub(rb"""["'\\]""", b"", words[i].text).startswith(b"-v"):
                return None
            break
        if v == "--" or not v.startswith("-"):
            break
        if v.startswith("-v"):
            if v[2:]:
                targets.append(words[i])
            elif i + 1 < len(words):
                i += 1
                targets.append(words[i])
        i += 1
    return targets


def _declares_late(keyword: str, words: list[Node]) -> bool:
    """A declaration that is a command (`command declare …`, `builtin export …`) sets a name known only at
    run time, as `_declared_names` reads it for one that is not."""
    for word in words:
        raw = word.text.decode("utf-8", "replace")
        if raw.startswith(("-", "+")):
            if keyword in ("declare", "typeset", "local") and ("n" in raw[1:] or re.search(r"[$`]", raw)):
                return True  # a nameref (`-n`, or `-$o` that may be one): a later `R=…` sets the name it points at
            continue
        head, eq, _ = raw.partition("=")
        if re.search(r"[$`]", head):
            return True
        head = re.sub(r"[\"'\\]", "", head)
        if not eq:
            if re.fullmatch(r"[A-Za-z_]\w*", head):
                continue
            return True
        for name in (_braces(head) if "{" in head else [head]):
            if name is None or re.fullmatch(r"([A-Za-z_]\w*)(\[.*\])?\+?", name) is None:
                return True
    return False


def _word_groups(node: Node) -> list[list[Node]]:
    """A declaration's words: its parts written with no space between are one word."""
    groups: list[list[Node]] = []
    for child in node.named_children:
        if groups and child.start_byte == groups[-1][-1].end_byte:
            groups[-1].append(child)
        else:
            groups.append([child])
    return groups


_ARRAY_TEXT = re.compile(rb"[A-Za-z_]\w*(\[[^\]]*\])?\+?=\(")


def _array_names(root: Node) -> frozenset:
    """The names a line may make arrays: `a=(…)`, `a+=(…)`, `a[…]=…`, and the names given to `read -a`,
    `mapfile`, `readarray` (`MAPFILE` with none) and a declaration with `-a` or `-A`. Read in its text:
    more than bash makes."""
    names = {m.group(1) for m in re.finditer(rb"([A-Za-z_]\w*)(?:\+?=\(|\[)", root.text)}
    for node in _walk(root):
        if node.type not in ("command", "declaration_command"):
            continue
        words = [re.sub(rb"""["'\\]""", b"", w) for w in node.text.split()]
        while words and (words[0] in (b"command", b"builtin") or re.match(rb"[A-Za-z_]\w*\+?=", words[0])):
            words = words[1:]
        if not words:
            continue
        if words[0] in (b"mapfile", b"readarray"):
            names.add(b"MAPFILE")
        elif words[0] not in (b"read", b"declare", b"typeset", b"local", b"export", b"readonly") \
                or not any(re.match(rb"-\w*[aA]", w) for w in words[1:]):
            continue
        names.update(m.group(0) for w in words[1:] if (m := re.match(rb"[A-Za-z_]\w*", w)))
    return frozenset(names)


def _array_texts(groups: list[list[Node]], keyword: str, arrays: frozenset,
                 value_of: Callable[[Node], Optional[bytes]]) -> tuple[list[bytes], bool]:
    """The words of a declaration bash reads as an array's elements and expands, a `NAME=(…)` the grammar
    reads as no array: in quotes (`declare -a 'a=(…)'`) or with its value in quotes (`declare -a a='(…)'`).
    Bash does with `-a` or `-A`, and in `declare`, `typeset` or `local` for a name that is an array already
    (`array`); read here for any word written out. A value not written out is read where bash makes an
    array of it, as known here (`x='(…)'; declare -a a=$x`); one not known here may be one. And whether a
    word known only at run time may be one: also `NAME=(…)` with an expansion in it. A name the line may
    make an array: `arrays` (`_array_names`: `a=(); declare a="$x"`)."""
    texts, may, opts = [], False, False
    late = keyword in ("declare", "typeset", "local")

    def array(name: bytes) -> bool:  # bash makes an array of this name's value (options come first)
        base = re.match(rb"[A-Za-z_]\w*", name)
        return opts or (late and (base is None or base.group(0) in arrays))

    for group in groups:
        first = group[0]
        if len(group) == 1 and first.text.startswith((b"-", b"+")):
            opts = opts or re.search(rb"[aA$`]", first.text[1:]) is not None
            continue
        if len(group) == 1 and first.type == "variable_name":
            continue
        if len(group) == 1 and first.type == "variable_assignment":
            value = first.child_by_field_name("value")
            if value is None or value.type == "array":
                continue
            name = first.child_by_field_name("name").text
            text = _written_in_pieces(value)
            if text is None and array(name):
                text = value_of(value)
                may = may or text is None
            if text is None:
                may = may or re.match(rb"""["'\\]*\(""", value.text) is not None
            elif text.startswith(b"("):
                texts.append(name + b"=" + text)
            continue
        pieces = [_written_in_pieces(n) for n in group]
        if None in pieces:
            plain = re.sub(rb"""["'\\]""", b"", b"".join(n.text for n in group))
            if b"=" not in plain or not array(plain):
                may = may or _ARRAY_TEXT.match(plain) is not None
                continue
            pieces = [value_of(n) for n in group]
            may = may or None in pieces
        text = None if None in pieces else b"".join(pieces)
        if text is not None and _ARRAY_TEXT.match(text):
            texts.append(text)
    return texts, may


def _stage_command(stage: Node) -> Optional[Node]:
    """The command of one stage of a pipeline (`a 2>/dev/null | b`: inside its redirect)."""
    return stage if stage.type == "command" else next(
        (c for c in stage.named_children if c.type == "command"), None)


# `/c`, `/k`, `/r`, after other switches written on to it (`/s/c`, `/d/q/c`, checked on cmd.exe 10.0.26200),
# with the code glued on (`/Crd x`). `//c`: Git Bash's way to keep `/c` from becoming a path.
_CMD_SWITCH = re.compile(r"(?i)^/+(?:[a-z](?::[^/\s]*)?/+)*?([ckr])")
_CMD_META = re.compile(r"[&|<>^%()!]")  # cmd's own operators and expansions: a line not read word by word
# cmd's own commands (and programs every Windows has) that change files or the system.
_CMD_CHANGES = frozenset({
    "rd", "rmdir", "del", "erase", "format", "move", "ren", "rename", "copy", "xcopy", "robocopy", "mklink",
    "attrib", "icacls", "cacls", "takeown", "cipher", "reg", "sc", "schtasks", "taskkill", "shutdown", "bcdedit",
    "diskpart", "vssadmin", "wmic", "setx", "assoc", "ftype", "date", "time", "label", "md", "mkdir", "replace",
    "compact", "fsutil", "net", "netsh", "powercfg", "wevtutil", "runas", "subst",
})
# cmd's own commands that only show something, or change only this cmd.
_CMD_QUIET = frozenset({"ver", "dir", "echo", "echo.", "cd", "chdir", "cls", "title", "vol", "where", "whoami",
                        "hostname", "set", "rem", "pause", "exit", "pushd", "popd", "path", "prompt", "color"})


def _cmd_code(args: list[Value]) -> Value | bool:
    """The line `cmd /c …` runs, as cmd gets it: one word is the line (cmd takes off the
    quotes around it); more words are joined, a word with a space in quotes, as Git Bash
    passes them. None when a word up to the end is known only at run time, False when
    there is no such switch (cmd reads its code from stdin)."""
    for i, a in enumerate(args):
        if a is None:
            return None  # it may be the switch
        m = _CMD_SWITCH.match(a)
        if m is None:
            continue
        rest = ([a[m.end():]] if a[m.end():] else []) + args[i + 1:]
        if any(r is None for r in rest):
            return None
        if len(rest) == 1:
            return rest[0]
        return " ".join(f'"{r}"' if re.search(r"\s", r) and not r.startswith('"') else r for r in rest)
    return False


def _first_word_of_code(name: str, args: list[Value]) -> Value:
    """The program `cmd /c …` or `powershell -Command …` starts with, when it is on the line."""
    for i, a in enumerate(args[:-1]):
        if a is None:
            continue
        if name == "cmd":
            found = a.lower() in ("/c", "//c", "/k", "//k", "/r", "//r")
        else:
            found = _powershell_option(a) == "command"
        if found:
            if args[i + 1] is None:
                return None
            code = " ".join(a for a in args[i + 1:i + 4] if a is not None)  # one string, or words of their own
            words = code.strip().lstrip("&").split()
            if words[:1] in (["call"], ["."], ["start"]) and len(words) > 1:  # `cmd /c call x.bat`, `pwsh -c '. ./x.ps1'`
                words = words[1:]
            return words[0].strip("'\"") if words else None
    return None


def _script_candidates(name: str, args: list[Value], rules: CommandRules,
                       raws: Optional[list] = None) -> list[int]:
    """Where the script file can be among an interpreter's arguments: the
    first word that is not an option or an option's value, and before it any
    word known only at run time (`python3 $FLAGS x.py`: it may be an option,
    it may be the script). Empty when the interpreter runs no file, or only
    checks one (`bash -n`, `node --check`, `php -l`)."""
    check = _CHECK_ONLY.get(name, frozenset())
    shell = name in rules.shells
    powershell = name in ("pwsh", "powershell")
    found: list[int] = []
    i = 0
    while i < len(args):
        a = args[i]
        if a is None:
            found.append(i)  # the same file only if it is written the same way
            raw = (raws[i] if raws and i < len(raws) else None) or ""
            if not re.fullmatch(r"""["']?\$(?:\w+|\{\w+\}|[@*])["']?""", raw.strip()):
                return found  # `"$DIR/check.py"`: more than a bare variable is the script, not an option
            i += 1
            continue
        if powershell:
            kind = _powershell_option(a)
            if kind == "file":
                return found + [i + 1] if i + 1 < len(args) else found
            if kind in ("command", "encoded"):
                return []  # code, read elsewhere
            if kind is not None:
                following = args[i + 1] if i + 1 < len(args) else None
                # the next word is the value only when it is not an option itself (`-ep -File x.ps1`)
                i += 2 if kind == "value" and not (following or "").startswith(("-", "/")) else 1
                continue
            return found + [i]
        if a == "--":
            return found + [i + 1] if i + 1 < len(args) else found
        if a in check or shell and re.fullmatch(r"-[A-Za-z]*n[A-Za-z]*", a):
            return []  # reads it for mistakes, does not run it
        if name in ("python", "python3") and re.fullmatch(r"-[bBdEhiIOqsSuvVx]*m.*", a):
            return []  # a module, by name
        if a.startswith("-") and a != "-" or shell and a.startswith("+"):
            i += 2 if _takes_value(name, a, rules) else 1
            continue
        if name in ("deno", "bun") and a == "run":
            i += 1
            continue
        return found + [i]
    return found


# Short flags run together (`bash -lc`, `perl -le`, `python -Ic`). A shell
# takes its code from the first argument after its options; these take it
# from the rest of the cluster, or the next argument. Letters that take a
# value before the code letter make the rest that value, not code.
_CLUSTERED = {"python": "WXmc", "python3": "WXmc", "perl": "iIMmxCFdD0", "ruby": "IrCEFKTWxi0"}
# Of those, the letters that may also take their value as the next word (`perl -I lib`, `ruby -r json`).
_VALUE_APART = {"perl": "I", "ruby": "IrCE"}
_SHELL_VALUE_FLAGS = frozenset({"-o", "+o", "-O", "+O"})


def _code_on_line(name: str, args: list[Value], rules: CommandRules) -> Optional[tuple[int, Value]]:
    """(the code flag's index, the code) when this interpreter is given code
    on the line, the code None when it is known only at run time; None when
    no code flag is there."""
    flags = rules.code_flags.get(name)
    if not flags:
        return None
    if name in ("pwsh", "powershell"):
        found = _powershell_code(name, args)
        return None if found is None else (found[0], found[1])
    letters = [f[1] for f in flags if len(f) == 2 and f[0] == "-" and f[1].isalpha()]
    for i, a in enumerate(args):
        if a is None:
            continue
        attached = ""
        if a not in flags:
            m = re.fullmatch(r"-([A-Za-z]{2,})", a)
            if m is None:
                continue
            cluster = m.group(1)
            if name in rules.shells:
                if not any(x in cluster for x in letters):
                    continue
                if "o" in cluster or "O" in cluster:
                    return i, None  # `-eo pipefail`: which argument is the code is not worth guessing
            elif name in _CLUSTERED:
                at = min((cluster.index(x) for x in letters if x in cluster), default=None)
                if at is None or any(x in _CLUSTERED[name] for x in cluster[:at]):
                    continue
                attached = cluster[at + 1:]
            else:
                continue
        if attached:
            return i, attached
        if name in rules.shells:
            j = i + 1
            while j < len(args) and args[j] is not None and args[j][:1] in "-+":
                j += 2 if args[j] in _SHELL_VALUE_FLAGS else 1
                if args[j - 1] == "--":
                    break
            return i, args[j] if j < len(args) else None
        return i, args[i + 1] if i + 1 < len(args) else None
    return None


def _strip_options(args: list[Value], takes_value: set[str]) -> list[Value]:
    i = 0
    while i < len(args) and args[i] is not None and args[i].startswith("-"):
        i += 2 if args[i] in takes_value else 1
    return args[i:]


# GNU parallel options that take the next word as their value.
_PARALLEL_VALUE = frozenset({
    "-j", "--jobs", "-P", "--max-procs", "-S", "--sshlogin", "-a", "--arg-file", "-d", "--delimiter",
    "-E", "-I", "--colsep", "-C", "-n", "--max-args", "-N", "-L", "--max-lines", "-s", "--max-chars",
    "--tmpdir", "--joblog", "--results", "--res", "--timeout", "--delay", "--retries", "--memfree", "--load",
    "--sshloginfile", "--slf", "--workdir", "--wd", "--basefile", "--bf", "--return", "--transferfile",
    "--tf", "--env", "--tagstring", "--rpl", "--block", "--block-size", "--header", "--termseq", "--shebang",
    "--ssh", "--limit", "--hostgroups",
})
_PARALLEL_SOURCES = (":::", ":::+", "::::", "::::+")
_PARALLEL_HOLE = re.compile(r"\{\d*(?:\.|/|//|/\.|#|%)?\}")  # `{}`, `{1}`, `{.}`, `{/}` …
_PARALLEL_RUNS_MOST = 16


def _parallel_runs(args: list[Value]) -> list[tuple[bool, list[Value]]]:
    """What GNU `parallel` runs: (quoted, words) for each value written on the line after
    `:::` (the first 16, of the first source), the value in place of `{}`, `{1}`, `{.}` …,
    or after the words when they hold none. Without `-q` parallel joins the words and has a
    shell run them; with it each word stays one. Values read from a file (`::::`) or stdin
    are known only at run time."""
    i, quoted = 0, False
    while i < len(args) and args[i] is not None and args[i].startswith("-") and args[i] not in _PARALLEL_SOURCES:
        if args[i] in ("-q", "--quote"):
            quoted = True
        i += 2 if args[i] in _PARALLEL_VALUE else 1
    words: list[Value] = []
    values: list[Value] = []
    source: Optional[str] = None
    for a in args[i:]:
        if a in _PARALLEL_SOURCES:
            if source is not None:
                break
            source = a
            continue
        (values if source else words).append(a)
    if not words:
        return []
    if source is None or source.startswith("::::") or not values:
        values = [None]
    holes = any(w is not None and _PARALLEL_HOLE.search(w) for w in words)
    runs = []
    for v in values[:_PARALLEL_RUNS_MOST]:
        filled: list[Value] = []
        for w in words:
            if w is not None and _PARALLEL_HOLE.search(w):
                filled.append(None if v is None else _PARALLEL_HOLE.sub(lambda _m, v=v: v, w))
            else:
                filled.append(w)
        runs.append((quoted, filled if holes else filled + [v]))
    return runs


# What may run the program a `command -v` finds, with no name of its own to judge: `xargs`, `parallel`,
# or a `command` that is not the shell's (a function, an alias, a file: the word without ` -` after it).
_RUNS_LOOKED_UP = re.compile(r"command(?!\s+-)|/command\b|\balias|\bxargs\b|\bparallel\b", re.I)


def _looks_up(args: list[Value]) -> bool:
    """`command -v x`, `command -V x`, `command -pv x`: the shell says what x is and runs nothing."""
    for a in args:
        if a is None or not re.fullmatch(r"-[pvV]+", a):
            return False
        if a.strip("-p"):
            return True
    return False


def _env_run_words(name: str, args: list[Value]) -> tuple[list[Value], list[Value]]:
    """For `uv run --with p x a`: the words before the command it runs, and the command, `x a` (nothing for
    `uv pip install`, `uv run --help`). A Python file is run by Python: `uv run x.py`."""
    words, valued, _ = _ENV_RUNNERS[name]
    rest = _strip_options(args, valued)
    if not rest or rest[0] not in words:
        return args, []
    rest = _strip_options(rest[1:], valued)
    while name == "hatch" and rest and (rest[0] or "").startswith(("+", "-")):
        rest = rest[1:]  # `hatch run +py=3.12 x`: the versions to run x with
    options = args[:len(args) - len(rest)]
    if rest and rest[0] is not None:
        if name == "hatch":  # `hatch run test:x`: x, in the environment `test`
            rest = [rest[0].rpartition(":")[2], *rest[1:]]
        if re.search(r"\.pyw?$", rest[0], re.I):
            rest = ["python", *rest]
    return options, rest


def _unwrap(name: str, args: list[Value]) -> list[Value]:
    """The command a wrapper runs, with the wrapper's own options removed."""
    if name in _ENV_RUNNERS:
        return _env_run_words(name, args)[1]
    if name == "env":
        i = 0
        while i < len(args) and args[i] is not None and (args[i].startswith("-") or "=" in args[i]):
            i += 2 if args[i] in ("--chdir", "--unset") or re.fullmatch(r"-[iv0]*[uCS]", args[i]) else 1
        return args[i:]
    if name in ("cross-env", "cross-env-shell"):
        # Every word with a name and `=` in it (`NODE_ENV=prod`, also `--x=1`) sets a variable, empty
        # words are passed over, and the first other word is the command. It takes no options.
        i = 0
        while i < len(args) and args[i] is not None and (args[i] == "" or re.search(r"\w=", args[i])):
            i += 1
        return args[i:]
    if name == "nice":
        return _strip_options(args, {"-n", "--adjustment"})
    if name == "timeout":
        rest = _strip_options(args, {"-s", "-k", "--signal", "--kill-after"})
        return rest[1:]  # the duration
    if name == "xargs":
        return _strip_options(args, {"-I", "-i", "-n", "-P", "-L", "-s", "-d", "-E", "-a"})
    if name == "stdbuf":
        return _strip_options(args, {"-i", "-o", "-e"})
    if name == "exec":
        return _strip_options(args, {"-a"})
    if name in ("strace", "ltrace"):
        return _strip_options(args, {"-o", "-e", "-p", "-s", "-u", "-E", "-a", "-b", "-I", "-O", "-P", "-S", "-X", "-n"})
    if name == "systemd-run":
        return _strip_options(args, {"-p", "--property", "-u", "--unit", "--uid", "--gid", "-E", "--setenv",
                                     "--working-directory", "-M", "--machine", "-H", "--host",
                                     "--description", "--slice", "--on-calendar", "--on-active"})
    if name == "chroot":
        return _strip_options(args, set())[1:]  # the new root
    if name == "unshare":
        return _strip_options(args, {"--propagation", "-S", "--setuid", "-G", "--setgid", "-R", "--root",
                                     "-w", "--wd", "--map-user", "--map-group", "--map-users", "--map-groups",
                                     "--setgroups", "--monotonic", "--boottime"})
    if name == "parallel":
        runs = _parallel_runs(args)  # judged one by one in `_judge`; the first stands for them here
        return runs[0][1] if runs else []
    if name == "screen":
        i = 0
        while i < len(args) and args[i] is not None and args[i].startswith("-"):
            # `-dmS name`: a cluster ending in a letter that takes a value takes the next word
            i += 2 if args[i] == "-Logfile" or args[i][-1:] in "Scehpst" else 1
        return args[i:]
    # These hand their command to a shell as one string.
    if name == "flock":
        rest = _strip_options(args, {"-w", "--wait", "--timeout", "-E", "--conflict-exit-code"})[1:]  # the lock
        if rest[:1] in (["-c"], ["--command"]):
            return ["sh", "-c", rest[1] if len(rest) > 1 else None]
        return rest
    if name == "watch":
        return _as_shell_code(_strip_options(args, {"-n", "--interval", "-d", "-q", "--equexit"}))
    if name == "script":
        for i, a in enumerate(args):
            if a in ("-c", "--command") or (a and re.fullmatch(r"-[a-zA-Z]*c", a)):
                return ["sh", "-c", args[i + 1] if i + 1 < len(args) else None]
        return []  # an interactive shell: what it runs is typed later
    if name == "tmux":
        return _tmux_command(args)
    if name == "runuser":
        if "--" in args:
            return args[args.index("--") + 1:]  # `-u USER -- CMD args`
        if "-c" in args or "--command" in args:
            i = args.index("-c") if "-c" in args else args.index("--command")
            return ["sh", "-c", args[i + 1] if i + 1 < len(args) else None]
        return []  # a bare `runuser [USER]`: an interactive shell, no command
    return _strip_options(args, set())


# Tools that wipe a database by design. Matched on the words of the line when
# it starts with one of these names (directly, or through npx / pnpm / sail …),
# so `git commit -m "prisma migrate reset"` is not a match. `prisma@6` is prisma
# pinned to a version. Up to Prisma 6, `migrate diff` resets the database given as
# `--shadow-database-url` before it applies the migrations there (Prisma 7 dropped
# the flag and takes that address from its config file, which is not read here).
_DB_RESET_NAMES = frozenset({
    "npx", "pnpx", "bunx", "pnpm", "yarn", "npm", "bun", "prisma", "drizzle-kit", "php", "artisan", "sail",
    "supabase", "alembic", "python", "python3", "rails", "rake", "console", "symfony", "knex", "sequelize",
    "typeorm", "dropdb",
})
_DB_RESETS = (
    r"\bprisma(@\S*)?\s+migrate\s+reset\b", r"\bprisma(@\S*)?\s+db\s+push\b.*--(force-reset|accept-data-loss)\b",
    r"\bprisma(@\S*)?\s+migrate\s+diff\b.*--shadow-database-url\b",
    r"\bdrizzle-kit\s+(push\b.*--force\b|drop\b)",
    r"\bartisan\s+(migrate:(fresh|reset|refresh)|db:wipe)\b",
    r"\bsupabase\s+db\s+reset\b",
    r"\balembic\s+downgrade\s+base\b",
    r"\bdoctrine:(fixtures:load(?!.*--append)|database:drop|schema:drop)\b",
    r"\b(rails|rake)\s+db:(drop|reset|purge|schema:load)\b",
    r"\bmanage\.py\s+(flush|reset_db)\b",
    r"\bknex\s+migrate:rollback\b.*--all\b", r"\bsequelize(-cli)?\s+db:drop\b", r"\btypeorm\s+schema:drop\b",
    r"^dropdb\b",
)


_CHECKOUT_VALUES = {"-b", "-B", "--orphan", "--conflict", "-t", "--track"}
_RESTORE_VALUES = {"-s", "--source", "--conflict"}


# git runs these settings' values through a shell.
_GIT_RUNS = re.compile(r"core\.(sshcommand|pager|editor|fsmonitor|askpass|gitproxy|alternaterefscommand)"
                       r"|sequence\.editor|diff\.external|interactive\.difffilter|sendemail\.sendmailcmd"
                       r"|gpg(\.\w+)?\.program|gpg\.ssh\.defaultkeycommand|pager\.[\w-]+"
                       r"|diff\.[^.]+\.(textconv|command)|(diff|merge)tool\.[^.]+\.cmd|(browser|man)\.[^.]+\.cmd"
                       r"|trailer\.[^.]+\.(command|cmd)|remote\.[^.]+\.(uploadpack|receivepack)"
                       r"|sendemail\.(tocmd|cccmd|headercmd)|hook\.[^.]+\.command"
                       r"|merge\.[^.]+\.driver|filter\.[^.]+\.(clean|smudge|process)|uploadpack\.packobjectshook")


def _git_run_text(key: str, value: str) -> Optional[str]:
    """The shell command git runs for a setting, or None when it runs none.
    `core.fsmonitor` and `pager.x` also take true/false."""
    v = value.strip()
    if key == "credential.helper" or re.fullmatch(r"credential\..+\.helper", key):
        if not v:
            return None
        # `!cmd` as written, an absolute path as is, a name as `git credential-<name>`
        return v[1:] if v.startswith("!") else v if v.startswith("/") else "git credential-" + v
    if re.fullmatch(r"submodule\..+\.update", key):
        return v[1:] if v.startswith("!") else None
    if not _GIT_RUNS.fullmatch(key) or v.lower() in ("", "true", "false", "yes", "no", "on", "off", "0", "1"):
        return None
    if re.fullmatch(r"gpg(\.\w+)?\.program", key):
        return shlex.quote(v)  # a program, run without a shell: spaces and brackets are its name
    return v


def _git_runs(key: str, value: str) -> bool:
    return _git_run_text(key, value) is not None


# git's own commands: an alias of the same name is ignored.
_GIT_COMMANDS = frozenset("""
add am annotate apply archive bisect blame branch bundle cat-file check-attr check-ignore check-mailmap
check-ref-format checkout checkout-index cherry cherry-pick clean clone column commit commit-graph
commit-tree config count-objects credential describe diagnose diff diff-files diff-index diff-tree difftool
fast-export fast-import fetch fetch-pack fmt-merge-msg for-each-ref for-each-repo format-patch
fsck gc get-tar-commit-id grep hash-object help hook http-backend index-pack init interpret-trailers
log ls-files ls-remote ls-tree mailinfo mailsplit maintenance merge merge-base merge-file merge-index merge-tree
mktag mktree multi-pack-index mv name-rev notes pack-objects pack-redundant pack-refs patch-id prune prune-packed
pull push range-diff read-tree rebase reflog remote repack replace rerere reset restore rev-list
rev-parse revert rm send-pack shortlog show show-branch show-index show-ref sparse-checkout stash
status stripspace submodule switch symbolic-ref tag unpack-file unpack-objects update-index update-ref
update-server-info var verify-commit verify-pack verify-tag version whatchanged worktree write-tree
""".split())


def _discards_changes(sub: str, rest: list[Value], kind) -> bool:
    """`git checkout|restore|switch` that overwrites edits in more than one named file.
    `kind(path)` says whether the path is a folder or a file on disk."""
    words = set(rest)
    if sub != "restore" and ("--force" in words or "f" in _short_flags(rest)) or "--discard-changes" in words:
        return True
    if any(a is not None and a.startswith("--pathspec-from-file") for a in rest):
        return True
    if sub == "switch":
        return False
    if sub == "restore":
        staged = {"--staged", "-S"} & words
        worktree = {"--worktree", "-W"} & words
        return (not staged or bool(worktree)) and _folder_paths(_operands(rest, _RESTORE_VALUES), kind)
    # checkout
    if "--" in rest:
        return _folder_paths(rest[rest.index("--") + 1:], kind)
    if {"-b", "-B", "--orphan"} & words or any(a and a.startswith("--orphan=") for a in rest):
        return False
    operands = _operands(rest, _CHECKOUT_VALUES)
    if not operands:
        return False
    if len(operands) == 1:
        # `git checkout main` is a branch, `git checkout .` a path; `src` is a
        # path when it is a folder here or starts `./`. `"$BRANCH"`: a branch.
        p = operands[0]
        if p is None:
            return False
        if p.startswith(("./", ".\\")) or kind(p) == "dir":
            return _folder_paths([p], kind)
        return _broad_paths([p])
    # `git checkout HEAD src`: what follows the first is paths, and the first
    # too when it is a folder here (`git checkout src a.py`).
    first = operands[0]
    if first is not None and kind(first) == "dir":
        return True
    return _folder_paths(operands[1:], kind)


def _folder_paths(paths: list[Value], kind) -> bool:
    """`_broad_paths`, or a folder on disk, or a glob (`*.py`), or - when the
    path is not on disk - a name with no file extension (`src`, `lib/x`):
    more than an agent's one edit."""
    if _broad_paths(paths):
        return True
    for p in paths:
        if p.startswith(":") or any(c in p for c in "*?["):
            return True
        found = kind(p)
        if found == "dir":
            return True
        if found == "file":
            continue
        last = p.replace("\\", "/").rstrip("/").rsplit("/", 1)[-1]
        if "." not in last:
            return True
    return False


def _broad_paths(paths: list[Value]) -> bool:
    """A pathspec that reaches every file or a whole folder: `.`, `*`, `:/`,
    `src/`, or one known only at run time."""
    return any(p is None or p.rstrip("/") in ("", ".", "*", ":", ":/*", "./*") or p.startswith(":/")
               or p.endswith("/") or p in ("..", "../") for p in paths)


_HISTORY = re.compile(r"(^|/)\.git/?$|(^|/)\.claude/worktrees(/|$)|(^|/)\.git/(objects|refs)(/|$)")


def _as_shell_code(words: list[Value]) -> list[Value]:
    """`sh -c` with the words joined, as `watch` and `tmux` run them."""
    if not words:
        return []
    return ["sh", "-c", None if any(w is None for w in words) else " ".join(words)]


# A command inside a container or on another machine is judged from here: no
# path of this computer starts with it.
_REMOTE_CWD = "/boxdawn-remote/cwd"
_REMOTE_HOME = "/boxdawn-remote/home"
_SSH_VALUE_FLAGS = frozenset("BbcDEeFIiJLlmOopQRSWw")
_DOCKER_GLOBAL = {"-H", "--host", "-c", "--context", "--config", "-l", "--log-level",
                  "--tlscacert", "--tlscert", "--tlskey"}
_COMPOSE_GLOBAL = {"-f", "--file", "-p", "--project-name", "--project-directory", "--env-file",
                   "--profile", "--ansi", "--progress", "--parallel"}
_EXEC_VALUES = {"-e", "--env", "--env-file", "-u", "--user", "-w", "--workdir", "--detach-keys", "--index"}
_RUN_VALUES = _EXEC_VALUES | {"-l", "--label", "-p", "--publish", "-v", "--volume", "--entrypoint", "--name",
                              "--cap-add", "--cap-drop", "--env-from-file", "--pull"}
_KUBECTL_VALUES = {"-n", "--namespace", "--context", "--kubeconfig", "-s", "--server", "--cluster",
                   "--user", "--token", "-c", "--container", "-f", "--filename", "--pod-running-timeout",
                   "--as", "--as-group", "--request-timeout", "-v"}


def _strip_cluster(args: list[Value], takes_value: set[str]) -> list[Value]:
    """`_strip_options`, where a cluster ending in a letter that takes a
    value (`-itu root`) takes the next word, as Go's flag packages read it."""
    letters = {o[1] for o in takes_value if len(o) == 2}
    i = 0
    while i < len(args) and args[i] is not None and args[i].startswith("-"):
        a = args[i]
        i += 2 if a in takes_value or (not a.startswith("--") and len(a) > 2 and a[-1] in letters
                                         and all(c not in letters for c in a[1:-1])) else 1
    return args[i:]


_DOCKER_LIKE = {"podman": "docker", "podman-compose": "docker-compose"}
# Options of `gcloud` and `gsutil` that take the next word, and the words `gsutil` takes for `rm` and `rb`.
_GCLOUD_VALUES = frozenset({
    "--project", "--account", "--configuration", "--format", "--flatten", "--verbosity", "--billing-project",
    "--impersonate-service-account", "--access-token-file", "--flags-file", "--trace-token",
})
_GSUTIL_VALUES = frozenset({"-o", "-h", "-i", "-u", "--impersonate-service-account", "--trace-token", "--perf-trace-token"})
_GSUTIL_DELETES = frozenset({
    "rm", "del", "delete", "remove", "rb", "deletebucket", "removebucket", "removebuckets", "rmdir",
})


def _google_storage_delete(name: str, words: list[str]) -> Optional[str]:
    """`gcloud storage rm`, `gsutil -m rm`, `gsutil rb`, and the `rsync` of both with the option that deletes what
    the source lacks, unless it is a dry run. The command as said, or None."""
    valued = _GSUTIL_VALUES if name == "gsutil" else _GCLOUD_VALUES
    rest = _strip_options(words, valued)
    if name == "gcloud":
        if rest[:1] in (["alpha"], ["beta"]):
            rest = _strip_options(rest[1:], valued)
        if rest[:1] != ["storage"]:
            return None
        rest = _strip_options(rest[1:], valued)
    if not rest or "--help" in words:
        return None
    said = f"{name} {rest[0]}" if name == "gsutil" else f"gcloud storage {rest[0]}"
    if rest[0] in (_GSUTIL_DELETES if name == "gsutil" else ("rm",)):
        return said
    if rest[0] != "rsync":
        return None
    if name == "gcloud":
        deletes = "--delete-unmatched-destination-objects"
        return f"{said} {deletes}" if deletes in rest and "--dry-run" not in rest else None
    # `-rd`, `-dx <pattern>`: letters up to one that takes a value
    letters = {c for w in rest[1:] if re.match("-[A-Za-z]", w) for c in re.split("[axyj]", w[1:])[0]}
    return f"{said} -d" if "d" in letters and "n" not in letters else None


# What the reason says for a hosting or database service's own delete (`_SERVICE_DELETES`, `firebase`). Those are asked about
# in a script the line runs too, where a command that only asks is else passed over (`_Judge._read_script_at`): no
# snapshot brings back an app or a database. Not `gh api -X DELETE`, `gsutil rm` or `helm uninstall`: scripts take
# off labels, tidy up old files and set a release up anew with them.
_TAKES_DOWN = "deletes or takes down"

# Hosting and database services' own commands that delete an app, a volume, a bucket or a database, or take one down,
# as the services' documents spell them: by program, its options that take the next word, and the commands (`a|b`: either).
_SERVICE_DELETES = {
    "railway": ("-s --service -e --environment -v --volume -p --project --2fa-code",
                ("volume|volumes delete|remove|rm", "environment delete|remove|rm", "delete|remove|rm", "bucket delete", "down")),
    "fly": ("-a --app -c --config -t --access-token", ("apps destroy", "volumes destroy")),
    "heroku": ("-a --app -r --remote -c --confirm", ("apps:destroy", "addons:destroy", "pg:reset", "data:pg:destroy")),
    "vercel": ("-Q --global-config -A --local-config -S --scope -t --token --cwd --confirm-name",
               ("remove", "project|projects delete")),
    "netlify": ("--auth --filter", ("sites:delete",)),
    "neon": ("--api-key --config-dir --context-file -o --output --profile --project-id --branch",
             ("projects|branches|databases delete",)),
    "turso": ("", ("db|group destroy",)),
    "wrangler": ("-c --config --cwd -e --env --env-file --profile",
                 ("delete", "d1 delete", "r2 bucket|object delete", "kv namespace delete")),
    "doctl": ("-t --access-token -u --api-url -c --config --context -o --output --http-retry-max --http-retry-wait-max "
              "--http-retry-wait-min", ("compute droplet delete|d|del|rm", "databases delete|rm", "apps delete|d|rm")),
    "pscale": ("--api-token --api-url --config -f --format --org --service-token --service-token-id",
               ("database|branch delete",)),
    "modal": ("-e --env", ("volume delete",)),
}
_SERVICE_DELETES = {name: (frozenset(valued.split()), tuple(tuple(w.split("|") for w in c.split()) for c in commands))
                    for name, (valued, commands) in _SERVICE_DELETES.items()}
_SERVICE_DELETES.update(flyctl=_SERVICE_DELETES["fly"], vc=_SERVICE_DELETES["vercel"], neonctl=_SERVICE_DELETES["neon"])


def _service_delete(name: str, args: list[Value]) -> Optional[str]:
    """The delete of `_SERVICE_DELETES` these words are (`wrangler d1 delete`), or None."""
    valued, commands = _SERVICE_DELETES[name]
    words: list[Value] = []
    i = 0
    while i < len(args) and len(words) < 4:
        a = args[i]
        i += 1
        if a in ("-h", "--help") or a == "--dry-run" and name == "wrangler" and args[i:i + 1] != ["false"]:
            return None
        if a is None or not a.startswith("-"):
            words.append(a)
        elif a in valued:
            i += 1
    if name == "railway" and words[:1] == ["environment"] and len(words) > 2:
        words = [words[0], *words[2:]] if words[1] not in ("delete", "remove", "rm") else words  # `environment NAME delete`
    if any(a in ("-h", "--help") for a in args[i:]):
        return None
    return next((" ".join([name, *words[:len(c)]]) for c in commands
                 if len(words) >= len(c) and all(w in given for w, given in zip(words, c))), None)


def _removes_volumes(name: str, kind: str, words: list[str]) -> Optional[str]:
    """`docker rm -v`, `docker container rm -v`, `docker compose rm -v`: the
    containers go with the anonymous volumes they made. The command as said, or None."""
    def past(options: set[str], i: int) -> int:
        while i < len(words) and words[i].startswith("-"):
            i += 2 if words[i] in options else 1
        return i

    i = past(_DOCKER_GLOBAL, 0) if kind == "docker" else 0
    said = name
    if kind == "docker" and words[i:i + 1] == ["container"]:
        said, i = f"{name} container", i + 1
    elif kind == "docker-compose" or words[i:i + 1] == ["compose"]:
        if kind == "docker":
            said, i = f"{name} compose", i + 1
        i = past(_COMPOSE_GLOBAL, i)
    if words[i:i + 1] != ["rm"]:
        return None
    if any(w in ("--volumes", "--volumes=true") or re.fullmatch(r"-[A-Za-z]*v[A-Za-z]*", w) for w in words[i + 1:]):
        return said
    return None


def _container_command(name: str, args: list[Value]) -> Optional[list[Value]]:
    """The words `docker exec`, `docker compose exec|run` or `kubectl exec`
    runs inside the container, as given (no shell). None: not one of these.
    podman takes docker's commands."""
    name = _DOCKER_LIKE.get(name, name)
    if name == "kubectl":
        rest = _strip_options(args, _KUBECTL_VALUES)
        if rest[:1] != ["exec"]:
            return None
        rest = rest[1:]
        if "--" in rest:
            return rest[rest.index("--") + 1:]
        return _strip_cluster(_strip_cluster(rest, _KUBECTL_VALUES)[1:], _KUBECTL_VALUES)  # after the pod
    if name == "docker":
        rest = _strip_options(args, _DOCKER_GLOBAL)
        if rest[:2] == ["container", "exec"]:
            rest = rest[1:]
        if rest[:1] == ["exec"]:
            return _strip_cluster(rest[1:], _EXEC_VALUES)[1:]  # the container
        if rest[:1] != ["compose"]:
            return None
        rest = rest[1:]
    elif name != "docker-compose":
        return None
    rest = _strip_options(rest if name == "docker" else args, _COMPOSE_GLOBAL)
    if rest[:1] not in (["exec"], ["run"]):
        return None
    sub = rest[0]
    rest = rest[1:]
    after = _strip_cluster(rest, _EXEC_VALUES if sub == "exec" else _RUN_VALUES)
    entry = _option_values(rest[:len(rest) - len(after)], ("--entrypoint",)) if sub == "run" else []
    if entry and entry[-1] is not None:
        entry = entry[-1].split()  # compose splits it into words
    return entry[-1:] if entry == [None] else entry + after[1:]  # after the service


def _exec_reads_stdin(name: str, args: list[Value], inner: list[Value]) -> bool:
    """`docker exec` and `kubectl exec` pass stdin on only with `-i`;
    `docker compose exec|run` pass it on unless told otherwise."""
    options = args[:len(args) - len(inner)]
    if _DOCKER_LIKE.get(name, name) == "docker-compose" or "compose" in options:
        return True
    return any(a is None or a in ("-i", "--interactive", "--stdin") or re.fullmatch(r"-[A-Za-z]*i[A-Za-z]*", a)
               or (a.startswith(("--interactive=", "--stdin=", "-i=")) and a.split("=", 1)[1].lower() != "false")
               for a in options)


# `docker run` and `podman run` options that take a value (the rest are switches).
_RUN_TAKES = frozenset({
    "--add-host", "--annotation", "--attach", "--blkio-weight", "--blkio-weight-device", "--cap-add", "--cap-drop",
    "--cgroup-parent", "--cgroupns", "--cidfile", "--cpu-period", "--cpu-quota", "--cpu-rt-period",
    "--cpu-rt-runtime", "--cpu-shares", "--cpus", "--cpuset-cpus", "--cpuset-mems", "--detach-keys", "--device",
    "--device-cgroup-rule", "--device-read-bps", "--device-read-iops", "--device-write-bps",
    "--device-write-iops", "--dns", "--dns-opt", "--dns-option", "--dns-search", "--domainname", "--entrypoint",
    "--env", "--env-file", "--expose", "--gpus", "--group-add", "--health-cmd", "--health-interval",
    "--health-retries", "--health-start-interval", "--health-start-period", "--health-timeout", "--hostname",
    "--ip", "--ip6", "--ipc", "--isolation", "--kernel-memory", "--label", "--label-file", "--link",
    "--link-local-ip", "--log-driver", "--log-opt", "--mac-address", "--memory", "--memory-reservation",
    "--memory-swap", "--memory-swappiness", "--mount", "--name", "--network", "--net", "--network-alias",
    "--net-alias", "--oom-score-adj", "--pid", "--pids-limit", "--platform", "--publish", "--pull", "--restart",
    "--runtime", "--security-opt", "--shm-size", "--stop-signal", "--stop-timeout", "--storage-opt", "--sysctl",
    "--tmpfs", "--ulimit", "--user", "--userns", "--uts", "--volume", "--volume-driver", "--volumes-from",
    "--workdir",
    # podman's own
    "--arch", "--authfile", "--cgroups", "--cgroup-conf", "--chrootdirs", "--conmon-pidfile", "--creds",
    "--decryption-key", "--env-merge", "--gidmap", "--group-entry", "--health-on-failure", "--hostuser",
    "--image-volume", "--init-path", "--log-tag", "--os", "--passwd-entry", "--personality", "--pidfile", "--pod",
    "--pod-id-file", "--preserve-fds", "--requires", "--sdnotify", "--seccomp-policy", "--secret",
    "--subgidname", "--subuidname", "--timeout", "--tz", "--uidmap", "--umask", "--variant",
    "--unsetenv", "--retry", "--retry-delay", "--systemd", "--hosts-file", "--rdt-class", "--shm-size-systemd",
    "--health-startup-cmd", "--health-startup-interval", "--health-startup-retries",
    "--health-startup-success", "--health-startup-timeout", "--health-log-destination",
    "--health-max-log-count", "--health-max-log-size",
    # docker on Windows
    "--cpu-count", "--cpu-percent", "--io-maxbandwidth", "--io-maxiops", "--credential-spec",
})
_RUN_LETTERS = {"a": "--attach", "c": "--cpu-shares", "e": "--env", "h": "--hostname", "l": "--label",
                "m": "--memory", "p": "--publish", "u": "--user", "v": "--volume", "w": "--workdir"}
_PODMAN_GLOBAL = {"--root", "--runroot", "--url", "--connection", "--storage-driver", "--storage-opt",
                  "--cgroup-manager", "--events-backend", "--network-cmd-path", "--tmpdir", "--identity",
                  "--module", "--conmon", "--runtime", "--hooks-dir", "--volumepath", "--imagestore",
                  "--ssh", "--out"}
# Where the line is, written in a word: `"$PWD":/app`, `$(pwd)/src:/src`.
_PWD_WORD = re.compile(r"\$PWD\b|\$\{PWD\}|\$\(pwd\)|`pwd`")


def _slash(path: str) -> str:
    """`normpath`, and `//x` (Git Bash's way to keep a path from being converted) is `/x`."""
    return re.sub(r"^/{2,}", "/", posixpath.normpath(path))
# A mount's place in the container (None: not known), what it names, and what it is:
# "bind" (a folder of this computer), "volume" (one docker keeps: a named one or one
# from another container) or "unknown". Read-only and throwaway mounts are left out.
_Mount = tuple[Optional[str], Optional[str], str]


def _mount_of_volume(text: Optional[str]) -> list[_Mount]:
    """`-v SRC:DST[:OPTS]`, `-v DST` (a new volume, thrown away), `-v C:\\x:/app`."""
    if text is None:
        return [(None, None, "unknown")]
    m = re.fullmatch(r"((?:[A-Za-z]:)?[^:]*)(?::([^:]*))?(?::([^:]*))?", text)
    if m is None:
        return [(None, None, "unknown")]
    src, dst, opts = m.groups()
    if dst is None or "ro" in (opts or "").split(","):
        return []
    dst = None if re.search(r"[$`]", dst) or not dst.startswith("/") else _slash(dst)
    if re.search(r"[$`]", src) or re.match(r"[A-Za-z]:|[/\\.~]", src):
        return [(dst, src, "bind")]
    return [(dst, src, "volume")]  # a named volume: docker's, holding data


def _mount_of_mount(text: Optional[str]) -> list[_Mount]:
    """`--mount type=bind,source=…,target=…[,readonly]`."""
    if text is None:
        return [(None, None, "unknown")]
    keys: dict[str, str] = {}
    for part in text.split(","):
        key, _, value = part.partition("=")
        keys[key.strip().lower()] = value.strip() if _ else "true"
    if keys.get("readonly", keys.get("ro", "false")).lower() in ("true", "1"):
        return []
    kind = keys.get("type", "volume").lower()
    dst = keys.get("target", keys.get("destination", keys.get("dst")))
    src = keys.get("source", keys.get("src"))
    if kind not in ("bind", "volume") or (kind == "volume" and not src):
        return []  # tmpfs, image, npipe, or a new volume thrown away with the container
    dst = None if dst is None or re.search(r"[$`]", dst) or not dst.startswith("/") else _slash(dst)
    return [(dst, src, kind)]


def _container_run(name: str, args: list[Value], raw: Optional[list[str]]
                   ) -> Optional[tuple[list[Value], list[_Mount], Optional[str], bool]]:
    """`docker run` (or `container run`, podman's): the words run in the new
    container, its mounts, the folder it starts in and whether it reads stdin.
    None: not one, or its options cannot be read."""
    def text(i: int) -> Optional[str]:
        if args[i] is not None:
            return args[i]
        if raw is None:
            return None
        return re.sub(r"[\"']", "", raw[i])  # `"$PWD":/app`: the place in the container is still written

    i = 0
    while i < len(args) and args[i] is not None and args[i].startswith("-"):
        i += 2 if args[i] in _DOCKER_GLOBAL or args[i] in _PODMAN_GLOBAL else 1
    if args[i:i + 2] == ["container", "run"]:
        i += 1
    if args[i:i + 1] != ["run"]:
        return None
    i += 1
    mounts: list[_Mount] = []
    workdir: Optional[str] = None
    entry: list[Value] = []
    interactive = False
    while i < len(args):
        a = args[i]
        if a is None and raw is not None and re.match(r"-{1,2}[A-Za-z][\w-]*=", raw[i]):
            a = text(i)  # `--user=$(id -u)`: the option is written, only its value is not known
        if a is None:
            return None  # an option or the image known only at run time
        if a == "--":
            i += 1
            break
        if not a.startswith("-"):
            break
        i += 1
        if a.startswith("--"):
            option, eq, value = a.partition("=")
            if option in _RUN_TAKES and not eq:
                if i >= len(args):
                    return None
                value, i = text(i), i + 1
            elif option in ("--interactive", "-i"):
                interactive = value.lower() != "false" if eq else True
                continue
            elif option not in _RUN_TAKES:
                continue  # a switch
        else:
            option, value = "", None
            for k, ch in enumerate(a[1:], start=1):
                if ch == "i":
                    interactive = True
                if ch in _RUN_LETTERS:
                    option = _RUN_LETTERS[ch]
                    if k < len(a) - 1:
                        value = a[k + 1:].lstrip("=")  # `-w/app`, `-v=/x:/y`
                    elif i < len(args):
                        value, i = text(i), i + 1
                    else:
                        return None
                    break
            if not option:
                continue
        if option == "--volume":
            mounts += _mount_of_volume(value)
        elif option == "--mount":
            mounts += _mount_of_mount(value)
        elif option == "--volumes-from":
            if value is None or not value.endswith(":ro"):
                mounts.append((None, value, "volume"))
        elif option == "--workdir":
            workdir = _slash(value) if value and value.startswith("/") and not re.search(r"[$`]", value) else None
        elif option == "--entrypoint":
            entry = [None] if value is None else [value] if value else []
    if i >= len(args) or args[i] is None:
        return None  # the image
    return entry + args[i + 1:], mounts, workdir, interactive


@dataclass
class _ContainerJudge(_Judge):
    """Judges what runs in a new container. A path there is a folder of this
    computer only under a mount; the rest goes with the container."""
    host: Optional[_Judge] = None
    # (place in the container or None, the folder of this computer or None, kind, the source as written)
    mounts: list = field(default_factory=list)
    reached: list = field(default_factory=list)  # (place, source as written) a path here went through

    def _places(self, target: Value) -> list[Optional[str]]:
        return []  # a path there is not one here

    def _real(self, path: str) -> str:
        return path  # the container's own files are not on this disk

    def _relation(self, path: str, on_disk: bool = False) -> str:
        path = _slash(path)
        order = {"inside": 0, "cwd": 1, "outside": 2, "unknown": 3}
        worst = "inside"
        for dst, src, kind, shown in self.mounts:
            if dst is None:
                where = "unknown"  # a mount whose place is not known may be any path
            elif path == dst or path.startswith(dst.rstrip("/") + "/"):
                where = self._of_host(src, kind, posixpath.join(src, path[len(dst):].lstrip("/")) if src else None)
            elif dst.startswith(path.rstrip("/") + "/"):
                where = self._of_host(src, kind, src)  # `rm -rf /` takes the mounted folder with it
            else:
                continue
            if where != "inside" and dst is not None and shown is not None and kind == "bind":
                self.reached = list(dict.fromkeys(self.reached + [(dst, shown)]))
            if order[where] > order[worst]:
                worst = where
        return worst

    def _of_host(self, src: Optional[str], kind: str, path: Optional[str]) -> str:
        if kind != "bind" or path is None or self.host is None:
            return "unknown"  # a volume docker keeps, or a folder known only at run time
        host = self.host
        path = _slash(path)
        where = host._relation(path)
        if where != "outside":
            disk = host._relation(host._real(path), on_disk=True)
            where = disk if disk == "outside" else where
        return where


_TMUX_RUNS = frozenset({"new", "new-session", "new-window", "neww", "split-window", "splitw",
                        "run-shell", "run", "respawn-pane", "respawnp", "respawn-window", "respawnw"})


def _tmux_command(args: list[Value]) -> list[Value]:
    """The shell command a tmux subcommand starts, if one is on the line."""
    rest = _strip_options(args, {"-L", "-S", "-f", "-T"})
    if not rest or rest[0] not in _TMUX_RUNS:
        return []
    words = _strip_options(rest[1:], {"-s", "-n", "-c", "-t", "-x", "-y", "-e", "-F", "-l", "-b"})
    return _as_shell_code(words)
