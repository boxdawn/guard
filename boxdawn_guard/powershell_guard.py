"""Judge a PowerShell command before it runs: deny, ask, or no decision.

The PowerShell tool of Claude Code is on by default on Windows and is the
primary shell there; without Git Bash there is no Bash tool at all (Claude
Code docs, tools-reference "PowerShell tool", 2026-10-30). On 263 PowerShell
commands from real Claude Code sessions, tree-sitter-powershell 0.26.4 could
not read 47; PowerShell's own parser could not read 1.

The command is read by PowerShell's own parser (packaging/psparse, a small
helper built against Windows PowerShell 5.1). This module turns what it sees
into the same rule IDs and the same principles as command_guard: an unknown
value is never a safe one, a parse error asks, unattended turns ask into
deny. Native programs (git, terraform, python -c, bash -c …) go to the Bash
judge's handlers unchanged.
"""
from __future__ import annotations

import base64
import json
import os
import re
import subprocess
import sys
import time
from collections import Counter
from pathlib import Path
from typing import Callable, Optional

from boxdawn_guard import disk_tools, env_secrets, secret_files
from boxdawn_guard.command_guard import (
    CommandRules, Value, Verdict, _DOCUMENT, _MAX_DEPTH, _PS_DASHES, _REREADS_MOST, _STDIN_FILES, _Judge, _OutOfTime,
    _SECOND_LOOK, _TooLong, _cmd_code, _code_or_file, _in_time, _joined, _judged_twice, _noted_in_time, _on_time,
    _powershell_option, _strength, _strength_most, _stronger_of, _time_left,
)

Parse = Callable[[str], dict]


class HelperMissing(Exception):
    pass


def _helper() -> Optional[Path]:
    env = os.environ.get("BDX_PSPARSE")
    if env:
        return Path(env)
    if getattr(sys, "frozen", False):
        return Path(sys.executable).with_name("bdxpsparse.exe")
    return None


def parse(command: str) -> dict:
    exe = _helper()
    if exe is None or not exe.is_file():
        raise HelperMissing(str(exe))
    _on_time()
    try:
        p = subprocess.run([str(exe)], input=command.encode("utf-8"), capture_output=True,
                           timeout=_time_left(20), check=True)
    except subprocess.TimeoutExpired:
        _on_time()  # past the line's time: that is what it says
        raise
    return json.loads(p.stdout.decode("utf-8"))


# ── what PowerShell names mean ──────────────────────────────────────────────

_ALIASES = {
    "rm": "remove-item", "del": "remove-item", "erase": "remove-item", "rd": "remove-item",
    "ri": "remove-item", "rmdir": "remove-item",
    "sv": "set-variable", "set": "set-variable", "nv": "new-variable", "rv": "remove-variable",
    "clv": "clear-variable",
    "clc": "clear-content", "sc": "set-content", "ac": "add-content", "tee": "tee-object",
    "iex": "invoke-expression", "start": "start-process", "saps": "start-process",
    "cd": "set-location", "sl": "set-location", "chdir": "set-location",
    "pushd": "push-location",
    "cp": "copy-item", "copy": "copy-item", "cpi": "copy-item",
    "mv": "move-item", "move": "move-item", "mi": "move-item", "ni": "new-item",
    "ren": "rename-item", "rni": "rename-item",
}

_V, _S = True, False  # takes a value / is a switch
_COMMON = {
    "verbose": _S, "debug": _S, "erroraction": _V, "warningaction": _V,
    "informationaction": _V, "errorvariable": _V, "warningvariable": _V,
    "informationvariable": _V, "outvariable": _V, "outbuffer": _V,
    "pipelinevariable": _V, "progressaction": _V, "whatif": _S, "confirm": _S,
}
_COMMON_ALIASES = {
    "vb": "verbose", "db": "debug", "ea": "erroraction", "wa": "warningaction",
    "infa": "informationaction", "ev": "errorvariable", "wv": "warningvariable",
    "iv": "informationvariable", "ov": "outvariable", "ob": "outbuffer",
    "pv": "pipelinevariable", "proga": "progressaction", "wi": "whatif", "cf": "confirm",
}
_VARIABLE_PARAMS = frozenset({"errorvariable", "warningvariable", "informationvariable",
                              "outvariable", "pipelinevariable"})
_PATHS = {"path": _V, "literalpath": _V, "filter": _V, "include": _V, "exclude": _V,
          "force": _S, "credential": _V, "stream": _V}
_PATH_ALIASES = {"pspath": "literalpath", "lp": "literalpath"}

_ALIAS_PARAMS = {"name": _V, "value": _V, "description": _V, "option": _V, "scope": _V, "force": _S,
                 "passthru": _S}
_ALIAS_SPEC = (_ALIAS_PARAMS, {}, ("name", "value"))
_SETS_ALIAS = frozenset({"set-alias", "sal", "new-alias", "nal"})

# name -> (parameters, aliases, positional order)
_SPECS: dict[str, tuple[dict, dict, tuple]] = {
    "remove-item": ({**_PATHS, "recurse": _S}, _PATH_ALIASES, ("path",)),
    "clear-content": (_PATHS, _PATH_ALIASES, ("path",)),
    "set-content": ({**_PATHS, "value": _V, "encoding": _V, "nonewline": _S, "passthru": _S,
                     "asbytestream": _S}, _PATH_ALIASES, ("path", "value")),
    "add-content": ({**_PATHS, "value": _V, "encoding": _V, "nonewline": _S, "passthru": _S,
                     "asbytestream": _S}, _PATH_ALIASES, ("path", "value")),
    "out-file": ({"filepath": _V, "literalpath": _V, "encoding": _V, "append": _S, "force": _S,
                  "noclobber": _S, "width": _V, "nonewline": _S, "inputobject": _V},
                 {"path": "filepath", "pspath": "literalpath", "lp": "literalpath",
                  "nooverwrite": "noclobber"}, ("filepath", "encoding")),
    "tee-object": ({"filepath": _V, "literalpath": _V, "append": _S, "variable": _V,
                    "inputobject": _V, "encoding": _V},
                   {"path": "filepath", "pspath": "literalpath", "lp": "literalpath"}, ("filepath",)),
    "invoke-expression": ({"command": _V}, {}, ("command",)),
    "start-process": ({"filepath": _V, "argumentlist": _V, "verb": _V, "workingdirectory": _V,
                       "credential": _V, "loaduserprofile": _S, "nonewwindow": _S, "passthru": _S,
                       "redirectstandarderror": _V, "redirectstandardinput": _V,
                       "redirectstandardoutput": _V, "windowstyle": _V, "wait": _S,
                       "usenewenvironment": _S, "environment": _V},
                      {"pspath": "filepath", "path": "filepath", "args": "argumentlist",
                       "lup": "loaduserprofile", "nnw": "nonewwindow",
                       "rse": "redirectstandarderror", "rsi": "redirectstandardinput",
                       "rso": "redirectstandardoutput"}, ("filepath", "argumentlist")),
    "set-location": ({"path": _V, "literalpath": _V, "passthru": _S, "stackname": _V},
                     _PATH_ALIASES, ("path",)),
    "push-location": ({"path": _V, "literalpath": _V, "passthru": _S, "stackname": _V},
                      _PATH_ALIASES, ("path",)),
    "copy-item": ({**_PATHS, "destination": _V, "recurse": _S, "container": _S, "passthru": _S,
                   "fromsession": _V, "tosession": _V}, _PATH_ALIASES, ("path", "destination")),
    "move-item": ({**_PATHS, "destination": _V, "passthru": _S}, _PATH_ALIASES,
                  ("path", "destination")),
    "rename-item": ({**_PATHS, "newname": _V, "passthru": _S}, _PATH_ALIASES, ("path", "newname")),
    "new-item": ({"path": _V, "name": _V, "itemtype": _V, "value": _V, "force": _S,
                  "credential": _V}, {"type": "itemtype", "target": "value"}, ("path",)),
}
_ITEM_PARAMS = {**_PATHS, "recurse": _S, "depth": _V, "file": _S, "directory": _S, "hidden": _S, "readonly": _S,
                "system": _S, "name": _S, "attributes": _V, "followsymlink": _S}
_FOREACH_SPEC = ({"membername": _V, "argumentlist": _V, "inputobject": _V, "process": _V, "begin": _V, "end": _V,
                  "remainingscripts": _V, "parallel": _V, "throttlelimit": _V, "timeoutseconds": _V, "asjob": _S,
                  "usenewrunspace": _S}, {"args": "argumentlist"}, ("membername",))
_SELECT_SPEC = ({"property": _V, "excludeproperty": _V, "expandproperty": _V, "unique": _S, "first": _V, "last": _V,
                 "skip": _V, "skiplast": _V, "index": _V, "skipindex": _V, "wait": _S, "inputobject": _V,
                 "casesensitive": _S}, {}, ("property",))
# What `Select-Object` may be given and still hand on the items it is given.
_SELECT_KEEPS = frozenset({"unique", "first", "last", "skip", "skiplast", "index", "skipindex", "wait",
                           "casesensitive"}) | (frozenset(_COMMON) - _VARIABLE_PARAMS)
_NEW_OBJECT_SPEC = ({"typename": _V, "argumentlist": _V, "comobject": _V, "property": _V, "strict": _S},
                    {"args": "argumentlist"}, ("typename", "argumentlist"))
_ADD_TYPE_SPEC = ({"typedefinition": _V, "memberdefinition": _V, "name": _V, "namespace": _V, "usingnamespace": _V,
                   "language": _V, "referencedassemblies": _V, "outputassembly": _V, "outputtype": _V, "passthru": _S,
                   "ignorewarnings": _S, "compileroptions": _V, "codedomprovider": _V, "compilerparameters": _V,
                   "path": _V, "literalpath": _V, "assemblyname": _V},
                  {"an": "assemblyname", "ra": "referencedassemblies", "using": "usingnamespace", "ns": "namespace",
                   "pspath": "literalpath", "lp": "literalpath", "ot": "outputtype", "oa": "outputassembly"},
                  ("typedefinition",))
_DESTROYERS = frozenset({"format-volume", "clear-disk", "initialize-disk", "remove-partition", "reset-physicaldisk"})
# These take a disk out of a pool, or delete a virtual disk or a pool: asked about.
_DISK_REMOVERS = frozenset({"remove-physicaldisk", "remove-virtualdisk", "remove-storagepool"})
# Anything of these anywhere: a variable may change unseen.
_REASSIGNS = frozenset({"set-variable", "new-variable", "remove-variable", "clear-variable",
                        "invoke-expression"})
# These set a variable only through the `variable:` drive.
_ITEMS = frozenset({"new-item", "set-item", "remove-item", "clear-item", "rename-item",
                    "copy-item", "move-item"})
_SELF = frozenset({"powershell", "pwsh"})
_HARMLESS = frozenset({"nul", "$null"})
# A static .NET method that changes files: `[IO.File]::Delete(…)`, `$t::Delete(…)` (`_static_type` says on what).
_DOTNET = re.compile(r"(?i)::\s*(delete|move|replace|copy|create\w*|openwrite|open|write\w*|append\w*)"
                     r"\s*(?:\.\s*invoke\s*)?\(")
# A file or folder object's own methods (`_item_methods`), a COM file object's and a shell folder's.
_ITEM_VERBS = frozenset({"delete", "moveto", "copyto", "replace", "create", "createtext", "appendtext", "openwrite",
                         "open", "move", "copy", "movehere", "copyhere", "invokeverb", "invokeverbex"})
_ITEM_METHOD = re.compile(r"(?i)\.\s*(Delete|MoveTo|CopyTo|Replace|CreateText|Create|AppendText|OpenWrite|Open|"
                          r"MoveHere|Move|CopyHere|Copy|InvokeVerbEx|InvokeVerb)\s*(?:\.\s*Invoke\s*)?\(")
_ASK_UNKNOWN = frozenset({"delete", "moveto"})  # asked about on anything not known to be an item
_ITEM_WRITES = frozenset({"create", "createtext", "appendtext", "openwrite", "open"})
_FOREACH_METHOD = re.compile(r"(?i)\.\s*ForEach\s*\(")
_BLOCK = "\x00"  # `_foreach_member`: a script block given where a name may be
# A method named by a value (`.$m(…)`, `::$m(…)`, `.$($x)(…)`); one named in quotes is `_member_code`'s.
_DYNAMIC_CALL = re.compile(r"(?:\.|::)[ \t]*\$(?:\{[^}]*\}|[\w:]+|\([^()]*\))[ \t]*\(")
_REFLECT = re.compile(r"(?i)\.\s*(?:GetMethod|InvokeMember|GetMember)\s*\(|\.\s*Methods\s*\[")
# A method name reflection is asked about for (anything that may change a file or run something).
_CHANGING = re.compile(r"(?i)delete|move|copy|replace|create|append|write|open|kill|rename|rmdir|remove|start|run|"
                       r"exec|shellexecute|invoke|add(?:script|command)")
_COM_ITEM = re.compile(r"(?i)\.\s*(GetFolder|GetFile|Namespace|ParseName)\s*$")
_COM_WRITE = re.compile(r"(?i)\.\s*(CreateTextFile|OpenTextFile)\s*\(")
_COM_MADE = re.compile(r"(?i)\b(?:wscript\.shell|shell\.application)\b")
_COM_RUN = re.compile(r"(?i)\.\s*(Run|Exec|ShellExecute)\s*\(")
_VB_FILE_SYSTEM = re.compile(r"(?i)\[\s*(?:system\.)?microsoft\.visualbasic\.(?:fileio\.)?filesystem\s*\]\s*::\s*(\w+)\s*\(")
# Visual Basic's methods (`DeleteFile` and the like are `_FILE_OBJECT`'s): the arguments they change, and whether
# that is a write.
_VB_CHANGES = {"writealltext": ((0,), True), "writeallbytes": ((0,), True), "opentextfilewriter": ((0,), True),
               "renamefile": ((0,), False), "renamedirectory": ((0,), False), "kill": ((0,), False),
               "rmdir": ((0,), False), "rename": ((0, 1), False), "filecopy": ((1,), True)}
_WRITER_NEW = re.compile(r"(?i)\[\s*(?:system\.)?io\.(filestream|streamwriter)\s*\]\s*::\s*new\s*\(")
_CODE_TEXT = re.compile(r"(?i)\[\s*(?:system\.management\.automation\.)?scriptblock\s*\]\s*::\s*create\s*\(|"
                        r"\.\s*invokecommand\s*\.\s*(?:invokescript|newscriptblock|expandstring)\s*\(|"
                        r"\.\s*add(?:script|command)\s*\(")
_PROCESS_START = re.compile(r"(?i)\[\s*(?:system\.)?diagnostics\.process\s*\]\s*::\s*start\s*\(")
_WMI_CALLS = frozenset({"invoke-cimmethod", "icim", "invoke-wmimethod", "iwmi"})
_WMI_REMOVES = frozenset({"remove-ciminstance", "rcim", "remove-wmiobject", "rwmi"})
_WMI_FILE_METHODS = frozenset({"delete", "deleteex", "rename", "copy", "copyex"})
# The process's current folder, which .NET and COM read relative paths from, moved: a relative path in a .NET or
# COM call is then known only at run time. Any `CurrentDirectory` set (`[Environment]::…`, WScript.Shell's,
# `+=`, through a variable holding the type) or its setter named (`SetCurrentDirectory`, `set_CurrentDirectory`).
_NET_CWD = re.compile(r"(?i)currentdirectory['\"]?\s*[-+*/%]?=(?!=)|\bset_?currentdirectory\b")
_ROOTED = re.compile(r"^(?:[A-Za-z]:[\\/]|[\\/~])")
# Built-in functions that change the folder: `cd..` is `Set-Location ..`.
_CD_FUNCTIONS = {"cd..": "..", "cd\\": "\\", "cd~": "~"}
# A line that may make any command another (`${function:Get-Item} = …`, `New-Item function:x`, a lookup action).
_DEFINES_ANY = re.compile(r"(?i)\bfunction:|command(?:lookup|notfound)action")
# A line that may set a variable some way `_collect_env` does not read.
_NAMES_SET_ELSEWHERE = re.compile(r"(?i)\bpsvariable\s*\.\s*set\b|\bvariable:|\[\s*ref\s*\]|\.\s*value\s*=(?!=)")
_FILE_OBJECT = re.compile(r"(?i)(?:\.|::)\s*((Delete|Move|Copy)(?:File|Folder|Directory))\s*\(")
_INFO_TYPE = re.compile(r"(?i)\[\s*(?:system\.)?io\.(?:file|directory)info\s*\]")
_NEW_INFO = re.compile(r"(?i)\[\s*(?:system\.)?io\.(?:file|directory)info\s*\]\s*::\s*new\s*\(")
# `Remove-Item`'s path as an item a listing handed on: `$_`, `$f.FullName`, `-LiteralPath $_.PSPath`, after
# switches (`-Recurse`, `-Force`, `-Confirm:$false`) and `-ErrorAction x`. Not `$_.Name`: a name in the current folder.
_PATH_MEMBER = re.compile(r"(?i)\.(?:fullname|pspath)")
_LISTED_MAX = 64  # `Remove-Item`s of one text `_listed_removals` follows
_LISTED_TIME = 0.5  # seconds `_listed_removals` may take on one text
# The word before a block's `(…)` or before its `{`, for `_listed_in`.
_STATEMENT_WORD = re.compile(r"(?i)\b(foreach|if|elseif|while)\s*\Z")
_BARE_WORD = re.compile(r"(?i)\b(else|try|finally|catch)(?:\s*\[[^\]]*\])*\s*\Z")


def _word_before(pattern: re.Pattern, code: str, end: int) -> Optional[re.Match]:
    """`pattern` ending at `end`, looked for in the 200 characters before it, not the whole text (which made each
    block cost as much as the text is long). `\\b` still sees the character before the window."""
    return pattern.search(code, max(0, end - 200), end)
_LISTED_ARG = re.compile(r"(?i)(?:\s+(?:-(?:r[a-z]*|fo[a-z]*|confirm|whatif|verbose)(?::\s*\$\w+)?"
                         r"|-(?:erroraction|ea|warningaction|wa)\s*:?\s*\w+)\b)*"
                         r"\s+(?:-(?:pa[a-z]*|literalpath|lp|pspath)\s*:?\s*)?"
                         r"(?P<d>\$\{?(?P<v>\w+)\}?)(?:\.(?:fullname|pspath))?(?=[\s;|})]|$)")
_DEFINES = re.compile(r"(?i)\b(?:function|filter|workflow)\s+(?:\w+:)?([\w-]+)")
_FOREACH_COMMANDS = frozenset({"foreach-object", "%", "foreach"})
_BLOCK_COMMANDS = _FOREACH_COMMANDS | {"where-object", "?", "where"}
_PASSES_ITEMS = frozenset({"where-object", "?", "where", "sort-object", "sort"})
# The commands whose output is items, at their paths (`Get-ChildItem`: in them): positional parameters.
_ITEM_GETTERS = {"get-item": ("path",), "gi": ("path",), "get-childitem": ("path", "filter"),
                 "gci": ("path", "filter"), "ls": ("path", "filter"), "dir": ("path", "filter")}
# Reads by .NET: a secret file named in one asks, as `Get-Content` does.
_DOTNET_READ = re.compile(r"(?i)\[\s*(?:system\.)?io\.file\s*\]\s*::\s*(read\w*|open|opentext|openread)\s*\(")
_DOWNLOAD = re.compile(r"(?i)\.\s*DownloadFile(?:Async|TaskAsync)?\s*\(")
# cmdlet -> (the parameter that names the saved file, fewest letters PowerShell takes for it)
_FETCH_PARAMS = {
    "invoke-webrequest": ("outfile", 4), "iwr": ("outfile", 4), "curl": ("outfile", 4), "wget": ("outfile", 4),
    "invoke-restmethod": ("outfile", 4), "irm": ("outfile", 4),
    "start-bitstransfer": ("destination", 4),
}
_SAVERS = frozenset({"out-file", "set-content", "add-content", "tee-object"})
_ECHOES = frozenset({"echo", "write-output", "write"})  # what they are given goes down the pipe, a line each


def _string_at(text: str, at: int) -> Optional[str]:
    """The string written at `at`, before a redirect (`'…' > x.ps1`): single-quoted, a single-quoted
    here-string, or double-quoted with nothing in it to expand. None for anything else."""
    rest = text[at:]
    m = (re.match(r"'((?:[^']|'')*)'\s*\d?\*?>", rest) or re.match(r"@'\r?\n(.*?)\r?\n'@\s*\d?\*?>", rest, re.S)
         or re.match(r'"([^"$`]*)"\s*\d?\*?>', rest))
    if m is None:
        return None
    return m.group(1).replace("''", "'") if rest.startswith("'") else m.group(1)


def _fetches(name: Optional[str]) -> bool:
    return name in _FETCH_PARAMS


def _one_statement(code: str, a: int, b: int) -> bool:
    """No `;` or line break between two places in the line (strings and comments blanked).
    A line break right after `|` goes on with the same pipeline."""
    return not re.search(r"[;\r\n]", re.sub(r"\|[ \t]*\r?\n", "| ", code[min(a, b):max(a, b)]))


_SQ = "'‘’‚‛"  # PowerShell takes each of these for a single quote
_DQ = '"“”„'  # and each of these for a double quote
_LITERAL = re.compile("[" + _SQ + "]([^" + _SQ + "]*)[" + _SQ + "]|[" + _DQ + "]([^" + _DQ + "]*)[" + _DQ + "]")
_HERE_OPEN = re.compile(r"[ \t]*\r?\n")  # what may follow `@'` or `@"` that opens a here-string


def _closes(quote: str, ch: str) -> bool:
    return ch in (_SQ if quote in _SQ else _DQ)
_HERE = re.compile(r"(?i)^\$(?:pwd|\(pwd\)|\(get-location\))[\\/]")


# ── evaluate ────────────────────────────────────────────────────────────────

def evaluate_powershell(command: str, *, cwd: str, home: str, rules: CommandRules,
                        unattended: bool = False, known_env: dict[str, str] | None = None,
                        parse: Parse = parse, started: Optional[float] = None) -> Optional[Verdict]:
    """None when there is no PowerShell parser on this machine and it is not
    Windows (the PowerShell tool is opt-in elsewhere).

    Where the parser reports a value the line spells out from literal text (`('-f')`,
    `('.e'+'nv')`, `(Resolve-Path .env)`: "fv" and "fa" beside "v" and "a"), the line is
    read a second time with those values, and that reading is used only where it decides
    more than the first (`command_guard._stronger_of`). Each text is parsed once.

    `started`: as for `command_guard.evaluate`, the line is decided within its time."""
    return _in_time(lambda: _evaluate_powershell(command, cwd=cwd, home=home, rules=rules, unattended=unattended,
                                                 known_env=known_env, parse=parse), started, unattended,
                    ("PowerShell", command, cwd, home, unattended))


def _evaluate_powershell(command: str, *, cwd: str, home: str, rules: CommandRules,
                         unattended: bool, known_env: dict[str, str] | None, parse: Parse) -> Optional[Verdict]:
    readings = _Readings(parse)
    first = _evaluate_powershell_once(command, cwd=cwd, home=home, rules=rules, unattended=unattended,
                                      known_env=known_env, parse=readings.once)
    if first is None or not readings.spelled or _strength(first) == _strength_most:
        return first
    second = _evaluate_powershell_once(command, cwd=cwd, home=home, rules=rules, unattended=unattended,
                                       known_env=known_env, parse=readings.folded)
    return first if second is None else _stronger_of(first, second)


class _Readings:
    """The two readings of PowerShell code: `once` parses each text once, and notes whether
    any spells out a value from literal text; `folded` gives the same tree with those values
    ("fv", "fa") in place of "v" and "a"."""

    def __init__(self, parse: Parse) -> None:
        self.parse = parse
        self.trees: dict[str, str | Exception] = {}
        self.spelled = False

    def once(self, text: str) -> dict:
        if text not in self.trees:
            try:
                tree = self.parse(text)
            except Exception as exc:  # noqa: BLE001 - kept, so the second reading does not wait for it again
                self.trees[text] = exc
                raise
            self.trees[text] = json.dumps(tree)
            self.spelled = self.spelled or _spells_out(tree)
        got = self.trees[text]
        if isinstance(got, Exception):
            raise got
        return json.loads(got)  # a fresh copy: the reading may change what it is given

    def folded(self, text: str) -> dict:
        tree = self.once(text)
        for c in tree["commands"]:
            for e in c["elems"]:
                if "fv" in e:
                    e["v"] = e.pop("fv")
                if "fa" in e:
                    e["a"] = e.pop("fa")
                if "fvs" in e:  # `README.md,('.e'+'nv')`, `@('.env')`: a list
                    e["vs"] = e.pop("fvs")
                    e.pop("v", None)
                if "fas" in e:  # `-Path:README.md,('.e'+'nv')`
                    e["as"] = e.pop("fas")
        # A variable given a value spelled from literal text (`$p = ('.e'+'nv')`), and one given
        # a list (`$p = @('README.md','.env')`) or a hashtable (`$h = @{ Path = '.env' }`) once,
        # at the top, before it is used: the list takes the place of `$p` used whole
        # (`Get-Content $p`), and splatting (`@p`, `@h`) gives the command its values, the
        # hashtable's as parameters. Not when something else on the line may set a name.
        given: dict[str, list] = {}
        for a in tree.get("assignments", []):
            if a.get("var") is not None:
                given.setdefault(_var_key(a["var"]), []).append(a)
            if "fvalue" in a:
                a["value"] = a.pop("fvalue")
        if any(a.get("var") is None for a in tree.get("assignments", [])) or _sets_any_name(tree):
            given = {}
        once = {k: v[0] for k, v in given.items() if len(v) == 1 and v[0]["top"] and v[0]["op"] == "Equals"}
        lists = {k: a for k, a in once.items() if "fvals" in a}
        hashes = {k: a for k, a in once.items() if a.get("fhash") is not None}
        for c in tree["commands"] if lists or hashes else []:
            elems = []
            for e in c["elems"]:
                key = _var_key(e["svar"]) if "splat" in e and e.get("svar") else None
                if key in hashes and hashes[key]["pos"] < c["start"]:
                    for name, value in hashes[key]["fhash"]:
                        if value is False:
                            continue  # `Force = $false`: the switch is off
                        elems.append({"p": name, "raw": "-" + name})
                        if value is not True:
                            elems.append({"vs": value["many"]} if isinstance(value, dict) else {"v": value})
                    continue
                if key in lists and lists[key]["pos"] < c["start"]:
                    elems += [{"v": v} for v in lists[key]["fvals"]]
                    continue
                for one, many in (("v", "vs"), ("a", "as")):
                    parts = e.get(one)
                    if many in e or "splat" in e or not (isinstance(parts, list) and len(parts) == 1
                                                          and isinstance(parts[0], dict)):
                        continue
                    a = lists.get(_var_key(parts[0]["var"]))
                    if a is not None and a["pos"] < c["start"]:
                        e[many] = a["fvals"]
                        if one == "v":
                            e.pop("v")
                elems.append(e)
            c["elems"] = elems
        return tree


# The parameters a cmdlet is given the files it reads or sends in: a value stuck to one
# (`-Path:.env`) is read as the cmdlet binds it. Others keep the one-word reading:
# `-Destination:.env`, `-Exclude:.env`, `-ErrorAction:Stop` name no file it is given.
# (name, the shortest start of it taken for it here)
_FILE_PARAMS = (("path", 1), ("literalpath", 1), ("pspath", 2), ("lp", 2), ("filepath", 2), ("infile", 2),
                ("attachments", 2), ("source", 2))


# Their only parameter that starts with `i` is InFile, so `-i:.env` is it (Windows PowerShell 5.1)
_SENDS_IN_FILE = frozenset({"invoke-webrequest", "invoke-restmethod", "iwr", "irm"})


def _names_files(param: str, cmd: str = "") -> bool:
    """`-Path`, `-LiteralPath` … or a start of one PowerShell takes for it (`-L`, `-Pa`);
    for `Invoke-WebRequest` / `Invoke-RestMethod`, any start of `-InFile`."""
    p = param.lower()
    if p and cmd.lower() in _SENDS_IN_FILE and "infile".startswith(p):
        return True
    return any(len(p) >= least and n.startswith(p) for n, least in _FILE_PARAMS)


def _colon_code(args: list[Value], exe: str) -> Optional[list[Value]]:
    """The words `exe` runs as code from an option written `-Name:value`, walking its words as
    `_PowerShell._powershell_words` does: for Windows PowerShell all words from the first such
    option, for pwsh what follows `-Command:`. None when there is no such option."""
    lowered = ["-" + a[1:].lower() if a and a[0] in _PS_DASHES else a.lower() if a else a for a in args]
    value_next = False
    for i, a in enumerate(lowered):
        if value_next:
            value_next = False
            continue
        if a is None:
            continue
        following = lowered[i + 1] if i + 1 < len(lowered) else None
        kind = _powershell_option(a)
        value_next = kind == "value" and not (following or "").startswith(("-", "/"))
        flag = a.lstrip("-/")
        if a[:1] not in "-/" or not flag:
            return None
        if ":" in flag:
            if exe == "powershell":
                return args[i:]
            if _powershell_option(a.partition(":")[0]) == "command":
                after = args[i].partition(":")[2]
                return ([after] if after else []) + args[i + 1:]
            continue
        if kind in ("command", "encoded", "file"):
            return None
    return None


def _stuck_files(c: dict) -> bool:
    return any("p" in e and "a" in e and _names_files(e["p"], _canonical(c.get("name")) or "") for e in c["elems"])


def _sets_any_name(tree: dict) -> bool:
    """A command on the line can set any variable: `Set-Variable`, a dot-sourced script,
    `-OutVariable`, `Tee-Object -Variable`."""
    for c in tree["commands"]:
        name = _canonical(c["name"])
        if name in _REASSIGNS or c["op"] == "Dot":
            return True
        for e in c["elems"]:
            if "p" in e and _resolve_param(e["p"], {}, {}) in _VARIABLE_PARAMS:
                return True
            if "p" in e and name == "tee-object" and e["p"].lower().startswith("v"):
                return True  # `Tee-Object -Variable x`
    return False


def _spells_out(tree: dict) -> bool:
    return any(k in e for c in tree.get("commands", []) for e in c.get("elems", []) for k in ("fv", "fa", "fvs", "fas")) \
        or any("fvalue" in a or "fvals" in a or a.get("fhash") is not None for a in tree.get("assignments", []))


def _evaluate_powershell_once(command: str, *, cwd: str, home: str, rules: CommandRules,
                              unattended: bool = False, known_env: dict[str, str] | None = None,
                              parse: Parse = parse) -> Optional[Verdict]:
    return _judged_twice(lambda: _judged_powershell_once(command, cwd=cwd, home=home, rules=rules,
                                                         unattended=unattended, known_env=known_env,
                                                         parse=parse))


def _judged_powershell_once(command: str, *, cwd: str, home: str, rules: CommandRules,
                            unattended: bool = False, known_env: dict[str, str] | None = None,
                            parse: Parse = parse) -> Optional[Verdict]:
    judge = _Judge(cwd=cwd, home=home, rules=rules, known_env=dict(known_env or {}), reads_scripts=True,
                   ps_parse=parse)
    ps = _PowerShell(judge, parse, {k.lower(): v for k, v in (known_env or {}).items()}, home)
    cut = False
    try:
        ps.run(command, 0)
        judge.environment_secrets(env_secrets.read_powershell(judge, command))
    except _TooLong:
        cut = True
    except HelperMissing:
        if os.name != "nt":
            return None
        judge.flag("ask", "guard.crashed", "the PowerShell reader of this guard is missing")
    except Exception as exc:  # noqa: BLE001 - a guard that crashes must not pass
        judge.flag("ask", "guard.crashed", f"the guard could not read this command ({type(exc).__name__})")
    decision = judge.decision
    escalated = unattended and decision == "ask"
    if escalated:
        decision = "deny"
        judge.reasons.append("nobody is present to approve it")
    verdict = Verdict(decision, tuple(judge.reasons), tuple(judge.findings), escalated,
                      commits=tuple(dict.fromkeys(judge.commits)))
    _noted_in_time(verdict)
    if cut:
        raise _TooLong
    return verdict


_COMMAND_END = re.compile(r"[;|\n]|&&")


class _PowerShell:
    def __init__(self, judge: _Judge, parse: Parse, known_env: dict, home: str) -> None:
        self.j, self.parse, self.known_env, self.home = judge, parse, known_env, home
        judge.powershell_code = True  # the `subprocess` reading is not done for a program PowerShell code runs
        self.env: dict[str, list] = {}
        # The `known_env` names (lower case) unknown in this reading, and those the code around
        # it set (a bash line, the line that runs this script): see `run`.
        self.changed = frozenset(k.lower() for k in judge.known_changed)
        self.line_changed = frozenset(k.lower() for k in judge._known_changed())
        self.text = ""  # the code judged now, at this depth
        # `Set-Alias` on this line: (where, name or None when unknown, command or None)
        self.aliases: list[tuple[int, Optional[str], Value]] = []
        self._defined: tuple = (None, set(), False, False, False)  # `_facts`
        # `_listed_removals`: a listing that walks below its path (`-Recurse`) still stands for where it starts
        self.listing_roots = False

    def run(self, text: str, depth: int) -> None:
        """A `known_env` value the code around this code may have changed (`$env:TEMP = $HOME;
        pwsh -c '… $env:TEMP …'`) is read both ways: as the caller gave it, as before, and
        unknown. The second reading only adds."""
        j = self.j
        outer = (self.changed, self.text)
        changed = self._changed()
        try:
            if changed <= self.changed:
                self._read(text, depth)
            elif j.rereads >= _REREADS_MOST:
                j.flag("ask", "parse.too_deep", "too many values changed before the code that uses them")
                self.changed = changed
                self._read(text, depth)
            else:
                j.rereads += 1
                start = len(j.reasons)
                self._read(text, depth)
                said = len(j.reasons)
                self.changed = changed
                self._read(text, depth)
                j._drop_repeats(start, said)
        finally:
            self.changed, self.text = outer

    def _read(self, text: str, depth: int) -> None:
        j = self.j
        if depth > _MAX_DEPTH:
            j.flag("ask", "parse.too_deep", "commands nested too deep to read")
            return
        tree = self.parse(text)
        if tree["errors"]:
            j.flag("ask", "parse.unreadable", "the PowerShell syntax could not be read")
        outer = (self.env, j.workdirs, self.aliases, self.text, j.known_changed, j.line_changed, j.line_text)
        outer_folder = (j.here, j.starts_in, j.moves)
        self.text = text
        commands = tree["commands"]
        self.env = self._collect_env(tree)
        # A program this code starts (`bash -c …`, a script) is read with what this reading
        # leaves unknown, and with what this code may set read both ways (no bash line around).
        j.known_changed = frozenset(k for k in j.known_env if k.lower() in self.changed)
        j.line_changed = frozenset(k for k in j.known_env if k.lower() in self._changed())
        j.line_text = ""
        self._resolve_aliases(commands)
        j.workdirs = self._collect_workdirs(commands, depth)
        written = (getattr(self, "commands_now", []), getattr(self, "redirects_left", []))
        self.commands_now, self.redirects_left = commands, sorted(tree["writes"], key=lambda w: w["start"])
        try:
            saved = self._downloads(text, tree)
            fetcher_at = None  # where the last command that downloads starts
            fed_a_secret = listed_a_secret = False
            for c in commands:
                _on_time()
                if j.deadline and time.monotonic() > j.deadline:
                    raise _OutOfTime  # a script's judge: past its time, what it refused up to here counts
                try:
                    while saved and saved[0][0] < c["start"]:
                        j._note_fetched(_native_path(saved.pop(0)[1]))
                except Exception:  # noqa: BLE001 - it only adds an ask
                    saved = []
                self._note_redirects(tree, c["start"])  # `'…' > x.ps1; .\x.ps1`
                j.here = c["start"]
                if depth == 0:
                    end = _COMMAND_END.search(_code_only(text), j.here) if _canonical(c["name"]) == "git" else None
                    j.spot = (j.here, end.start() if end else len(text))
                self._command(c, depth)
                self._as_alias(c, depth)
                name = _canonical(c["name"])
                if name is None:
                    continue
                try:
                    if _fetches(name):
                        fetcher_at = c["start"]
                    elif name in _SAVERS and c["pipe_index"] > 0 and fetcher_at is not None \
                            and _one_statement(_code_only(text), fetcher_at, c["start"]):  # `irm … | Out-File x.ps1`
                        b = self._bind(c, name)
                        for t in b.get("filepath") or b.get("path") or b.get("literalpath") or []:
                            j._note_fetched(_native_path(t))
                except Exception:  # noqa: BLE001 - it only adds an ask
                    pass
                piped = c["pipe_index"] > 0
                fed_a_secret, listed_a_secret = fed_a_secret and piped, listed_a_secret and piped
                args = self._native_args(c)
                # and `-Path:.env` as a cmdlet takes it: both readings count
                readings = [args, self._native_args(c, cmdlet=True)] if _stuck_files(c) else [args]
                if fed_a_secret and name in secret_files.SENDERS:
                    j.flag("deny", "secret.send", f"`{c['name']}` sends a secret file out through a pipe")
                if listed_a_secret and name not in secret_files.METADATA_ONLY:
                    j.flag("ask", "secret.read", f"`{c['name']}` is handed a secret file down the pipe")
                fed_a_secret = fed_a_secret or any(j._named_secrets(name, a) for a in readings)
                listed_a_secret = listed_a_secret or (name in secret_files.METADATA_ONLY and any(
                    a is not None and not a.startswith("-") and j._is_secret(a) for r in readings for a in r))
            for read in (lambda: self._dotnet(text), lambda: self._item_methods(text, tree, depth),
                         lambda: self._listed_removals(text, tree)):
                try:
                    read()
                except _OutOfTime:
                    raise
                except Exception as exc:  # noqa: BLE001 - the rest of the line is still read
                    j.flag("ask", "guard.crashed", f"the guard could not read this command ({type(exc).__name__})")
            for w in tree["writes"]:
                self._writes(self._value(w["to"], w["start"]), "output")
        finally:
            self.env, j.workdirs, self.aliases, self.text, j.known_changed, j.line_changed, j.line_text = outer
            j.here, j.starts_in, j.moves = outer_folder
            self.commands_now, self.redirects_left = written

    def _changed(self) -> frozenset:
        """The `known_env` names (lower case) the code judged now may set before a program it
        starts reads them: assigned (`$env:TEMP = …`), named as an item (`Set-Item env:TEMP`,
        `SetEnvironmentVariable('TEMP', …)`, `@{TEMP=…}`), or not followed (the values were
        dropped); with those unknown in this reading already. Before any of its code is read,
        those the code around it set: `line_changed`."""
        changed = set(self.changed)
        if not self.text:
            changed |= self.line_changed
        else:
            for name in self.known_env:
                entries = self.env.get("env:" + name)
                n = re.escape(name)
                if entries is None or any(e[0] != -1 for e in entries) or re.search(
                        rf"(?<![\w$]){n}\s*\+?=|(?<!\$)\benv:\\?{n}\b|['\"]{n}['\"]", self.text, re.I):
                    changed.add(name)
        return frozenset(changed)

    # aliases ────────────────────────────────────────────────────────────
    def _resolve_aliases(self, commands: list) -> None:
        """Collect the aliases this line sets: `Set-Alias g Remove-Item`,
        `New-Item alias:g -Value …`. One the line inherits counts from its start."""
        found = [(-1, n, t) for _, n, t in self.aliases]
        for c in commands:
            name = _canonical(c["name"])
            at = c["start"]
            if name in _SETS_ALIAS:
                b = self._bind(c, name, _ALIAS_SPEC)
                target = (b.get("value") or [None])[0]
                for n in b.get("name") or [None]:
                    found.append((at, None if n is None else n.lower(), target))
            elif name in ("import-alias", "ipal"):
                found.append((at, None, None))
            elif name in ("new-item", "set-item", "si"):
                path, value = self._item_path_value(c)
                # A path known only at run time is far more often a file: not read as an alias.
                if path is None or not path.lower().lstrip("\\/").startswith("alias:"):
                    continue
                n = path.lower().lstrip("\\/")[len("alias:"):].strip("\\/")
                found.append((at, n or None, value))
        self.aliases = found
        if any(n is None for _, n, _ in found):
            self.j.flag("ask", "name.runtime", "the command name is only known at run time")

    def _item_path_value(self, c: dict) -> tuple[Value, Value]:
        """`New-Item alias:g -Value x`, `Set-Item -Path alias:\\g x`."""
        free: list[Value] = []
        named: dict[str, Value] = {}
        elems, i = c["elems"], 0
        while i < len(elems):
            e = elems[i]
            i += 1
            if "p" not in e:
                free.extend(self._elem_values(e, c["start"]))
                continue
            p = e["p"].lower()
            if "a" in e:
                v = self._value(e["a"], c["start"])
            elif i < len(elems) and "p" not in elems[i]:
                v = self._elem_values(elems[i], c["start"])[0]
                i += 1
            else:
                continue
            for full in ("path", "literalpath", "value", "target"):
                if full.startswith(p) and len(p) >= 2 or p in ("lp", "pspath"):
                    named.setdefault("path" if full in ("path", "literalpath") or p in ("lp", "pspath")
                                     else "value", v)
                    break
        path = named.get("path", free[0] if free else None)
        value = named.get("value", free[1] if len(free) > 1 else None)
        return path, value

    def _alias_target(self, c: dict) -> Value | bool:
        """What an alias set earlier on the line makes this command: a name,
        None when that is not known, False when it is no alias of this line.
        A path or a module-qualified name is never an alias."""
        raw = c["name"]
        if raw is None or "\\" in raw or "/" in raw or _canonical(raw) in _SETS_ALIAS:
            return False
        key, at, hops = raw.lower(), c["start"], 0
        while hops < 8:
            defs = [t for pos, n, t in self.aliases if n == key and pos < at]
            if not defs:
                break
            hops += 1
            if defs[-1] is None:
                return None
            key = defs[-1].lower()
            if "\\" in key or "/" in key:
                break
        return key if hops else False

    def _as_alias(self, c: dict, depth: int) -> None:
        """Judge the command again as what an alias set on this line makes it.
        It only adds: the name as written is judged too, in case the alias
        never took (`-WhatIf`, a script block that never ran, a read-only name)."""
        try:
            target = self._alias_target(c)
        except Exception:  # noqa: BLE001 - it only adds an ask
            target = None
        if target is False:
            return
        if target is None:
            self.j.flag("ask", "name.runtime", "the command name is only known at run time")
            return
        again = dict(c, name=target)
        again.pop("head_v", None)
        self.j._aside(lambda: self._command(again, depth))

    # values ─────────────────────────────────────────────────────────────
    def _collect_env(self, tree: dict, item_clears: bool = True) -> dict:
        """Only `$x = …` as a top-level statement holds; any other way of
        setting a name (nested, +=, foreach, ++, -OutVariable) leaves it
        unknown, and a command that can set any name clears them all.
        `item_clears`: an item command whose path is not known (`Remove-Item $x`, which may
        be `env:TEMP`) clears them all too. False only where a reading may only add: there a
        `Remove-Item` of a path not known does not, and one that names `env:` does."""
        if _sets_any_name(tree):
            return {}
        # A read-only name keeps its value: the assignment fails and the line goes on.
        assignments = [a for a in tree["assignments"] if a["var"] is None or _var_key(a["var"]) not in _READ_ONLY]
        poisoned = {_var_key(a["var"]) for a in assignments
                    if a["var"] and (not (a["top"] and a["op"] == "Equals") or _var_key(a["var"]) in _AUTOMATIC)}
        if any(a["var"] is None for a in assignments):
            return {}
        env: dict[str, list] = {"home": [(-1, self.home)]}
        for k, v in self.known_env.items():
            if k not in self.changed:
                env["env:" + k] = [(-1, v)]
        for a in sorted(assignments, key=lambda a: a["pos"]):
            name = _var_key(a["var"])
            if name in poisoned or not (a["top"] and a["op"] == "Equals"):
                continue
            env.setdefault(name, []).append((a["pos"], self._value_in(a["value"], a["pos"], env)))
        for name in poisoned:
            env.pop(name, None)
        for c in tree["commands"]:
            name = _canonical(c["name"])
            if name not in _ITEMS:
                continue
            for e in c["elems"]:
                parts = [] if "p" in e else e.get("vs", [e.get("v")]) if "splat" not in e else [None]
                values = [self._value_in(v, c["start"], env) for v in parts]
                if any(v.lower().startswith(("variable:",) if item_clears else ("variable:", "env:"))
                       if v is not None else item_clears or name != "remove-item" for v in values):
                    return {}
        return env

    def _value_in(self, parts, at: int, env: dict) -> Value:
        if parts is None:
            return None
        if len(parts) == 1 and isinstance(parts[0], dict) and parts[0]["var"].lower() == "null":
            return "$null"
        out = []
        for p in parts:
            if isinstance(p, str):
                out.append(p)
                continue
            name = _var_key(p["var"])
            if name == "null":
                continue
            seen = [v for pos, v in env.get(name, []) if pos < at]
            if not seen or seen[-1] is None:
                if _SECOND_LOOK.get() is None or len(parts) == 1:
                    return None
                seen = ["$" + p["var"]]
            out.append(seen[-1])
        return _joined(out)

    def _value(self, parts, at: int) -> Value:
        return self._value_in(parts, at, self.env)

    def _elem_values(self, e: dict, at: int) -> list[Value]:
        if "vs" in e:
            return [self._value(v, at) for v in e["vs"]]
        if "splat" in e:
            return [None]
        return [self._value(e.get("v"), at)]

    def _native_args(self, c: dict, cmdlet: bool = False) -> list[Value]:
        """`cmdlet`: a cmdlet takes `-Path:.env` as `-Path .env` (for the parameters that
        name the files it is given, `_names_files`); a program is handed it whole."""
        out: list[Value] = []
        for e in c["elems"]:
            split = cmdlet and "p" in e and "a" in e and _names_files(e["p"], _canonical(c.get("name")) or "")
            if split and "as" in e:  # `-Path:.env,README.md`
                out += ["-" + e["p"], *(_native_path(self._value(v, c["start"])) for v in e["as"])]
            elif split:
                out += ["-" + e["p"], _native_path(self._value(e["a"], c["start"]))]
            elif "p" in e:
                out.append(e["raw"] if "a" not in e else None)
            else:
                out.extend(_native_path(v) for v in self._elem_values(e, c["start"]))
        return out

    def _program_words(self, c: dict) -> list[Value]:
        """The words a program is handed, a value stuck to a name as one word (`-Command:x`)."""
        out: list[Value] = []
        for e in c["elems"]:
            if "p" in e and "a" in e:
                v = self._value(e["a"], c["start"])
                out.append(None if v is None else f"-{e['p']}:{v}")
            elif "p" in e:
                out.append(e["raw"])
            else:
                out.extend(_native_path(v) for v in self._elem_values(e, c["start"]))
        return out

    # binding ────────────────────────────────────────────────────────────
    def _bind(self, c: dict, name: str, spec: Optional[tuple] = None) -> dict:
        """Parameter name -> list of values, or True/False for a switch."""
        params, aliases, positional = spec or _SPECS[name]
        bound: dict = {}
        free: list[list[Value]] = []  # one entry per argument; `a, b` is one
        elems = c["elems"]
        i = 0
        while i < len(elems):
            e = elems[i]
            i += 1
            if "p" not in e:
                free.append(self._elem_values(e, c["start"]))
                continue
            canon = _resolve_param(e["p"], params, aliases)
            if canon is None:
                continue  # PowerShell refuses an unknown or ambiguous name
            takes = params.get(canon, _COMMON.get(canon))
            if takes:
                if "a" in e:
                    bound.setdefault(canon, []).append(self._value(e["a"], c["start"]))
                elif i < len(elems) and "p" not in elems[i]:
                    bound.setdefault(canon, []).extend(self._elem_values(elems[i], c["start"]))
                    i += 1
            else:
                bound[canon] = _switch(e, makes_safe=canon in _SAFE_SWITCHES)
        slots = [p for p in positional if p not in bound]
        if free and slots:
            # A single open slot takes every argument (`rm a b`); with more,
            # each slot takes one argument, which may be an array (`cp a, b dest`).
            if len(slots) == 1:
                bound[slots[0]] = [v for group in free for v in group]
            else:
                for slot, group in zip(slots, free):
                    bound[slot] = group
        return bound

    def _collect_workdirs(self, commands: list, depth: int = 0) -> list:
        j = self.j
        dirs = list(j.workdirs) if depth and j.workdirs else [j.cwd]
        j.starts_in, j.moves = j._folder_here() if depth else j.cwd, []
        pushed = False
        for c in commands:
            if _canonical(c["name"]) in ("pop-location", "popd"):
                j.moves.append((c["start"], (0, sys.maxsize), "-"))
                if not pushed:
                    dirs.append(None)  # back to a folder an earlier line put on the stack
                continue  # else back to one the line was in
            targets = self._location_targets(c)
            if targets is None:
                continue
            pushed = pushed or _canonical(c["name"]) == "push-location"
            j.moves.append((c["start"], (0, sys.maxsize), targets[0] if len(targets) == 1 else None))
            for t in targets:
                if t is None:
                    dirs.append(None)
                else:
                    dirs += [j._absolute(t, j.cwd), j._absolute(t, dirs[-1] or j.cwd)]
        return dirs

    def _location_targets(self, c: dict) -> Optional[list]:
        """The folders a command that changes the folder may leave the line in, as paths to join with the
        folder it runs in (`~` for the home folder), None for one known only at run time; None when the
        command changes no folder. `cd..`, `cd\\` and PowerShell 7's `cd~` are built-in functions that do;
        `D:` goes to the folder that drive was last in. PowerShell 7 takes an empty path for the home folder
        (5.1 stays, or fails on `$null`) and `-`, `+` for the folders before and after in its history."""
        raw = (c["name"] or "").lower()
        if raw in _CD_FUNCTIONS:
            return [_CD_FUNCTIONS[raw]]
        if re.fullmatch(r"[a-z]:", raw):
            return [None]
        name = _canonical(c["name"])
        if name not in ("set-location", "push-location"):
            return None
        b = self._bind(c, name)
        targets = b.get("path") or b.get("literalpath")
        if not targets:
            return ["~"]
        t = _native_path(targets[0])
        if t is None or t in ("-", "+") or _provider(t) or re.search(r"[*?\[]", t):
            if t is not None and not _provider(t) and re.search(r"[*?\[]", t):
                self.j.cd_named.append(self.j._absolute(_UNQUOTED.sub(r"\1", t), self.j.cwd))
            return [None]
        if re.match(r"[A-Za-z]:(?![\\/])", t) or any(
                s != s.rstrip(" .") and s not in (".", "..") for s in re.split(r"[\\/]", t)):
            return [None]  # `C:..\..` from that drive's folder; Windows takes off a part's last blanks and dots
        if not t.strip() or t == "$null":
            return ["~", "."]
        return ["~/" + t[2:] if t.startswith("~\\") else t]

    # commands ───────────────────────────────────────────────────────────
    def _command(self, c: dict, depth: int) -> None:
        j = self.j
        raw = c["name"]
        if raw is None and c.get("head_v") is not None:
            raw = _native_path(self._value(c["head_v"], c["start"]))  # `& $exe` with $exe known
        if raw is None:
            if c["op"] in ("Ampersand", "Dot") and c.get("head") == "ScriptBlockExpressionAst":
                return  # `& { … }`: the commands inside are judged on their own
            if (look := _SECOND_LOOK.get()) is not None:
                look.unnamed_powershell(self, c["start"], self._native_args(c), lambda n: self._command(
                    dict({k: v for k, v in c.items() if k != "head_v"}, name=n), depth))
                return
            j.flag("ask", "name.runtime", "the command name is only known at run time")
            return
        name = _canonical(raw)
        if c["op"] == "Dot":
            j.flag("ask", "source.script", f"`. {raw}` runs a script file in this shell")
            return
        self._fetch(c, raw, name)
        if name in _DESTROYERS:
            j.flag("deny", "destroy.by_design", f"`{raw}` destroys data by design")
            return
        if name in _DISK_REMOVERS:
            j.flag("ask", "disk.erase", disk_tools.CHANGES.format(raw))
            return
        if name in _SPECS:
            b = self._bind(c, name)
            if b.get("whatif") is True:
                return
            self._given_secrets(c, name, whole=True)
            getattr(self, "_" + name.replace("-", "_"))(c, b, raw, depth)
            return
        # Any other cmdlet has no handler there and gets no decision.
        self._given_secrets(c, name, whole=False)  # `_native` judges the whole-word reading
        self._native(name, self._native_args(c), c, depth)

    def _given_secrets(self, c: dict, name: str, whole: bool) -> None:
        """The secret files a command is given. A cmdlet takes `-Path:.env` as `-Path .env`,
        a program is handed `-Path:.env` whole: both readings count."""
        j = self.j
        plain = j._named_secrets(name, self._native_args(c))
        split = []
        if _stuck_files(c):
            split = [p for p in j._named_secrets(name, self._native_args(c, cmdlet=True)) if p not in plain]
        for path in dict.fromkeys((plain if whole else []) + split):
            j._flag_secret(name, path)

    # a file this line downloads, then runs ─────────────────────────────────
    def _fetch(self, c: dict, raw: str, name: str) -> None:
        """`.\\x.ps1`, `& $f`, `powershell -File x.ps1`, `bash x.sh` after the line
        saved that file from the network; and what this command saves itself."""
        try:
            j = self.j
            param = _FETCH_PARAMS.get(name)
            value = self._param_value(c, *param) if param is not None else False
            # Windows PowerShell's own `curl` and `wget` are Invoke-WebRequest: given -OutFile,
            # the letters on the line are not curl.exe's.
            cmdlet = value is not False and name in ("curl", "wget") and not raw.lower().endswith(".exe")
            j.fetch_step(_native_path(raw), self._native_args(c), notes=not cmdlet)  # also curl.exe and wget.exe
            if value is not False and value is not None and value.lower() not in _HARMLESS:
                j._note_fetched(_native_path(value))
                self._where(value)  # the file it saves in is written over: a settings file asks
        except Exception:  # noqa: BLE001 - it only adds an ask; the judgement does not wait on it
            pass

    def _param_value(self, c: dict, full: str, least: int) -> Value | bool:
        """The value given to `-<full>`, written out or shortened to no fewer
        than `least` letters; None if known only at run time, False if absent."""
        elems = c["elems"]
        for i, e in enumerate(elems):
            if "p" not in e:
                continue
            given = e["p"].lower().lstrip("-")
            if len(given) < least or not full.startswith(given):
                continue
            if "a" in e:
                return self._value(e["a"], c["start"])
            if i + 1 < len(elems) and "p" not in elems[i + 1]:
                values = self._elem_values(elems[i + 1], c["start"])
                return values[0] if values else None
            return None
        return False

    def _downloads(self, text: str, tree: dict) -> list:
        """Files the line saves from the network without a command of their own
        naming them: [(where in the text, the file)], in order.
        `(New-Object Net.WebClient).DownloadFile($url, 'x.ps1')` is no command, so
        it is read from the text; `irm … > x.ps1` is a redirect on a pipeline that downloads."""
        found: list = []
        try:
            code = _code_only(text)
            for m in _DOWNLOAD.finditer(code):
                paths = _dotnet_paths(text, code, m.end())
                if len(paths) >= 2 and paths[1] is not None:
                    found.append((m.start(), paths[1]))
            for w in tree["writes"]:
                # The redirect belongs to the statement it is in: `iwr … -OutFile d; 'x' > a.ps1`
                # writes a.ps1 itself, `irm … > a.ps1` and `(irm …) > a.ps1` save what was fetched.
                if any(_fetches(_canonical(c["name"])) and _one_statement(code, c["start"], w["start"])
                       for c in tree["commands"]):
                    value = self._value(w["to"], w["start"])
                    if value is not None and value.lower() not in _HARMLESS:
                        found.append((w["start"], value))
            found.sort()
        except Exception:  # noqa: BLE001 - it only adds an ask
            return []
        return found

    def _native(self, name: str, args: list[Value], c: Optional[dict], depth: int) -> None:
        j = self.j
        fed = c is not None and c["pipe_index"] > 0
        text = None
        if fed and c.get("pipe_from_text") not in (None, False):
            text = self._value(c["pipe_from_text"], c["start"])
        if name in _SELF:
            if c is not None:
                args = self._program_words(c)
            self._powershell_exe(args, fed, text, depth, name)
            return
        if name == "cmd":
            code = _cmd_code(args)  # `/c`, `/s/c`, `/Crd x`
            if code is not False:
                if code is None:
                    j.flag("ask", "code.runtime", "`cmd` runs code known only at run time")
                else:
                    j._scan_code("cmd", code)  # asks, as before
                    j._cmd_line(code, depth, scanned=True)  # and is read as the Bash rules read it (`cmd //c …`)
            elif fed:  # `'rd /s /q C:\Users' | cmd`: cmd reads its code from the pipe
                if c.get("pipe_from_text") is False:
                    j.flag("ask", "pipe.into_interpreter", "output of another command is run as `cmd` code")
                elif text is None:
                    j.flag("ask", "code.stdin_runtime", "text known only at run time is fed into `cmd` as code")
                else:
                    j._scan_code("cmd", text)
                    j._cmd_line(text, depth, scanned=True)
            return
        if fed and name in j.rules.interpreters and not _code_or_file(name, args, j.rules):
            if c.get("pipe_from_text") is False:
                j.flag("ask", "pipe.into_interpreter", f"output of another command is run as `{name}` code")
                return
            j._judge(name, args, depth, stdin_fed=True, stdin_text=text)
            return
        if fed:  # `"…" | ssh host`: what is piped reaches the remote command (`_remote`)
            outer = j.stdin_now
            j.stdin_now = ("pipe", None) if c.get("pipe_from_text") is False else ("fed", text)
            try:
                j._judge(name, args, depth)
            finally:
                j.stdin_now = outer
            return
        j._judge(name, args, depth)

    def _powershell_exe(self, args: list[Value], fed: bool, text: Value, depth: int, exe: str = "powershell") -> None:
        """`pwsh …`, `powershell …`. Windows PowerShell takes no option written `-Name:value`:
        it runs the words from the first such one as its code (`-Command:; Remove-Item …` runs
        Remove-Item), and pwsh may take `-Command:x` as `-Command x`. That code is read first;
        then the words are read as before, where such a word is passed over. Both readings
        count, and what the second says again is dropped."""
        j = self.j
        n = len(j.reasons)
        code = _colon_code(args, exe)
        if code is not None and any(r is None for r in code):
            j.flag("ask", "code.runtime", f"`{exe}` runs code known only at run time")
        elif code:
            try:
                self.run(" ".join(code), depth + 1)
            except _OutOfTime:
                raise
            except Exception:  # noqa: BLE001 - the reading as before still runs
                j.flag("ask", "guard.crashed", f"the guard could not read the code `{exe}` runs")
        m = len(j.reasons)
        self._powershell_words(args, fed, text, depth, exe)
        said = Counter(zip(j.reasons[n:m], j.findings[n:m], j.places[n:m]))
        later = list(zip(j.reasons[m:], j.findings[m:], j.places[m:]))
        del j.reasons[m:], j.findings[m:], j.places[m:]
        for row in later:
            if said[row]:
                said[row] -= 1
            else:
                j.reasons.append(row[0])
                j.findings.append(row[1])
                j.places.append(row[2])

    def _powershell_words(self, args: list[Value], fed: bool, text: Value, depth: int, exe: str) -> None:
        j = self.j
        # PowerShell takes `–` and `—` as an option's dash too (`pwsh –Command …`).
        lowered = ["-" + a[1:].lower() if a and a[0] in _PS_DASHES else a.lower() if a else a for a in args]
        value_next = False
        for i, a in enumerate(lowered):
            if value_next:  # `-ExecutionPolicy Bypass`: the option's value, not a script file
                value_next = False
                continue
            if a is None:
                continue
            # The word after such an option is its value only when it is not an option itself:
            # powershell.exe runs the code in `-ep -c <code>`.
            following = lowered[i + 1] if i + 1 < len(lowered) else None
            value_next = _powershell_option(a) == "value" and not (following or "").startswith(("-", "/"))
            flag = a.lstrip("-/")
            if a[:1] not in "-/" or not flag:
                # Windows PowerShell takes a first word that is no option as its command
                # (`powershell "Remove-Item …"`); pwsh takes it as a script file, and what a
                # file runs is not on the line.
                rest = args[i:]
                if exe == "powershell" and all(r is not None for r in rest):
                    self.run(" ".join(rest), depth + 1)
                return
            if "command".startswith(flag) and flag.startswith("c"):
                rest = args[i + 1:]
                if any(r is None for r in rest):
                    j.flag("ask", "code.runtime", "`powershell` runs code known only at run time")
                elif rest == ["-"] or not rest:
                    if fed:
                        self._run_or_ask(text, depth)
                else:
                    self.run(" ".join(rest), depth + 1)
                return
            if flag in ("e", "ec") or ("encodedcommand".startswith(flag) and flag.startswith("en")):
                code = args[i + 1] if i + 1 < len(args) else None
                try:
                    decoded = None if code is None else base64.b64decode(code).decode("utf-16-le")
                except ValueError:
                    decoded = None
                # Code written in Base64 is kept from being read by whoever approves it: it asks
                # whatever it holds, and what it holds is judged too.
                j.flag("ask", "code.encoded", f"`{exe}` runs code written in Base64")
                self._run_or_ask(decoded, depth)
                return
            if flag in ("file", "f") or _powershell_option(a) == "file":
                # `-File -`: the code comes on stdin, also with script arguments after it
                # (`-File - -ExecutionPolicy Bypass`) and with any start of the name (`-fi -`).
                # The bash grammar drops a lone `-` before a here-document (`pwsh -File - <<'EOF'`
                # reads as `pwsh -File`), and `-File` with no file runs nothing, so that is read
                # the same way. `/dev/stdin` names stdin too.
                rest = args[i + 1:]
                if fed and (not rest or rest[0] == "-" or rest[0] in _STDIN_FILES):
                    self._run_or_ask(text, depth)
                    if flag not in ("file", "f"):
                        fed = False  # read once
                if flag in ("file", "f"):
                    return
                # Any other start of the name (`-fi`) was read as an unknown switch, and what came
                # after it judged (`pwsh -fi -c …`): it still is, a new reading only adds.
        if fed:
            self._run_or_ask(text, depth)

    def _run_or_ask(self, code: Value, depth: int) -> None:
        if code is None:
            self.j.flag("ask", "code.runtime", "`powershell` runs code known only at run time")
        else:
            self.run(code, depth + 1)

    def _where(self, target: Value, removes_link: bool = False) -> str:
        t = _native_path(target)
        if t is None:
            return "unknown"
        if _provider(t):
            return "outside"
        if re.match(r"^[A-Za-z]:(?![\\/])", t) and len(t) > 2:
            folders = self.j.workdirs
            if t[:2].lower() != self.j.cwd[:2].lower():  # on this drive, from the folder the line is in
                self.j.workdirs = [None]  # on another, from its own, known only at run time: by name
            try:
                self.j._settings_change(t[2:].replace("\\", "/"), bool(re.search(r"[*?\[]", t)), "unknown")
            finally:
                self.j.workdirs = folders
            return "unknown"  # C:file is relative to that drive's own current directory
        return self.j._where(t, removes_link)

    def _loses(self, target: Value, how: str) -> None:
        """As `command_guard._Judge._loses`, for a path PowerShell reads."""
        t = _native_path(target)
        if t is None or not _provider(t) and not re.match(r"^[A-Za-z]:(?![\\/])", t):
            self.j._loses(None if t is None else _UNQUOTED.sub(r"\1", t), how, dots=True)

    def _made_in_data(self, target: Value) -> None:
        """As `command_guard._Judge._made_in_data`, for a path PowerShell reads: one of another provider, or relative
        to a drive's own folder (`C:x`), is not judged."""
        t = _native_path(target)
        if t is not None and not _provider(t) and not re.match(r"^[A-Za-z]:(?![\\/])", t):
            self.j._made_in_data(t)

    def _dotnet(self, text: str) -> None:
        """`[IO.File]::Delete(...)` is no command, so the reader lists nothing: the text is read here. A write's path
        is read with the names known here, in a double-quoted string (`"$HOME\\x"`) or alone (`$p`); one known only
        at run time asks, as `Set-Content` to it does. A type held in a variable or made at run time (`$t::Delete(…)`)
        is read as these are; another type's methods (`[Array]::Copy(…)`) are not."""
        code = _member_code(text)[0]
        for m in _DOTNET.finditer(code):
            if _static_type(code, m.start()) == "other":
                continue
            verb = m.group(1)
            lowered = verb.lower()
            writes = lowered.startswith(("write", "create", "append", "open"))
            if lowered == "open" and _opens_to_read(_call_args(text, code, m.end())[1:3]):
                continue
            paths = _dotnet_paths(text, code, m.end(), self._expander(m.start()) if writes else None)
            if lowered == "copy":
                paths = paths[1:2]  # its source is only read
            elif writes or lowered == "delete":
                paths = paths[:1]
            for t in paths:
                self._dotnet_target(verb, t)
        for m in _DOTNET_READ.finditer(code):
            for t in _dotnet_paths(text, code, m.end())[:1]:
                if t is not None and self.j._is_secret(t):
                    self.j.flag("ask", "secret.read", f"the .NET call `{m.group(1)}` reads the secret file `{t}`",
                                self._where(t))

    def _expander(self, at: int) -> Callable[[str], Value]:
        return lambda name: self._value([{"var": name}], at)

    def _item_methods(self, text: str, tree: dict, depth: int) -> None:
        """What no command does, so the reader lists nothing, read from the text and asked about as
        `[IO.Directory]::Delete(…)` is (a path outside the project, or known only at run time):
        - a file or folder object's own methods: `(Get-Item ~).Delete($true)`, `$d.MoveTo(…)`,
          `gci ~ | % { $_.Delete() }`, `gci ~ | % Delete`, `(gci ~).ForEach('Delete')`, `.'Delete'(…)`,
          `[IO.DirectoryInfo]::new(…).Delete(…)`, `(gi a).Replace(…)`, `.Create()`; a COM file system
          object's (`DeleteFolder(…)`, `GetFolder(x).Move(…)`, `CreateTextFile(…)`, `Namespace(x).MoveHere(…)`)
          and Visual Basic's (`[Microsoft.VisualBasic.FileSystem]::Kill(…)`). `Delete` and `MoveTo` ask on
          anything not known to be an item; the others only on an item (a string has `Replace`, a stream `CopyTo`);
        - .NET writers: `[IO.FileStream]::new(…)`, `New-Object IO.StreamWriter …` (a write, as above);
        - a method named at run time (`.$m(…)`) or called through reflection: asked about;
        - code run without a command: `[scriptblock]::Create('…')` and the like are read as code;
          `[Diagnostics.Process]::Start(…)` and a COM shell's `.Run(…)` as `Start-Process`; WMI deletes,
          and `Add-Type` given C# code, asked about."""
        code, dynamic = _member_code(text)
        commands = sorted(tree["commands"], key=lambda c: c["start"])
        assigned: Optional[dict] = None
        if not _sets_any_name(tree) and all(a["var"] is not None for a in tree["assignments"]):
            assigned = {}
            for a in tree["assignments"]:
                assigned.setdefault(_var_key(a["var"]), []).append(a)
        for m in _ITEM_METHOD.finditer(code):
            self._item_call(m.group(1), self._receiver(text, code, m.start(), assigned, commands),
                            _dotnet_paths(text, code, m.end()), _call_args(text, code, m.end()))
        for m in _FOREACH_METHOD.finditer(code):  # `(gci ~).ForEach('Delete')`
            raw = _call_args(text, code, m.end())
            name = _literal_arg(raw[0])
            if name is not None and name.lower() in _ITEM_VERBS:
                self._item_call(name, self._receiver(text, code, m.start(), assigned, commands),
                                [_literal_arg(r) for r in raw[1:]], raw[1:])
            elif name is None and raw[0] and not raw[0].startswith(("{", "[")):
                dynamic = True  # `.ForEach($m)`: a method, or a script block, known only at run time
        if dynamic:
            self.j.flag("ask", "name.runtime", "a method is called by a name known only at run time")
        for m in _REFLECT.finditer(code):  # `.GetMethod('Delete')`, `.PSObject.Methods['Delete']`
            if code[m.end() - 1] == "[":
                close = code.find("]", m.end())
                name = _literal_arg(text[m.end():close if close >= 0 else len(text)])
            else:
                name = _dotnet_paths(text, code, m.end())[0]
            if name is None or _CHANGING.match(name):
                self.j.flag("ask", "name.runtime", "a method is called through reflection, which this guard does not follow")
        for m in _FILE_OBJECT.finditer(code):  # Scripting.FileSystemObject, Microsoft.VisualBasic.FileIO.FileSystem
            args, kind = _dotnet_paths(text, code, m.end()), m.group(2).lower()
            for t in (args[1:2] if kind == "copy" else args[:2] if kind == "move" else args[:1]) or [None]:
                self._dotnet_target(m.group(1), t)
        for m in _COM_WRITE.finditer(code):  # `$fso.CreateTextFile(x)`, `$fso.OpenTextFile(x, 2)`
            raw = _call_args(text, code, m.end())
            if m.group(1).lower() == "opentextfile" and (len(raw) < 2 or raw[1] in ("", "1")):
                continue  # ForReading
            for t in _dotnet_paths(text, code, m.end(), self._expander(m.start()))[:1]:
                self._dotnet_target(m.group(1), t)
        for m in _VB_FILE_SYSTEM.finditer(code):  # `[Microsoft.VisualBasic.FileIO.FileSystem]::WriteAllText(x, …)`
            which, writes = _VB_CHANGES.get(m.group(1).lower(), ((), False))
            args = _dotnet_paths(text, code, m.end(), self._expander(m.start()) if writes else None)
            for i in which:
                self._dotnet_target(m.group(1), args[i] if i < len(args) else None)
        for m in _WRITER_NEW.finditer(code):  # `[IO.FileStream]::new(x, 'Create')`, `[IO.StreamWriter]::new(x)`
            if m.group(1).lower() == "filestream" and _opens_to_read(_call_args(text, code, m.end())[1:3]):
                continue
            for t in _dotnet_paths(text, code, m.end(), self._expander(m.start()))[:1]:
                self._dotnet_target("IO." + m.group(1), t)
        for m in _CODE_TEXT.finditer(code):  # `[scriptblock]::Create('…')`, `.InvokeCommand.InvokeScript('…')`
            said = re.sub(r"\s+", "", text[m.start():m.end() - 1]).lstrip(".")
            if said.lower().endswith("addcommand"):
                self.j.flag("ask", "name.runtime", "the command name is only known at run time")
                continue
            body = _dotnet_paths(text, code, m.end())[0]
            if body is None:
                self.j.flag("ask", "eval.runtime", f"`{said}` runs text known only at run time")
            elif said.lower().endswith("expandstring"):  # the `$( … )` in it runs
                self.run('"' + re.sub(f"([{_DQ}])", r"`\1", body) + '"', depth + 1)
            else:
                self.run(body, depth + 1)
        for m in _PROCESS_START.finditer(code):  # as `Start-Process`
            args = _dotnet_paths(text, code, m.end())
            self._start(args[0], args[1:2], depth)
        if _COM_MADE.search(text):
            for m in _COM_RUN.finditer(code):  # WScript.Shell's `.Run('cmd /c …')`, Shell.Application's `.ShellExecute`
                args = _dotnet_paths(text, code, m.end())
                if m.group(1).lower() == "shellexecute":
                    self._start(args[0], args[1:2], depth)
                elif args[0] is None:
                    self.j.flag("ask", "name.runtime", "the command name is only known at run time")
                else:
                    program, rest = _split_command_line(args[0])
                    self._start(program, [rest] if rest else [], depth)
        for c in commands:
            self._object_command(c, text, code, commands)

    def _object_command(self, c: dict, text: str, code: str, commands: list) -> None:
        """`gci ~ | % Delete`, `ForEach-Object -InputObject … -MemberName MoveTo -ArgumentList d`, WMI's
        `Invoke-CimMethod … Delete`, `Remove-CimInstance`, `Add-Type` given C# code, `New-Object IO.StreamWriter x`."""
        name = _canonical(c["name"])
        if name in _FOREACH_COMMANDS:
            self._foreach_member(c, text, code, commands)
        elif name in _WMI_CALLS or name in _WMI_REMOVES:
            values = [v for e in c["elems"] if "p" not in e for v in self._elem_values(e, c["start"])]
            values += [self._value(e["a"], c["start"]) for e in c["elems"] if "p" in e and "a" in e]
            methods = {v.lower() for v in values if v is not None}
            if name in _WMI_REMOVES or methods & _WMI_FILE_METHODS:
                self.j.flag("ask", "dotnet.outside",
                            f"`{c['name']}` changes a system object known only at run time, which may be a file",
                            "unknown")
            elif "create" in methods and any("win32_process" in v for v in methods):
                self.j.flag("ask", "name.runtime", "the command name is only known at run time")
        elif name == "add-type":
            b = self._bind(c, name, _ADD_TYPE_SPEC)
            if "typedefinition" in b or "memberdefinition" in b:
                self.j.flag("ask", "code.inline_unknown_language",
                            f"`{c['name']}` runs inline code this guard has no rules for")
        elif name == "new-object":
            b = self._bind(c, name, _NEW_OBJECT_SPEC)
            kind = re.fullmatch(r"(?i)(?:system\.)?io\.(filestream|streamwriter)", (b.get("typename") or [None])[0] or "")
            args = b.get("argumentlist") or []
            if kind is not None and not (kind.group(1).lower() == "filestream" and _opens_to_read(args[1:3])):
                for t in args[:1] or [None]:
                    self._dotnet_target("IO." + kind.group(1), t)

    def _foreach_member(self, c: dict, text: str, code: str, commands: list) -> None:
        """`gci ~ | % Delete`, `% -MemberName Delete`, `ForEach-Object -InputObject (gi ~) -MemberName Delete`."""
        # A script block, a number or a bracket reads as `{"v": None}`: not a name. A variable may hold one.
        marked = dict(c, elems=[{"v": [_BLOCK]} if "p" not in e and e.get("v", 0) is None and "vs" not in e else e
                                for e in c["elems"]])
        b = self._bind(marked, "foreach-object", _FOREACH_SPEC)
        names = b.get("membername")
        if not names or names[0] == _BLOCK:
            return
        member = names[0]
        if member is None:
            self.j.flag("ask", "name.runtime", "a method is called by a name known only at run time")
            return
        if member.lower() not in _ITEM_VERBS:
            return
        if "inputobject" in b:
            items: Optional[list] = [None]
        elif c["pipe_index"]:
            items = self._piped_items(text, code, c, commands)
        else:
            return  # nothing comes in
        args = [None if v == _BLOCK else v for v in [*names[1:], *(b.get("argumentlist") or [])]]
        self._item_call(member, items, args, [])

    def _start(self, program: Value, arguments: list, depth: int) -> None:
        """Judge running `program` with `arguments` (texts split at spaces; None for one known only at run time),
        as `Start-Process` does."""
        j = self.j
        program = _native_path(program)
        if program is None:
            if (look := _SECOND_LOOK.get()) is not None:
                look.unnamed_powershell(self, None, arguments, lambda n: self._start(n, arguments, depth))
                return
            j.flag("ask", "name.runtime", "the command name is only known at run time")
            return
        args: list[Value] = []
        for a in arguments:
            args.extend([None] if a is None else a.split())
        try:
            if not _DOCUMENT.search(program):  # opening a picture or a page runs nothing of its own
                j._runs_fetched(program)  # `Start-Process x.exe` finds it in this folder too
                j.fetch_step(program, [_native_path(a) for a in args])
                if re.fullmatch(r"[^/\\]+\.(?:bat|cmd)", program, re.I):
                    j._read_batch(program)  # `start x.bat`: a batch file this line wrote, in this folder
        except Exception:  # noqa: BLE001 - it only adds an ask
            pass
        self._native(_canonical(program), [_native_path(a) for a in args], None, depth)

    def _item_call(self, verb: str, items: Optional[list], args: list, raw: list) -> None:
        """`items`: the paths of the items the method is called on ([None] for one known only at run time), or
        None when they are not known to be items. `args`: its arguments' literal values, `raw` their text."""
        v = verb.lower()
        if items is None:
            if v in _ASK_UNKNOWN:
                items = [None]
            elif v == "copyto" and args and args[0] is not None:
                items = []  # a stream's or an array's `CopyTo` takes no text: this one is a file's
            else:
                return
        if v == "open" and _opens_to_read(raw[:2]):
            return
        if v in ("invokeverb", "invokeverbex") and (not raw or raw[0] == "" or args[0] is not None
                                                    and args[0].lower().replace("&", "") not in ("delete", "cut")):
            return  # its own verb opens it
        changed = [] if v in ("copyto", "copy") else list(items)  # `CopyHere` copies into the folder it is on
        if v in ("moveto", "copyto", "replace", "move", "copy", "movehere"):
            changed += args[:1] or [None]  # where it goes, or for `MoveHere` what it takes away
        if v == "replace":
            changed += [t for t in args[1:2] if t is not None]  # the backup, when it is named
        for t in changed:
            if t is None and v in _ITEM_WRITES:
                continue  # the item's path is not read with the names known here (`[IO.FileInfo]::new("$env:TEMP\a")`)
            self._dotnet_target(verb, t)

    def _dotnet_target(self, verb: str, t: Value) -> None:
        """A change to a path outside the project, or known only at run time, asks: a write too, as `Set-Content`
        to such a path does. With .NET's own current folder moved on the line (`[Environment]::CurrentDirectory =
        …`), a relative path is known only at run time."""
        where = self._where(t)
        if t is not None and self._facts()[4] and not _ROOTED.match(t):
            t, where = None, "unknown"
        self._loses(t, "gone" if verb.lower() in ("delete", "move") else "written")
        if where in ("outside", "unknown"):
            said = "a path known only at run time" if t is None else f"`{t}` outside the project"
            self.j.flag("ask", "dotnet.outside", f"the .NET call `{verb}` changes {said}", where)

    def _facts(self) -> tuple:
        """For the code judged now: (that code, the functions it defines, whether it may define any command
        (`${function:x} = …`), whether it may set a variable some way not read here (`Set-Item variable:x`),
        whether it moves .NET's own current folder)."""
        if self._defined[0] is not self.text:
            t = self.text
            self._defined = (t, {m.group(1).lower() for m in _DEFINES.finditer(t)}, bool(_DEFINES_ANY.search(t)),
                             bool(_NAMES_SET_ELSEWHERE.search(t)), bool(_NET_CWD.search(t)))
        return self._defined

    def _receiver(self, text: str, code: str, dot: int, assigned: Optional[dict], commands: list) -> Optional[list]:
        """The items the expression before the `.Method(` at `dot` stands for, as `_item_call` takes them."""
        end = dot
        while True:
            while end and code[end - 1] in " \t\r\n":
                end -= 1
            if not (end and code[end - 1] == "]"):
                break
            k = _opening(code, end - 1, "[")  # `(gci .)[0]`, `$files[0]`: one of them
            if k is None or k == 0 or not (code[k - 1] in ")}_" or code[k - 1].isalnum()):
                return None
            end = k
        lo = max(0, end - 256)  # a name or a type is shorter: one longer is not read, so `Delete` asks
        if end and code[end - 1] == ")":
            start = _opening(code, end - 1)
            if start is None:
                return None
            if any(m.end() == start + 1 for m in _NEW_INFO.finditer(code, lo, start + 1)):  # `[IO.FileInfo]::new(x)`
                return _dotnet_paths(text, code, start + 1)[:1] or [None]
            com = _COM_ITEM.search(code, lo, start)  # `$fso.GetFolder(x)`
            if com is not None:
                return _com_items(com, text, code, start + 1)
            return self._expression_items(text, code, start + 1, end - 1, commands)
        var = re.search(r"\$\{?(\w+)\}?$", code[lo:end])
        return None if var is None else self._variable_items(text, code, assigned, var.group(1), lo + var.start(),
                                                             commands)

    def _expression_items(self, text: str, code: str, a: int, b: int, commands: list) -> Optional[list]:
        """The items the expression `code[a:b]` makes: a pipeline that lists items (`Get-Item ~`,
        `gci x | Where-Object …`), `New-Object IO.DirectoryInfo x`, `[IO.DirectoryInfo]x`,
        `[IO.FileInfo]::new(x)` or `$fso.GetFolder(x)`, alone or in brackets; None for anything else."""
        lead = a + len(code[a:b]) - len(code[a:b].lstrip())
        if code.startswith(("$(", "@("), lead):
            lead += 1
        if lead < b and code[lead] == "(":
            close = _close_paren(code, lead)
            rest = code[close + 1:b].strip()
            if rest and not (self.listing_roots and _PATH_MEMBER.fullmatch(rest)):  # `(gci x).FullName`: its paths
                return None
            return self._expression_items(text, code, lead + 1, close, commands)
        new = _NEW_INFO.match(code, lead, b)
        if new is not None:
            return None if code[_close_paren(code, new.end() - 1) + 1:b].strip() else \
                _dotnet_paths(text, code, new.end())[:1] or [None]
        cast = _INFO_TYPE.match(code, lead, b)
        if cast is not None:  # `[IO.DirectoryInfo]$HOME`
            rest = text[cast.end():b].strip()
            var = re.fullmatch(r"\$\{?(\w+)\}?", rest)
            if _LITERAL.fullmatch(rest):
                return [_literal_arg(rest)]
            return [self._value([{"var": var.group(1)}], cast.end())] if var else [None]
        last = b - 1
        while last > lead and code[last] in " \t\r\n":
            last -= 1
        if last > lead and code[last] == ")":
            k = _opening(code, last)
            com = None if k is None else _COM_ITEM.search(code, lead, k)
            if com is not None:
                return _com_items(com, text, code, k + 1)
        head = next((c for c in commands if c["start"] == lead and c["pipe_index"] == 0), None)
        return None if head is None else self._pipeline_items(code, head, b, commands)

    def _pipeline_items(self, code: str, head: dict, b: int, commands: list) -> Optional[list]:
        """The items the pipeline from `head` to `b` hands on: `head` lists them, and each command after it
        only passes some on (`Where-Object`, `Sort-Object`, `Select-Object -First 1`)."""
        bars = _top_bars(code, head["start"], b)
        if bars is None:
            return None
        loose = False
        for s in bars:
            at = s + 1 + len(code[s + 1:b]) - len(code[s + 1:b].lstrip())
            step = next((c for c in commands if c["start"] == at), None)
            if step is None or not self._keeps_items(step):
                return None
            loose = loose or self._redefined(step)
        items = self._command_items(head)
        return items + [None] if items is not None and loose else items

    def _keeps_items(self, step: dict) -> bool:
        name = _canonical(step["name"])
        if name in _PASSES_ITEMS:
            return True
        if self.listing_roots and self._hands_paths(step, name):
            return True
        return name in ("select-object", "select") and set(self._bind(step, "select-object", _SELECT_SPEC)) <= _SELECT_KEEPS

    def _hands_paths(self, step: dict, name: str) -> bool:
        """For `_listed_removals`: a step that hands on each item's path (`% FullName`, `ForEach-Object -MemberName
        PSPath`, `Select-Object -ExpandProperty FullName`), which `Remove-Item` takes as the item."""
        if name in _FOREACH_COMMANDS:
            params = [e["p"].lower() for e in step["elems"] if "p" in e]
            values = [e["v"] for e in step["elems"] if "v" in e]
            return all("membername".startswith(p) for p in params) and len(values) == 1 and len(values[0]) == 1 \
                and isinstance(values[0][0], str) and _PATH_MEMBER.fullmatch("." + values[0][0]) is not None
        if name in ("select-object", "select"):
            b = self._bind(step, "select-object", _SELECT_SPEC)
            expand = b.get("expandproperty") or []
            return len(expand) == 1 and isinstance(expand[0], str) and _PATH_MEMBER.fullmatch("." + expand[0]) \
                is not None and set(b) - {"expandproperty"} <= _SELECT_KEEPS
        return False

    def _redefined(self, c: dict) -> bool:
        """An alias or a function of this line may make `c` anything."""
        facts = self._facts()
        return c["name"] is None or facts[2] or self._alias_target(c) is not False or c["name"].lower() in facts[1]

    def _command_items(self, c: dict) -> Optional[list]:
        """The items `c` lists, and, when this line may make it another command, one known only at run time
        besides: what it would list as itself still counts."""
        name = _canonical(c["name"])
        if name is None:
            return None
        items = self._items_of(c, name)
        return items + [None] if items is not None and self._redefined(c) else items

    def _items_of(self, c: dict, name: str) -> Optional[list]:
        if name in _ITEM_GETTERS:
            if self.listing_roots and any("p" in e and "name".startswith(e["p"].lower()) for e in c["elems"]):
                return None  # `-Name` hands on names, which `Remove-Item` reads in the current folder
            if _ITEM_GETTERS[name] != ("path",) and not self.listing_roots \
                    and any("p" in e and _recurses(e["p"]) for e in c["elems"]):
                return [None]  # as `Remove-Item -Recurse -Include`, it walks through links below the path
            b = self._bind(c, name, (_ITEM_PARAMS, _PATH_ALIASES, _ITEM_GETTERS[name]))
            paths = [*(b.get("path") or []), *(b.get("literalpath") or [])]
            return paths or (["."] if _ITEM_GETTERS[name] != ("path",) else [None])
        if name == "new-object":
            b = self._bind(c, name, _NEW_OBJECT_SPEC)
            kind = (b.get("typename") or [None])[0]
            if kind is not None and _INFO_TYPE.fullmatch(f"[{kind}]"):
                return (b.get("argumentlist") or [None])[:1]
        if name == "new-item":  # the item it makes: `(New-Item x -Value …).CopyTo(…)`
            b = self._bind(c, name)
            names = b.get("name")
            return [None if p is None or names and names[0] is None else p.rstrip("/\\") + "/" + names[0] if names
                    else p for p in b.get("path") or ["."]]
        return None

    def _piped_items(self, text: str, code: str, c: dict, commands: list) -> Optional[list]:
        """The items handed down the pipe to `c`."""
        a = _statement_start(code, c["start"])
        bars = _top_bars(code, a, c["start"])
        return self._expression_items(text, code, a, bars[-1], commands) if bars else None

    def _variable_items(self, text: str, code: str, assigned: Optional[dict], var: str, at: int,
                        commands: list) -> Optional[list]:
        """The items in `$var` where it is read at `at`: what every `$var = …` and `foreach ($var in …)` on the
        line makes, or what comes down the pipe for `$_` in a `ForEach-Object` or `Where-Object` block. As in
        `_collect_env`, a name set any other way, or a line that can set any name, leaves it unknown; one this
        reading cannot follow (`Set-Item variable:x`) adds an item known only at run time. Where the block `$_` is
        in may be another's (`switch`, `.ForEach({…})`, `filter`), or the command another, so does that.
        `assigned`: the line's assignments by name, None when that line can set any name."""
        if assigned is None:
            return None
        name = _var_key(var)
        if name in ("_", "psitem"):
            brace = _opening(code, at, "{")
            owner = None if brace is None else next((c for c in reversed(commands) if c["start"] < brace), None)
            if "_" in assigned or "psitem" in assigned or owner is None \
                    or owner["pipe_index"] == 0 or _canonical(owner["name"]) not in _BLOCK_COMMANDS:
                return None
            items = self._piped_items(text, code, owner, commands)
            if items is not None and (self._redefined(owner) or not _one_command(code, owner["start"], brace)):
                items = items + [None]
            return items
        n = re.escape(var)
        found: list = []
        for a in assigned.get(name) or [None]:
            items = None
            if a is not None and a["op"] == "ForEach":
                m = re.compile(r"(?i)foreach\s*\(\s*\$\{?" + n + r"\}?\s+in\b").search(code, a["pos"])
                if m is not None:
                    items = self._expression_items(text, code, m.end(), _close_paren(code, code.index("(", m.start())),
                                                   commands)
            elif a is not None and a["top"] and a["op"] == "Equals":
                m = re.compile(r"(?i)\$\{?" + n + r"\}?\s*=(?!=)").search(code, a["pos"])
                if m is not None:
                    items = self._expression_items(text, code, m.end(), _statement_end(code, m.end(), len(code)),
                                                   commands)
            if not items:
                return None
            found += items
        return found + [None] if self._facts()[3] or _handed_to_a_method(code, var, at) else found

    def _writes(self, target: Value, what: str) -> None:
        j = self.j
        if target is not None and target.lower() in _HARMLESS:
            return
        self._loses(target, "written")
        where = self._where(target)
        if where == "unknown":
            j.flag("ask", "redirect.runtime", f"{what} is written to a path known only at run time", "unknown")
        elif where == "outside":
            j.flag("ask", "redirect.outside", f"{what} is written to `{target}` outside the project", "outside")

    # cmdlet handlers ────────────────────────────────────────────────────
    def _targets(self, c: dict, b: dict, *names: str) -> list[Value]:
        out: list[Value] = []
        for n in names:
            out.extend(b.get(n) or [])
        if not out and c["pipe_index"] > 0:
            out = [None]  # the paths come down the pipe
        return out

    def _remove_item(self, c, b, raw, depth) -> None:
        j = self.j
        hard = b.get("recurse") is True or b.get("force") is True
        filtered = b.get("include") is not None or b.get("exclude") is not None
        if filtered and b.get("recurse") is True:
            # Measured on 5.1: this walks through any link below the path, not only one in it.
            j.flag("ask", "rm.filtered_recurse", f"`{raw} -Recurse` with `-Include` or `-Exclude` follows links below the path", "unknown")
        for t in self._targets(c, b, "path", "literalpath"):
            # `-Include` and `-Exclude` delete what matches inside the link, not the link.
            # `-Recurse` on a directory symlink is not measured (junctions only), so it is not trusted.
            self._loses(t, "gone")
            where = self._where(t, removes_link=not filtered and b.get("recurse") is not True)
            if where == "unknown":
                j.flag("deny" if hard else "ask", "rm.runtime",
                       f"`{raw}` target is known only at run time", "unknown")
            elif where == "outside":
                j.flag("deny" if hard else "ask", "rm.outside",
                       f"`{raw}` reaches outside the project: `{t}`", "outside")
            elif where == "cwd" and hard:
                j.flag("ask", "rm.project_root", f"`{raw}` removes the whole project directory", "project_root")

    def _listed_removals(self, text: str, tree: dict) -> None:
        """`gci x | % { Remove-Item $_.FullName -Recurse }`, `gci x | Remove-Item -Recurse`, `foreach ($f in gci x)
        { Remove-Item $f }`: what is deleted is what the listing hands on, so a listing outside the project is a
        delete outside it. `_remove_item` reads such a target as known only at run time (`rm.runtime`), and that
        stays: this only adds `rm.outside`, which a script's judge passes on as it does not pass on `rm.runtime`
        (`command_guard._Judge._read_script_at`). Since it only adds, the names are read as if no `Remove-Item`
        of the line had removed one (`_collect_env(item_clears=False)`): the listing is read before the deletes."""
        code, _ = _member_code(text)
        commands = sorted(tree["commands"], key=lambda c: c["start"])
        if _sets_any_name(tree) or any(a["var"] is None for a in tree["assignments"]):
            return
        assigned: dict = {}
        for a in tree["assignments"]:
            assigned.setdefault(_var_key(a["var"]), []).append(a)
        outer = self.env, self.listing_roots
        self.env, self.listing_roots = self._collect_env(tree, item_clears=False), True
        try:
            self._listed_removals_in(text, code, commands, assigned)
        finally:
            self.env, self.listing_roots = outer

    def _listed_removals_in(self, text: str, code: str, commands: list, assigned: dict) -> None:
        said: set = set()
        left, stop = _LISTED_MAX, time.monotonic() + _LISTED_TIME
        for c in commands:
            raw = c["name"]
            if _canonical(raw) != "remove-item" or self._redefined(c):
                continue
            b = self._bind(c, "remove-item")
            given = [*(b.get("path") or []), *(b.get("literalpath") or [])]
            if given and None not in given or b.get("whatif") is True:
                continue  # a path written out is judged by `_remove_item`
            left -= 1
            if left < 0 or time.monotonic() > stop:
                return  # following one costs as much as the line is long: this reading only adds, so it stops
            items = None
            if not given and c["pipe_index"] > 0:
                items = self._piped_items(text, code, c, commands)
                if items is None:  # `$files | Remove-Item`, `% { $_ | Remove-Item }`
                    a = _statement_start(code, c["start"])
                    var = re.fullmatch(r"\s*(\$)\{?(\w+)\}?\s*", code[a:(_top_bars(code, a, c["start"]) or [a])[0]])
                    if var is not None:
                        items = self._listed_in(text, code, assigned, var.group(2), a + var.start(1), commands)
            else:
                end = c["start"] + len(raw)
                if code[c["start"]:end].lower() != raw.lower():
                    continue
                m = _LISTED_ARG.match(code, end)
                if m is not None:
                    items = self._listed_in(text, code, assigned, m.group("v"), m.start("d"), commands)
            hard = b.get("recurse") is True or b.get("force") is True
            for t in items or []:
                if t is not None and (raw, t, hard) not in said and self._where(t) == "outside":
                    said.add((raw, t, hard))
                    self.j.flag("deny" if hard else "ask", "rm.outside",
                                f"`{raw}` reaches outside the project: `{t}`", "outside")

    def _listed_in(self, text: str, code: str, assigned: dict, var: str, at: int, commands: list,
                   depth: int = 0) -> Optional[list]:
        """The items `$var` at `at` stands for, for `_listed_removals`: for `$_` what comes down the pipe to the
        command whose block `at` is in (through `if`, `while`, `foreach`, `try` blocks in it); for another name the
        listing of the `foreach ($var in …)` whose block `at` is in, or of its one `$var = …` before `at` (`$p =
        $_.FullName` followed once more). Not every assignment of the line: a name used again for another listing
        would name the wrong one."""
        name = _var_key(var)
        piped = name in ("_", "psitem")
        pos = at
        while True:
            brace = _opening(code, pos, "{")
            if brace is None:
                break
            end = brace
            while end and code[end - 1].isspace():
                end -= 1
            start = _opening(code, end - 1) if end and code[end - 1] == ")" else None
            word = _word_before(_STATEMENT_WORD, code, start) if start is not None \
                else _word_before(_BARE_WORD, code, end)
            if word is None:
                if piped:
                    break  # the block given to a command (`% {…}`), or another's (`switch`, `trap`)
                pos = brace
                continue
            kind = word.group(1).lower()
            if piped and kind == "catch":
                return None  # there `$_` is the error
            if kind == "foreach" and not piped:
                m = re.compile(r"(?i)\s*\$\{?" + re.escape(var) + r"\}?\s+in\b").match(code, start + 1)
                if m is not None:
                    return self._listed_value(text, code, assigned, m.end(), end - 1, commands, depth)
            pos = word.start()
        if piped:
            brace = _opening(code, pos, "{")
            owner = None if brace is None else next((c for c in reversed(commands) if c["start"] < brace), None)
            if owner is None or not _one_command(code, owner["start"], brace):
                return None  # not a block given to the command: there `$_` may be anything
            return self._variable_items(text, code, assigned, var, pos, commands)
        made = assigned.get(name) or []
        if len(made) != 1 or made[0]["op"] != "Equals" or made[0]["pos"] > at:
            return None
        m = re.compile(r"(?i)\$\{?" + re.escape(var) + r"\}?\s*=(?!=)").search(code, made[0]["pos"])
        if m is None:
            return None
        items = self._listed_value(text, code, assigned, m.end(), _statement_end(code, m.end(), len(code)), commands,
                                   depth)
        return items if items is not None or not made[0]["top"] else \
            self._variable_items(text, code, assigned, var, at, commands)

    def _listed_value(self, text: str, code: str, assigned: dict, a: int, b: int, commands: list,
                      depth: int) -> Optional[list]:
        """`code[a:b]` for `_listed_in`: another name (`$files`, `$_.FullName`) followed once, or what it lists."""
        other = re.compile(r"\s*(\$)\{?(\w+)\}?(?:\.(?:fullname|pspath))?\s*", re.I).fullmatch(code, a, b)
        if other is not None:
            return None if depth else self._listed_in(text, code, assigned, other.group(2), other.start(1), commands,
                                                      depth + 1)
        return self._expression_items(text, code, a, b, commands)

    def _clear_content(self, c, b, raw, depth) -> None:
        j = self.j
        for t in self._targets(c, b, "path", "literalpath"):
            self._loses(t, "written")
            where = self._where(t)
            if where in ("outside", "unknown"):
                j.flag("deny", "truncate.outside", f"`{raw}` empties a file outside the project: `{t}`", where)
            else:
                j.flag("ask", "truncate.file", f"`{raw}` empties a file", where)

    def _set_content(self, c, b, raw, depth, append: bool = False) -> None:
        for t in self._targets(c, b, "path", "literalpath"):
            self._writes(t, f"`{raw}` output")
        self._note_written(c, b, (b.get("path") or []) + (b.get("literalpath") or []), "value", append)

    def _add_content(self, c, b, raw, depth) -> None:
        self._set_content(c, b, raw, depth, append=True)

    def _out_file(self, c, b, raw, depth) -> None:
        self._note_written(c, b, (b.get("filepath") or []) + (b.get("literalpath") or []), "inputobject",
                           b.get("append") is True)
        if b.get("noclobber") is True:
            return
        for t in (b.get("filepath") or []) + (b.get("literalpath") or []):
            self._writes(t, f"`{raw}` output")

    def _note_written(self, c, b, targets: list, param: str, append: bool) -> None:
        """The text `Set-Content`, `Add-Content`, `Out-File`, `Tee-Object` and `New-Item` write to a
        file, when it is known here (`-Value '…'`, `'…' | Set-Content x.ps1`): a script the line runs
        after it is judged on that text too (`_Judge._written_texts`)."""
        try:
            values = b.get(param)
            if not isinstance(values, list):
                values = self._piped_text(c)
            if not values or any(v is None for v in values) or not self.j.reads_scripts:
                return
            # each value on a line of its own; with -NoNewline they are put together as they are
            text = "".join(values) if b.get("nonewline") is True else "".join(v + "\n" for v in values)
            for t in targets:
                if t is not None:
                    self.j._add_written(_native_path(t), [text], append)
        except Exception:  # noqa: BLE001 - it only adds to what a script run later is judged on
            pass

    def _piped_text(self, c: dict) -> list:
        """The text piped into this command when known here: a string (`'…' | Set-Content x`), or what an
        `echo` / `Write-Output` before it in the pipeline writes (`echo '…' | Set-Content x`)."""
        if c["pipe_index"] == 0:
            return []
        if c.get("pipe_from_text") not in (None, False):
            return [self._value(c["pipe_from_text"], c["start"])]
        before = next((p for p in reversed(self.commands_now) if p["start"] < c["start"]
                       and p["pipe_index"] == c["pipe_index"] - 1), None)
        if before is None or not _one_statement(_code_only(self.text), before["start"], c["start"]) \
                or _canonical(before["name"]) not in _ECHOES:
            return []
        return self._native_args(before)

    def _note_redirects(self, tree: dict, upto: Optional[int]) -> None:
        """What a redirect writes (`'…' > x.ps1`, `echo '…' >> x.ps1`), for those starting before `upto`
        (all with None), when the text is a string written there or an `echo` of known words."""
        while self.redirects_left and (upto is None or self.redirects_left[0]["start"] < upto):
            w = self.redirects_left.pop(0)
            try:
                c = next((c for c in tree["commands"] if c["start"] == w["start"]), None)
                if c is not None:
                    values = self._native_args(c) if _canonical(c["name"]) in _ECHOES else []
                else:
                    values = [_string_at(self.text, w["start"])]
                to = self._value(w["to"], w["start"])
                if values and to is not None and not any(v is None for v in values):
                    self.j._add_written(_native_path(to), ["".join(v + "\n" for v in values)], w["append"])
            except Exception:  # noqa: BLE001 - it only adds to what a script run later is judged on
                pass

    def _tee_object(self, c, b, raw, depth) -> None:
        self._out_file(c, b, raw, depth)

    def _copy_item(self, c, b, raw, depth) -> None:
        # Copy-Item replaces a file already at the destination.
        self._replaces(b, raw, "cp.outside")

    def _move_item(self, c, b, raw, depth) -> None:
        j = self.j
        for t in self._targets(c, b, "path", "literalpath"):
            self._loses(t, "gone")
            if (where := self._where(t)) in ("outside", "unknown"):
                said = "a path known only at run time" if t is None else f"`{t}` outside the project"
                j.flag("ask", "mv.outside", f"`{raw}` takes away {said}", where)
        if b.get("force") is True:  # without -Force it refuses to replace a file
            self._replaces(b, raw, "mv.outside")

    def _rename_item(self, c, b, raw, depth) -> None:
        # Piped items are renamed where they are, which is what `-NewName {...}` is used for.
        for t in (b.get("path") or []) + (b.get("literalpath") or []):
            self._loses(t, "gone")
            if (where := self._where(t)) in ("outside", "unknown"):
                said = "a path known only at run time" if t is None else f"`{t}` outside the project"
                self.j.flag("ask", "mv.outside", f"`{raw}` takes away {said}", where)

    def _replaces(self, b, raw, rule: str) -> None:
        j = self.j
        for t in map(_native_path, b.get("destination") or ["."]):
            if t is None or not _provider(t):
                j._loses_at([t], (b.get("path") or []) + (b.get("literalpath") or []),
                            "written" if rule == "cp.outside" else "replaced", dots=True)
                if rule == "cp.outside" and "recurse" in b:
                    j._loses_into([t], (b.get("path") or []) + (b.get("literalpath") or []), dots=True)
        for t in b.get("destination") or ["."]:
            if (where := self._where(t)) not in ("outside", "unknown"):
                continue
            said = "a path known only at run time" if t is None else f"`{t}` outside the project"
            if rule == "cp.outside":
                j.flag("ask", "cp.outside", f"`{raw}` writes over {said}", where)
            else:
                j.flag("ask", "mv.outside", f"`{raw}` writes over {said}", where)

    def _new_item(self, c, b, raw, depth) -> None:
        """`New-Item -Force` replaces a file (or registry key) already there;
        a directory already there is kept."""
        kind = (b.get("itemtype") or ["File"])[0]
        names = b.get("name")
        for p in self._targets(c, b, "path") or ["."]:
            named = None if p is None or (names and names[0] is None) else p.rstrip("/\\") + "/" + names[0] if names else p
            self._made_in_data(named)
        if kind is not None and "file".startswith(kind.lower()):  # `New-Item x.ps1 -Value '…'`
            self._note_written(c, b, [None if p is None or names and names[0] is None else
                                      p.rstrip("/\\") + "/" + names[0] if names else p
                                      for p in b.get("path") or ["."]], "value", False)
        if kind and "hardlink".startswith(kind.lower()):
            # one more name of the same file: a write through it changes that file
            for v in b.get("value") or [None]:
                if (where := self._where(v)) in ("outside", "unknown"):
                    said = "a path known only at run time" if v is None else f"`{v}` outside the project"
                    self.j.flag("ask", "ln.hard_outside",
                                f"`{raw}` makes a hard link to {said}: a write through it changes that file", where)
        if kind and any(k.startswith(kind.lower()) for k in ("symboliclink", "junction", "hardlink")):
            for p in self._targets(c, b, "path") or ["."]:
                t = _native_path(p if not names or p is None or names[0] is None else p.rstrip("/\\") + "/" + names[0])
                if t is not None:
                    self._where(t)  # a settings file
                    if not "hardlink".startswith(kind.lower()):
                        self.j.made_links.extend(self.j._absolute(t, base or self.j.cwd) for base in self.j.workdirs)
        if b.get("force") is not True:
            return
        if kind is not None and kind.lower() == "directory":
            return
        for p in self._targets(c, b, "path") or ["."]:
            t = p
            if names:
                t = None if p is None or names[0] is None else p.rstrip("/\\") + "/" + names[0]
            if (where := self._where(t)) in ("outside", "unknown"):
                said = "a path known only at run time" if t is None else f"`{t}` outside the project"
                self.j.flag("ask", "new_item.force_outside", f"`{raw} -Force` replaces {said}", where)

    def _invoke_expression(self, c, b, raw, depth) -> None:
        code = b.get("command")
        if code:
            text = code[0]
        elif c["pipe_index"] > 0 and c.get("pipe_from_text") not in (None, False):
            text = self._value(c["pipe_from_text"], c["start"])
        else:
            text = None
        if text is None:
            self.j.flag("ask", "eval.runtime", f"`{raw}` runs text known only at run time")
        else:
            self.run(text, depth + 1)

    def _start_process(self, c, b, raw, depth) -> None:
        j = self.j
        verb = (b.get("verb") or [""])[0]
        if verb is None or verb.lower() == "runas":
            j.flag("ask", "privilege.elevated", f"`{raw}` may run a program with more rights")
        self._start((b.get("filepath") or [None])[0], b.get("argumentlist") or [], depth)

    def _set_location(self, c, b, raw, depth) -> None:
        pass  # read by _collect_workdirs

    _push_location = _set_location


def _close_paren(text: str, i: int) -> int:
    """Where the `(` at `i` closes (len(text) when it does not), quoted text passed over."""
    depth, quote = 0, None
    while i < len(text):
        ch = text[i]
        if (quote is None or quote in _DQ) and text.startswith("${", i):
            i = _braced_end(text, i)
            continue
        if quote:
            if quote in _DQ and ch == "`":
                i += 2
                continue
            if _closes(quote, ch):
                quote = None
        elif ch in _SQ or ch in _DQ:
            quote = ch
        elif ch == "(":
            depth += 1
        elif ch == ")":
            depth -= 1
            if depth == 0:
                return i
        i += 1
    return len(text)


def _handed_to_a_method(code: str, var: str, at: int) -> bool:
    """Whether `$var` is, elsewhere on the line than at `at`, the object a method is called on (`$x.SetValue(…)`,
    `$x[0].MoveTo(…)`) or handed to one (`[Array]::Copy(…, $x, 1)`): what it holds may be changed in place."""
    for m in re.finditer(r"(?i)\$\{?" + re.escape(var) + r"\}?(?![\w:])", code):
        if m.start() == at:
            continue
        if re.match(r"(?:\s*\[[^\]]*\])*\s*\.\s*\w+\s*\(", code[m.end():m.end() + 256]):
            return True
        k = _opening(code, m.start())
        if k is not None and re.search(r"(?:\.|::)\s*\w+\s*$", code[max(0, k - 256):k]):
            return True
    return False


def _braced_end(text: str, i: int) -> int:
    """Just past the `}` that ends the `${…}` name at `i`, as PowerShell reads it outside a string and in a
    double-quoted one: a quote in it is part of the name, and `` `} `` does not end it."""
    j = i + 2
    while j < len(text) and text[j] != "}":
        j += 2 if text[j] == "`" else 1
    return min(j + 1, len(text))


def _opening(code: str, at: int, opener: str = "(") -> Optional[int]:
    """The unclosed `opener` nearest before `at`, brackets between passed over: for the `)` at `at`, the `(` it
    closes; for `{`, the block `at` is in (an unclosed `(` or `[` on the way is gone through)."""
    depth = 0
    for i in range(at - 1, -1, -1):
        ch = code[i]
        if ch in ")}]":
            depth += 1
        elif ch in "({[":
            if depth:
                depth -= 1
            elif ch == opener:
                return i
            elif opener == "(":
                return None
    return None


def _continues(code: str, i: int) -> bool:
    """Whether the line break at `i` goes on with the same pipeline: after `|` or a backtick, or before `|`."""
    j, k = i - 1, i + 1
    while j >= 0 and code[j] in " \t\r":
        j -= 1
    while k < len(code) and code[k] in " \t\r\n":
        k += 1
    return (j >= 0 and code[j] in "|`") or (k < len(code) and code[k] == "|")


def _breaks(code: str, i: int) -> bool:
    return code[i] == ";" or code[i] == "\n" and not _continues(code, i)


def _statement_start(code: str, at: int) -> int:
    depth = 0
    for i in range(at - 1, -1, -1):
        ch = code[i]
        if ch in ")}]":
            depth += 1
        elif ch in "({[":
            if depth == 0:
                return i + 1
            depth -= 1
        elif depth == 0 and _breaks(code, i):
            return i + 1
    return 0


def _statement_end(code: str, a: int, limit: int) -> int:
    depth = 0
    for i in range(a, limit):
        ch = code[i]
        if ch in "({[":
            depth += 1
        elif ch in ")}]":
            if depth == 0:
                return i
            depth -= 1
        elif depth == 0 and _breaks(code, i):
            return i
    return limit


def _top_bars(code: str, a: int, b: int) -> Optional[list]:
    """Where the statement `code[a:b]` is cut by a `|` outside brackets; None when it is not one statement."""
    bars, depth = [], 0
    for i in range(a, b):
        ch = code[i]
        if ch in "({[":
            depth += 1
        elif ch in ")}]":
            depth -= 1
            if depth < 0:
                return None
        elif depth == 0 and ch == "|":
            bars.append(i)
        elif depth == 0 and _breaks(code, i) and code[i:b].strip(" \t\r\n;"):
            return None
    return bars


def _recurses(param: str) -> bool:
    """`-Recurse`, `-Depth`, `-FollowSymlink` and what PowerShell takes for them, an ambiguous `-r` counted."""
    p = param.lower()
    return "recurse".startswith(p) or p == "s" or len(p) >= 3 and "depth".startswith(p) \
        or len(p) >= 2 and "followsymlink".startswith(p)


def _code_only(text: str, subexpressions: bool = False) -> str:
    """`text` with strings and comments blanked, same length: what is left is code.
    `subexpressions`: the code of a `$( … )` in a double-quoted string is kept (`"$((gi ~).Delete(1))"` runs it)."""
    out = list(text)

    def blank(i: int, until: int) -> int:
        out[i:until] = " " * (until - i)
        return until

    i = 0
    quote = None
    while i < len(text):
        ch = text[i]
        if quote:
            if quote in _DQ and ch == "`":
                i = blank(i, min(i + 2, len(text)))
                continue
            if quote in _DQ and text.startswith("${", i):  # `"${a"}"`: a name, its quote does not end the string
                i = blank(i, _braced_end(text, i))
                continue
            if quote in _DQ and subexpressions and text.startswith("$(", i):
                close = _close_paren(text, i + 1)
                out[i + 2:close] = _code_only(text[i + 2:close], True)
                i = close + 1
                continue
            out[i] = " "
            if _closes(quote, ch):
                quote = None
        elif ch == "`":
            i += 2
            continue
        elif ch == "@" and i + 1 < len(text) and (text[i + 1] in _SQ or text[i + 1] in _DQ) \
                and _HERE_OPEN.match(text, i + 2):
            # A here-string opens with `@'` or `@"` at the end of a line and closes with `'@` or `"@` that starts one.
            double = text[i + 1] in _DQ
            close = re.compile(r"\n[" + (_DQ if double else _SQ) + "]@").search(text, i + 2)
            end = len(text) if close is None else close.end()
            blank(i, end)
            if subexpressions and double:  # a double-quoted here-string runs its `$( … )` too
                at = text.find("$(", i + 2, end)
                while at >= 0:
                    sub = _close_paren(text, at + 1)
                    out[at:sub + 1] = text[at:at + 2] + _code_only(text[at + 2:sub], True) + text[sub:sub + 1]
                    at = text.find("$(", sub + 1, end)
            i = end
            continue
        elif text.startswith("<#", i):
            close = text.find("#>", i + 2)
            i = blank(i, len(text) if close < 0 else close + 2)
            continue
        elif text.startswith("${", i):  # `${a'}`: a name, the quote in it is part of it
            i = _braced_end(text, i)
            continue
        elif ch in _SQ or ch in _DQ:
            quote = ch
            out[i] = " "
        elif ch == "#" and (i == 0 or text[i - 1].isspace() or text[i - 1] in ";(|{"):
            close = text.find("\n", i)
            i = blank(i, len(text) if close < 0 else close)
            continue
        i += 1
    return "".join(out)


def _call_args(text: str, code: str, start: int) -> list[str]:
    """The text of each argument of the call whose `(` ends at `start`."""
    depth, cuts, end = 1, [start - 1], start
    while end < len(code) and depth:
        depth += {"(": 1, ")": -1}.get(code[end], 0)
        if code[end] == "," and depth == 1:
            cuts.append(end)
        end += 1
    cuts.append(end - 1 if depth == 0 else end)
    return [text[a + 1:b].strip() for a, b in zip(cuts, cuts[1:])]


def _dotnet_paths(text: str, code: str, start: int, expand: Optional[Callable[[str], Value]] = None) -> list[Value]:
    """Each argument of the call whose `(` ends at `start`: a literal, or None for anything else.
    `expand`: what a name holds, in a double-quoted string (`"$HOME\\x"`) or alone (`$p`); without it, such an
    argument is None."""
    return [_literal_arg(a, expand) for a in _call_args(text, code, start)]


def _literal_arg(arg: str, expand: Optional[Callable[[str], Value]] = None) -> Value:
    if expand is not None and (name := _NAME_IN_TEXT.fullmatch(arg.strip(" \t\r\n()"))):
        return expand(name.group(1) or name.group(2))
    m = _LITERAL.fullmatch(arg.strip(" \t\r\n()"))
    if m is None:
        return None
    if m.group(1) is not None:
        return m.group(1)
    return _double_quoted(_HERE.sub("", m.group(2)), expand)


_NAME_IN_TEXT = re.compile(r"\$(?:\{(\w+(?::\w+)?)\}|((?:\w+:)?\w+))")


def _double_quoted(s: str, expand: Optional[Callable[[str], Value]] = None) -> Value:
    """The text of a double-quoted string: a backtick takes the letter after it as it is (`` `C `` is `C`). None
    for a control letter (`` `n ``), or a `$` but a name `expand` knows."""
    out, i = [], 0
    while i < len(s):
        ch = s[i]
        if ch == "`":
            if i + 1 >= len(s) or s[i + 1].lower() in "0abefnrtuv":
                return None
            out.append(s[i + 1])
            i += 2
        elif ch == "$":
            m = _NAME_IN_TEXT.match(s, i) if expand is not None else None
            v = None if m is None else expand(m.group(1) or m.group(2))
            if m is None or v is None:
                return None
            out.append(v)
            i = m.end()
        else:
            out.append(ch)
            i += 1
    return "".join(out)


def _static_type(code: str, at: int) -> str:
    """What the `::` at `at` is called on: "io" (`[IO.File]`, `[System.IO.Directory, mscorlib]`, `[Directory]` after
    `using namespace System.IO`), "unknown" (a type held in a variable or made at run time: `$t::`,
    `([type]'IO.Directory')::`) or "other"."""
    end = at
    while end and code[end - 1] in " \t\r\n":
        end -= 1
    if end and code[end - 1] == "]":
        k = _opening(code, end - 1, "[")
        if k is None:
            return "other"
        name = re.sub(r"\s+", "", code[k + 1:end - 1]).split(",")[0].lower()
        if name.startswith("system."):
            name = name[len("system."):]
        return "io" if name in ("io.file", "io.directory", "file", "directory") else "other"
    if end and (code[end - 1] == ")" or re.search(r"\$\{?[\w:]+\}?$", code[max(0, end - 256):end])):
        return "unknown"
    return "other"


def _opens_to_read(raw: list) -> bool:
    """A `FileMode` and a `FileAccess` (as written, or None when known only at run time) that open a file only to
    read it: `Open`, with `Read`. With no access given, .NET opens it to read and write."""
    def name(r: Optional[str]) -> Optional[str]:
        m = re.fullmatch(r"(?i)(?:\[\s*(?:system\.)?io\.file(?:mode|access)\s*\]\s*::\s*)?['\"]?(\w+)['\"]?",
                         (r or "").strip())
        return None if m is None else m.group(1).lower()

    mode = name(raw[0]) if raw else None
    access = name(raw[1]) if len(raw) > 1 else None
    return mode in ("open", "3") and access in ("read", "1")


def _split_command_line(line: str) -> tuple[str, str]:
    """`"C:\\Program Files\\x.exe" -a` -> (`C:\\Program Files\\x.exe`, `-a`), as Windows takes a command line apart."""
    line = line.strip()
    if line.startswith('"'):
        close = line.find('"', 1)
        if close > 0:
            return line[1:close], line[close + 1:].strip()
    parts = line.split(None, 1)
    return (parts[0] if parts else ""), (parts[1] if len(parts) > 1 else "")


def _one_command(code: str, a: int, brace: int) -> bool:
    """Nothing but one command's words from `a` to the `{` at `brace`: the block is given to that command."""
    return not re.search(r"[{}()\[\];|\r\n]", code[a:brace])


def _com_items(m: re.Match, text: str, code: str, start: int) -> list:
    """The item a COM object's `GetFolder(x)`, `GetFile(x)` or `Namespace(x)` stands for; `ParseName(x)` is named
    in a folder known elsewhere."""
    return [None] if m.group(1).lower() == "parsename" else _dotnet_paths(text, code, start)[:1] or [None]


def _string_end(text: str, p: int) -> int:
    """Where the quoted string that starts at `p` ends (just past its closing quote)."""
    q, i = text[p], p + 1
    while i < len(text):
        if q in _DQ and text[i] == "`":
            i += 2
            continue
        if q in _DQ and text.startswith("${", i):
            i = _braced_end(text, i)
            continue
        if _closes(q, text[i]):
            if i + 1 < len(text) and _closes(q, text[i + 1]):  # doubled: one quote in the text
                i += 2
                continue
            return i + 1
        i += 1
    return len(text)


_MEMBER_QUOTE = re.compile(r"(?<=[\w\])}])(?:\.|::)[ \t]*(?=[" + _SQ + _DQ + "])")


def _member_code(text: str) -> tuple[str, bool]:
    """`_code_only(text, subexpressions=True)` with a method named in quotes (`.'Delete'(…)`, `::"Delete"(…)`)
    named as code; and whether a method is named by what is known only at run time (`.$m(…)`, `."$m"(…)`)."""
    code = _code_only(text, subexpressions=True)
    dynamic = bool(_DYNAMIC_CALL.search(code))
    out: Optional[list] = None
    for m in _MEMBER_QUOTE.finditer(text):
        p = m.end()
        if code[m.start()] not in ".:" or code[p] != " ":
            continue  # in a string or a comment
        end = _string_end(text, p)
        name = text[p + 1:end - 1]
        if re.fullmatch(r"\w+", name):
            out = out if out is not None else list(code)
            out[p + 1:end - 1] = name
        elif code[end:].lstrip(" \t").startswith("("):
            dynamic = True
    return ("".join(out) if out is not None else code), dynamic


def _canonical(name: Optional[str]) -> Optional[str]:
    if name is None:
        return None
    # `C:\tools\git.exe` and `Microsoft.PowerShell.Management\Remove-Item` alike
    n = name.replace("/", "\\").rpartition("\\")[2].lower()
    if n.endswith(".exe"):
        n = n[:-4]
    return _ALIASES.get(n, n)


# Read-only: `$HOME = 'x'` fails, the line goes on and `$HOME` stays the home folder.
_READ_ONLY = frozenset({
    "home", "pshome", "pid", "host", "shellid", "psversiontable", "executioncontext", "psculture",
    "psuiculture", "true", "false", "?",
})
# Set by PowerShell itself: `$_`, `$args`, `$input` … are something else where they are read.
_AUTOMATIC = frozenset({
    "_", "psitem", "args", "input", "this", "matches", "lastexitcode", "error", "foreach", "switch",
    "psboundparameters", "myinvocation", "pscmdlet", "psscriptroot", "pscommandpath", "sender",
    "eventargs", "event", "eventsubscriber", "stacktrace", "pwd", "nestedpromptlevel", "profile",
    "consolefilename", "pssenderinfo", "psdebugcontext",
})
# Not in either list: `$IsWindows`, `$IsCoreCLR`, `$^`, `$$` … take what is put in
# them in Windows PowerShell 5.1 (measured), so that value is the one read.
_SCOPES = ("global:", "script:", "local:", "private:", "variable:")


def _var_key(name: str) -> str:
    """`$global:x`, `${variable:x}` and `$x` are one variable at the top of a line."""
    key = name.lower()
    while key.startswith(_SCOPES):
        key = key.split(":", 1)[1]
    return key
# A switch that makes the command do nothing (or nothing harmful) counts only
# when it is surely on: `-WhatIf:0` runs the command.
_SAFE_SWITCHES = frozenset({"whatif", "noclobber"})


def _switch(e: dict, makes_safe: bool) -> bool:
    if "a" not in e:
        return True
    if makes_safe:
        arg = e["a"]
        return bool(arg) and len(arg) == 1 and isinstance(arg[0], dict) and arg[0]["var"].lower() == "true"
    return not _is_false(e["a"])


def _is_false(arg) -> bool:
    """`-Recurse:$false`."""
    return bool(arg) and len(arg) == 1 and isinstance(arg[0], dict) and arg[0]["var"].lower() == "false"


def _resolve_param(given: str, params: dict, aliases: dict) -> Optional[str]:
    g = given.lower()
    names = {**{p: p for p in params}, **aliases, **{p: p for p in _COMMON}, **_COMMON_ALIASES}
    if g in names:
        return names[g]
    hits = {names[n] for n in names if n.startswith(g)}
    return hits.pop() if len(hits) == 1 else None


def _provider(path: str) -> bool:
    """HKLM:\\…, Env:…, Cert:\\…, Registry::… — not the file system."""
    if "::" in path:
        return not re.match(r"^(Microsoft\.PowerShell\.Core\\)?FileSystem::", path, re.I)
    m = re.match(r"^([A-Za-z][\w.]*):", path)
    return bool(m) and len(m.group(1)) > 1


_UNQUOTED = re.compile(r"`([*?\[\]`])")  # a pattern's letter that stands for itself: `undo_first` reads it both ways


def _native_path(v: Value) -> Value:
    """`..\\x` -> `../x` for the path checks; text with spaces or shell
    characters (code, messages) is left as it is."""
    if v is None:
        return None
    m = re.match(r"^(?:Microsoft\.PowerShell\.Core\\)?FileSystem::(.*)$", v, re.I)
    if m:
        v = m.group(1)
    if "\\" in v and not re.search(r"[\s'\"`$;|&<>(){}]", v):
        return v.replace("\\", "/")
    return v


def _after(args: list[Value], flags: tuple) -> Value | bool:
    """The text after the first of `flags` (joined), None if unknown, False if absent."""
    for i, a in enumerate(args):
        if a is not None and a.lower() in flags:
            rest = args[i + 1:]
            return None if any(r is None for r in rest) else " ".join(rest)
    return False
