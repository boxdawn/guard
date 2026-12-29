"""A person's or an org's own rules for calls that are not shell commands: a tool of a connected
server (MCP), by the server's and the tool's name, and a page fetched, by its host.

Data and matching only: nothing here reads a file or knows which agent is asking. A rule can ask or
deny. There is no rule that lets a call through, so a rule file that an agent wrote cannot make the
guard weaker, and of two files (an org's and a person's) each is asked by itself and the stronger
answer stands (`strongest`): what one file calls known does not excuse a call from the other.

By name only. A server names itself and its tools, and a tool with a harmless name can do anything:
this says what an org or a person decided about a name, not what the call does. A host is taken as
it is written: one written as a number (`http://2130706433/`), or in the other of its two spellings
(`bücher.de`, `xn--bcher-kva.de`), is not the host of a rule that spells it the other way, and where
a name leads (a redirect, a DNS answer) is not seen.

The file, as JSON:

    {"v": 1,
     "mcp": {"known": ["github", "slack"], "unlisted": "ask",
             "rules": [{"server": "prod-db", "tool": "*", "level": "deny", "note": "ask the DBA"}]},
     "web": {"known": ["*.example.com"], "unlisted": "ask",
             "rules": [{"host": "pastebin.com", "level": "deny"}]}}

`*` in a name stands for any run of characters; no other character is special. A host is the name
alone, in ASCII, and stands for itself and every host under it (`x.com` is also `www.x.com`);
`*.x.com` is only the hosts under it. A host written with other characters, or an address in
brackets, is met by no rule by name: the first cannot be told for sure, the second is unlisted.
`unlisted` is what a server or a host gets that `known` does not name. Every part may be left out.
"""
from __future__ import annotations

import json
import re
from dataclasses import dataclass
from typing import Any, Optional

from boxdawn_guard.call_log import web_host

VERSION = 1
LEVELS = ("ask", "deny")
_STRENGTH = {"ask": 1, "deny": 2}
# The rule names a record may hold: which part of the file the call met, never the name it met.
RULE_IDS = frozenset({"policy.mcp", "policy.mcp_unlisted", "policy.mcp_unreadable", "policy.web", "policy.web_unlisted", "policy.web_unreadable"})

_RULES_MOST = 500
_NAME_MOST = 200
_NOTE_MOST = 300
_BYTES_MOST = 512 * 1024
# A name as a server, a tool or a host may be written, `*` too. No blank, no control character.
_NAME = re.compile(r"[^\s\x00-\x1f\x7f]{1,%d}" % _NAME_MOST)
# A server's own name may have blanks inside (`claude.ai Gmail`).
_SERVER_NAME = re.compile(r"(?=\S)(?:[^\s\x00-\x1f\x7f]| ){1,%d}(?<=\S)" % _NAME_MOST)
# What an agent keeps of a server's name in its tools' names: every other character is written `_`
# (`bad.server` -> `mcp__bad_server__run`, `plugin:x:docs` -> `mcp__plugin_x_docs__get`).
_NOT_IN_TOOL_NAME = re.compile(r"[^A-Za-z0-9_-]")
_NOT_IN_TOOL_PATTERN = re.compile(r"[^A-Za-z0-9_*-]")
_HOST_PATTERN = re.compile(r"[A-Za-z0-9._*-]{1,%d}" % _NAME_MOST)
_TOOL_NAME_MOST = 300
_CUTS_MOST = 8   # the ways one name is tried to be cut; each is asked of every rule
_CONTROL = re.compile(r"[\x00-\x1f\x7f]")


class PolicyError(ValueError):
    """The rule file cannot be used. None of it is: a file is not half read."""


@dataclass(frozen=True)
class Rule:
    level: str        # "ask" or "deny"
    name: str         # the server, or the host; `*` allowed
    tool: str = "*"   # the tool of the server; "*" for a host
    note: str = ""    # the reason of whoever wrote the rule, shown to the person asked


@dataclass(frozen=True)
class Part:
    """The rules for one kind of call."""
    known: tuple[str, ...] = ()
    unlisted: Optional[str] = None
    rules: tuple[Rule, ...] = ()


@dataclass(frozen=True)
class Policy:
    mcp: Part = Part()
    web: Part = Part()


@dataclass(frozen=True)
class Met:
    """What a call met in one file."""
    level: str
    rule: str        # one of RULE_IDS
    note: str = ""


def parse(text: str) -> Policy:
    """The rules in `text`. Anything this guard does not know in it (a key, a level, a version)
    refuses the whole file: a rule read half way would look like a rule that holds."""
    if len(text.encode("utf-8", "surrogatepass")) > _BYTES_MOST:
        raise PolicyError("the rule file is too large")
    try:
        data = json.loads(text, object_pairs_hook=_no_key_twice)
    except PolicyError:
        raise
    except (ValueError, RecursionError) as e:
        raise PolicyError(f"the rule file is not JSON: {e}") from None
    top = _object(data, "the rule file", {"v", "mcp", "web"})
    if type(top.get("v")) is not int or top["v"] != VERSION:
        raise PolicyError(f"`v` must be {VERSION}")
    return Policy(mcp=_part(top.get("mcp"), "mcp", "server", tool=True),
                  web=_part(top.get("web"), "web", "host", tool=False))


def _no_key_twice(pairs: list) -> dict:
    """A key written twice (`"level": "deny", "level": "ask"`) reads as the last one, and the
    person who wrote the file may have meant the first."""
    made = dict(pairs)
    if len(made) != len(pairs):
        raise PolicyError("the rule file has a key written twice in one object")
    return made


def _object(value: Any, what: str, keys: set) -> dict:
    if not isinstance(value, dict):
        raise PolicyError(f"{what} must be an object")
    extra = sorted(set(value) - keys)
    if extra:
        raise PolicyError(f"{what} has a key this guard does not know: {extra[0]!r}")
    return value


def _part(value: Any, what: str, name_key: str, *, tool: bool) -> Part:
    if value is None:
        return Part()
    part = _object(value, f"`{what}`", {"known", "unlisted", "rules"})
    known = part.get("known", [])
    if not isinstance(known, list) or len(known) > _RULES_MOST:
        raise PolicyError(f"`{what}.known` must be a list of at most {_RULES_MOST} names")
    unlisted = part.get("unlisted")
    if unlisted is not None and unlisted not in LEVELS:
        raise PolicyError(f"`{what}.unlisted` must be \"ask\" or \"deny\"")
    rules = part.get("rules", [])
    if not isinstance(rules, list) or len(rules) > _RULES_MOST:
        raise PolicyError(f"`{what}.rules` must be a list of at most {_RULES_MOST} rules")
    fold = _server_pattern if tool else _host_pattern
    return Part(known=tuple(fold(_name(n, f"`{what}.known`", blanks=tool)) for n in known), unlisted=unlisted,
                rules=tuple(_rule(r, what, name_key, tool, fold) for r in rules))


def _rule(value: Any, what: str, name_key: str, tool: bool, fold) -> Rule:
    where = f"a rule of `{what}`"
    rule = _object(value, where, {name_key, "level", "note"} | ({"tool"} if tool else set()))
    if rule.get("level") not in LEVELS:
        raise PolicyError(f"{where} must have `level` \"ask\" or \"deny\"")
    note = rule.get("note", "")
    if not isinstance(note, str) or len(note) > _NOTE_MOST or _CONTROL.search(note):
        raise PolicyError(f"`note` in {where} must be one line of at most {_NOTE_MOST} characters")
    return Rule(level=rule["level"], name=fold(_name(rule.get(name_key), f"`{name_key}` in {where}", blanks=tool)),
                tool=_name(rule.get("tool", "*"), f"`tool` in {where}") if tool else "*", note=note)


def _name(value: Any, what: str, blanks: bool = False) -> str:
    if not isinstance(value, str) or not (_SERVER_NAME if blanks else _NAME).fullmatch(value):
        raise PolicyError(f"{what} must be a name of 1 to {_NAME_MOST} characters with no "
                          + ("blank at an end, tab or line break" if blanks else "blank"))
    return value


def _host_text(host: str) -> str:
    return host.lower().rstrip(".")


def _server_pattern(server: str) -> str:
    """A server as a rule may name it: its own name, not the start of its tools' names."""
    if server.startswith("mcp__"):
        raise PolicyError(f"a server in a rule is its own name, without `mcp__`: {server[:40]!r}")
    return server


def _host_pattern(host: str) -> str:
    """A host as a rule may name it: the name alone, in ASCII (an IDN in its `xn--` spelling).
    `https://x.com`, `x.com:443` and `x.com/` would be read and never met, so they are refused."""
    if not _HOST_PATTERN.fullmatch(host):
        raise PolicyError(f"a host in a rule must be a name alone (letters, digits, `.`, `-`, `_`, `*`): {host[:40]!r}")
    return _host_text(host)


def _fits(pattern: str, name: str) -> bool:
    """`*` is any run of characters. Nothing else is special: a server may be named `a[1]`.
    Each piece is looked for once, left to right: no pattern makes this slow."""
    pieces = pattern.split("*")
    if len(pieces) == 1:
        return pattern == name
    first, last = pieces[0], pieces[-1]
    if len(name) < len(first) + len(last) or not name.startswith(first) or not name.endswith(last):
        return False
    at, end = len(first), len(name) - len(last)
    for piece in pieces[1:-1]:
        spot = name.find(piece, at, end)
        if spot < 0:
            return False
        at = spot + len(piece)
    return True


def _server_fits(pattern: str, server: str) -> bool:
    """A server named in a rule is the server of that name, written as it is or as an agent writes it in
    its tools' names (`_NOT_IN_TOOL_NAME`): the name cut from a tool's name is the second, the name the
    agent gives beside it the first, and a rule may have been written from either. So `a.b` in a rule or
    among the known servers is also the servers `a_b`, `a b`, `a:b`, `a/b` and `a@b`: their tools have the
    same names."""
    return _fits(pattern, server) or _fits(_NOT_IN_TOOL_PATTERN.sub("_", pattern),
                                           _NOT_IN_TOOL_NAME.sub("_", server))


def _known_fits(known: str, server: str) -> bool:
    """`_server_fits` for the servers a file calls known, where letters outside ASCII are only themselves. A
    server with such letters is known by its own name, which Claude Code gives beside the call."""
    def written(name: str, spare: str) -> str:
        return "".join(c if c in spare or c.isalnum() or ord(c) > 0x7f else "_" for c in name)
    return _fits(known, server) or _fits(written(known, "_-*"), written(server, "_-"))


def _host_fits(pattern: str, host: str) -> bool:
    """A host named in a rule is that host and every host under it."""
    return _fits(pattern, host) or _fits("*." + pattern, host)


def mcp_splits(tool_name: Any) -> list[tuple[str, str]]:
    """Every server and tool that `mcp__<server>__<tool>`, the name an agent gives such a tool, may
    stand for: `mcp__a__b__c` is tool `b__c` of server `a` or tool `c` of server `a__b`."""
    if not isinstance(tool_name, str) or not tool_name.startswith("mcp__"):
        return []
    rest = tool_name[len("mcp__"):]
    return [(rest[:i], rest[i + 2:]) for i in range(1, len(rest) - 2) if rest.startswith("__", i)]


def met_mcp_name(policy: Policy, tool_name: Any, server: Optional[str] = None) -> Optional[Met]:
    """What a call to the tool named `tool_name` meets. With the server's own name from the agent
    (`server`), that server; without, every way the name can be cut, and the strongest answer."""
    if not isinstance(tool_name, str) or not tool_name.startswith("mcp__"):
        return None
    splits = mcp_splits(tool_name) if len(tool_name) <= _TOOL_NAME_MOST else []
    if not splits or len(splits) > _CUTS_MOST:
        # `mcp__x`, `mcp__x__`, or a name too long to try every cut of: some server's tool, and
        # which one cannot be told. It meets the strongest thing the file says about any.
        levels = [r.level for r in policy.mcp.rules] + ([policy.mcp.unlisted] if policy.mcp.unlisted else [])
        return Met(max(levels, key=_STRENGTH.__getitem__), "policy.mcp_unreadable") if levels else None
    if server:
        for written in (server, _NOT_IN_TOOL_NAME.sub("_", server)):
            prefix = f"mcp__{written}__"
            if tool_name.startswith(prefix) and len(tool_name) > len(prefix):
                splits = [(server, tool_name[len(prefix):])]
                break
    return strongest(*(met_mcp(policy, s, t) for s, t in splits))


def mcp_cuts(tool_name: Any) -> Optional[list[tuple[str, str]]]:
    """Every server and tool that `mcp_<server>_<tool>`, the name some agents give such a tool (one `_`:
    Gemini CLI, Antigravity), may stand for. None: no way to cut it, or more ways than are tried."""
    if not isinstance(tool_name, str) or not tool_name.startswith("mcp_") or len(tool_name) > _TOOL_NAME_MOST:
        return None
    rest = tool_name[len("mcp_"):]
    cuts = [(rest[:i], rest[i + 1:]) for i in range(1, len(rest) - 1) if rest[i] == "_"]
    return cuts if 0 < len(cuts) <= _CUTS_MOST else None


def met_mcp_any(policy: Policy) -> Optional[Met]:
    """What a call to some server's tool meets when which one cannot be told: the strongest thing the file
    says about any."""
    levels = [r.level for r in policy.mcp.rules] + ([policy.mcp.unlisted] if policy.mcp.unlisted else [])
    return Met(max(levels, key=_STRENGTH.__getitem__), "policy.mcp_unreadable") if levels else None


def _folded(name: str) -> str:
    return name.strip().casefold().replace("-", "_")


def met_mcp(policy: Policy, server: str, tool: Optional[str], *, fold: bool = False,
            given: bool = False) -> Optional[Met]:
    """What a call to `tool` of `server` meets in this file. None: the file says nothing about it.
    `tool` None: the server itself, not one of its tools (its resources): the rules for all its tools.

    `fold`: the names are as the model wrote them (an argument of the call), not as the agent has them. A
    rule is then met whatever the case of the letters and the blanks around the name, and with `-` and
    `_` as one; the known servers are still met letter for letter. Both ways the stronger: `Prod_DB`
    meets the rule for `prod-db`, and is not the known server `prod-db`.

    `given`: the server's name is the name itself (the agent gives it beside the call), not one cut from
    a tool's name. A known server is then that name only: `my.srv` among the known servers is not the
    server `my_srv` or `my srv`, which are other servers there. A rule is still met either way."""
    def tool_fits(pattern: str, folded: bool) -> bool:
        if tool is None:
            return pattern == "*"
        return _fits(_folded(pattern), _folded(tool)) if folded else _fits(pattern, tool)

    found = [Met(r.level, "policy.mcp", r.note) for r in policy.mcp.rules
             if _server_fits(r.name, server) and tool_fits(r.tool, False)
             or fold and _server_fits(_folded(r.name), _folded(server)) and tool_fits(r.tool, True)]
    if policy.mcp.unlisted and not any(_fits(k, server) if given else _known_fits(k, server)
                                       for k in policy.mcp.known):
        found.append(Met(policy.mcp.unlisted, "policy.mcp_unlisted"))
    return strongest(*found)


def host_of(url: str) -> Optional[str]:
    """The host a fetch of `url` goes to, in lower case. None when it cannot be told for sure:
    not http or https, or written in a way two readers may take differently."""
    # One reading for the rules and for the call record's hash of a host (`call_log.web_host`): what a
    # fetcher may read another way (`\`, a blank, a control character, `%` in the host), or folds into
    # ASCII (`evil。example`, a full-width letter, a soft hyphen), is no host to go by.
    return web_host(url)


def met_web(policy: Policy, url: str) -> Optional[Met]:
    """What fetching `url` meets in this file. A URL whose host cannot be told for sure meets the
    strongest thing the file says about any host: it may be the one a rule is about."""
    part = policy.web
    host = host_of(url)
    if host is None:
        levels = [r.level for r in part.rules] + ([part.unlisted] if part.unlisted else [])
        return Met(max(levels, key=_STRENGTH.__getitem__), "policy.web_unreadable") if levels else None
    found = [Met(r.level, "policy.web", r.note) for r in part.rules if _host_fits(r.name, host)]
    if part.unlisted and not any(_host_fits(k, host) for k in part.known):
        found.append(Met(part.unlisted, "policy.web_unlisted"))
    return strongest(*found)


def strongest(*met: Optional[Met]) -> Optional[Met]:
    """Deny before ask; of equals, the first. For the rules of one file and for the answers of two."""
    best = None
    for m in met:
        if m is not None and (best is None or _STRENGTH[m.level] > _STRENGTH[best.level]):
            best = m
    return best
