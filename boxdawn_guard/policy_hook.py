"""The rule files (`tool_policy`, `policy_files`) asked before a call to a connected server's tool (MCP) or
a fetch of a page, in Claude Code: `bdxguard policy-hook` as a `PreToolUse` hook for `mcp__.*|WebFetch`.

The plugin's own manifest has no such line: a machine with no rule file would pay a process at every such
call. Whoever uses rules has the line: an org puts it in managed settings; a person runs `bdxguard policy
on`, which adds it to their own `settings.json` (`policy off` takes that one line out again, `policy`
says what is on and which files were read).

What it answers:
- no rule file anywhere: nothing, before anything else is loaded;
- each file is asked by itself and the strongest answer stands (`tool_policy.strongest`);
- a file that is there and cannot be used asks about every such call (`policy_files.BROKEN`);
- a hook input this guard cannot read (not JSON, nested deeper than `DEEPEST`, a number too long, too
  large) meets
  the strongest thing each file says about any server or host: it may be the call a rule is about, and
  what makes it unreadable is in the call's arguments, which the model writes. Somebody is taken to be
  present only where the input's bytes name one mode, once, and it is a mode with somebody present;
- with nobody present an ask is a deny (the modes of `settings_paths.UNATTENDED_MODES`, as for a
  command); with `never_ask` on, the person's own ask is refused and an org's ask is still asked ("an
  org's own rule that asks keeps asking");
- the reason given to the model is a fixed sentence for the rule that was met. What the writer of a rule
  put in its `note`, and what was wrong with a file, go to the person only (`systemMessage`).

The person's file is read from the home the hook has and from the home the system has for the person
(`settings_paths.os_home`), each by itself: a session started with another HOME keeps the person's rules.

A `WebSearch` is not asked about: it names no host. Not seen: where a fetch is sent on to, what a
server's tool does, a call in another agent.

As a hook from a settings file it gets none of the plugin's settings: `never_ask` and the language are
read from the environment when they are there (a plugin's hook), else `never_ask` is off (where a rule
asks, the person is asked) and the language follows the machine.

`policy on` writes this guard's line as it should be: one that is there and differs (another matcher,
another place for the program, no time limit, one shell line) is written again, and what differed is said.
To ask about less, write the rule file so.

The line `policy on` adds has a time limit and does not block when it fails: with the plugin removed the
program is gone, and a line that blocked would stop every connected server and every fetch. An org that
wants a failure to block writes that in its managed settings.

Standard library, `tool_policy` and `policy_files` only, until there is a decision to record. Never
raises: anything unexpected is no answer.
"""
from __future__ import annotations

import json
import os
import re
import stat
import sys

from boxdawn_guard import policy_files
from boxdawn_guard.settings_paths import UNATTENDED_MODES, os_home
from boxdawn_guard.tool_policy import Met, met_mcp_name, met_web

HOOK_ARG = "policy-hook"
MATCHER = "mcp__.*|WebFetch"
TIMEOUT = 10  # seconds, in the line `policy on` adds
FILE_UNREADABLE = "policy.file_unreadable"
INPUT_UNREADABLE = "policy.input_unreadable"
NOBODY = "nobody is present to approve it"
PRESENT_MODES = frozenset({"default", "acceptEdits", "plan", "auto"})
# How deep a JSON value may be nested and still be read. Counted here: how deep the system's own reader
# goes before it gives up differs from one system to the next, and the answer must not.
DEEPEST = 64


def too_deep(value) -> bool:
    """Whether a JSON value is nested deeper than `DEEPEST`."""
    level, depth = [value], 0
    while level:
        depth += 1
        if depth > DEEPEST:
            return True
        level = [inner for one in level if isinstance(one, (dict, list))
                 for inner in (one.values() if isinstance(one, dict) else one) if isinstance(inner, (dict, list))]
    return False
KOREAN = "한국어"
_UNSEEN = re.compile(r"[\x00-\x1f\x7f-\x9f\u200b-\u200f\u202a-\u202e\u2060-\u2069\ufeff\U000e0000-\U000e007f]")

# rule -> (English, Korean); `{0}`: whose file ("the organization's" / "your")
_SAID = {
    "policy.mcp": ("a rule in {0} rule file is about this server's tool",
                   "{0} 규칙 파일에 이 서버의 도구에 대한 규칙이 있습니다"),
    "policy.mcp_unlisted": ("this server is not among the known servers in {0} rule file",
                            "{0} 규칙 파일의 아는 서버 목록에 없는 서버입니다"),
    "policy.mcp_unreadable": ("which server this tool belongs to cannot be told from its name, and {0} rule file "
                              "has rules for servers",
                              "도구 이름으로는 어느 서버의 것인지 알 수 없고, {0} 규칙 파일에 서버 규칙이 있습니다"),
    "policy.web": ("a rule in {0} rule file is about this host", "{0} 규칙 파일에 이 호스트에 대한 규칙이 있습니다"),
    "policy.web_unlisted": ("this host is not among the known hosts in {0} rule file",
                            "{0} 규칙 파일의 아는 호스트 목록에 없는 호스트입니다"),
    "policy.web_unreadable": ("which host this address goes to cannot be told for sure, and {0} rule file has "
                              "rules for hosts",
                              "이 주소가 어느 호스트로 가는지 확실히 알 수 없고, {0} 규칙 파일에 호스트 규칙이 있습니다"),
    FILE_UNREADABLE: ("{0} rule file cannot be used, so every tool of a connected server and every fetch is "
                      "asked about until the file is mended or removed",
                      "{0} 규칙 파일을 쓸 수 없어, 파일을 고치거나 지울 때까지 연결된 서버의 도구와 가져오기를 "
                      "모두 묻습니다"),
    INPUT_UNREADABLE: ("this guard cannot read what this call is, and {0} rule file has rules: it may be the "
                       "call a rule is about",
                       "이 호출이 무엇인지 차단기가 읽을 수 없고 {0} 규칙 파일에 규칙이 있습니다: 규칙이 말하는 그 "
                       "호출일 수 있습니다"),
}
_WHOSE = {"org": ("the organization's", "회사"), "person": ("your", "내")}
_NOBODY_KO = "승인할 사람이 없습니다"
CANNOT_ASK = ("a question is not known to reach you in this agent, so a rule that asks refuses here; to let the "
              "call through, change the rule file")
_CANNOT_ASK_KO = ("이 도구에서는 물음이 사용자에게 닿는지 알 수 없어, 묻는 규칙이 여기서는 거절합니다. 호출을 "
                  "통과시키려면 규칙 파일을 고치세요")
TOLD = ("questions are turned off (`never_ask`), so this is refused; do not look for another way to do it: tell the user "
        "what it is for and the exact call")
_TOLD_KO = ("묻지 않기(`never_ask`)가 켜져 있어 거절했습니다. 다른 길로 돌아가지 말고, 무엇을 하려는지와 호출을 "
            "그대로 사용자에게 알리세요")


class Unreadable:
    """A hook input that is not a JSON object this guard can read. `raw`: its bytes, looked at only for the
    mode and for the record's kind. Somebody is present only where the bytes name the mode once, as plain
    text, and it is one of `PRESENT_MODES`: a call that reads well never comes here."""

    def __init__(self, raw: bytes = b""):
        modes = re.findall(rb'"permission_mode"\s*:\s*"([^"\\]*)"', raw)
        self.unattended = not (raw.count(b"permission_mode") == 1 and len(modes) == 1
                               and modes[0].decode("ascii", "replace") in PRESENT_MODES)
        self.kind = "web" if re.search(rb'"tool_name"\s*:\s*"WebFetch"', raw) else "mcp"


def kind_of(tool_name) -> str | None:
    if not isinstance(tool_name, str):
        return None
    return "mcp" if tool_name.startswith("mcp__") else "web" if tool_name == "WebFetch" else None


def _met(rules: policy_files.Rules, kind: str | None, payload) -> Met | None:
    if rules.state == policy_files.BROKEN:
        return Met("ask", FILE_UNREADABLE, rules.why)
    if rules.state != policy_files.READ or rules.policy is None:
        return None
    if kind is None:  # the strongest thing the file says about any server or host
        levels = [rule.level for part in (rules.policy.mcp, rules.policy.web) for rule in part.rules] + [
            part.unlisted for part in (rules.policy.mcp, rules.policy.web) if part.unlisted]
        return Met("deny" if "deny" in levels else "ask", INPUT_UNREADABLE) if levels else None
    if kind == "mcp":
        given = payload.get("mcp_server")
        server = given.get("name") if isinstance(given, dict) and isinstance(given.get("name"), str) else None
        return met_mcp_name(rules.policy, payload["tool_name"], server=server)
    tool_input = payload.get("tool_input")
    return met_web(rules.policy, tool_input.get("url") if isinstance(tool_input, dict) else None)


def _korean(env) -> bool:
    choice = env.get("CLAUDE_PLUGIN_OPTION_LANGUAGE")
    if choice in (None, "", "Auto"):
        try:
            import locale
            return (locale.getlocale()[0] or "").lower().startswith(("ko", "korean"))
        except Exception:  # noqa: BLE001 - the language is never worth failing for
            return False
    return choice == KOREAN


def _plain(text: str, most: int = 300) -> str:
    """A writer's text as one line a person reads: nothing unseen in it."""
    return " ".join(_UNSEEN.sub(" ", text).split())[:most]


def judge(payload, files: list, *, never_ask: bool = False, korean: bool = False):
    """(decision, reason for the model, text for the person only or None, findings as (rule, level) pairs,
    escalated), or None when no file says anything about this call. `payload`: the hook's input, or an
    `Unreadable`."""
    if isinstance(payload, Unreadable):
        kind, unattended = None, payload.unattended
    elif isinstance(payload, dict):
        kind = kind_of(payload.get("tool_name"))
        if kind is None:
            return None
        unattended = payload.get("permission_mode") in UNATTENDED_MODES
    else:
        return None
    return ruling([(rules.whose, found) for rules in files for found in [_met(rules, kind, payload)]
                    if found is not None], unattended=unattended, never_ask=never_ask, korean=korean)


def ruling(met: list, *, unattended: bool, never_ask: bool = False, korean: bool = False, asks: bool = True):
    """`judge`'s answer for what each file said of a call (`met`: whose file, the `Met`), or None when no
    file said anything. Nothing here knows which agent is asking or how the call was written. `asks`:
    whether an ask reaches the person in that agent; where it does not, a rule that asks refuses."""
    if not met:
        return None
    asks_stay = any(whose == "org" and found.level == "ask" for whose, found in met)
    denied = any(found.level == "deny" for _, found in met)
    said = [_SAID[found.rule][korean].format(_WHOSE[whose][korean]) for whose, found in met]
    escalated = False
    if denied:
        decision = "deny"
    elif not asks:
        decision, escalated = "deny", True
        said.append(_CANNOT_ASK_KO if korean else CANNOT_ASK)
    elif unattended:
        decision, escalated = "deny", True
        said.append(_NOBODY_KO if korean else NOBODY)
    elif never_ask and not asks_stay:
        decision, escalated = "deny", True
        said.append(_TOLD_KO if korean else TOLD)
    else:
        decision = "ask"
    notes = [f"{_WHOSE[whose][korean]} {'규칙 파일' if korean else 'rule file'}: {_plain(found.note)}"
             for whose, found in met if found.note]
    findings = tuple(dict.fromkeys((found.rule, found.level) for _, found in met))
    return (decision, "Boxdawn guard: " + "; ".join(dict.fromkeys(said)),
            ("Boxdawn guard: " + " · ".join(dict.fromkeys(notes))) if notes else None, findings, escalated)


def answer_mcp(names, *, unattended: bool, asks: bool = True, fold: bool = False, given: bool = False, env=None,
               home: str | None = None, platform: str | None = None, other_home: str | None = None):
    """`ruling` for a call to a connected server's tool in an agent that is not Claude Code, or None: no
    rule file anywhere, or none says anything about it. `names`: the (server, tool) pairs the call may
    be, each asked and the strongest standing; None or empty when which server cannot be told, which
    meets the strongest thing each file says about any. `fold`: the names are the model's own writing
    (`tool_policy.met_mcp`); `given`: the server's name is given beside the call, not cut from a tool's
    name (the same). Never `never_ask`: that is Claude Code's."""
    from boxdawn_guard.tool_policy import met_mcp, met_mcp_any, strongest

    def said(policy):
        if not names:
            return met_mcp_any(policy)
        return strongest(*(met_mcp(policy, server, tool, fold=fold, given=given) for server, tool in names))
    return _answer_each(said, unattended=unattended, asks=asks, env=env, home=home, platform=platform,
                        other_home=other_home)


def answer_web(url, *, unattended: bool, asks: bool = True, env=None, home: str | None = None,
               platform: str | None = None, other_home: str | None = None):
    """`ruling` for a fetch of `url` in an agent that is not Claude Code, or None (as `answer_mcp`). A
    `url` that is not a text, or whose host cannot be told, meets the strongest thing each file says
    about any host (`tool_policy.met_web`)."""
    return _answer_each(lambda policy: met_web(policy, url), unattended=unattended, asks=asks, env=env, home=home,
                        platform=platform, other_home=other_home)


def _answer_each(said, *, unattended: bool, asks: bool, env, home, platform, other_home):
    """`ruling` for what each rule file says of a call: `said(policy)` is the `Met` of one file, or None."""
    env = os.environ if env is None else env
    home, other_home = _homes(home, other_home)
    files = policy_files.found(env, home, platform=platform or sys.platform, other_home=other_home)
    met = []
    for rules in files:
        if rules.state == policy_files.BROKEN:
            found = Met("ask", FILE_UNREADABLE, rules.why)
        elif rules.state != policy_files.READ or rules.policy is None:
            continue
        else:
            found = said(rules.policy)
        if found is not None:
            met.append((rules.whose, found))
    return ruling(met, unattended=unattended, korean=_korean(env), asks=asks)


def _data_dir(env) -> str | None:
    """The guard's data folder: the one the program is in, where it was put in place (`<data>/current`), else
    the one the environment names."""
    if getattr(sys, "frozen", False):
        at = os.path.dirname(os.path.abspath(sys.executable))
        if os.path.basename(at).lower() == "current":
            return os.path.dirname(at)
    data_dir = env.get("CLAUDE_PLUGIN_DATA")
    if not data_dir and getattr(sys, "frozen", False):  # <data>/current/bdxguard.exe
        data_dir = os.path.dirname(os.path.dirname(os.path.abspath(sys.executable)))
    return data_dir


def _record(env, kind: str, decision: str, findings, escalated: bool) -> None:
    """The decision in the judgment record (`judgment_log`), by rule name only. Loads the judging code's
    types: only once there is a decision."""
    try:
        from boxdawn_guard import judgment_log
        from boxdawn_guard.command_guard import Finding, Verdict
        judgment_log.record(_data_dir(env), Verdict(decision, (), tuple(Finding(rule, level) for rule, level in findings),
                                                    escalated), tool=kind)
    except Exception:  # noqa: BLE001 - the record is never worth failing a decision for
        pass


def _homes(home: str | None, other_home: str | None) -> tuple[str, str | None]:
    """The home the hook has and the one the system has. A caller that gives `home` (a test) gets only
    what it gives."""
    if home is not None:
        return home, other_home
    return os.path.expanduser("~"), os_home()


def answer(payload, *, env=None, home: str | None = None, platform: str | None = None, record: bool = True,
           other_home: str | None = None):
    """The hook's output for this input, or None for none. `payload`: the input as read, or an `Unreadable`
    (anything that is not an object is one)."""
    env = os.environ if env is None else env
    if not isinstance(payload, (dict, Unreadable)):
        payload = Unreadable()
    if isinstance(payload, dict) and kind_of(payload.get("tool_name")) is None:
        return None
    home, other_home = _homes(home, other_home)
    files = policy_files.found(env, home, platform=platform or sys.platform, other_home=other_home)
    if all(rules.state == policy_files.NONE for rules in files):
        return None
    never = (env.get("CLAUDE_PLUGIN_OPTION_NEVER_ASK") or "").lower() in ("true", "1", "yes")
    judged = judge(payload, files, never_ask=never, korean=_korean(env))
    if judged is None:
        return None
    decision, reason, for_person, findings, escalated = judged
    if record:
        kind = payload.kind if isinstance(payload, Unreadable) else kind_of(payload["tool_name"])
        _record(env, kind, decision, findings, escalated)
    out = {"hookSpecificOutput": {"hookEventName": "PreToolUse", "permissionDecision": decision,
                                  "permissionDecisionReason": reason}}
    if for_person:
        out["systemMessage"] = for_person
    return out


def read_input(stream) -> object:
    """The hook's input from `stream`: the object, or an `Unreadable`."""
    try:
        raw = stream.read()
    except MemoryError:
        return Unreadable()
    try:
        value = json.loads(raw.decode("utf-8-sig"))
        return Unreadable(raw) if too_deep(value) else value
    except (ValueError, RecursionError, MemoryError):
        return Unreadable(raw)


def main() -> int:
    """The hook: one JSON object when there is a decision, else nothing; exit 0 whatever happens."""
    try:
        out = answer(read_input(sys.stdin.buffer))
        if out:
            sys.stdout.buffer.write(json.dumps(out, ensure_ascii=True).encode("ascii"))
    except Exception:  # noqa: BLE001 - see the module docstring
        pass
    return 0


# ── `bdxguard policy [on|off]` ─────────────────────────────────────────────────

# The program takes the word as it is written here, and on the same line.
_SHELL_FORM = re.compile(r"(?i:bdxguard(?:\.exe)?)[\"']?[ \t]+policy-hook[ \t\n]*$")


def settings_file(env, home: str) -> str:
    return os.path.join(env.get("CLAUDE_CONFIG_DIR") or os.path.join(home, ".claude"), "settings.json")


def _ours(hook) -> bool:
    """This guard's rule hook, as `policy on` writes it (a program and its one argument) or written by
    hand as one shell line."""
    if not isinstance(hook, dict) or not isinstance(hook.get("command"), str):
        return False
    if hook.get("args") == [HOOK_ARG]:
        return os.path.basename(hook["command"].replace("\\", "/")).lower().startswith("bdxguard")
    return hook.get("args") is None and bool(_SHELL_FORM.search(hook["command"]))  # `[]` is no shell either


def _claude_form(value) -> str | None:
    if not isinstance(value, dict):
        return "it is not a JSON object"
    hooks = value.get("hooks", {})
    if not isinstance(hooks, dict) or not isinstance(hooks.get("PreToolUse", []), list) or not all(
            isinstance(g, dict) and isinstance(g.get("hooks", []), list) for g in hooks.get("PreToolUse", [])):
        return "its `hooks` are not in the form Claude Code reads"
    return None


def guard_may_not_run(path: str) -> str | None:
    """What to say when the person's settings file at `path` turns this guard's plugin on and holds something for
    which Claude Code left the whole file out, the plugin with it (measured: 2.1.337, Linux, `-p`). None says
    nothing about the file: most of what it can be wrong in is not looked at here. What is said is of a session that
    starts now: one that runs keeps the guard it started with, or goes on without it (measured)."""
    try:
        with open(path, "rb") as f:
            raw = f.read()
        if b"boxdawn-guard@" not in raw:
            return None  # not turned on there
        raw.decode("utf-8")
    except UnicodeDecodeError:
        return None  # saved in another code page: Claude Code reads it all the same (measured)
    except FileNotFoundError:
        return None
    except OSError as e:
        return (f"Boxdawn guard: {path} could not be read ({type(e).__name__}), so whether Claude Code reads it cannot be "
                "told from here: `claude doctor` tells.\n")
    value, wrong, _ = _load_settings(path, lambda v: None if isinstance(v, dict) else "it is not a JSON object")
    if value is not None:
        plugins = value.get("enabledPlugins")
        ours = [v for k, v in plugins.items() if k.startswith("boxdawn-guard@")] if isinstance(plugins, dict) else []
        if not any(ours):
            return None
        from boxdawn_guard import policy_managed
        wrong = policy_managed.own_not_read(value)
        if not all(isinstance(v, bool) for v in ours):
            wrong = "in `enabledPlugins` this guard's value is neither true nor false"
    elif wrong not in ("it is not JSON", "it is not a JSON object"):
        return None  # what this guard does not write again, Claude Code may well read (a key twice: measured)
    if not wrong:
        return None
    return (f"Boxdawn guard: Claude Code may leave out the whole of {path}, because {wrong}. A session started while it is "
            "like that then runs without the guard, unless the guard is turned on somewhere else too (an organization's "
            "settings), and a headless session may not say so. Run `claude doctor` to see, and start a new session once the "
            "file is put right.\n")


class _Twice(ValueError):
    pass


def _once(pairs):
    value = {}
    for key, held in pairs:
        if key in value:
            raise _Twice(key)
        value[key] = held
    return value


def _written_at(path: str) -> str:
    """The file a write to `path` goes to: where `path` is a link, the file it names, so that the link
    stays a link and the file somebody keeps elsewhere is the one changed."""
    try:
        return os.path.realpath(path) if os.path.islink(path) else path
    except OSError:
        return path


def _load_settings(path: str, wrong_form=_claude_form):
    """(settings, None, how the file was written), or (None, what is wrong, None). No file is empty settings.
    How it was written: (whether a mark stood before the text, its line ends, whether there was a file).
    `wrong_form`: why a value is not what the agent reads as this file, or None."""
    try:
        with open(path, "rb") as f:
            raw = f.read()
    except FileNotFoundError:
        return {}, None, (False, "\n", False)
    except OSError as e:
        return None, f"it could not be read ({type(e).__name__})", None
    try:
        value = json.loads(raw.decode("utf-8-sig"), object_pairs_hook=_once)
        if too_deep(value):
            raise RecursionError
        json.dumps(value, allow_nan=False)
    except RecursionError:
        return None, "it is nested too deep for this guard to read", None
    except _Twice as e:
        # Written again it would hold one of the two, and which one the agent reads is not known here.
        return None, f"a key is in it twice (`{_plain(str(e), 60)}`)", None
    except ValueError as e:
        if "Out of range float" in str(e):  # `1e999`: read as a number that JSON has no way to write
            return None, "it holds a number too large to be written again", None
        return None, "it is not JSON", None
    wrong = wrong_form(value)
    if wrong:
        return None, wrong, None
    return value, None, (raw.startswith(b"\xef\xbb\xbf"), "\r\n" if b"\r\n" in raw else "\n", True)


def _save_settings(path: str, value: dict, form, out=None) -> str | None:
    """Write `value` to `path`, with the mark and the line ends it had. What went wrong, or None; nothing is
    left behind when it fails. A file that was there keeps who may read it (a settings file may hold a
    key), and a link stays a link (`_written_at`)."""
    mark, line_end, _ = form
    named, path = path, _written_at(path)
    made = f"{path}.{os.getpid()}.tmp"
    try:
        text = json.dumps(value, indent=2, ensure_ascii=False, allow_nan=False) + "\n"
        os.makedirs(os.path.dirname(path), exist_ok=True)
        try:
            mode = None if os.name == "nt" else stat.S_IMODE(os.stat(path).st_mode)
        except OSError:
            mode = None  # no file yet
        # Made for the owner alone, then given what the file had: it is never open wider than the file was.
        fd = os.open(made, os.O_WRONLY | os.O_CREAT | os.O_TRUNC | getattr(os, "O_BINARY", 0),
                     0o600 if mode is not None else 0o666)
        with open(fd, "w", encoding="utf-8-sig" if mark else "utf-8", newline=line_end) as f:
            f.write(text)
        if mode is not None:
            os.chmod(made, mode)
        os.replace(made, path)
    except (OSError, ValueError, RecursionError) as e:
        try:
            os.remove(made)
        except OSError:
            pass
        return f"it could not be written ({type(e).__name__})"
    if out is not None and path != named:
        out.write(f"  {named} is a link: the file it names was changed ({path}).\n")
    return None


def differs(settings: dict, exe: str | None) -> list[str]:
    """How this guard's line in `settings` is not the line `policy on` writes; nothing when it is, or when
    there is none. `exe`: the program `policy on` would name, where it is known."""
    ours = [(group, hook) for group in settings.get("hooks", {}).get("PreToolUse", [])
            for hook in group.get("hooks", []) if _ours(hook)]
    if not ours:
        return []
    said = ["it is there more than once"] if len(ours) > 1 else []
    group, hook = ours[0]
    if group.get("matcher") != MATCHER:
        said.append(f"its matcher is `{_plain(str(group.get('matcher')), 80)}`, not `{MATCHER}`")
    if hook.get("args") != [HOOK_ARG]:
        said.append("it is written as one shell line")
    elif exe and hook["command"].replace("\\", "/").lower() != exe.replace("\\", "/").lower():
        said.append("it names another place for the program")
    if hook.get("timeout") != TIMEOUT:
        said.append(f"its time limit is not {TIMEOUT} seconds")
    return said


def is_on(settings: dict) -> bool:
    return any(_ours(h) for g in settings.get("hooks", {}).get("PreToolUse", []) for h in g.get("hooks", []))


def turn_on(settings: dict, exe: str) -> bool:
    """Add the line (once) to `settings`; True when it was changed."""
    if is_on(settings):
        return False
    settings.setdefault("hooks", {}).setdefault("PreToolUse", []).append(
        {"matcher": MATCHER, "hooks": [{"type": "command", "command": exe, "args": [HOOK_ARG], "timeout": TIMEOUT}]})
    return True


def turn_off(settings: dict) -> bool:
    """Take this guard's line out of `settings` and nothing else; True when it was changed."""
    if not is_on(settings):
        return False
    groups = []
    for group in settings["hooks"]["PreToolUse"]:
        had = any(_ours(h) for h in group.get("hooks", []))
        if had:
            group = {**group, "hooks": [h for h in group["hooks"] if not _ours(h)]}
        if not had or group["hooks"]:
            groups.append(group)
    if groups:
        settings["hooks"]["PreToolUse"] = groups
    else:
        del settings["hooks"]["PreToolUse"]
        if not settings["hooks"]:
            del settings["hooks"]
    return True


def _state(settings: dict | None, exe: str | None) -> str:
    if settings is None:
        return "cannot be told"
    if not is_on(settings):
        return "off"
    said = differs(settings, exe)
    return "the hook line is there" + (", not as `policy on` writes it (" + "; ".join(said) + ")," if said else "")


_HOOKS_OFF = ("hooks are turned off there (`disableAllHooks`): the line does nothing until they are on again, there or in a "
              "project's settings")
_REWRITTEN = "the file is written again, so its indentation and the way its numbers are written may change"


_HOST_SAYS = {
    "antigravity": "Antigravity sessions started from now on ask the rule files before a connected server's tool and "
                   "before reading a server's resources. A rule that asks is put to you; with nobody there to approve, "
                   "it refuses.",
    "gemini": "Gemini CLI sessions started from now on ask the rule files before a connected server's tool. A rule "
              "that asks refuses there: no question of a hook's is known to reach you in Gemini CLI. Reading a "
              "server's resources is not asked about.",
}
_HOST_GONE = ("If the plugin is removed, this line names a program that is gone and the calls go on unasked: run "
              "`bdxguard policy off --host {0}` first.")


_HOST_HOOKS_OFF = "hooks are turned off there (`{0}`): the line does nothing until they are on again"


_NAME_TAKEN = ("a line that is not this guard's goes by the name this guard's line has there (`boxdawn-guard-rules`); "
               "give that line another name")


def _host_states(env, home: str, out) -> None:
    """One line for each other agent this plugin is installed in, or whose settings hold the rules' line.
    Nothing for an agent that is neither: a machine without it is told what it was told before."""
    from boxdawn_guard import policy_hosts
    for host in policy_hosts.HOSTS:
        path, root, launcher = policy_hosts.places(host, env, home)
        value, wrong, _ = _load_settings(path, lambda v, host=host: policy_hosts.wrong_form(host, v))
        installed = os.path.isfile(launcher)
        if value is None:
            state = f"cannot be told ({wrong})"
        elif policy_hosts.taken(host, value):
            state = f"cannot be told ({_NAME_TAKEN})"
        elif not policy_hosts.found(host, value):
            if not installed:
                continue
            state = f"off (`bdxguard policy on --host {host}` turns them on)"
        elif not installed:
            state = "on, but the plugin is not installed there: the line names a program that is gone, and the calls go on"
        elif policy_hosts.differs(host, value, root):
            state = f"on, not as `policy on --host {host}` writes it"
        else:
            state = "on"
        out.write(f"  In {'Antigravity' if host == 'antigravity' else 'Gemini CLI'}: {state} in {path}\n")
        off = value is not None and policy_hosts.found(host, value) and policy_hosts.hooks_off(host, value)
        if off:
            out.write(f"    {_HOST_HOOKS_OFF.format(off)}\n")


def _host_cli(on: bool, host: str, env, home: str, out) -> int:
    """`policy on|off --host <agent>` (`policy_hosts`)."""
    from boxdawn_guard import policy_hosts
    if host not in policy_hosts.HOSTS:
        print("usage: bdxguard policy on|off --host " + "|".join(policy_hosts.HOSTS), file=sys.stderr)
        return 2
    path, root, launcher = policy_hosts.places(host, env, home)
    value, wrong, form = _load_settings(path, lambda v: policy_hosts.wrong_form(host, v))
    if value is None:
        out.write(f"Boxdawn guard: {path} was not changed: {wrong}.\n")
        return 1
    if policy_hosts.taken(host, value):
        out.write(f"Boxdawn guard: {path} was not changed: {_NAME_TAKEN}.\n")
        return 1
    if not on:
        if not policy_hosts.turn_off(host, value):
            out.write(f"Boxdawn guard: there was no rules' hook line in {path}.\n")
            return 0
        # A file that held this line alone is left holding `{}`, not removed: whether `policy on` made the
        # file or a person had it there before cannot be told from the file, and theirs is not removed.
        out.write(f"Boxdawn guard: taking the rules' hook line out of {path} ({_REWRITTEN}).\n")
        wrong = _save_settings(path, value, form, out)
        if wrong:
            out.write(f"Boxdawn guard: {path} was not changed: {wrong}.\n")
            return 1
        out.write("Boxdawn guard: the rules' hook line was taken out of " + path + ". The rule file stays.\n")
        return 0
    if not os.path.isfile(launcher):
        out.write(f"Boxdawn guard: {path} was not changed: the plugin is not installed for this agent ({launcher} is "
                  "not there), and the line would name a program that is not there.\n")
        return 1
    wrong = policy_hosts.not_written(root)
    if wrong:
        out.write(f"Boxdawn guard: {path} was not changed: {wrong}.\n")
        return 1
    mended = policy_hosts.differs(host, value, root)
    changed = policy_hosts.turn_on(host, value, root)
    if changed:
        if form[2]:
            out.write(f"Boxdawn guard: {'writing the rules\' hook line again in' if mended else 'adding the rules\' hook line to'} "
                      f"{path} ({_REWRITTEN}).\n")
        wrong = _save_settings(path, value, form, out)
        if wrong:
            out.write(f"Boxdawn guard: {path} was not changed: {wrong}.\n")
            return 1
    person = policy_files.person_path(home)
    made = False
    if person and not os.path.exists(person):
        try:
            os.makedirs(os.path.dirname(person), exist_ok=True)
            with open(person, "x", encoding="utf-8", newline="\n") as f:
                f.write('{"v": 1}\n')
            made = True
        except OSError as e:
            out.write(f"Boxdawn guard: the rule file {person} could not be made ({type(e).__name__}).\n")
            return 1
    if mended:
        out.write(f"Boxdawn guard: the rules' hook line in {path} was not as `policy on --host {host}` writes it: it was "
                  "written again.\n")
    else:
        out.write(f"Boxdawn guard: the rules' hook line {'was added to' if changed else 'is already in'} {path}.\n")
    off = policy_hosts.hooks_off(host, value)
    if off:
        out.write(f"But {_HOST_HOOKS_OFF.format(off)}.\n")
    out.write((f"An empty rule file was made: {person}\n" if made else f"Your rule file: {person}\n")
              + _HOST_SAYS[host] + "\n" + _HOST_GONE.format(host) + "\n")
    return 0


def cli(argv: list[str], *, env=None, home: str | None = None, platform: str | None = None,
        exe: str | None = None, out=None, other_home: str | None = None) -> int:
    env = os.environ if env is None else env
    home, other_home = _homes(home, other_home)
    out = sys.stdout if out is None else out
    if len(argv) == 4 and argv[:1] == ["policy"] and argv[1] in ("on", "off") and argv[2] == "--host":
        return _host_cli(argv[1] == "on", argv[3], env, home, out)
    if argv == ["policy", "managed"]:
        from boxdawn_guard import policy_managed
        return policy_managed.show(platform or sys.platform, out, sys.stderr)
    if argv not in (["policy"], ["policy", "on"], ["policy", "off"]):
        print("usage: bdxguard policy [on|off|managed]", file=sys.stderr)
        return 2
    path = settings_file(env, home)
    settings, wrong, form = _load_settings(path)
    hooks_off = settings is not None and settings.get("disableAllHooks") not in (None, False)
    exe = exe or (os.path.abspath(sys.executable) if getattr(sys, "frozen", False) else None)
    exe = exe.replace("\\", "/") if exe else None
    from boxdawn_guard import policy_managed
    system = platform or sys.platform
    managed = policy_managed.Found(system)
    stopped = managed.stops_own(system)
    unread = policy_managed.own_not_read(settings) if settings is not None else None
    if unread:
        unread = (f"Claude Code may leave this whole file out, because {unread}: then the line does nothing until that is put "
                  "right")
    if argv == ["policy"]:
        out.write(guard_may_not_run(path) or "")
        out.write(f"Boxdawn guard rules for connected servers' tools and fetched pages: {_state(settings, exe)} in "
                  f"{path}"
                  + (f" ({wrong})" if wrong else "") + "\n")
        if settings is not None and is_on(settings):
            if hooks_off:
                out.write(f"  {_HOOKS_OFF}\n")
            for but in (unread, stopped):
                if but:
                    out.write(f"  But {but}.\n")
            out.write(f"  If bdxguard.exe is not there or takes longer than {TIMEOUT} seconds, the call goes on.\n")
            out.write("  Whether Claude Code runs the line cannot all be told from here: a value in this file that it does not "
                      "take can keep it from reading the whole file, a guard turned on there with it, and a "
                      "project's settings can turn hooks off "
                      "(`disableAllHooks`). `claude doctor` lists such a value, and `/hooks` in a session the hooks it has.\n")
        # The hook gets the environment the managed settings give it, and what they name stands (measured).
        by_org = managed.env.get(policy_files.ORG_ENV, "").strip()
        asked = {**env, policy_files.ORG_ENV: by_org} if by_org else env
        where = policy_files.places(asked, home, platform=system, other_home=other_home)
        own = [place for place, whose, _ in where if whose == "person"]
        named = [place for place, _, is_named in where if is_named]
        org_there = False
        for rules, (place, _, is_named) in zip(policy_files.found(asked, home, platform=system, other_home=other_home), where):
            org_there |= rules.whose == "org" and rules.state != policy_files.NONE
            if place in named and not is_named:
                continue  # the fixed place, named as well: said once, as the one that is named
            said = {policy_files.NONE: "no file", policy_files.READ: "read",
                    policy_files.BROKEN: f"cannot be used: {_plain(rules.why)}"}[rules.state]
            if rules.whose == "person" and place in own[1:]:
                # The hook asks both, so both are said, and why there is a second one.
                said += (" (in your account's own home folder: this session's home is another folder, and the "
                         "hook asks the file in each)")
            if is_named and by_org:
                said += " (named in the managed settings)"
            out.write(f"  {_WHOSE[rules.whose][0]} file {place}: {said}\n")
        out.write("  This hook does not get the plugin's `never_ask` setting: where a rule asks, you are asked.\n")
        policy_managed.say(managed, env=env, own_env=(settings or {}).get("env"), home=home, platform=system,
                           org_there=org_there, out=out,
                           own_line=settings is not None and is_on(settings) and not (hooks_off or unread or stopped))
        _host_states(env, home, out)
        return 0
    if settings is None:
        out.write(f"Boxdawn guard: {path} was not changed: {wrong}.\n")
        return 1
    if argv == ["policy", "off"]:
        if not turn_off(settings):
            out.write(f"Boxdawn guard: there was no rules' hook line in {path}.\n")
            return 0
        out.write(f"Boxdawn guard: taking the rules' hook line out of {path} ({_REWRITTEN}).\n")
        wrong = _save_settings(path, settings, form, out)
        if wrong:
            out.write(f"Boxdawn guard: {path} was not changed: {wrong}.\n")
            return 1
        out.write("Boxdawn guard: the rules' hook line was taken out of " + path + ". The rule file stays.\n")
        return 0
    if not exe:
        out.write("Boxdawn guard: run this as bdxguard.exe from the plugin's data folder (`current`).\n")
        return 1
    mended = differs(settings, exe)
    if mended:
        turn_off(settings)
    changed = turn_on(settings, exe)
    if changed:
        if form[2]:
            out.write(f"Boxdawn guard: {'writing the rules\' hook line again in' if mended else 'adding the rules\' hook line to'} "
                      f"{path} ({_REWRITTEN}).\n")
        wrong = _save_settings(path, settings, form, out)
        if wrong:
            out.write(f"Boxdawn guard: {path} was not changed: {wrong}.\n")
            return 1
    person = policy_files.person_path(home)
    made = False
    if person and not os.path.exists(person):
        try:
            os.makedirs(os.path.dirname(person), exist_ok=True)
            with open(person, "x", encoding="utf-8", newline="\n") as f:
                f.write('{"v": 1}\n')
            made = True
        except OSError as e:
            out.write(f"Boxdawn guard: the rule file {person} could not be made ({type(e).__name__}).\n")
            return 1
    if mended:
        out.write(f"Boxdawn guard: the rules' hook line in {path} was not as `policy on` writes it ("
                  + "; ".join(mended) + "): it was written again.\n")
    else:
        out.write(f"Boxdawn guard: the rules' hook line {'was added to' if changed else 'is already in'} {path}.\n")
    if hooks_off:
        out.write(f"But {_HOOKS_OFF}.\n")
    for but in (unread, stopped):
        if but:
            out.write(f"But {but}.\n")
    out.write((f"An empty rule file was made: {person}\n" if made else f"Your rule file: {person}\n")
              + "Where Claude Code runs the line, sessions started from now on ask it before a connected server's tool or a "
                "fetch: `bdxguard policy` says what is seen to keep it from running.\n")
    if changed:
        # `definitions_seen` compares the hooks in this file at a session's start: it will find this line.
        out.write("With `change_notice` on, the next session in a folder the guard has looked at before says once that hooks "
                  f"{'changed' if mended else 'are new'} in your settings: that is this line.\n")
    return 0
