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
- with nobody present an ask is a deny; with `never_ask` on, the person's own ask is refused and an
  org's ask is still asked ("an org's own rule that asks keeps asking");
- the reason given to the model is a fixed sentence for the rule that was met. What the writer of a rule
  put in its `note`, and what was wrong with a file, go to the person only (`systemMessage`).

A `WebSearch` is not asked about: it names no host. Not seen: where a fetch is sent on to, what a
server's tool does, a call in another agent.

As a hook from a settings file it gets none of the plugin's settings: `never_ask` and the language are
read from the environment when they are there (a plugin's hook), else `never_ask` is off and the language
follows the machine.

Standard library, `tool_policy` and `policy_files` only, until there is a decision to record. Never
raises: anything unexpected is no answer.
"""
from __future__ import annotations

import json
import os
import re
import sys

from boxdawn_guard import policy_files
from boxdawn_guard.settings_paths import NEVER_ASK_TOLD
from boxdawn_guard.tool_policy import Met, met_mcp_name, met_web

HOOK_ARG = "policy-hook"
MATCHER = "mcp__.*|WebFetch"
FILE_UNREADABLE = "policy.file_unreadable"
UNATTENDED_MODES = frozenset({"bypassPermissions"})
NOBODY = "nobody is present to approve it"
KOREAN = "한국어"
_STRENGTH = {"ask": 1, "deny": 2}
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
}
_WHOSE = {"org": ("the organization's", "회사"), "person": ("your", "내")}
_NOBODY_KO = "승인할 사람이 없습니다"
_TOLD_KO = ("묻지 않기(`never_ask`)가 켜져 있어 거절했습니다. 다른 길로 돌아가지 말고, 무엇을 하려는지와 호출을 "
            "그대로 사용자에게 알리세요")


def kind_of(tool_name) -> str | None:
    if not isinstance(tool_name, str):
        return None
    return "mcp" if tool_name.startswith("mcp__") else "web" if tool_name == "WebFetch" else None


def _met(rules: policy_files.Rules, kind: str, payload: dict) -> Met | None:
    if rules.state == policy_files.BROKEN:
        return Met("ask", FILE_UNREADABLE, rules.why)
    if rules.state != policy_files.READ or rules.policy is None:
        return None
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
    escalated), or None when no file says anything about this call."""
    kind = kind_of(payload.get("tool_name")) if isinstance(payload, dict) else None
    if kind is None:
        return None
    unattended = payload.get("permission_mode") in UNATTENDED_MODES
    met = [(rules.whose, found) for rules in files for found in [_met(rules, kind, payload)] if found is not None]
    if not met:
        return None
    asks_stay = any(whose == "org" and found.level == "ask" for whose, found in met)
    denied = any(found.level == "deny" for _, found in met)
    said = [_SAID[found.rule][korean].format(_WHOSE[whose][korean]) for whose, found in met]
    escalated = False
    if denied:
        decision = "deny"
    elif unattended:
        decision, escalated = "deny", True
        said.append(_NOBODY_KO if korean else NOBODY)
    elif never_ask and not asks_stay:
        decision, escalated = "deny", True
        said.append(_TOLD_KO if korean else NEVER_ASK_TOLD)
    else:
        decision = "ask"
    notes = [f"{_WHOSE[whose][korean]} {'규칙 파일' if korean else 'rule file'}: {_plain(found.note)}"
             for whose, found in met if found.note]
    findings = tuple(dict.fromkeys((found.rule, found.level) for _, found in met))
    return (decision, "Boxdawn guard: " + "; ".join(dict.fromkeys(said)),
            ("Boxdawn guard: " + " · ".join(dict.fromkeys(notes))) if notes else None, findings, escalated)


def _data_dir(env) -> str | None:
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


def answer(payload, *, env=None, home: str | None = None, platform: str | None = None, record: bool = True):
    """The hook's output for this input, or None for none."""
    env = os.environ if env is None else env
    if not isinstance(payload, dict) or kind_of(payload.get("tool_name")) is None:
        return None
    files = policy_files.found(env, home if home is not None else os.path.expanduser("~"),
                               platform=platform or sys.platform)
    if all(rules.state == policy_files.NONE for rules in files):
        return None
    never = (env.get("CLAUDE_PLUGIN_OPTION_NEVER_ASK") or "").lower() in ("true", "1", "yes")
    judged = judge(payload, files, never_ask=never, korean=_korean(env))
    if judged is None:
        return None
    decision, reason, for_person, findings, escalated = judged
    if record:
        _record(env, kind_of(payload["tool_name"]), decision, findings, escalated)
    out = {"hookSpecificOutput": {"hookEventName": "PreToolUse", "permissionDecision": decision,
                                  "permissionDecisionReason": reason}}
    if for_person:
        out["systemMessage"] = for_person
    return out


def main() -> int:
    """The hook: one JSON object when there is a decision, else nothing; exit 0 whatever happens."""
    try:
        out = answer(json.loads(sys.stdin.buffer.read().decode("utf-8-sig") or "{}"))
        if out:
            sys.stdout.buffer.write(json.dumps(out, ensure_ascii=True).encode("ascii"))
    except Exception:  # noqa: BLE001 - see the module docstring
        pass
    return 0


# ── `bdxguard policy [on|off]` ─────────────────────────────────────────────────

def settings_file(env, home: str) -> str:
    return os.path.join(env.get("CLAUDE_CONFIG_DIR") or os.path.join(home, ".claude"), "settings.json")


def _ours(hook) -> bool:
    return (isinstance(hook, dict) and hook.get("args") == [HOOK_ARG] and isinstance(hook.get("command"), str)
            and os.path.basename(hook["command"].replace("\\", "/")).lower().startswith("bdxguard"))


def _load_settings(path: str):
    """(settings, None), or (None, what is wrong). No file is empty settings."""
    try:
        with open(path, "rb") as f:
            raw = f.read()
    except FileNotFoundError:
        return {}, None
    except OSError as e:
        return None, f"it could not be read ({type(e).__name__})"
    try:
        value = json.loads(raw.decode("utf-8-sig"))
    except ValueError:
        return None, "it is not JSON"
    if not isinstance(value, dict):
        return None, "it is not a JSON object"
    hooks = value.get("hooks", {})
    if not isinstance(hooks, dict) or not isinstance(hooks.get("PreToolUse", []), list) or not all(
            isinstance(g, dict) and isinstance(g.get("hooks", []), list) for g in hooks.get("PreToolUse", [])):
        return None, "its `hooks` are not in the form Claude Code reads"
    return value, None


def _save_settings(path: str, value: dict) -> None:
    os.makedirs(os.path.dirname(path), exist_ok=True)
    made = f"{path}.{os.getpid()}.tmp"
    with open(made, "w", encoding="utf-8", newline="\n") as f:
        f.write(json.dumps(value, indent=2, ensure_ascii=False) + "\n")
    os.replace(made, path)


def is_on(settings: dict) -> bool:
    return any(_ours(h) for g in settings.get("hooks", {}).get("PreToolUse", []) for h in g.get("hooks", []))


def turn_on(settings: dict, exe: str) -> bool:
    """Add the line (once) to `settings`; True when it was changed."""
    if is_on(settings):
        return False
    settings.setdefault("hooks", {}).setdefault("PreToolUse", []).append(
        {"matcher": MATCHER, "hooks": [{"type": "command", "command": exe, "args": [HOOK_ARG]}]})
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


def cli(argv: list[str], *, env=None, home: str | None = None, platform: str | None = None,
        exe: str | None = None, out=None) -> int:
    env = os.environ if env is None else env
    home = os.path.expanduser("~") if home is None else home
    out = sys.stdout if out is None else out
    if argv not in (["policy"], ["policy", "on"], ["policy", "off"]):
        print("usage: bdxguard policy [on|off]", file=sys.stderr)
        return 2
    path = settings_file(env, home)
    settings, wrong = _load_settings(path)
    if argv == ["policy"]:
        state = "cannot be told" if settings is None else "on" if is_on(settings) else "off"
        out.write(f"Boxdawn guard rules for connected servers' tools and fetched pages: {state} in {path}"
                  + (f" ({wrong})" if wrong else "") + "\n")
        for rules, (where, _) in zip(policy_files.found(env, home, platform=platform or sys.platform),
                                     policy_files.org_paths(env, platform=platform or sys.platform)
                                     + [(policy_files.person_path(home), False)]):
            said = {policy_files.NONE: "no file", policy_files.READ: "read",
                    policy_files.BROKEN: f"cannot be used: {_plain(rules.why)}"}[rules.state]
            out.write(f"  {_WHOSE[rules.whose][0]} file {where}: {said}\n")
        return 0
    if settings is None:
        out.write(f"Boxdawn guard: {path} was not changed: {wrong}.\n")
        return 1
    if argv == ["policy", "off"]:
        changed = turn_off(settings)
        if changed:
            _save_settings(path, settings)
        out.write("Boxdawn guard: the rules' hook line was taken out of " + path + ". The rule file stays.\n"
                  if changed else f"Boxdawn guard: there was no rules' hook line in {path}.\n")
        return 0
    exe = exe or (os.path.abspath(sys.executable) if getattr(sys, "frozen", False) else None)
    if not exe:
        out.write("Boxdawn guard: run this as bdxguard.exe from the plugin's data folder (`current`).\n")
        return 1
    changed = turn_on(settings, exe.replace("\\", "/"))
    if changed:
        _save_settings(path, settings)
    person = policy_files.person_path(home)
    made = False
    if person and not os.path.exists(person):
        os.makedirs(os.path.dirname(person), exist_ok=True)
        with open(person, "x", encoding="utf-8", newline="\n") as f:
            f.write('{"v": 1}\n')
        made = True
    out.write(f"Boxdawn guard: the rules' hook line {'was added to' if changed else 'is already in'} {path}.\n"
              + (f"An empty rule file was made: {person}\n" if made else f"Your rule file: {person}\n")
              + "Sessions started from now on ask it before a connected server's tool or a fetch.\n")
    return 0
