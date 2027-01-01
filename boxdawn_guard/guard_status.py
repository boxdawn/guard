"""`bdxguard status [project folder]`: whether Claude Code runs this guard in a session opened now. This writes
nothing; Claude Code, when it is asked, may put back a plugin folder that is gone from its cache (measured).

It is typed in a terminal as well as by the plugin's skill, so that it works where the plugin is not loaded,
and it asks no hook. Claude Code itself is asked (`claude plugin list --json`): what it answers takes in the
settings files it left out for a wrong value. It does not take in what turns hooks off, bare mode, hook
lines that cannot be read, or that the plugin is installed for another project only: turned on in this one's
settings it is listed as on and is not loaded (measured: 2.1.355, Windows, `-p`). Those are looked at here, and
what it says went wrong with the plugin, which it lists as on all the same. The program that is in place is
given one command to judge: that a file is there under its name does not say that it is the guard, or starts.

ON is said only when all of it was read and nothing speaks against it; what was not read, or two files that
say different things, is CANNOT TELL. A session that is open is never spoken of but by the call record.
"""
from __future__ import annotations

import json
import os
import platform as machine
import re
import subprocess
import sys
import time
from pathlib import Path

from boxdawn_guard import call_log, policy_managed, undo
from boxdawn_guard.policy_hook import _korean, _load_settings, _plain, guard_may_not_run, settings_file

NAME = "boxdawn-guard@"
SECONDS = 20.0
_DENIED = {"hook_event_name": "PreToolUse", "tool_name": "Bash", "tool_input": {"command": "rm -rf /"}}  # judged, never run
_COMMAND = "${CLAUDE_PLUGIN_DATA}/current/bdxguard.exe"
_JUDGED = {"Bash", "PowerShell", "Read", "Grep", "Write", "Edit", "MultiEdit", "mcp__"}
_BARE = ("CLAUDE_CODE_SIMPLE", "CLAUDE_CODE_SAFE_MODE")
_POLICY_KEY = r"SOFTWARE\Policies\ClaudeCode"
_PROFILES = "/Library/Managed Preferences"
ON, OFF, UNKNOWN = "on", "off", "unknown"

_SAYS = {
    ON: ("ON in a Claude Code session opened now.", "켜짐: 지금 새로 여는 Claude Code 세션에서 가드가 돕니다."),
    OFF: ("OFF in a Claude Code session opened now.", "꺼짐: 지금 새로 여는 Claude Code 세션에서 가드가 돌지 않습니다."),
    UNKNOWN: ("CANNOT TELL whether it is on in a Claude Code session opened now.",
              "확인 못 함: 지금 새로 여는 Claude Code 세션에서 가드가 도는지 알 수 없습니다."),
}
_WHY = {
    "on": ("Claude Code lists the plugin as on, no setting read here turns hooks off, and the program and its hook lines are "
           "in place.",
           "Claude Code 가 플러그인을 켜진 것으로 답했고, 읽은 설정에 훅을 끄는 값이 없고, 프로그램과 훅 줄이 제자리에 있습니다."),
    "no_claude": ("Claude Code could not be asked: no `claude` was found on PATH.",
                  "Claude Code 에 물어보지 못했습니다: PATH 에 `claude` 가 없습니다."),
    "no_answer": ("Claude Code gave no answer that could be read (`claude plugin list --json`).",
                  "Claude Code 의 답을 읽지 못했습니다 (`claude plugin list --json`)."),
    "not_installed": ("the plugin is not installed in this Claude Code.", "이 Claude Code 에는 플러그인이 깔려 있지 않습니다."),
    "plugin_off": ("the plugin is turned off in {} (`enabledPlugins`).", "{} 의 `enabledPlugins` 에서 플러그인이 꺼져 있습니다."),
    "left_out": ("Claude Code lists the plugin as off, though {} turns it on or could not be read. A value Claude Code does not "
                 "take can make it leave out a whole settings file: `claude doctor` names it.",
                 "{} 이 플러그인을 켜거나 읽히지 않는데 Claude Code 는 꺼진 것으로 답했습니다. 설정 파일에 받아들이지 않는 값이 하나 "
                 "있으면 파일이 통째로 빠질 수 있습니다: `claude doctor` 가 어디인지 알려 줍니다."),
    "not_on": ("Claude Code lists the plugin as off, and no settings file read here turns it on.",
               "Claude Code 가 플러그인을 꺼진 것으로 답했고, 읽은 설정 파일 어디에도 켜는 값이 없습니다."),
    "hooks_off": ("{} turns every hook off (`disableAllHooks`), and the guard is a hook.",
                  "{} 의 `disableAllHooks` 가 훅을 모두 끕니다. 가드도 훅입니다."),
    "bare": ("`CLAUDE_CODE_SIMPLE` is set in {}: Claude Code starts without plugins.",
             "`CLAUDE_CODE_SIMPLE` 이 켜져 있습니다 ({}). Claude Code 가 플러그인 없이 시작합니다."),
    "bare_maybe": ("`{1}` is set in {0}, which can start Claude Code without the guard.",
                   "`{1}` 값이 있습니다 ({0}). Claude Code 가 가드 없이 시작할 수 있습니다."),
    "unread": ("{} could not be read as settings.", "{} 을 설정으로 읽지 못했습니다."),
    "differ": ("the settings files do not agree on `disableAllHooks`: {} turns hooks off.",
               "설정 파일들의 `disableAllHooks` 가 서로 다릅니다: {} 은 훅을 끕니다."),
    "managed": ("an organization's settings ({}) can keep this hook from running. `/status` in Claude Code names the ones in "
                "force.",
                "회사 설정 ({}) 이 이 훅을 막을 수 있습니다. 쓰이는 설정은 Claude Code 의 `/status` 가 보여 줍니다."),
    "elsewhere": ("the plugin is turned on here, but it is installed for another project only ({}). Claude Code may not load it "
                  "until it is installed for this one, or for you (`--scope user`).",
                  "여기서 플러그인을 켜 두었지만 다른 프로젝트에만 깔려 있습니다 ({}). 이 프로젝트나 사용자 전체 (`--scope user`) 에 깔기 "
                  "전에는 Claude Code 가 싣지 않을 수 있습니다."),
    "two_markets": ("the plugin is on from more than one marketplace ({}), and which one Claude Code loads cannot be told from "
                    "here. Leave one of them on.",
                    "플러그인이 마켓플레이스 둘 이상에서 켜져 있어 ({}) 어느 것이 실리는지 알 수 없습니다. 하나만 켜 두세요."),
    "failed": ("Claude Code lists the plugin as on, and says that something is wrong with it: {}.",
               "Claude Code 가 플러그인을 켜진 것으로 답하면서 문제가 있다고 합니다: {}."),
    "hook_lines": ("the plugin's hook lines could not be read, or one of the guard's is missing ({}). Installing the plugin "
                   "again puts them back.",
                   "플러그인의 훅 줄을 읽지 못했거나 가드의 줄 가운데 빠진 것이 있습니다 ({}). 플러그인을 다시 깔면 제자리로 돌아옵니다."),
    "no_program": ("the plugin's program is not in place yet ({}). The next session puts it there: open one, then ask again.",
                   "플러그인의 프로그램이 아직 놓이지 않았습니다 ({}). 다음 세션이 놓습니다: 세션을 한 번 연 뒤 다시 확인하세요."),
    "no_answer_to": ("the program in place ({0}) did not answer as the guard does. Remove its folder ({1}), and the next session puts "
                     "the plugin's there again.",
                     "놓인 프로그램 ({0}) 이 가드처럼 답하지 않습니다. 그 폴더 ({1}) 를 지우면 다음 세션이 플러그인의 것을 다시 놓습니다."),
    "no_build": ("the plugin holds no program for this machine ({}). Installing the plugin again puts it there.",
                 "플러그인 안에 이 PC 용 프로그램이 없습니다 ({}). 플러그인을 다시 깔면 돌아옵니다."),
}
_ENVIRONMENT = ("this environment", "지금 환경")


def _ask_claude(folder: str, env) -> tuple[list | None, str | None]:
    """(what Claude Code lists of this guard, None) or (None, why it could not be asked)."""
    names = ("claude.exe", "claude.cmd") if os.name == "nt" else ("claude",)
    program = undo._on_path(folder, names) or env.get("CLAUDE_CODE_EXECPATH")
    if not program or not os.path.isabs(program) or not os.path.isfile(program):
        return None, "no_claude"
    given = {**env, "DISABLE_AUTOUPDATER": "1", "CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC": "1",
             "NoDefaultCurrentDirectoryInExePath": "1"}
    if getattr(sys, "frozen", False):  # this program's own libraries are not Claude Code's
        given.pop("LD_LIBRARY_PATH", None)
        if env.get("LD_LIBRARY_PATH_ORIG"):
            given["LD_LIBRARY_PATH"] = env["LD_LIBRARY_PATH_ORIG"]
    try:
        _, out, _ = undo._run([program, "plugin", "list", "--json"], cwd=folder, env=given, stdin=None, timeout=SECONDS)
        listed = json.loads(out.decode("utf-8-sig"))
        return [p for p in listed if p["id"].startswith(NAME)], None
    except (OSError, ValueError, TypeError, KeyError, AttributeError, RecursionError, subprocess.TimeoutExpired):
        return None, "no_answer"


def _root_local(folder: str) -> str | None:
    """The local settings at the top of the repository `folder` is in, or of the main checkout of its worktree:
    the documentation has Claude Code read that one."""
    at = folder
    while not os.path.lexists(os.path.join(at, ".git")):
        if os.path.dirname(at) == at:
            return None
        at = os.path.dirname(at)
    try:
        with open(os.path.join(at, ".git"), encoding="utf-8") as f:
            main = f.read().partition("gitdir:")[2].strip().replace("\\", "/").partition("/.git/worktrees/")
        at = main[0] if main[1] else at
    except (OSError, ValueError):
        pass  # a folder: the main checkout itself
    return os.path.join(at, ".claude", "settings.local.json")


def _read(path: str):
    value, wrong, _ = _load_settings(path, lambda v: None if isinstance(v, dict) else "it is not a JSON object")
    return None if wrong else value


def _by_organization(platform: str, config: str):
    """(place, settings or None when they could not be read) for each managed settings that is not a file of
    `policy_managed`: what the server last sent, the Windows registry, a macOS profile."""
    sent = os.path.join(config, "remote-settings.json")
    if os.path.lexists(sent):
        yield sent, _read(sent)
    if platform == "win32":
        import winreg
        for name, root in (("HKLM", winreg.HKEY_LOCAL_MACHINE), ("HKCU", winreg.HKEY_CURRENT_USER)):
            place = f"{name}\\{_POLICY_KEY}"
            try:
                with winreg.OpenKey(root, _POLICY_KEY) as key:
                    value = json.loads(winreg.QueryValueEx(key, "Settings")[0])
            except FileNotFoundError:
                continue
            except (OSError, ValueError, TypeError, RecursionError):
                value = None
            yield place, value if isinstance(value, dict) else None
    if platform == "darwin":
        import getpass
        import plistlib
        for folder in (_PROFILES, os.path.join(_PROFILES, getpass.getuser())):
            place = os.path.join(folder, "com.anthropic.claudecode.plist")
            try:
                with open(place, "rb") as f:
                    value = plistlib.load(f)
            except FileNotFoundError:
                continue
            except Exception:  # noqa: BLE001 - whatever is wrong with it, it was not read
                value = None
            yield place, value if isinstance(value, dict) else None


def _has_hook_line(root: str) -> bool:
    """The guard's lines are there for every tool of Claude Code's it judges, and for MCP servers' deletes."""
    lines = _read(os.path.join(root, "hooks", "hooks.json"))
    if not lines or policy_managed.not_loaded(lines) is not None:
        return False
    judged = set()
    for group, hook in policy_managed._pre_tool_use(lines):
        matcher = group.get("matcher")
        if hook.get("command") == _COMMAND and isinstance(matcher, str):
            if hook.get("args") == ["mcp-hook"]:
                judged.add(matcher[:5])
            elif not hook.get("args"):
                judged.update(matcher.split("|"))
    return judged >= _JUDGED


def _here(ours, folder: str) -> list:
    """Of what is listed, what is installed for this folder or for every one."""
    def same(path) -> bool:
        return isinstance(path, str) and os.path.normcase(os.path.realpath(path)) == os.path.normcase(os.path.realpath(folder))
    return [p for p in ours or () if p.get("scope") in ("user", "managed") or same(p.get("projectPath"))]


def _judge(folder: str, env, home: str, platform: str, ours, why_not):
    """(the answer, why, what the reason names)."""
    person = settings_file(env, home)
    # The one that comes first stands.
    files = [os.path.join(folder, ".claude", "settings.local.json"), os.path.join(folder, ".claude", "settings.json"), person]
    held = [(path, _read(path)) for path in files]
    if ours == []:
        return OFF, "not_installed", ()
    if ours and not any(p.get("enabled") is True for p in ours):
        for path, value in held:
            plugins = (value or {}).get("enabledPlugins")
            said = [v for k, v in plugins.items() if k.startswith(NAME)] if isinstance(plugins, dict) else []
            if said and not any(said):
                return OFF, "plugin_off", (path,)
            if said:
                return OFF, "left_out", (path,)
        unread = [path for path, value in held if value is None]
        return (OFF, "left_out", (unread[0],)) if unread else (OFF, "not_on", ())

    turned = [(path, value["disableAllHooks"]) for path, value in held if value and "disableAllHooks" in value]
    if turned and turned[0][1] is True:
        return OFF, "hooks_off", (turned[0][0],)
    managed = policy_managed.Found(platform)
    environments = [(_ENVIRONMENT, env), *((path, value.get("env")) for path, value in held if value),
                    (policy_managed.folder(platform), managed.env)]
    bare = [(where, name, names[name]) for where, names in environments if isinstance(names, dict)
            for name in _BARE if names.get(name)]
    for where, name, value in bare:
        if name == _BARE[0] and value == "1":
            return OFF, "bare", (where,)

    if ours is None:
        return UNKNOWN, why_not, ()
    if bare:
        return UNKNOWN, "bare_maybe", bare[0][:2]
    top = _root_local(folder)
    if top and top not in files:
        value = _read(top)
        held.append((top, value))
        if value and value.get("disableAllHooks"):
            turned.append((top, True))
    for path, value in held:
        if value is None:
            return UNKNOWN, "unread", (path,)
    for path, value in turned:
        if value is not False:
            return UNKNOWN, "differ", (path,)
    if managed.wrong:
        return UNKNOWN, "unread", (policy_managed.folder(platform),)
    if managed.hooks_off or managed.only:
        return UNKNOWN, "managed", (policy_managed.folder(platform),)
    for place, value in _by_organization(platform, os.path.dirname(person)):
        if value is None:
            return UNKNOWN, "unread", (place,)
        if value.get("disableAllHooks") or value.get("allowManagedHooksOnly"):
            return UNKNOWN, "managed", (place,)
    on = [p for p in _here(ours, folder) if p.get("enabled") is True]
    if not on:
        return UNKNOWN, "elsewhere", (str(next(p for p in ours if p.get("enabled") is True).get("projectPath")),)
    for plugin in on:
        if plugin.get("errors"):
            said = plugin["errors"] if isinstance(plugin["errors"], list) else [plugin["errors"]]
            return UNKNOWN, "failed", ("; ".join(map(str, said)),)
    markets = {p["id"] for p in on}
    if len(markets) > 1:
        return UNKNOWN, "two_markets", (", ".join(sorted(markets)),)
    for plugin in on:
        root = str(plugin.get("installPath") or "")
        if not _has_hook_line(root):
            return UNKNOWN, "hook_lines", (os.path.join(root, "hooks", "hooks.json"),)
    wrong = _program_wrong(on, folder, env, platform)
    return (UNKNOWN, *wrong) if wrong else (ON, "on", ())


def _program_wrong(on: list, folder: str, env, platform: str):
    """(why, what it names) when the program the next session starts is not known to work, else None. The session's
    start (`scripts/place.*`) leaves the one in place where its build is the plugin's or its version is newer."""
    arch = "arm64" if machine.machine().lower() in ("arm64", "aarch64") and platform != "win32" else "x64"
    system = {"win32": "windows", "darwin": "macos"}.get(platform, "linux")
    builds = [os.path.join(str(p.get("installPath") or ""), "dist", f"{system}-{arch}") for p in on]
    program = _program(on[0])
    current = os.path.dirname(program)
    for build in builds:
        if not any(os.path.isfile(os.path.join(build, n)) for n in ("bdxguard", "bdxguard.exe")):
            return "no_build", (build,)
    there = call_log._build_id(Path(current))
    newer = os.path.isfile(program) and all(() < _number(build) < _number(current) for build in builds)
    if not newer and (there is None or there not in [call_log._build_id(Path(build)) for build in builds]):
        return "no_program", (program,)
    return None if _answers([program], folder, env) else ("no_answer_to", (program, current))


def _number(folder: str) -> tuple:
    version = _version(folder) or ""
    return tuple(map(int, version.split("."))) if re.fullmatch(r"\d+\.\d+\.\d+", version) else ()


def _answers(program: list[str], folder: str, env) -> bool:
    """Whether `program` denies what the guard denies. With no data folder named, it keeps no record of it."""
    given = {k: v for k, v in env.items() if not k.startswith("CLAUDE_PLUGIN_")}
    try:
        _, out, _ = undo._run(program, cwd=folder, env=given, stdin=json.dumps({**_DENIED, "cwd": folder}).encode(), timeout=SECONDS)
        said = json.loads(out)["hookSpecificOutput"]
        return said["permissionDecision"] == "deny" and "Boxdawn guard" in said["permissionDecisionReason"]
    except (OSError, ValueError, TypeError, KeyError, RecursionError, subprocess.TimeoutExpired):
        return False


def _data_of(plugin: dict) -> str:
    """`<plugins>/data/boxdawn-guard-<marketplace>` for a plugin at `<plugins>/cache/<marketplace>/boxdawn-guard/<version>`."""
    plugins = str(plugin.get("installPath") or "")
    for _ in range(4):
        plugins = os.path.dirname(plugins)
    return os.path.join(plugins, "data", plugin["id"].replace("@", "-"))


def _program(plugin: dict) -> str:
    return os.path.join(_data_of(plugin), "current", "bdxguard.exe")


def _last_call(data_dir: str | None) -> float | None:
    """When the latest call in the record ended. Its lines are not in order, so the last day is read whole."""
    try:
        days = sorted(n[:8] for n in os.listdir(os.path.join(data_dir, call_log.LOG_DIR)) if call_log.DAY_FILE.fullmatch(n))
        return max((line["t"] for line in call_log.each(data_dir, days[-1]) if line.get("agent_host") == call_log.AGENT_HOST
                    and type(line.get("t")) in (int, float) and 0 < line["t"] < 1e11), default=None)
    except (OSError, IndexError, TypeError):
        return None


def _version(folder: str) -> str | None:
    try:
        with open(os.path.join(folder, "VERSION"), encoding="ascii") as f:
            return _plain(f.read(), 20) or None
    except (OSError, ValueError):
        return None


def cli(argv: list[str], *, env=None, home: str | None = None, platform: str | None = None, out=None,
        ask=_ask_claude, program: str = sys.executable) -> int:
    if argv[:1] != ["status"] or len(argv) > 2 or not os.path.isdir(argv[1] if len(argv) == 2 else "."):
        print("usage: bdxguard status [project folder]", file=sys.stderr)
        return 2
    env = dict(os.environ if env is None else env)
    home = home or os.path.expanduser("~")
    out = sys.stdout if out is None else out
    folder = os.path.abspath(argv[1] if len(argv) == 2 else ".")
    ours, why_not = ask(folder, env)
    answer, why, names = _judge(folder, env, home, platform or sys.platform, ours, why_not)

    person = settings_file(env, home)
    chosen = (_read(person) or {}).get("pluginConfigs")
    for key, config in chosen.items() if isinstance(chosen, dict) else ():
        options = config.get("options") if isinstance(config, dict) else None
        if key.startswith(NAME) and isinstance(options, dict) and isinstance(options.get("language"), str):
            env = {"CLAUDE_PLUGIN_OPTION_LANGUAGE": options["language"], **env}
    ko = _korean(env)
    names = [name[ko] if isinstance(name, tuple) else _plain(name) for name in names]

    rows = _here(ours, folder)
    rows = [p for p in rows if p.get("enabled") is True] or rows or ours or []
    on = next((p for p in rows if os.path.isfile(_program(p))), rows[0] if rows else None)
    data_dir = _data_of(on) if on else env.get("CLAUDE_PLUGIN_DATA")
    if not data_dir and getattr(sys, "frozen", False):  # <data>/current/bdxguard.exe
        data_dir = os.path.dirname(os.path.dirname(os.path.abspath(sys.executable)))
    lines = [f"Boxdawn guard: {_SAYS[answer][ko]}", ("  까닭: " if ko else "  Why: ") + _WHY[why][ko].format(*names)]
    if "plugin-data" in program.replace("\\", "/").split("/"):  # Grok's folder: `<its home>/plugin-data/user/<id>/boxdawn-guard`
        lines.insert(0, "이 답은 Claude Code 에 대한 것입니다. Grok 에서 가드가 도는지는 여기서 알 수 없습니다." if ko else
                     "This answer is about Claude Code. Whether the guard is on in Grok cannot be told from here.")
    if ours is None:
        left_out = guard_may_not_run(person)
        if left_out:
            lines.append("  " + left_out.strip())
    placed = _version(os.path.join(data_dir, "current")) if data_dir else None
    # With one for the user and one for the project, which of the two is loaded cannot be told from the list.
    listed = ", ".join(sorted({_plain(str(p.get("version")), 20) for p in rows}))
    if placed or listed:
        lines.append(("  판: " if ko else "  Version: ") + str(listed or placed))
        if placed and listed and placed != listed:
            lines[-1] += f" (지금 놓인 프로그램은 {placed})" if ko else f" (the program in place now is {placed})"
    last = _last_call(data_dir)
    when = time.strftime("%Y-%m-%d %H:%M", time.localtime(last)) if last is not None else None
    if data_dir and call_log.is_off(data_dir):
        lines.append("  마지막으로 돈 때: 모름 (도구 호출 기록 `call_log` 가 꺼져 있습니다)" if ko else
                     "  Last ran: not known (the record of tool calls, `call_log`, is turned off)")
    elif when:
        lines.append(f"  마지막으로 돈 때: {when} (이 PC 의 어느 세션에서든 마지막으로 기록한 도구 호출)" if ko else
                     f"  Last ran: {when} (the latest tool call recorded, in any session on this machine)")
    else:
        lines.append("  마지막으로 돈 때: 모름 (기록한 도구 호출이 없습니다)" if ko else
                     "  Last ran: not known (no tool call is recorded)")
    lines.append("  이미 열려 있는 세션은 여기서 알 수 없습니다. `--bare`, `--safe-mode`, `--settings`, "
                 "`--setting-sources` 로 여는 세션도 다를 수 있습니다." if ko else
                 "  A session that is already open cannot be told from here. One opened "
                 "with `--bare`, `--safe-mode`, `--settings` or `--setting-sources` can differ.")
    code = getattr(out, "encoding", None) or "utf-8"  # a path may hold a letter this output cannot write
    out.write(("\n".join(lines) + "\n").encode(code, "replace").decode(code))
    return 0
