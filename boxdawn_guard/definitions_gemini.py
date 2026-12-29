"""`definitions_seen` for Gemini CLI: one line to the person at the start of a session when the MCP servers or the
hooks that Gemini CLI's own files define changed since the last one here. The rules and the words are that
module's; here is what is read. Read from Gemini CLI 0.73.0's code:

- `settings.json` in `.gemini` in the home folder (`GEMINI_CLI_HOME` when set) and in the folder Gemini CLI was
  opened in: `mcpServers`, `mcp.serverCommand` (a server too), `hooks`; `hooksConfig.enabled` false and
  `hooksConfig.disabled`, which turn hooks off; `mcp.allowed` and `mcp.excluded`, which say which servers may start.
- Each extension in `.gemini/extensions`: the `mcpServers` of its `gemini-extension.json` and its
  `hooks/hooks.json`, where a linked one leads. This guard's own is left out. One that Gemini CLI cannot read as
  JSON defines nothing there, so it is not compared whole as a settings file is.
- A folder the person chose not to trust: Gemini CLI does not read its settings, and nor does this.

Not looked at: the system's settings files, `tools.discoveryCommand` and `tools.callCommand`, whether an extension
or a server is turned off for a folder (`extension-enablement.json`, `mcp-server-enablement.json`), agents' own
files, and instruction files (`instructions_seen` reads Claude Code's).

Gemini CLI shows a `SessionStart` hook's `systemMessage` on its screen and does not give it to the model (measured
on Windows, 12-29); with `-p` it goes to stderr. It says itself which project hooks are new to it, by their name
and command, and nothing of servers, of a person's own hooks or of what else changed in one.

On unless the data folder holds `NOTICE_OFF`: an extension has no settings here.
"""
from __future__ import annotations

import os
from pathlib import Path

from boxdawn_guard import definitions_seen as seen
from boxdawn_guard.call_log import salt_spoiled

NOTICE_OFF = "notice-off"
_OWN = "boxdawn-guard"
_NOT_EVENTS = ("enabled", "disabled", "notifications")  # keys of `hooks` Gemini CLI passes over


def _dict(value) -> dict:
    return value if isinstance(value, dict) else {}


def _settings(value: dict, scope: str, fid: str, items: dict) -> None:
    seen._servers(value, scope, fid, items)
    mcp, config = _dict(value.get("mcp")), _dict(value.get("hooksConfig"))
    if mcp.get("serverCommand"):
        items[("mcp", scope, fid, "")] = seen._text(mcp["serverCommand"])
    hooks = {k: v for k, v in _dict(value.get("hooks")).items() if k not in _NOT_EVENTS}
    if hooks:
        items[("hooks", scope, fid, "")] = seen._text(hooks)
    if config.get("enabled") is False or config.get("disabled"):
        items[("off", scope, fid, "")] = seen._text([config.get("enabled") is False, config.get("disabled")])
    listed = {k: mcp[k] for k in ("allowed", "excluded") if mcp.get(k)}
    if listed:
        items[("approved", scope, fid, "")] = seen._text(listed)


def _extensions(folder: Path, found: dict, unopened: set) -> None:
    try:
        names = sorted(p.name for p in folder.iterdir() if p.is_dir() and not p.name.endswith(".lock"))
    except (FileNotFoundError, NotADirectoryError):
        return
    except OSError:
        unopened.add("gx")
        return
    for name in names:
        if name == _OWN:
            continue
        at = folder / name
        installed = _dict(seen._read(at / ".gemini-extension-install.json")[1])
        if installed.get("type") == "link" and isinstance(installed.get("source"), str):
            at = Path(installed["source"])
        state, config, _ = seen._read(at / "gemini-extension.json")
        hooks_state, hooks, _ = seen._read(at / "hooks" / "hooks.json")
        if "io" in (state, hooks_state):
            unopened.add("gx")
        if state != "ok":
            continue
        try:
            for server, value in _dict(config.get("mcpServers")).items():
                found[("mcp", "user", "gx", f"{name}/{server}")] = seen._text(value)
            if _dict(hooks).get("hooks"):
                found[("hooks", "user", "gx", name)] = seen._text(hooks["hooks"])
        except (RecursionError, ValueError):
            unopened.add("gx")


def _untrusted(project: str, home: str, settings: dict) -> bool:
    """Whether the person chose not to trust this folder, as Gemini CLI reads it (`checkPathTrust`). A folder with no
    choice made is not one: Gemini CLI asks before it opens there."""
    said = os.environ.get("GEMINI_CLI_TRUST_WORKSPACE")
    if os.environ.get("GEMINI_RESTRICTED_MODE") == "true" or said in ("true", "false"):
        return said != "true" or os.environ.get("GEMINI_RESTRICTED_MODE") == "true"
    if _dict(_dict(settings.get("security")).get("folderTrust")).get("enabled") is False:
        return False
    rules = os.environ.get("GEMINI_CLI_TRUSTED_FOLDERS_PATH") or os.path.join(home, ".gemini", "trustedFolders.json")

    def real(path: str) -> str:
        return os.path.normcase(os.path.realpath(path)).rstrip("\\/") + os.sep

    longest, level = -1, None
    here = real(project)
    for path, trust in _dict(seen._read(Path(rules))[1]).items():
        if len(path) > longest and here.startswith(real(os.path.dirname(path) if trust == "TRUST_PARENT" else path)):
            longest, level = len(path), trust
    return level == "DO_NOT_TRUST"


def definitions(project: str, home: str) -> tuple[dict, set]:
    """As `definitions_seen.definitions`."""
    found: dict = {}
    unopened: set = set()
    own = Path(home) / ".gemini"
    seen._look_at("gu", own / "settings.json", lambda v, items: _settings(v, "user", "gu", items), found, unopened)
    if os.path.normcase(os.path.realpath(project)) != os.path.normcase(os.path.realpath(home)):
        if _untrusted(project, home, _dict(seen._read(own / "settings.json")[1])):
            unopened.add("gp")  # as it was seen when it counted
        else:
            seen._look_at("gp", Path(project) / ".gemini" / "settings.json",
                          lambda v, items: _settings(v, "project", "gp", items), found, unopened)
    _extensions(own / "extensions", found, unopened)
    return found, unopened


def answer(payload, data_dir: str, *, home: str, later: list) -> dict | None:
    """The `SessionStart` hook's output, or None for none. `later`: see `definitions_seen.look`."""
    project = payload.get("cwd") if isinstance(payload, dict) else None
    if not isinstance(project, str) or not project.strip() or os.path.exists(os.path.join(data_dir, NOTICE_OFF)):
        return None
    os.makedirs(data_dir, exist_ok=True)  # the first session: nothing has made it yet
    looked = seen.look(data_dir, project, later=later, read=lambda: definitions(project, home))
    if looked is None:
        return {"systemMessage": seen._SPOILED[seen._korean()]} if salt_spoiled(data_dir) else None
    said = seen.message(*looked, korean=seen._korean())
    return {"systemMessage": said} if said else None
