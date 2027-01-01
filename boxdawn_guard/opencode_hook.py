"""OpenCode hook around `command_hook.decide`, called by the guard's OpenCode plugin (`plugin-opencode/`).

OpenCode has no command hooks: a plugin is JavaScript in its own process. The plugin calls this
program once per command with `{"host": "opencode", "api": 1|2, "kind": "shell"|"automation",
"command": ..., "cwd": ..., "project": ...}` and does what the answer says: `{"decision": "deny",
"reason": ...}` stops the call, `{"decision": "ask", "reason": ...}` asks the person,
`{"decision": "allow", "command": ...}` runs the command rewritten, and no answer lets it run. Anything else, a failure
to start, an exit code other than 0 or 30 seconds without an answer stops the call (the plugin).
The person's and the org's rule files (`tool_policy`) are asked with `"kind": "rules"` (`_decide_rules`),
and where they are with `"kind": "rule-places"` (`_rule_places`).

As read in OpenCode 2.4.5 (`@opencode/cli`, "api 2") and 1.19.6 (`opencode-ai`, "api 1"), and
measured with both on Windows and Linux against a stand-in model (12-07, 12-08):
- The shell tool (`shell` in 2, `bash` in 1, whatever shell runs the line) arrives before it runs.
  On Windows the line runs in PowerShell unless `SHELL` names another, so it is judged under both
  sets of rules and again with cmd's carets and `%VAR%` read, as for Codex (`codex_hook`).
- The model may name the folder a command runs in (`workdir`). Judged against the project, the
  folder is the `cd` it amounts to, as for Grok Build (`command_hook`): `rm -rf Documents` in the
  home folder is outside the project.
- 2 runs a stored shell command of an automation later, with nobody there and no second check
  (`core/src/automation/shell.ts`). OpenCode asks a permission for that command once, when the
  automation is made, by the tool or through its HTTP API; the plugin sends the command then
  ("automation"): an ask is a deny.
- 2 can ask: the plugin asks with its own permission request marked `required`, which
  `run --auto` and the app's auto-approval leave to a person, and a run with nobody there turns
  into a refusal. So an ask is an ask, even about a secret file.
- 1 cannot ask: its `permission.ask` hook is never called, and a permission the person set to ask
  is answered by `--auto` without them. So, as for Codex, an ask is no decision when someone is
  there (but for a secret file read or sent, or a change to an OpenCode config: a deny), and a deny
  when nobody is. Nothing in the
  input says which, so the command line of the OpenCode process above this one is read: `run`
  (its `--interactive` is read by nothing in 1.19.6 `cli/cmd/run.ts`: the interactive one is
  `opencode --mini`), any of `--auto`, `--yolo` and `--dangerously-skip-permissions` (one switch
  in `run.ts`, `tui.ts`), or `serve`, is nobody; so is an OpenCode not found above this one. Turning auto-approval on from the TUI's command palette
  while it runs is not seen.
- A config can turn a plugin, this guard among them, off, and OpenCode reloads a config that changes
  while it runs (measured with 2.4.5, 12-08). So a change to an OpenCode config or plugin file asks
  ("edit": `settings_paths.writes_opencode_off`), as a change to Claude Code's settings does there:
  in 2 every file change (the `write`, `edit` and `patch` tools, Code Mode's `Bun.write`) is one
  `edit` permission naming the files (`core/src/file-write.ts`, `tool/plugin/patch.ts`), sent here
  as `paths`; in 1 the `write` and `edit` tools' `filePath` and the file headers of an
  `apply_patch` (`patch`, its text). A shell command that writes one asks too (`command_guard`,
  for OpenCode only: `BDX_GUARD_HOST`). 1, which cannot ask and lets edits through by default,
  refuses such a change even with someone there, who is told to make it by hand (decided 12-08).
- A change to a file that runs by itself later (a shell's start file, git's hooks and config, a start-up
  folder) is judged as Claude Code's `Write` to it is: asked about in 2, refused in 1. A change to a file
  another agent or an editor runs commands from is asked about in 2 only (`_decide_runs_later`): how often
  such a change comes was not measured in OpenCode, and 1 has nobody to approve a refusal.
- A change to one of this guard's rule files (`settings_paths.writes_policy_file`): asked about in 2, refused
  in 1, as a change to OpenCode's config is.
- A file a patch deletes is judged as the shell's `rm` of it (`copilot_hook.deleted`): one outside the project
  is asked about in 2 and refused in 1. In 2 the plugin sends them as `deleted`: the files the `edit` permission
  says so of (`metadata.files`, `status`; seen in 2.4.5 and 2.6.7). In 1 they are read in the patch.

Undo, in 2 only (as for Gemini CLI, `gemini_hook`): on unless the data folder (`data_dir`) holds
`copilot_hook.UNDO_OFF`. OpenCode gives a plugin no folder, so the guard's is `.boxdawn-guard/opencode` in the
home folder, next to the person's rule files. Measured with OpenCode 2.6.7 (12-27): the shell tool's calls from
Code Mode and from a subagent come through the same hook, and OpenCode waits for the hook however long it
takes. So the snapshot is taken here after the decision, in the time left (`copilot_hook.snapshot_in_time`),
before a shell call that is neither refused nor asked about; a line the person types themselves comes through no
hook and gets none. The plugin asks its question itself, so an asked line's snapshot is taken when the person has
allowed it (`"kind": "snapshot"`, no answer): what they changed while the question was open is in it, and a line
they refused is not in the list. A patch that deletes files of the project gets one in the same two ways (`deleted`):
it is let through unasked, and nothing else keeps what it deletes. No other change to files does: a snapshot
before each would slow them all. `start_main` is run once by the plugin's `setup` (the first snapshot and the clean-up, in the
background). `undo_main` prints the list and the line that puts a snapshot back, and turns snapshots off and
on. The restore line the agent sends is refused, for the person to type in a terminal; so is the line that
turns snapshots off or on. Nothing shows the judgment record, so none is kept. 1 keeps nothing.
"""
from __future__ import annotations

import contextlib
import json
import os
import shlex
import sys
import time

from boxdawn_guard import ancestors, hook_time

# Claude Code's mode in which nobody approves anything: an ask is judged again in it for the reason.
_UNATTENDED = "bypassPermissions"
_OPENCODE = frozenset({"opencode", "opencode.exe"})
_AUTO_FLAGS = frozenset({"auto", "yolo", "dangerously-skip-permissions"})
# Subcommands with nobody known to be there to approve: `run`, a server.
_NOBODY_COMMANDS = frozenset({"run", "serve"})
# The file headers of an `apply_patch` (1.19.6 `opencode/src/patch/index.ts` `parsePatchHeader`).
_DELETE_HEAD = "*** Delete File:"
_PATCH_HEADS = ("*** Add File:", _DELETE_HEAD, "*** Update File:", "*** Move to:")
# What OpenCode's `trim()` (JavaScript) takes off a name, and Python's `strip()`: U+FEFF is only in the first.
_BLANKS = (" \t\n\r\v\f\x1c\x1d\x1e\x1f\x85\xa0           "
           "     　﻿")
_CANNOT_READ = "Boxdawn guard: OpenCode sent an input the guard cannot read; refusing"
# OpenCode 1 with someone there: a change to its config is refused, as it cannot be asked about.
_SETTINGS_RULE = "opencode.settings"
_BY_HAND = "OpenCode 1.x cannot ask you first: make the change yourself if you mean it"
# In `.boxdawn-guard` of the home folder: the guard's snapshots of OpenCode's projects and the file that turns
# them off.
_DATA = "opencode"
_UNDO_WORDS = ("/boxdawn-undo off", "/boxdawn-undo on")
_RESTORE_BY_HAND = "type the line yourself in a terminal if you mean it"


def data_dir() -> str:
    """The guard's folder for OpenCode. A change to it by the agent is asked about
    (`settings_paths.changes_guard_data`), as one to OpenCode's own config is."""
    return os.path.join(os.path.expanduser("~"), ".boxdawn-guard", _DATA)


def _keeps() -> str:
    """The guard's settings where snapshots are kept (2's shell calls), as Claude Code hands its plugin's:
    the data folder, returned."""
    from boxdawn_guard.copilot_hook import undo_on
    data = data_dir()
    os.environ["CLAUDE_PLUGIN_DATA"] = data
    os.environ["CLAUDE_PLUGIN_OPTION_UNDO"] = "true" if undo_on(data) else "false"
    os.environ["CLAUDE_PLUGIN_OPTION_UNDO_INSTEAD_OF_GIT_ASKS"] = "false"  # what is asked stays as it was
    os.environ["CLAUDE_PLUGIN_OPTION_JUDGMENT_LOG"] = "false"
    # From whatever started OpenCode (a Claude Code session, say): the project is the one the plugin names.
    os.environ.pop("CLAUDE_PROJECT_DIR", None)
    return data


def _program() -> str:
    """This program, which the restore line runs: `bin/bdxguard` of this OS's package (from source, Python)."""
    return os.path.abspath(sys.executable)


def _named(command: str, cwd, project: str) -> str:
    """The line as the snapshot list shows it. Run outside the project, it says so in front: that folder's files
    are in no snapshot of the project, and the list is what the person picks from."""
    from boxdawn_guard import command_hook, undo
    if not isinstance(cwd, str) or not cwd.strip() or command_hook._UNDO_ONLY.fullmatch(command):
        return command  # the guard's own `undo` line is known by its text (`_snapshot_before`)
    if undo._inside(os.path.realpath(cwd), os.path.realpath(project)):
        return command
    shown = cwd if len(cwd) <= 80 else "..." + cwd[-77:]  # a row keeps 200 characters
    return f"(run in {shown}, outside this project: no file there is in this snapshot) {command}"


def _project_files(paths: list[str], cwd, project: str) -> list[str]:
    """Those of `paths` that are in the project, as named from it. A link is the file itself, not where it leads:
    deleting it takes the link away."""
    from boxdawn_guard.undo import _below
    root, found = os.path.realpath(project), []
    for path in paths:
        full = os.path.normpath(os.path.join(cwd if isinstance(cwd, str) else project, path))
        full = os.path.join(os.path.realpath(os.path.dirname(full)), os.path.basename(full))
        if rel := _below(full, root):
            found.append(rel)
    return found


def _answer(decision: str, reason: str | None) -> dict:
    return {"decision": decision, "reason": reason or "Boxdawn guard"}


def _deny(reason: str | None) -> dict:
    return _answer("deny", reason)


def _said(out: dict | None) -> dict:
    return (out or {}).get("hookSpecificOutput", {})


# --- who is there to approve (api 1) ------------------------------------------------------------

def _opencode_command_line() -> list[str] | None:
    """The command line of the nearest OpenCode above this process (the plugin runs inside it)."""
    for argv in ancestors.command_lines():
        if argv and os.path.basename(argv[0].replace("\\", "/")).lower() in _OPENCODE:
            return argv
    return None


def _nobody_there(argv: list[str] | None) -> bool:
    """OpenCode 1 runs this call with nobody to approve an ask. Flags count wherever they stand and
    so does a subcommand name: which word another flag takes as its value is not followed here, and
    a word read wrongly then asks nobody, the safe side. Unknown (no OpenCode found): True."""
    if argv is None:
        return True
    words = argv[1:]
    if "--" in words:
        words = words[:words.index("--")]
    flags = set()
    for word in words:
        if word.startswith("-"):
            name, eq, value = word.lstrip("-").partition("=")
            if not eq or value.lower() not in ("false", "0"):
                flags.add(name)
    if flags & _AUTO_FLAGS:
        return True
    return bool(_NOBODY_COMMANDS.intersection(w for w in words if not w.startswith("-")))


# --- the decision -------------------------------------------------------------------------------

def _gone_to(shell: str, folder: str) -> str:
    """Put in front of a command judged against the project: the `cd` to the folder it runs in.
    `OLDPWD=`: a `cd -` in the command is not taken for a way back to the project."""
    if shell == "PowerShell":
        return "Set-Location -LiteralPath '" + folder.replace("'", "''") + "'; "
    return f"OLDPWD= && cd -- {shlex.quote(folder)} && "


def _edited(payload: dict) -> list[str] | None:
    """The files a change names: `paths`, and the file headers of `patch` (a line read as one is
    read here more loosely than OpenCode reads it). None: an input not of that form."""
    paths, patch = payload.get("paths", []), payload.get("patch")
    if not isinstance(paths, list) or not all(isinstance(p, str) for p in paths) \
            or not (patch is None or isinstance(patch, str)):
        return None
    found = [p for p in paths if p.strip()]
    for line in (patch or "").splitlines():
        line = line.strip(_BLANKS)
        found += [line[len(head):].strip(_BLANKS) for head in _PATCH_HEADS if line.startswith(head)]
    return found


def _deleted(payload: dict) -> list[str] | None:
    """The files a change deletes: `deleted` (2), and those `patch` (1) says so of. None: not of that form."""
    named = payload.get("deleted", [])
    if not isinstance(named, list) or not all(isinstance(p, str) for p in named):
        return None
    lines = [line.strip(_BLANKS) for line in (payload.get("patch") or "").splitlines()]
    named = named + [line[len(_DELETE_HEAD):].strip(_BLANKS) for line in lines if line.startswith(_DELETE_HEAD)]
    return [p for p in named if p.strip()]


def _decide_edit(payload: dict, api: int, cwd: str) -> dict | None:
    """A change to files ("edit"): what `_decide_deleted` refuses, else what `_decide_settings` says, else what
    `_decide_deleted` asks. The judging code is not loaded for any other change, as most are."""
    files = _edited(payload)
    gone = None if files is None else _deleted(payload)
    if files is None or gone is None:
        return _deny(_CANNOT_READ)
    removal = _decide_deleted(gone, api, cwd) if gone else None
    if removal and removal["decision"] == "deny":
        return removal
    return _decide_settings(files, api, cwd) or removal


def _decide_deleted(gone: list[str], api: int, cwd: str) -> dict | None:
    """The files a patch deletes, as the shell's `rm` of them. 1 cannot ask: judged there as `rm -f`, which is
    refused outside the project, and what that asks about is settled as a shell command's ask is (`decide`),
    but for a change to an OpenCode config, which `_decide_settings` answers."""
    os.environ["BDX_GUARD_HOST"] = "opencode"
    os.environ["CLAUDE_PLUGIN_OPTION_UNDO"] = "false"
    from boxdawn_guard import copilot_hook
    said, rules = copilot_hook.deleted(gone, cwd, "patch" if api == 2 else "apply_patch", asks=api == 2)
    if not said:
        return None
    reason = said["permissionDecisionReason"]
    if said["permissionDecision"] == "deny":
        return _deny(reason)
    if api == 2:
        return _answer("ask", reason)
    from boxdawn_guard import command_hook
    from boxdawn_guard.codex_hook import _NOBODY, _SECRET_RULES
    if rules & _SECRET_RULES:
        return _deny(reason)
    if _SETTINGS_RULE not in rules and _nobody_there(_opencode_command_line()):
        return _deny(reason + "; " + command_hook._said([_NOBODY], ()))
    return None


def _decide_settings(files: list[str], api: int, cwd: str) -> dict | None:
    """An ask when one of the files is an OpenCode config or plugin file, then what `_decide_runs_later` says."""
    from boxdawn_guard import settings_paths
    home = os.path.expanduser("~")
    dirs = settings_paths.opencode_dirs(home)
    hit = next((f for f in files if settings_paths.writes_opencode_off(f, cwd=cwd, home=home, opencode_dirs=dirs)),
               None)
    if hit is None and api == 2:
        # The guard's data folder: a file there turns snapshots off. Asked about, as OpenCode's own config is.
        os.environ["CLAUDE_PLUGIN_DATA"] = data_dir()
        held = next((f for f in files if settings_paths.changes_guard_data(f, cwd=cwd, home=home)), None)
        del os.environ["CLAUDE_PLUGIN_DATA"]  # what follows is judged as it was
        if held is not None:
            from boxdawn_guard import command_hook
            return _answer("ask", "Boxdawn guard: " + command_hook._said(
                [f"this changes `{held}`, in this guard's data folder: a change there can turn its snapshots "
                 "off or spoil them"], ()))
    if hit is None:
        return _decide_runs_later(files, api, cwd, home)
    from boxdawn_guard import command_hook
    from boxdawn_guard.codex_hook import _NOBODY
    reason = (f"this changes `{hit}`, an OpenCode config or plugin file: a change there can turn plugins and "
              "this guard off")
    if api == 2:
        return _answer("ask", "Boxdawn guard: " + command_hook._said([reason], ()))
    why = _NOBODY if _nobody_there(_opencode_command_line()) else _BY_HAND
    return _deny("Boxdawn guard: " + command_hook._said([reason, why], ()))


def _decide_runs_later(files: list[str], api: int, cwd: str, home: str) -> dict | None:
    """A change to one of this guard's rule files (`settings_paths.writes_policy_file`), to a file that runs by
    itself later (`writes_runs_later`) or, where OpenCode can ask (2), to one another agent or an editor runs
    commands from (`writes_for_another`): judged as Claude Code's `Write` to it is. In 1, which cannot ask, only
    the first two are judged, and refused: a refusal nobody can approve is kept to those. The judging code is
    loaded only for such a file."""
    from boxdawn_guard import settings_paths
    os.environ["BDX_GUARD_HOST"] = "opencode"
    hits = [f for f in files if settings_paths.writes_policy_file(f, cwd=cwd, home=home)]
    hits += [f for f in files if f not in hits and settings_paths.writes_runs_later(f, cwd=cwd, home=home)]
    if api == 2:
        hits += [f for f in files if f not in hits and settings_paths.writes_for_another(f, cwd=cwd, home=home)]
    if not hits:
        return None
    os.environ["CLAUDE_PLUGIN_OPTION_UNDO"] = "false"
    os.environ["CLAUDE_PLUGIN_OPTION_JUDGMENT_LOG"] = "false"
    from boxdawn_guard import command_hook
    from boxdawn_guard.codex_hook import _NOBODY
    for hit in hits:
        said = _said(command_hook.decide({"tool_name": "Write", "tool_input": {"file_path": hit}, "cwd": cwd,
                                          "permission_mode": "default"}))
        if said.get("permissionDecision") not in ("ask", "deny"):
            continue
        # The line names no tool here: "`Write` changes …" in English, "`Write`: …" in Korean.
        reason = (said.get("permissionDecisionReason") or "Boxdawn guard").replace(
            "`Write` changes", "this changes", 1).replace("`Write`: ", "", 1)
        if said["permissionDecision"] == "deny":
            return _deny(reason)
        if api == 2:
            return _answer("ask", reason)
        why = _NOBODY if _nobody_there(_opencode_command_line()) else _BY_HAND
        return _deny(reason + "; " + command_hook._said([why], ()))
    return None


def _rule_places() -> dict:
    """Where the person's and the org's rule files (`tool_policy`) are, for the plugin: it looks whether
    one is there before it asks this program about a server's tool or a fetch, so that a machine with no
    rule file pays no process at those calls. `always`: a file is named (the org's own setting), and one
    that is named and not there is still asked about."""
    from boxdawn_guard import policy_files, policy_hook
    home, other_home = policy_hook._homes(None, None)
    places = policy_files.places(os.environ, home, platform=sys.platform, other_home=other_home)
    return {"places": [path for path, _, _ in places if path], "always": any(named for _, _, named in places)}


def _decide_rules(payload: dict) -> dict | None:
    """The person's and the org's rule files for a call to a connected server's tool (`mcp`) or a fetch
    (`web`). No judging code is loaded: these are not commands.

    `mcp`: `{"server": the name OpenCode 2 has the server under (`info.options.namespace`), "tools": the
    tool's name as the server has it and as OpenCode writes it}`; anything else is a call whose server
    cannot be told, which meets the strongest thing a file says about any. The server's name is given
    beside the call, as Gemini CLI's is (`tool_policy.met_mcp`, `given`): a known server is that name
    only. OpenCode writes other characters of a server's name as `_`, so `my.srv` among the known
    servers is not the server it has as `my_srv`; a rule is met either way.

    A rule that asks refuses, as in Gemini CLI: setting a permission to ask is run without a person by
    `run --auto` (measured, 2.6.7), and the plugin's own question was not seen on a screen for these
    calls. The rule's note is not passed on: the model reads this text."""
    from boxdawn_guard import policy_hook
    if "mcp" in payload:
        mcp, names = payload["mcp"], None
        if isinstance(mcp, dict):
            server, tools = mcp.get("server"), mcp.get("tools")
            if isinstance(server, str) and server.strip() and isinstance(tools, list) and tools \
                    and all(isinstance(t, str) and t.strip() for t in tools):
                names = [(server, tool) for tool in tools]
        said = policy_hook.answer_mcp(names, unattended=False, asks=False, given=True)
    elif "web" in payload:
        said = policy_hook.answer_web(payload["web"], unattended=False, asks=False)
    else:
        return _deny(_CANNOT_READ)
    return None if said is None else _deny(said[1])


def decide(payload: dict) -> dict | None:
    if payload.get("host") != "opencode":
        return _deny(_CANNOT_READ)
    api, kind = payload.get("api"), payload.get("kind")
    if api in (1, 2) and kind == "rule-places":
        return _rule_places()
    if api in (1, 2) and kind == "rules":
        return _decide_rules(payload)
    if api == 2 and kind == "snapshot":  # what the person has just allowed: `_snapshot` does the rest
        _keeps()
        return None
    if api not in (1, 2) or kind not in ("shell", "automation", "edit"):
        return _deny(_CANNOT_READ)
    if kind == "edit":
        cwd = payload.get("cwd")
        if not isinstance(cwd, str) or not cwd.strip():
            return _deny("Boxdawn guard: OpenCode did not say which folder the change is made from; refusing")
        return _decide_edit(payload, api, cwd)
    command = payload.get("command")
    if not isinstance(command, str):
        return _deny("Boxdawn guard: OpenCode sent no command to judge; refusing")
    cwd, project = payload.get("cwd"), payload.get("project")
    if not isinstance(cwd, str) or not cwd.strip():
        return _deny("Boxdawn guard: OpenCode did not say which folder the command runs in; refusing")
    if not isinstance(project, str) or not project.strip():
        return _deny("Boxdawn guard: OpenCode did not say which project the command is for; refusing")
    there, project = os.path.normpath(cwd), os.path.normpath(project)
    lead = {} if os.path.normcase(there) == os.path.normcase(project) else \
        {shell: _gone_to(shell, there) for shell in ("PowerShell", "Bash")}
    os.environ["CLAUDE_PLUGIN_OPTION_UNDO"] = "false"
    os.environ["CLAUDE_PLUGIN_OPTION_JUDGMENT_LOG"] = "false"
    data = _keeps() if api == 2 and kind == "shell" else None
    os.environ["BDX_GUARD_HOST"] = "opencode"  # OpenCode's config files are settings too (`command_guard._where`)
    # Here, not at the top: `main` has to answer for a failure to load the rules code.
    from boxdawn_guard import command_hook
    from boxdawn_guard.command_guard import wider_last
    from boxdawn_guard.codex_hook import _NOBODY, _SECRET_RULES, _SHELLS, _cmd_plain, _looks_like_powershell, counted_asks

    def judge(text: str, shell: str, mode: str = "default") -> tuple[dict, frozenset]:
        out = command_hook.decide({"tool_name": shell, "tool_input": {"command": lead.get(shell, "") + text},
                                   "cwd": project, "permission_mode": mode})
        return _said(out), command_hook.last_rules()

    texts, unread = [command], None
    if "PowerShell" in _SHELLS:
        plain = _cmd_plain(command)
        if plain != command:
            texts.append(plain)
    elif _looks_like_powershell(command):
        unread = "the PowerShell reader of this guard is missing"
    found = wider_last(lambda: [(text, shell, *judge(text, shell)) for text in texts for shell in _SHELLS])
    for _, _, said, _ in found:
        if said.get("permissionDecision") == "deny":
            return _deny(said.get("permissionDecisionReason"))
    from boxdawn_guard import copilot_hook
    if copilot_hook.OWN_SWITCH.search(command):  # the line of `/boxdawn-undo off` and `on`, sent by the agent
        return _deny("Boxdawn guard: " + command_hook._said(
            [copilot_hook.SWITCH.format(*_UNDO_WORDS), copilot_hook.SWITCH_BY_HAND.format(*_UNDO_WORDS)], ()))
    asked = [row for text in texts for row in counted_asks([r[1:] for r in found if r[0] == text], text)]
    nobody = kind == "automation" or (api == 1 and _nobody_there(_opencode_command_line()))
    if asked:
        text, shell, said, _ = asked[0]
        reason = said.get("permissionDecisionReason")
        if nobody:
            # Judged again in the mode for nobody being there, so the reason says so (as for Codex).
            again, _ = judge(text, shell, _UNATTENDED)
            return _deny(again.get("permissionDecisionReason") or reason)
        if data and command_hook._UNDO_RESTORE.search(command) and \
                command_hook._copies_to_go_back_to({"cwd": project}, data):
            # Going back writes over the project's files: the person runs that line, the agent does not.
            return _deny((reason or "Boxdawn guard") + "; " + command_hook._said([_RESTORE_BY_HAND], ()))
        if api == 2:
            return _answer("ask", reason)
        for _, _, said, rules in asked:
            if rules & _SECRET_RULES:
                return _deny(said.get("permissionDecisionReason"))
            if _SETTINGS_RULE in rules:
                return _deny((said.get("permissionDecisionReason") or "Boxdawn guard") + "; "
                             + command_hook._said([_BY_HAND], ()))
        return None
    if unread:
        reason = "Boxdawn guard: " + command_hook._said([unread], ())
        if nobody:
            return _deny("Boxdawn guard: " + command_hook._said([unread, _NOBODY], ()))
        return _answer("ask", reason) if api == 2 else None
    for text, shell, said, _ in found:
        new = said.get("updatedInput")
        if text == command and isinstance(new, dict) and isinstance(new.get("command"), str):
            front = lead.get(shell, "")
            if not new["command"].startswith(front):
                return _deny("Boxdawn guard: this search would read secret files, "
                             "and they could not be left out; refusing")
            return {"decision": "allow", "command": new["command"][len(front):]}
    return None


def _late(payload) -> dict:
    """Not done in time (`hook_time.Answer`): an ask where OpenCode 2 can ask someone there (its
    `kind` says so); else a deny, as for a guard that fails."""
    if isinstance(payload, dict) and payload.get("api") == 2 and payload.get("kind") == "shell":
        return _answer("ask", "Boxdawn guard: this line takes too long to read")
    return _deny("Boxdawn guard: the check took too long; refusing")


def main() -> int:
    payload = None
    answer = hook_time.Answer(lambda: _late(payload))
    try:
        # Bytes: see `command_hook.main`. `-sig`: a shell that pipes the input on may put a BOM first.
        stdin = sys.stdin
        raw = stdin.buffer.read().decode("utf-8-sig") if hasattr(stdin, "buffer") else stdin.read()
        payload = json.loads(raw or "{}")
        out = decide(payload) if isinstance(payload, dict) else _deny(_CANNOT_READ)
    except Exception as exc:  # noqa: BLE001 - a broken guard must not wave a command through
        out = _deny(f"Boxdawn guard: failed ({type(exc).__name__}); refusing")
    answer.decided(out or None)
    if isinstance(payload, dict):
        try:
            _snapshot(payload, out, answer.left())
        except Exception:  # noqa: BLE001 - a snapshot that fails must not stop or change a call
            pass
    answer.say(out or None)
    return 0


def _snapshot(payload: dict, out: dict | None, room: float) -> None:
    """Undo on: a snapshot of the project before a shell call of 2 that is not refused, and before a patch there
    that deletes a file of the project, in the `room` seconds left (`copilot_hook.snapshot_in_time`); for one that
    is asked about, not before it is allowed ("snapshot"). Only where `decide` got as far as `_keeps`: it does
    not for a change to files, most of which take none."""
    command, project, kind = payload.get("command"), payload.get("project"), payload.get("kind")
    if payload.get("api") != 2 or kind not in ("shell", "snapshot", "edit") \
            or not isinstance(project, str) or not project.strip() or (out or {}).get("decision") in ("deny", "ask"):
        return
    from boxdawn_guard import undo
    started, more = time.monotonic(), {}
    if kind == "edit" or (kind == "snapshot" and "deleted" in payload):
        gone = _project_files(_deleted(payload) or [], payload.get("cwd"), project)
        if not gone:
            return
        _keeps()
        command = "patch deleting " + ", ".join(gone)
        more[undo.LOSES] = [(os.path.join(os.path.realpath(project), path), "gone", None, None) for path in gone]
    elif isinstance(command, str):
        if kind == "snapshot" and len(command) <= 10_000:  # reading a longer one could take the snapshot's own time
            with contextlib.suppress(Exception):  # it only adds: the snapshot is what counts
                _read_again(command, payload.get("cwd"), project)
        command = _named(command, payload.get("cwd"), project)
    else:
        return
    if os.environ.get("CLAUDE_PLUGIN_DATA") != data_dir():
        return
    session = payload.get("session")
    from boxdawn_guard.copilot_hook import snapshot_in_time
    snapshot_in_time({"tool_name": "PowerShell" if os.name == "nt" else "Bash",
                      "tool_input": {"command": command}, "cwd": project, "session_id": session if isinstance(session, str) else None,
                      **more}, {"permissionDecision": out["decision"]} if out else None, room - (time.monotonic() - started))


def _read_again(command: str, cwd, project: str) -> None:
    """A line the person has just allowed comes in a call of its own, which decides nothing: read once more for what
    it names to lose (`command_hook.lost`), as `decide` read it. Nothing is recorded."""
    from boxdawn_guard import command_hook
    from boxdawn_guard.codex_hook import _SHELLS, _cmd_plain
    there, project = os.path.normpath(cwd if isinstance(cwd, str) and cwd.strip() else project), os.path.normpath(project)
    moved = os.path.normcase(there) != os.path.normcase(project)
    for text in dict.fromkeys((command, _cmd_plain(command)) if "PowerShell" in _SHELLS else (command,)):
        for shell in _SHELLS:
            command_hook._decide({"tool_name": shell, "tool_input": {"command": (_gone_to(shell, there) if moved else "") + text},
                                  "cwd": project, "permission_mode": "default"}, alone=False)


def start_main() -> int:
    """`opencode-start`, run once by the plugin's `setup` with `{"project": ...}`: with undo on, the project's
    first snapshot; with snapshots kept, the clean-up of projects not used for a while. Both in the background,
    as Gemini CLI's session start (`gemini_hook.start_main`). Prints nothing."""
    try:
        stdin = sys.stdin
        raw = stdin.buffer.read().decode("utf-8-sig") if hasattr(stdin, "buffer") else stdin.read()
        payload = json.loads(raw or "{}")
        project = payload.get("project") if isinstance(payload, dict) else None
        data = _keeps()
        from boxdawn_guard import undo
        from boxdawn_guard.copilot_hook import undo_on
        if isinstance(project, str) and project.strip() and undo_on(data):
            undo.in_background("undo-start", undo.project_of({"cwd": project}))
        if os.path.isdir(os.path.join(data, "undo")):
            undo.in_background("undo-clean")
    except Exception:  # noqa: BLE001 - OpenCode must start whatever happens here
        pass
    return 0


def _calls_line(data: str) -> str:
    """Whether the plugin keeps its record of tool calls (`plugin-opencode/calls.js`), and what turns it off or on:
    OpenCode has no place where a plugin can say so to the person, so the undo command's note does."""
    from boxdawn_guard.call_log import CALLS_OFF, LOG_DIR
    off = os.path.join(data, CALLS_OFF)
    if os.path.exists(off):
        return f"Tool call record: off. Deleting the file {off} turns it on."
    return (f"Tool call record: on. Which tool ran, when and whether it failed is kept in {os.path.join(data, LOG_DIR)} on this "
            f"machine, with no command, path, address or result text. An empty file {off} turns it off.")


def undo_main(argv: list[str]) -> int:
    """`opencode-undo [off|on]`, run in the project's folder: the snapshot list and the line that puts one back,
    or snapshots turned off or on (`copilot_hook._undo_note`)."""
    word = argv[0] if len(argv) == 1 and argv[0] in ("off", "on") else ""
    if hasattr(sys.stdout, "reconfigure"):  # an output that cannot show a character must not end the note
        sys.stdout.reconfigure(errors="backslashreplace")
    _keeps()
    from boxdawn_guard.copilot_hook import _undo_note
    note = _undo_note({"cwd": os.getcwd()}, word, "OpenCode", "/boxdawn-undo", program=_program(),
                      by="the guard's `/boxdawn-undo` command")
    head, _, rest = note.partition("\n")
    sys.stdout.write("\n".join([head, _calls_line(data_dir()), rest]) + "\n")
    return 0
