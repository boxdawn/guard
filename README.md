<div align="center">
  <img src="https://avatars.githubusercontent.com/u/317308737?s=160&v=4" width="80" alt="Boxdawn" />
  <h1>Boxdawn guard</h1>
  <p><strong>Checks what your AI coding agent is about to do, and denies or asks about the risky part with the reason. It also copies your project's files before each command, so you can bring back what a command deleted.</strong></p>
  <p>
    <a href="https://github.com/boxdawn/guard/releases/latest"><img src="https://img.shields.io/github/v/release/boxdawn/guard?label=release" alt="Latest release" /></a>
    <a href="LICENSE"><img src="https://img.shields.io/badge/license-Apache--2.0-blue" alt="License: Apache-2.0" /></a>
    <img src="https://img.shields.io/badge/platforms-Windows%20%7C%20macOS%20%7C%20Linux-lightgrey" alt="Windows, macOS, Linux" />
    <img src="https://img.shields.io/badge/agents-Claude%20Code%20%7C%20Copilot%20CLI%20%7C%20Grok%20Build%20%7C%20Codex%20CLI%20%7C%20Antigravity%20CLI%20%7C%20OpenCode%20%7C%20Factory%20Droid%20%7C%20Gemini%20CLI-79A9E8" alt="Claude Code, GitHub Copilot CLI, Grok Build, OpenAI Codex CLI, Antigravity CLI, OpenCode, Factory Droid, Gemini CLI" />
  </p>
  <p>
    <a href="#install">Install</a> ·
    <a href="#what-you-get">What you get</a> ·
    <a href="#supported-agents">Supported agents</a> ·
    <a href="#bring-back-files">Bring back files</a> ·
    <a href="#what-it-does-not-see">What it does not see</a> ·
    <a href="PRIVACY.md">Privacy</a> ·
    <a href="https://github.com/boxdawn/guard/issues">Report a bug</a>
  </p>
</div>

---

Boxdawn guard runs on your machine as a hook in your coding agent. Before a shell command runs, it reads the command the way the shell would and gives one of three answers: deny, ask, or no decision. A command that would wipe a directory outside your project, force-push over shared history, drop a database or destroy cloud resources is **denied** or, where the agent can ask, **held for your approval**. Everything else goes to the agent's own permission settings: the guard never says allow.

What it looks like in Claude Code:

```
  ⎿  $ rm -rf ../shared-assets
  ⎿  Not run · permission denied
     │ Reason: PreToolUse:Bash hook error: Boxdawn guard: `rm` reaches outside the project: `../shared-assets`

  ⎿  $ git push --force origin main
  ⎿  Not run · permission denied
     │ Reason: PreToolUse:Bash hook error: Boxdawn guard: `git push --force` rewrites history others share

 Bash command
 cat .env
 │ Hook PreToolUse:Bash requires confirmation for this command:
 │ Boxdawn guard: `cat` reads the secret file `.env` [plugin:boxdawn-guard]
 Do you want to proceed?
 ❯ 1. Yes
   2. No
```

<sub>Claude Code 2.1.337 on Windows 11, Boxdawn guard 0.4.31 installed with the two commands below, default (auto) permission mode, in a test project with a stand-in model asking for these three commands (2026-12-07).</sub>

When a command does delete files in your project, you can get them back:

<p align="center"><img src="docs/undo.png" width="760" alt="A real Claude Code session: Claude deletes notes.txt and says it cannot be restored; after /boxdawn-guard:undo it lists the snapshots and puts notes.txt back" /></p>

## What you get

| | Where |
|---|---|
| **Risky commands denied or asked about**: deletes outside the project, force pushes, dropped databases, destroyed cloud resources ([what it covers](#what-it-does)) | All eight agents |
| **[Files brought back](#bring-back-files)** after a command deleted or broke them | All eight agents (OpenCode from 2.x) |
| **[Secrets kept in](#secret-files)**: a secret file read by name asks and sending one out is denied; a key about to go into git, and environment secrets about to go into an issue or a web request, are denied | All eight agents ([how each one asks](#supported-agents)) |
| **[Files that run by themselves later](#what-it-does)** (`.bashrc`, git hooks, an MCP server list) asked about when a file tool writes them | Claude Code |
| **[Your own rules](#your-own-rules-for-mcp-tools-and-fetched-pages)** for MCP tools and web hosts, off until you turn them on | Claude Code, Antigravity CLI, Gemini CLI, OpenCode |
| **A notice when a session starts**: [a server or hook changed](#when-a-folders-servers-or-hooks-change), or [an instruction file holds characters you cannot see](#characters-a-reader-does-not-see-in-an-instruction-file) | Claude Code; the first in Gemini CLI too |
| **A record on your machine**: [what was denied or asked](#deny-and-ask-record), and [every tool call](#tool-call-record), with no command, path or result text in it | Claude Code; tool calls in OpenCode 2.x too |
| **For a company**: turned on by an administrator, with one rule file for everyone (under [Install](#install)) | Claude Code |
| **In a GitHub Actions job** (under [Install](#install)) | Claude Code, on GitHub's Linux runners |

Without an API key nothing is sent to Boxdawn. Each agent's limits are in [the table below](#supported-agents) and under its install steps, and what the guard cannot see is [listed too](#what-it-does-not-see).

## Install

Claude Code:

```
claude plugin marketplace add boxdawn/guard
claude plugin install boxdawn-guard@boxdawn
```

The plugin carries builds for Windows x64, macOS (Apple silicon and Intel) and Linux (x64 and ARM64). The first session start puts the one for your machine in the plugin's data folder. All told, that is about 110 MB to download and, on disk, about 350 MB on Windows, 375 MB on macOS and 390 MB on Linux.

Start a new Claude Code session after installing: a session that was already open does not pick up the guard. After uninstalling or reinstalling, restart any session that was open; until then its Bash and PowerShell calls are blocked, because the guard blocks a command whenever it cannot run.

**A mistake in `~/.claude/settings.json` can turn the guard off.** The line that turns the plugin on is in that file, and Claude Code can leave the whole file out when one value in it is not valid. In our test a comma too many, a `PreToolUse` hook with no `command`, a number for `model` or a text for `permissions` was enough: the session went on without the guard (Claude Code 2.1.337, `claude -p` on WSL, guard 0.4.54; not run in an interactive session, on Windows or on macOS). By [its docs](https://code.claude.com/docs/en/settings) an interactive session shows a dialog about the file when it starts, and `claude -p` shows none. `claude doctor` lists what Claude Code did not accept. For some of these mistakes, a comma too many and a hook with no `command` among them and a wrong `model` or `permissions` not, `"<plugin data folder>/current/bdxguard.exe" log` or `policy`, typed in a terminal, says in its first line (since 0.4.56) that the guard may not run. A guard that an administrator turned on ("For a team or company" below) still denied the command with the same mistakes in this file.

**A project can turn off a guard you installed yourself.** `"disableAllHooks": true` in the project's `.claude/settings.json` or `.claude/settings.local.json` turns off every hook that is not from managed settings, and the guard is a hook. In our test, set up as above, the denied command then went through with no message. Look at those two files before you run `claude -p` in a repository you do not know. A guard that an administrator turned on ("For a team or company" below) still denied the command.

**Is it on right now?** `/boxdawn-guard:status` in Claude Code (since 0.4.60) says on, off or cannot tell for a session you open now in this project, with the reason and when the guard last ran. Where the plugin is not loaded there is no such command: type `"<plugin data folder>/current/bdxguard.exe" status "<project folder>"` in a terminal. It asks the `claude` on your PATH, reads the settings files, and gives the guard's program one command to judge, which is not run. It answers for Claude Code only: the command shows in Grok too, and says there that it cannot tell about Grok. It cannot tell about a session that is already open, nor about one opened with `--bare`, `--safe-mode`, `--settings` or `--setting-sources`.

**No questions at all:** `never_ask` in `/plugin`, off unless you turn it on. What the guard would ask about then goes on or is refused, and Claude is told to give you what was refused, for you to run if you want it. [What goes on and what does not](#never_ask).

Nothing needs setting up. The install may say that the plugin's options are not set yet; each has a default the guard runs on, and the API key is only for a paid plan. A command the guard denies shows in Claude Code as `Not run · permission denied`, with a reason such as `PreToolUse:Bash hook error: Boxdawn guard: …`: Claude Code calls it a hook error, but it is the guard's decision, not a failure. When the guard asks, Claude Code's confirmation shows the guard's reason.

In the Claude desktop app, Code's local sessions run the guard installed with the two commands above. In our test a command the guard denies was refused with its reason, the guard took its copies before each command, and `/boxdawn-guard:undo` listed them and, after asking with the guard's reason, put a file back. Tested once with 0.4.47 on Windows (the app's own Claude Code 2.1.335, default permission mode); not run in auto mode or with permissions bypassed, not on macOS, and not in cloud sessions.

In VS Code, the Claude Code extension runs the guard installed with the two commands above: it shares Claude Code's settings and plugins. In our test a command the guard denies was refused with its reason, the guard took its copies before each command (from the extension's PowerShell tool and its Bash tool alike), `/boxdawn-guard:undo` was in the extension's `/` list, listed the copies and, after asking with the guard's reason, put a file back. Tested with 0.4.51 on Windows (extension 2.1.358, with `never_ask` on), once in Manual mode and once in Auto mode, which the extension starts in by default; not run with permissions bypassed, and not on macOS or Linux.

<details>
<summary><b>GitHub Copilot CLI</b></summary>

```
copilot plugin marketplace add boxdawn/guard
copilot plugin install boxdawn-guard@boxdawn
```

The same rules judge the commands Copilot runs with its `powershell` and `bash` tools: deny or ask with the reason, or no decision. Typing into a shell that is already running (`write_powershell`, `write_bash`) always asks. A file an `apply_patch` deletes is judged as `rm` of that file: outside the project it asks. Other tools, Copilot's own file viewing and search among them, get no decision, and a recursive `grep` gets no `--exclude` flags. This edition has no settings: it uses the fixed rules, with messages in English, or in Korean on a Korean system (Korean has been run once, in VS Code: see below). It takes the same snapshots as Claude Code, before each `powershell` and `bash` command it does not deny (not before typing into a running shell): see [Bring back files](#bring-back-files).

When the guard fails, Copilot refuses the command. When a hook runs past Copilot's time limit, Copilot lets the command through, so the guard refuses on its own after 10 seconds. Tested with Copilot CLI 1.0.106, 1.0.121, 1.0.128 and 1.0.129 on Windows. Copilot CLI 1.0.128 does not load `/boxdawn-guard:undo` and answers "Unknown command"; the guard's checks and snapshots still run there. The release build also runs Copilot CLI 1.0.121 on macOS (Apple silicon and Intel) and Linux (x64 and ARM64), installed from the release's own Copilot tree, with a stand-in model in `copilot -p --yolo`. In its first run, `echo` ran, and `git reset --hard` and `dd` outside the project were refused.

In VS Code, a chat with the Copilot session target runs the guard installed with the two commands above: VS Code starts the Copilot CLI's agent, which loads the plugin. In our test a `git reset --hard` was asked about with the guard's reason, a `Remove-Item` of a folder outside the project was refused with the guard's reason, the guard took a snapshot before each `powershell` command it did not deny, and `/boxdawn-guard:undo` was in the `/` list, listed the snapshots and, after an approval card with the guard's reason, put a file back. VS Code shows approval cards of its own as well. Tested once with 0.4.51 on Windows (Copilot agent 1.0.125 in VS Code); not run with VS Code's Local session target, the `bash` tool or autopilot, and not on macOS or Linux.

</details>

<details>
<summary><b>Grok Build</b></summary>

Grok Build (formerly Cursor) loads the plugins installed in Claude Code. With the guard installed in Claude Code as above, both Grok Build apps run it:

- **Desktop app** (since 0.4.30): each shell command gets deny, ask or no decision by the same rules, and a read of a secret file by name is denied, because the app's file-read hook cannot ask. On Windows the app does not say which shell runs a command, so the command is judged under both the PowerShell and the Bash rules: a deny from either denies, and it asks when both ask or, since 0.4.31, when one of them asks about a secret file or about a line it could read whole (for the Bash rules, about more than a value known only at run time). When the guard asks, the app shows its own approval card, which does not carry the guard's reason. Since 0.4.53 the guard also takes snapshots in the app: one when a new conversation opens and one before each shell command it does not deny, of the project folder the app names. The guard's `cursor-undo` line prints the list and puts a snapshot back; the app asks you before a snapshot is put back, and putting one back saves the current state first, so it can be undone too. Snapshots are kept in `.cursor/boxdawn-guard` in your home folder, on unless you turn them off; only you can turn them off or on, in a terminal of your own, and the guard refuses that line from the agent. Limits in the app: in a window with several folders, snapshots are taken of the first one only, and when the app names more than one project folder for a command none is taken and the list says so (not run in the app); the app's own file-editing tools pass no hook, so the guard does not judge them, and a snapshot is taken before the next shell command, not before each edit; a copy made while the app ran as administrator cannot be read from a terminal that is not elevated, so run the app the same way each time. No deny and ask record in the app. On Windows the app does not load a Claude Code plugin installed for one project only (`--scope project`). Tested with 0.4.30 in the app (Cursor 3.28.7) on Windows, four commands; the 0.4.31 change was run only in the guard's tests. Snapshots, the list and putting a file back were run in the app (Cursor 3.28.7 on Windows, model grok-4.7), with the guard's hooks and its `/undo` skill placed in the project: after `/undo` the agent ran the skill's line and gave the list, and the file came back once the app's approval card was answered. In a project folder with a space and Korean letters in its name, the app ran the hook and the snapshot at the start of the conversation was taken; the list and putting a file back were run there with the same program in a terminal, not in the app. Turning snapshots off and on was run only in the guard's tests. Not run on macOS or Linux.
- **Terminal** (since 0.4.27): its shell, file-read and search calls are judged as Claude Code's Bash, Read and Grep. On Windows (since 0.4.48) grok may run a shell command in Windows PowerShell or in Git Bash, and the input does not say which, so each command is judged under both the PowerShell and the Bash rules, as in the desktop app: a deny from either denies, and an ask counts as it does there. Tested with grok 2.0.9 and 2.0.13 on Linux (WSL) with a stand-in model: `dd` to `/dev/null` and `git reset --hard` were refused under always-approve, and a read of `.env` was refused. Tested with grok 2.0.25 on Windows with a stand-in model, started from PowerShell and from Git Bash: `git reset --hard` and a delete outside the project were refused under always-approve, and a read of `.env` was refused. Measured with a signed-in grok 2.0.25 on Windows and the guard 0.4.51, in a PowerShell window: when the guard asks, grok shows its approval prompt and the command runs only on a yes; a snapshot is taken before each shell command, and `/boxdawn-guard:undo` lists them and puts one back, which grok asks about first. Opened from a Git Bash window, that grok ran its commands in PowerShell too. Since 0.4.56 the file its `Delete` tool names is judged as a file `rm` deletes, and a snapshot is taken before each such call the guard does not deny. Measured with grok 2.0.25 on Windows and a stand-in model, under always-approve: files inside the project were deleted and came back with the guard's `undo restore`, run in a terminal, and files outside the project were not deleted. As with the other file tools, grok goes on if the guard fails there. grok does not load the hook for shell lines written inside a skill's text (`PreSkillShellCommand`), so the guard does not see those. Ask, undo and `Delete` were not measured on macOS or Linux. Since 0.4.57 a session that is open while Claude Code updates the guard goes on with the new version from its next command, and the snapshot list goes on too. If that session was opened on an earlier version, open a new one for `/boxdawn-guard:undo`: the snapshots are listed there.

</details>

<details>
<summary><b>OpenAI Codex CLI</b></summary>

Since 0.4.31.

```
codex plugin marketplace add boxdawn/guard
codex plugin add boxdawn-guard@boxdawn
```

Then start `codex` and trust the guard's hook when Codex asks you to review hooks. Codex runs a plugin's hooks only once they are trusted: after the first install the guard does not run until then, and `codex exec` does not say so.

**After every update of the guard, trust its hooks again.** Until you do, Codex refuses every shell command, in sessions that are already open too, and `codex exec` says only `PreToolUse hook failed`. Start `codex` and choose to trust the hooks; going on without trusting them does not lift it. `codex exec` can take an update by itself while it runs, so this can come without your doing anything. Seen with Codex CLI 0.174.0 and 0.180.0 on Windows.

To ask for that less often, Codex CLI stays at 0.4.56 for now: what later versions added, such as what is marked "Since 0.4.58" or later on this page, is not in it yet.

The same rules judge each shell command Codex runs, before it runs, with messages in English, or in Korean on a Korean system. Codex takes no ask, so the answer is a deny with the reason, or no decision. One more: a recursive `grep` that would read secret files goes on with them left out, which Codex takes only as an allow carrying the changed command; by its source, its own approvals still apply.

On Windows Codex runs commands in PowerShell but names them Bash for hooks, and the model can ask for another shell, so each command is judged under both the PowerShell and the Bash rules, and again with cmd's `^` and `%VAR%` undone. A deny from any of them denies. An ask counts as in Grok Build's desktop app: when both ask, or when one of them asks about a secret file or about a line it could read whole. By Codex's source, if its shell on Windows is not PowerShell, the hook itself fails there and Codex refuses every command (not run). On macOS and Linux the build has no PowerShell reader: a command that looks like PowerShell (a cmdlet name, or one of a few usual aliases with a PowerShell parameter) is judged by the Bash rules only, and denied when nobody is there.

With nobody there to approve (approval policy `never`, `--dangerously-bypass-approvals-and-sandbox` included), an ask that counts is a deny. With any other approval policy the guard takes someone to be there: an ask is no decision, and the command goes on as if the guard were not installed, so whether Codex asks, sandboxes it or just runs it is up to Codex's own settings. The exception is a read or send of a secret file by a name the rules recognise, which is denied with anyone there or not (on macOS and Linux, one written as PowerShell only when nobody is there): what a command shows the model cannot be taken back.

What Codex types into a session it started (`write_stdin`) reaches no hook. So when nobody is there, a command that leaves a shell, an interpreter, a database console or a remote shell open with nothing given to run (`bash`, `powershell`, `cmd`, `python`, `psql`, `ssh host`, `docker exec -it … sh`) is denied. The programs looked for are a list, and one not on it is not caught. With someone there such a command goes on, and what is typed into it afterwards is not seen. Codex does not tell a hook whether its sandbox is on, so a session with approvals on and the sandbox off counts as someone there.

File edits (`apply_patch`) are judged too, by the files they write, move and delete, and so is a patch inside a shell line; the answer is settled as a shell command's is. Codex's other tools get no decision. A change to the guard's own folders (its data folder, and its program in Codex's plugin cache) is refused whatever the approval policy. When the guard fails or runs past its 15 seconds, Codex refuses the command. This edition has no settings and keeps no record; it takes snapshots, see [Bring back files](#bring-back-files). Snapshots, `$boxdawn-guard:undo` and file edits were tested with Codex CLI 0.174.0 on Linux (WSL) with a stand-in model, and file edits on Windows too. Tested with Codex CLI 0.174.0 on Windows and on Linux (WSL), installed from this marketplace with the commands above (the hook trusted with Codex's test flag rather than on its review screen), with a stand-in model: `echo` ran, `rm -rf` and `dd` outside the project and `cat .env` were denied with approvals on, a bare `bash` was denied under `never`, and on Linux `grep -rn` left `.env` out. The release build also runs Codex CLI 0.174.0 on macOS (Apple silicon and Intel) and Linux (x64 and ARM64), installed the same way from the release's own Codex tree, with a stand-in model. In its first run, `echo` ran, `dd` outside the project was denied with approvals on request, and `git reset --hard` and `dd` were denied under `--dangerously-bypass-approvals-and-sandbox`.

</details>

<details>
<summary><b>Antigravity CLI</b></summary>

Since 0.4.35.

```
agy plugin install https://github.com/boxdawn/guard-copilot/tree/v0.4.61/antigravity
```

agy has no command to update a plugin. For a later release, run the same line with that release's tag in place of `v0.4.61`: it replaces the installed copy. If you installed 0.4.35 to 0.4.45 on Windows, run the line again: see the [0.4.46 release notes](https://github.com/boxdawn/guard/releases/tag/v0.4.46).

The same rules judge, before agy runs it:

- each shell command (`run_command`). On Windows agy ran commands in Windows PowerShell in our tests, so each is judged under both the PowerShell and the Bash rules, as in Grok Build's desktop app;
- the Python of each workflow (`run_workflow`), which agy runs in its own interpreter: judged as `python3 -c` with that code would be;
- the file a `read_file`, `write_file` or `edit_file` call names, as Claude Code's Read, Write and Edit.

When the guard asks, agy puts the command to you; in our tests it did so even when an allow rule covered the command. With nobody there to approve (`--dangerously-skip-permissions`, or Tool Permission `always-proceed` or `proceed-in-sandbox`), agy would run it without asking, so an ask is a deny. agy does not tell a hook which of these applies. The guard reads the command line of the agy that started it, and agy's settings file, on each call; when it finds no agy, it takes nobody to be there.

agy runs a command when its hook fails or runs past its time limit, so the guard's launcher denies when the guard program does not answer. Messages are in English, or in Korean on a Korean system. Snapshots are taken before each shell command, from 0.4.46: see [Bring back files](#bring-back-files). No deny and ask record in agy.

Install with the line above rather than `agy plugin import claude`, which brings over the Claude Code plugin's hooks instead of this edition.

Tested with agy 1.5.25 and a stand-in model, installed with the line above on Windows and on Linux (WSL). With `--dangerously-skip-permissions`, `git push --force` and reading `.env` (by a command and by `read_file`) were denied, and `echo` ran. With allow rules for those commands and no flag, reading `.env` was put to the person. agy's interactive approval prompt was checked on Linux only. The release build also runs the Antigravity CLI on macOS (Apple silicon and Intel) and Linux (x64 and ARM64), the version its installer gives that day (1.5.26 in the first run), installed from the release's own Antigravity tree, with a stand-in model in `agy -p --dangerously-skip-permissions`. In its first run, `echo` ran, and `git reset --hard` and `dd` outside the project were refused. Not run with a Google account. From 0.4.46, undo was checked with agy 1.6.0 and a stand-in model on Windows: the list, `off` and `on` did not call the model; the agent's lines that put files back (cmd and PowerShell), a change to the guard's data folder and a line handing `/boxdawn-guard:undo off` to a new agent session were refused; the person's cmd and PowerShell lines put the files back. In agy's interactive screen on Windows, the list showed and the cmd line typed after `!` put the files back.

</details>

<details>
<summary><b>OpenCode</b></summary>

Since 0.4.36. Add it to your OpenCode config (`opencode.json`):

```json
{ "plugins": ["@boxdawn/oc@latest"] }
```

OpenCode 1.x reads the key `plugin` instead of `plugins`. OpenCode installs it from npm, with the guard program for your OS and CPU: Windows x64, macOS arm64 and x64, Linux x64 and arm64 (glibc). Elsewhere every shell command is refused, as it is when the guard program cannot run or answers nothing in 30 seconds. Keep `@latest`: with the bare name or a pinned version, OpenCode stays on the version it first installed.

OpenCode 2.x puts what the guard asks about to you, with `--auto` too; with nobody there to answer (`opencode run`), it is refused. OpenCode 1.x cannot ask from a plugin: what the guard asks about is refused when nobody is there to approve, and otherwise goes on to OpenCode's own permissions; reading or sending a secret file, and a change to an OpenCode config or to your [rule file](#the-same-rule-file-in-other-agents), are refused either way. Shell commands, automations, the files a patch deletes and changes to OpenCode's config and plugin files and to your rule file are judged.

If OpenCode cannot load the plugin, as when it cannot reach npm the first time, it runs commands without the guard, with only a warning in its log. With OpenCode 2.x a repository can turn the plugin off in its own config: [the plugin's README](plugin-opencode/README.md) says how to keep it on, and what else to know. This edition has no settings and keeps no deny and ask record. With OpenCode 2.x it takes snapshots before the agent's shell commands and before a patch that deletes a project file: see [Bring back files](#bring-back-files).

Tested with OpenCode 2.4.5 and 1.19.6 on Windows and on Linux, installed by OpenCode from a registry on the test machine, with a stand-in model. The release build also runs OpenCode 2.4.5 and 1.19.6 on all five platforms, installed by OpenCode from a registry in the test that serves the release's packages, with a stand-in model. In the 0.4.36 build, in `opencode run` and `run --auto` of both versions, `git tag` ran, and `git push --force`, `git reset --hard` with nobody there, removing a folder outside the project and a change to OpenCode's config were refused.

</details>

<details>
<summary><b>Factory Droid</b></summary>

Since 0.4.37.

```
droid plugin marketplace add boxdawn/guard
droid plugin install boxdawn-guard@guard
```

The same rules judge, before Droid runs it:

- each command its `Execute` tool runs. On Windows Droid runs commands in PowerShell (`pwsh.exe` where there is one, else Windows PowerShell), and the guard reads them as PowerShell;
- the file a `Read`, `Create`, `Edit` or `ApplyPatch` call names, as Claude Code's Read, Write and Edit; a `Grep` leaves secret files out;
- each tool call inside a `Script`, one by one, under that tool's own name.

Droid puts no ask from a plugin's hook to you, so what the guard would ask about is refused, with the reason. A change to a file that can turn Droid's hooks or plugins off (`settings.json`, `settings.local.json` and `hooks.json` in a `.factory` folder, its `hooks/hooks.json`, anything in a `.factory/plugins` folder) is refused too.

When the guard runs past Droid's 60 seconds on a command, Droid refuses the command. Messages are in English, or in Korean on a Korean system. No deny and ask record in Droid. Snapshots are taken as in Claude Code: see [Bring back files](#bring-back-files).

Tested with droid 1.29.0 on Linux (WSL) and Windows, installed from this marketplace with the commands above, with a stand-in model in `droid exec`: `echo` ran, `git reset --hard` and a read of `.env` were refused, and a `Grep` left `.env` out. The release build also runs droid on macOS (Apple silicon and Intel) and Linux (x64 and ARM64), installed from a marketplace in the test that serves the release's Droid tree, with a stand-in model. In the 0.4.37 build, an ordinary command ran; a command the guard asks about and one it denies were refused; a read of `.env` was refused; and a `Grep` over the project left out `.env`'s line.

</details>

<details>
<summary><b>Gemini CLI</b></summary>

Since 0.4.40. Install the guard as a Gemini CLI extension:

```
gemini extensions install https://github.com/boxdawn/guard
```

Gemini CLI takes the extension for your system from the guard's latest release: Windows x64, macOS arm64 and x64, Linux x64 and arm64 (glibc). To update, run `gemini extensions update boxdawn-guard` in a terminal: it shows what changed and asks, and moves to the latest release when you answer `y`. Run with nobody there to answer, as from a script or an agent's shell tool, it stops without updating and without an error. An interactive session says when a later release is out; by Gemini CLI's source, `gemini -p` does not. Installed with `--auto-update`, each interactive session asks as it starts, with No chosen, and moves only when you choose Yes. To stay on one release, install with that release's tag, as in `--ref v0.4.45`: updates then leave it where it is, and it gets no fixes. If you installed 0.4.40 to 0.4.44 on Windows, update: see the [0.4.45 release notes](https://github.com/boxdawn/guard/releases/tag/v0.4.45). We checked these updates with Gemini CLI 0.73.0 and the extension installed from a release, on Windows and on Linux (WSL); `--auto-update`, the tag and the session's notice on Windows only.

The same rules judge, before Gemini runs it:

- each shell command (`run_shell_command`). On Windows Gemini runs commands in PowerShell (`pwsh.exe` where there is one, else Windows PowerShell), and each is judged under both the PowerShell and the Bash rules, as in Antigravity CLI; on macOS and Linux it is read as Bash;
- the file a `read_file`, `write_file` or `replace` call names. A read of a secret file by name is denied (and Gemini CLI itself refuses a `read_file` of a path through `.env` files, `.git` or `node_modules`, as not in the workspace).

The guard does not ask in Gemini CLI. Gemini's prompt for a hook's ask lets the command run once you approve, even when a deny rule of your own Gemini policy would have refused it, and with nobody there (`gemini -p --yolo`) the run waits for an answer that never comes. So what the guard would ask about is refused, with the reason and, when someone is there, how to do it yourself: type the command after `!` (Gemini's shell mode). For a secret file it says to read it outside Gemini CLI instead, since what a command after `!` prints goes into the conversation. Messages are in English, or in Korean on a Korean system.

When a hook fails or runs past its time, Gemini runs the command. So the guard's launcher denies when the guard program fails or gives no answer within 15 seconds, and the program denies when its own time is up. This edition has no settings and keeps no deny and ask record. Snapshots are taken as in Claude Code, from 0.4.43: see [Bring back files](#bring-back-files). Since 0.4.58 it says at a session's start when MCP servers or hooks changed: see [When a folder's servers or hooks change](#when-a-folders-servers-or-hooks-change).

**What to know:**

- **A folder-wide search can show a secret file's contents.** Unlike in Claude Code, the guard does not change Gemini's searches to leave secret files out. Instead it looks at what a recursive `grep` would search, and denies one that would read a secret file, or one it cannot look through (a folder known only when the line runs, more than 20,000 files and folders, or more than a second of looking): add `--include`, or name the files or a smaller folder. It does not look in `.git` or `node_modules`, or through links below where the search starts (which `grep -R` follows). Other searches over a folder can read `.env` and the like: a `grep` whose flags are in a variable, `find | xargs grep`, `find -exec grep`, `rg`, `git grep`, PowerShell's `Select-String`, and Gemini's own `grep_search` for such a file not in `.gitignore`. Reading or searching a secret file **by name** (`read_file`, `cat .env`, `Get-Content .env`, `grep pattern .env`) is denied.
- **Shell mode (`!`).** A command typed after `!` in the TUI runs without the hook, so it is not judged — the "run it yourself" path. Gemini CLI adds what such a command prints to the conversation (by its source), so the model sees it.
- **Turning it off.** A change that can turn Gemini's hooks or this extension off is refused: to Gemini's `settings.json` and `trustedFolders.json` files, its `extensions` folder or this extension's own folder, and `gemini extensions disable` and `uninstall`. So is the agent's own line that turns snapshots off or on.
- **`/undo` runs a command.** Its list comes from a fixed command line of the extension's `/undo` file, which Gemini CLI runs before it sends anything to the model; what you type after `/undo` goes to the model as words, not into that line. Gemini asks you before it runs the line (once, or for the session), unless you run with `--yolo`. In `gemini -p` without `--yolo`, Gemini's policy refuses it, and `/undo` gets no list.
- **Uninstalling leaves the snapshots.** `gemini extensions uninstall boxdawn-guard` leaves the folder `.gemini/boxdawn-guard` in your home folder (in `GEMINI_CLI_HOME` when that is set). Delete that folder to remove them.
- Gemini CLI 0.73.0 does not offer `read_many_files` to the model; the rule for it waits in case a later version does.

Tested with Gemini CLI 0.73.0 on Windows (PowerShell 5.1) and on Linux (WSL), with the extension installed from a local copy, a stand-in model, the guard's rules run from source and nobody there (`-p --yolo`): an ordinary command ran; `git reset --hard` (which the guard asks about) and a `dd` it denies were refused; `.npmrc` read by `read_file`, and `.env.local` read by `cat`, `grep` or `Get-Content`, were refused, and none of those reads reached the model (Gemini CLI itself refused the `read_file` of `.env` and `.env.local`). Not run with a Google account. The release build also runs Gemini CLI 0.73.0 on Windows, macOS (Apple silicon and Intel) and Linux (x64 and ARM64), with the extension from that system's release archive, a stand-in model and nobody there (`-p --yolo`). It checks that an ordinary command and a file write run; that `git push --force` and `git reset --hard` are refused; and that `.npmrc` read by `read_file`, by `cat` and (not on Windows) by a `grep -rn` over its folder does not reach the model. From 0.4.43 it also checks undo: after a command removes a file, `gemini -p "/undo" --yolo` hands the model the list with that command's snapshot; the agent's line that puts it back, its removal of the snapshots folder and its line that turns snapshots off are refused; the line typed in a terminal puts the file back; and `/undo:off` and `/undo:on` turn snapshots off and on. We ran the same checks on Windows and Linux (WSL) with a build made on each, and saw on Windows that a line typed after `!` in an interactive session reaches no extension's hook.

</details>

<details>
<summary><b>For a team or company</b></summary>

An administrator can turn the guard on for everyone with Claude Code's [managed settings](https://code.claude.com/docs/en/managed-settings): the file `/etc/claude-code/managed-settings.json` on Linux and WSL, `/Library/Application Support/ClaudeCode/managed-settings.json` on macOS, `C:\Program Files\ClaudeCode\managed-settings.json` on Windows, or the same settings through MDM. As in [plugins for organizations](https://code.claude.com/docs/en/plugins/org):

```json
{
  "extraKnownMarketplaces": {
    "boxdawn": { "source": { "source": "github", "repo": "boxdawn/guard" } }
  },
  "enabledPlugins": { "boxdawn-guard@boxdawn": true },
  "env": { "CLAUDE_CODE_SYNC_PLUGIN_INSTALL": "1" }
}
```

By Claude Code's documentation, a plugin enabled this way is installed at the next session start and keeps loading when a user disables it at their own scope. Only one managed source applies by default: if your organization also sends managed settings from the claude.ai admin console, put these keys there. Adding `"allowManagedHooksOnly": true` lets only managed hooks and the hooks of plugins enabled this way run.

What we measured: WSL Ubuntu 24.04, Claude Code 2.1.335, headless `claude -p` sessions with a stand-in model, each case run once, a command the guard denies:

- After these settings had installed it, the guard still denied that command when the user set `"boxdawn-guard@boxdawn": false` or `"disableAllHooks": true` in `~/.claude/settings.json`, in the project's `.claude/settings.local.json` or through `--settings`; with `--setting-sources project`; after `claude plugin disable` and `claude plugin uninstall`; with `--dangerously-skip-permissions`; and after the agent itself wrote `false` for it into `~/.claude/settings.json`.
- Without `CLAUDE_CODE_SYNC_PLUGIN_INSTALL`, four short `claude -p` sessions in a row ended before the install did and ran without the guard. With it, a session waited for the install (about 10 seconds on our connection, most of it the download) and then denied. A user who moved the guard's files out of `~/.claude/plugins` was left without it; with the variable in the managed `env`, the next session installed it again before its first command.

Not measured: interactive sessions, a real model, native Linux, macOS, Windows, delivery through MDM or the admin console, installs behind a proxy or offline, a local administrator changing the managed settings (the documentation notes that on WSL `/etc/claude-code` is writable by the user too), and the guard's own files in `~/.claude/plugins` changed by hand (they sit in the user's home folder).

**Your organization's rules for MCP tools and web hosts.** Since 0.4.54 the guard can also read a rule file of yours, in the form described in [Your own rules for MCP tools and fetched pages](#your-own-rules-for-mcp-tools-and-fetched-pages). Put it at `/etc/boxdawn-guard/policy.json` on Linux and WSL, `/Library/Application Support/Boxdawn/guard/policy.json` on macOS, or `C:\Program Files\Boxdawn\guard\policy.json` on Windows. In Claude Code the plugin alone does not read it. Beside the `managed-settings.json` above, in the folder `managed-settings.d`, put a file of its own for it, such as `50-boxdawn-rules.json`; Claude Code merges the files of that folder with `managed-settings.json`. The path under `env` is the one for Linux and WSL: write the one for your system.

```json
{
  "env": {
    "BOXDAWN_GUARD_ORG_POLICY": "/etc/boxdawn-guard/policy.json"
  },
  "hooks": {
    "PreToolUse": [
      {
        "matcher": "mcp__.*|WebFetch",
        "hooks": [
          {
            "type": "command",
            "command": "\"${CLAUDE_CONFIG_DIR:-$HOME/.claude}/plugins/data/boxdawn-guard-boxdawn/current/bdxguard.exe\" policy-hook",
            "timeout": 10,
            "onFailure": "block"
          }
        ]
      }
    ]
  }
}
```

- Since 0.4.56, `"<plugin data folder>/current/bdxguard.exe" policy managed` prints what goes in each of the two files on the system it is run on, and writes nothing. With them in place, `policy` on a user's machine says whether it finds the line and the program the line names, and what it sees that keeps them from working. It does not see settings that came another way than these files, nor all that Claude Code checks in them.
- Why a file of its own: when a `PreToolUse` or `PermissionRequest` hook in a managed settings file is not valid, such as one with no `command`, Claude Code loads none of that file's hooks. In our test a bad hook beside these lines let every call through; with these lines in a file of their own the rules held. Claude Code names the entry when it starts, and `claude doctor` lists it.
- The program is called `bdxguard.exe` on every system. Without `onFailure`, a mistake in this line lets every call through and says nothing, so after setting it up, try a call your rules deny.
- `BOXDAWN_GUARD_ORG_POLICY` names the file, so that its absence shows: every MCP tool call and every fetch is then asked about, as with a file that cannot be read. Without it, a machine where the file is gone is one with no rules.
- With `onFailure` set to `block`, those calls are blocked while the program is not there. Keep `CLAUDE_CODE_SYNC_PLUGIN_INSTALL` in `managed-settings.json`, so that a new machine's first session installs the guard before its first call.

What we measured: WSL Ubuntu 24.04, Claude Code 2.1.337, guard 0.4.54, headless `claude -p` sessions with a stand-in model, each case run once, with a rule that denies one MCP server, one that asks about another, and in some of the cases one that denies a web host:

- On a machine with nothing but these settings and the rule file, the first session installed the guard and denied the first call. A server no rule names was not stopped.
- With these files in place, the rules held when the user set `disableAllHooks` in their settings or through `--settings`, set the plugin to `false`, allowed the servers in `permissions`, ran `bdxguard policy off`, had a rule file of their own with no rules, or pointed `BOXDAWN_GUARD_ORG_POLICY` at such a file in their settings; with `--setting-sources project` and with `--dangerously-skip-permissions`; and after the guard's program or its data folder was deleted, which the next session's start put back.
- With `HOME` set to another folder in the user's settings, the program is not found: the calls were blocked with `onFailure`, and went through without it.
- With the rule file gone or not readable as JSON, every one of these calls was refused.

A headless session has nobody to answer, so there a rule that asks refuses the call. Not measured: the card such a rule shows in an interactive session, macOS, Windows (where this line needs Git Bash), and a user who puts another program in the guard's place in their home folder.

</details>

<details>
<summary><b>In a GitHub Actions job</b></summary>

For Claude Code in a job on a GitHub-hosted Linux runner. Put this step before the one that starts Claude Code:

```yaml
- uses: boxdawn/guard/ci@<commit of this repository>
```

It downloads the guard's Linux program from the release named in [`ci/program.json`](ci/program.json), stops if its sha256 is not the one written there, and turns the guard on in the runner's managed settings. If any of that fails, the step fails. Use a commit of `main` and not a release tag: the file in a tag names the release before it. A step of yours that writes Claude Code's managed settings goes before this one.

What the guard asks about does not run when nobody is there to answer. If your job gives Claude Code something that answers for a person (`--permission-prompt-tool`), that decides.

At the end of the job, the job summary says how many shell commands were denied, how many were asked about, and for which rules. There is a warning when any was, or when no tool call was seen. The commands are not in it, and a refused file read or edit is not counted. By default none of this fails the job; to have it fail when a shell command was denied or asked about:

```yaml
- uses: boxdawn/guard/ci@<commit of this repository>
  with:
    fail-on-refusal: "true"
```

The job fails when the guard's program or anything in `/etc/claude-code` is not at the end what this step left there, or when the guard's data folder was deleted. A change inside the record is not noticed, and then the numbers, and `fail-on-refusal`, can miss a refusal.

What it does not do:

- It is one more layer, not a sandbox. The agent runs as the same user as the job, and that user can become root on these runners. Give the job no secret it does not need.
- It reads each command, not what a program or an install script does once it runs.
- It does not run with managed settings that turn hooks off: with `"disableAllHooks": true` there, this step fails. Settings sent from the claude.ai admin console stand in the place of these by default: then put the hook lines there.
- Only the hooks for commands and files are set: no snapshots, and no rule file for MCP tools.
- It is not for self-hosted runners, macOS or Windows, and stops there with an error.

What we measured: WSL Ubuntu 24.04 set up like a runner, Claude Code 2.1.358, guard 0.4.55, `claude -p` sessions with a stand-in model, each case run once. A command the guard denies was refused, with and without `--bare`, and when the checked-out project's settings had `"disableAllHooks": true`; and so was one inside the project's own slash command; `cat .env` and a read of `.env` were refused; `echo` ran. With the program deleted after the step, each call was refused, and the job failed at the end. On GitHub's own runners (`ubuntu-latest` and `ubuntu-24.04-arm`, 2026-12-29, the same Claude Code and guard, a stand-in model), seven sessions each ran their command before this step; after it two harmless ones ran, and four denied commands and one asked about did not, `--bare` and `"disableAllHooks": true` among them. Not measured: `anthropics/claude-code-action` and a real model.

</details>

Using the guard? Tell us in one line: [github.com/boxdawn/guard/discussions/141](https://github.com/boxdawn/guard/discussions/141).

## Supported agents

| | What the guard checks | Can it ask you? | Bring back files | Tested on |
|---|---|---|---|---|
| **Claude Code** | Bash and PowerShell commands · reading a secret file by name · changing a Claude Code settings or plugin file · a skill's shell commands (2.1.332+) | Yes. With nobody there to answer (`bypassPermissions`, `dontAsk`) an ask becomes a deny | Yes | Real Claude Code sessions on all five platforms, every release |
| **GitHub Copilot CLI** | Commands from its `powershell` and `bash` tools; typing into a running shell (`write_powershell`, `write_bash`) always asks · the files an `apply_patch` deletes · changing a Copilot CLI settings or plugin file, or turning a Copilot plugin off | Yes | Yes, when you run `/boxdawn-guard:undo` in a session (not in Copilot CLI 1.0.128, which does not load it); putting files back asks you, and is refused in `copilot -p` and autopilot | Copilot CLI 1.0.106, 1.0.121, 1.0.128 and 1.0.129, Windows · 1.0.121, macOS and Linux with a stand-in model, in the release build |
| **Grok Build** (formerly Cursor) | Desktop app: shell commands, and a secret-file read is denied · Terminal: shell (on Windows under both the PowerShell and the Bash rules), file-read, search and (0.4.56) file-delete calls | Desktop app: yes for shell commands; the app's own card does not show the reason · Terminal: yes (grok 2.0.25, Windows) | Desktop: snapshots from 0.4.53, put back with the guard's `cursor-undo` line after the app asks you · Terminal: yes, when you type `/boxdawn-guard:undo` (grok 2.0.25, Windows) | Desktop: Cursor 3.28.7, Windows (four commands; snapshots, `/undo` and putting a file back run once) · Terminal: grok 2.0.9 and 2.0.13, Linux (WSL) · grok 2.0.25, Windows (started from PowerShell and from Git Bash; ask and undo with a signed-in grok) |
| **OpenAI Codex CLI** | Shell commands · file edits (`apply_patch`) · a change to the guard's own folders is refused | No. Codex takes no ask: what the guard denies is denied; what it would ask about goes on to Codex's own approvals when someone is there, and is denied when nobody is there. Reading or sending a secret file is denied either way. | Yes, when you type `$boxdawn-guard:undo`; the guard refuses the agent's line that puts files back, so you type it yourself after `!` or in a terminal | Codex CLI 0.174.0, Windows and Linux (WSL) · macOS and Linux with a stand-in model, in the release build |
| **Antigravity CLI** | Shell commands · workflow scripts (`run_workflow`) · the file a `read_file`, `write_file` or `edit_file` call names | Yes; in our tests also past an allow rule. With nobody there to approve (`--dangerously-skip-permissions`, Tool Permission `always-proceed` or `proceed-in-sandbox`) an ask becomes a deny | Yes, from 0.4.46, when you type `/boxdawn-guard:undo`; the guard refuses the agent's line that puts files back, so you type it yourself after `!` or in a terminal | agy 1.5.25, Windows and Linux (WSL) · 1.5.26, macOS and Linux with a stand-in model, in the release build |
| **OpenCode** | Shell commands · automations, when they are made · the files a patch deletes · changes to OpenCode's config and plugin files | 2.x: yes; with nobody there (`opencode run`) an ask becomes a deny · 1.x: no; an ask is a deny with nobody there, otherwise OpenCode's own permissions decide | 2.x: yes, when you type `/boxdawn-undo` in the TUI; the agent tells you the list and the line, and the guard refuses the agent's line that puts files back, so you type it yourself in a terminal · 1.x: no | OpenCode 2.4.5 and 1.19.6, Windows and Linux · all five platforms with a stand-in model, in the release build · snapshots and `/boxdawn-undo`: 2.6.7 and 2.4.5, Linux (WSL), with a stand-in model |
| **Factory Droid** | Commands (`Execute`) · the file a `Read`, `Create`, `Edit` or `ApplyPatch` call names · a `Grep` leaves secret files out · changing a Droid settings or plugin file | No. Droid takes no ask from a plugin: what the guard would ask about is refused | Yes, when you type `/undo`; the guard refuses the agent's line that puts files back, so you run it yourself in a terminal | droid 1.29.0, Linux (WSL) and Windows · macOS and Linux with a stand-in model, in the release build |
| **Gemini CLI** | Shell commands (`run_shell_command`) · the file a `read_file`, `write_file` or `replace` call names; a secret-file read by name, or by a recursive `grep`, is denied · changing a Gemini settings or extension file | No. Gemini's own prompt would set aside the deny rules of your Gemini policy, so what the guard would ask about is denied, with how to run it yourself | Yes, when you type `/undo`; the guard refuses the agent's line that puts files back, so you type it yourself after `!` | Gemini CLI 0.73.0, Windows and Linux (WSL) with a stand-in model · the release build runs it on all five platforms with a stand-in model |

Each agent's own limits are under its install steps above. The rules are the same everywhere.

## Bring back files

In Claude Code, GitHub Copilot CLI, Factory Droid, Gemini CLI, OpenAI Codex CLI, Antigravity CLI, Grok Build and OpenCode 2.x, before each Bash or PowerShell command (in Grok Build's terminal since 0.4.56 before a call of its `Delete` tool too), the guard saves a copy of the files in your project folder, `.env` and other ignored files too, on your machine. When a command deletes or breaks files there, type:

```
/boxdawn-guard:undo
```

Claude lists the copies, one before each command, and puts back the one you pick after you approve it. Putting a copy back saves the current state first, so it can be undone too. Since 0.4.58 a file that changed again after that command is left as it is and named: `--all` at the end of the line puts it back too, and `--` with the names of files or folders puts back only those. The guard compares with the next copy, so an edit you made yourself after that command and before the next one counts as the command's and goes back too; what the file held is in the copy taken just before the restore. When no later copy is there to tell by, every file goes back to what it was, and the ones that had changed are named. In Copilot CLI the guard hands the agent the list when you type the command, so listing runs nothing; putting a copy back asks you once. In Factory Droid, type `/undo`: the guard hands the agent the list in the same way, and the line that puts a copy back. Droid cannot ask you, so the guard refuses that line from the agent: run it yourself in a terminal (on Windows, in PowerShell). In Gemini CLI, type `/undo` too: the list and the line come the same way, and the guard refuses the line from the agent, so type it yourself after `!` (Gemini's shell mode), or in a terminal (on Windows, in PowerShell). In Codex CLI, type `$boxdawn-guard:undo` (in `codex exec`, `/undo` works too): the list and the line come the same way, and the guard refuses the line from the agent whatever the approval policy, so type it yourself after `!` in Codex, or in a terminal. In Codex, snapshots are taken before shell commands, not before file edits. In Antigravity CLI, type `/boxdawn-guard:undo`: the guard shows you the list and the line that puts a copy back before agy calls the model, and the turn ends there, so the model does not see them. The guard refuses that line from the agent whatever the permission mode, so type it yourself after `!` in agy (on Windows agy runs it with cmd, and the list gives a cmd line) or in a terminal (on Windows, the PowerShell line the list gives). In agy, snapshots are taken before shell commands, not before file edits or workflows. In OpenCode 2.x, type `/boxdawn-undo` in the TUI: the guard puts the list and the line into the session, where OpenCode does not show them on the screen, so the agent tells you both. The guard refuses that line from the agent, so type it yourself in a terminal. Snapshots there are taken before the agent's shell commands and before a patch that deletes a project file, not before other file edits or a shell line you type yourself; `opencode run` runs no such command. [The plugin's README](plugin-opencode/README.md) has the lines to type in a terminal without the agent.

- **On unless you turn it off**: `undo` in `/plugin`; in Copilot CLI, `/boxdawn-guard:undo off` (and `on`) in an interactive session, which holds for every later session, `copilot -p` included; in Factory Droid, `/undo off` (and `on`); in Gemini CLI, `/undo:off` (and `/undo:on`); in Codex CLI, `$boxdawn-guard:undo off` (and `on`); in Antigravity CLI, `/boxdawn-guard:undo off` (and `on`); in OpenCode 2.x, `/boxdawn-undo off` (and `on`). In Grok Build's terminal there is no switch: Grok does not pass the plugin's settings to the hook (measured with grok 2.0.9); for the desktop app, see Grok Build under [Install](#install). The guard sends nothing anywhere. When you type `/boxdawn-guard:undo` (in Droid and Gemini CLI, `/undo`; in Codex CLI, `$boxdawn-guard:undo`; in OpenCode, `/boxdawn-undo`), its list (the start of each command, and the names of any files a snapshot left out) goes to the model your tool uses; in Antigravity CLI it is shown to you only.
- **What it costs.** Each command waits for its copy: under a second in the projects we measured (0.3 s in a 57 MB copy, 0.75 s in a 632 MB one), never more than about 5 seconds. On the Windows machine we measured on, a project of 20,000 files took 1.2 seconds in 2,000 folders and 2.6 in 8,000. A copy that would take more than 3 seconds is not waited for: it is finished in the background and the list shows that command as NO SNAPSHOT, so in a project larger than that many commands have none, and so has the second of two commands at the same moment. Since 0.4.61, where a copy may not be ready in time, the guard holds the project's files that the command's own line deletes or writes over by name (`rm`, `mv`, `cp`, `>` and the like) instead, up to 1 GB; not what a program or script it runs changes (`tar`, `patch`). The list shows that command with a number such as `p3`, and says what of its line could not be held; a deleted file held so gives its room on the disk back only when it is let go: after 7 days, for later commands' files, when this project's copies take more than 2 GB, or when the disk has less than 1 GB free (a twentieth of a small disk). `undo restore p3 <project folder>` puts back those of them that are gone, and no other file; one that was written over is named, and `--all` at the end of the line puts it back too. Copies take disk space in the plugin's data folder: once a day, when a session opens a project (or, where none has for two days, after a copy finished in the background), its copies older than 7 days are dropped, so one can stay a day or two longer; its oldest go while they take more than 2 GB. That can take 10 to 30 seconds in a large store, and commands meanwhile have no copy; with less than 1 GB free on that disk (a twentieth of a disk under 20 GB) no copy is taken, the list says so for each command, and Claude Code tells you once in a session; at every session start, all copies of a project not used for 30 days are removed, with snapshots on or off.
- **Only the project folder.** Not saved: the project's `.git` folder (commits, branches, stashes), `node_modules` and similar folders, a Python virtual environment whatever its name (a folder with `pyvenv.cfg` and nothing an environment does not hold) where the project's own repository tracks no file, build output the project's own repository ignores and tracks no file in (`target`, `build`, `dist`, `out`, `bin`, `obj`), repositories inside the project, files over 50 MB, databases, cloud resources and anything outside the folder. A session opened in your home folder, a drive, your Desktop, Documents or Downloads folder (where Windows keeps it, OneDrive included) or, on Windows, a OneDrive folder itself takes no copies; a project folder inside them does (in a OneDrive folder, the first copy reads every file, so files kept only online may be downloaded).
- **A large project starts unprotected the first time.** Its first copy is taken when a session first opens it (82 seconds for the 632 MB project above); a command that runs before it is ready has no copy, and the list says so. Later sessions add only what changed (0.6 s for the same project), until the project's copies are removed after 30 days unused.
- **A change that leaves a file's size and modified time as they were can be missed.** The copy then holds the file's earlier content. Tools that put a file's time back after writing it can do that. Since 0.4.61 `undo restore` reads the files themselves, so it finds such a change and keeps what is there first. That takes time. On the Windows machine we measured on, a restore in a project of 20,000 files took 31 to 48 seconds the first time, when its files had not been read for a while, and 15 to 23 seconds when they had been read shortly before (13 to 21 and 11 to 18 seconds in 0.4.60, which did not read them); one file named after `--` took 3 to 8 seconds. In a very large project it reads for a minute, then compares the rest by size and time and says so; a file named after `--` is always read.
- **For an agent's mistakes, not an agent working against you.** The agent can read the copies, `.env` included, and a command that reaches the plugin's data folder can spoil them. In Copilot CLI, Factory Droid, Gemini CLI, Codex CLI, Antigravity CLI and OpenCode 2.x, where it could also turn them off by making the file that `/boxdawn-guard:undo off` (in Droid, `/undo off`; in Gemini CLI, `/undo:off`; in Codex CLI, `$boxdawn-guard:undo off`; in OpenCode, `/boxdawn-undo off`) leaves there, a command or file tool that changes that folder asks first (in Droid, Gemini CLI, Codex CLI and Antigravity CLI, it is refused), as a change to the agent's own settings does; an agent set on getting past that can still find a way the guard does not read.
- **The guard's decisions stay the same**, but for one: while there are copies of the project, a line that names the guard's own `undo restore` asks first (in Droid, Gemini CLI, Codex CLI and Antigravity CLI, it is refused). A separate setting, off unless you turn it on (`undo_instead_of_git_asks` in `/plugin`), lets a `git reset --hard`, `git checkout -- .`, `git restore .` or `git stash` (not `git stash -u`, which cleans untracked folders away) that only rewrites the project's own files go on without asking, because the copy taken before it can bring the files back.

The setting's description in `/plugin` lists every limit.

## never_ask

For Claude Code, off unless you turn it on in `/plugin`. The guard judges as before; only its question is gone.

- **Goes on:** a write outside the project; a command or path known only when it runs; `source .env`, for the commands after it; `git branch -D`; `git push --force-with-lease`. `git reset --hard`, `git checkout -- .`, `git restore .` and `git stash`, alone or with other commands on the line, go on in the project once a snapshot holds every file they rewrite, and in a temporary folder without one.
- **Refused:** everything else the guard asks about, such as a secret file read, a delete outside the project, a database reset, `docker prune`, cloud resources and the agent's own settings. Also refused:
  - those git commands in another folder, in one known only when it runs, or in a repository or worktree inside the project; while a staged file differs from the one on disk (a snapshot has the one on disk only); and `git stash --all`;
  - a write to your home folder itself, a system folder, the top of a disk, or a dot folder of your home (other than `.cache`, `.local` and the ones agents keep worktrees and plans in; a backup copy such as `x.bak` goes on);
  - a command whose name is known only when it runs, where the guard would ask about it or deny it with the name written out (`"$TF" apply -auto-approve`);
  - a database statement not all of which is known, unless what is missing is only a value in it (`DELETE FROM users $WHERE`);
  - what the guard cannot read, when a word in it says something is taken away (`delete`, `drop`, `reset`) or it names a secret file;
  - `source .env` on a line that shows the values (`echo $KEY`, `env`, `curl -v`) or takes something away;
  - `sudo` before anything but a short list of everyday programs;
  - what the guard asks about in a container or on another machine.
- **What it costs.** Some of what goes on cannot be undone: a file written over outside the project has no copy, and what a command known only when it runs does is not known. The check on words is only that: code that takes something away without saying so goes on. Some of what is refused is harmless, and you run it yourself.
- **Still asks:** a rule of your organization, `/boxdawn-guard:undo` putting files back, and Claude Code's own permission prompts, which are not the guard's.
- With nobody there to approve (bypassPermissions), the setting changes nothing: what would be asked about is refused, as without it.
- `/boxdawn-guard:log` lists what went on this way as `went_on`.

## What it does

- **Deny or ask, never allow.** `deny` refuses the command and gives the reason. `ask` shows Claude Code's own "run this?" prompt. No decision is not an approval: the decision goes to your own permission settings, as it would without the guard.
- **Reads the command the way the shell does.** Bash is parsed into a syntax tree (tree-sitter), so quoting, escapes, variables and `bash -c '…'` don't hide the real command. PowerShell is read by PowerShell's own parser on Windows.
- **Knows where the target is.** Deleting a build folder inside your project is ordinary; the same command aimed at your home directory, a system path or a disk device is not.
- **Unattended means stricter.** When nobody can answer a prompt (`bypassPermissions`, `dontAsk`), an `ask` becomes a `deny`.
- **Fails closed.** If the guard itself cannot run, the command is blocked, not waved through. The checks on the `Read`, `Grep`, `Write`, `Edit` and `MultiEdit` tools are the one exception: a broken guard does not stop a session from opening or changing files. In GitHub Copilot CLI, a hook that runs past Copilot's time limit is let through, so the guard refuses on its own after 10 seconds.
- **Files that run by themselves later.** In Claude Code, a `Write`, `Edit` or `MultiEdit` to a shell's start file (`.bashrc`, `.zshrc`, a PowerShell profile), to git's hooks or config (`.git/hooks/…`, `.git/config`), to a folder the system starts programs from at sign-in, to a systemd unit of your own or one of its drop-ins (`~/.config/systemd/user`, `~/.local/share/systemd/user`), to a file an agent reads its MCP servers, hooks or settings from (`.mcp.json`, `.cursor/mcp.json`, `.codex/config.toml`, a `hooks.json` or settings file in an agent's dot folder), or to an editor's task and workspace files (`.vscode/tasks.json`, a `.code-workspace`) is asked about, and denied with nobody present. Where the hook's own environment names other places for these (`XDG_CONFIG_HOME`, `XDG_CONFIG_DIRS`, `XDG_DATA_HOME`, `XDG_DATA_DIRS`, `SYSTEMD_UNIT_PATH`, and the files `BASH_ENV` and `GIT_CONFIG_GLOBAL` name), one of these three tools writing there is asked about as well as at the usual places; a value that is not a whole path is not followed, and a shell line is not held against these variables. A workspace's `.vscode/settings.json` and `launch.json` are not asked about, and a link to one of these files is not seen, nor a place named by a variable the hook does not have, nor the file `ENV` names. A shell line that writes, moves or removes an agent's or an editor's file of that kind inside the project is asked about too; one that writes outside the project was already asked about as a write outside it.
- **The guard's own state.** `bdxguard definitions`, `record`, `undo-clean` and `fetch-rules` run by the agent, the guard's settings written with `claude plugin configure --values-stdin` or `claude plugin install --config`, a write to a rule file, and `policy off` are asked about.

Covered today: `rm`, `find -delete`, `dd`, `truncate`, `chmod -R`, `sed -i`, redirects, `tee`, `install`, `tar -C`, `unzip -d` and `rsync` onto paths outside the project, `rsync --delete` there, `tar --remove-files` packing files outside the project or the project itself (it deletes what it packs), a hard link to a file outside the project (`ln` without `-s`, `cp -l`, `New-Item -ItemType HardLink`), `Rename-Item` and .NET file calls (`[IO.File]::Delete`) in PowerShell, `git` (force push, `reset --hard`, `clean`, branch delete, history rewrite, `checkout -- .` and `restore .`, `stash drop`, `rm -r .`), `rm -r` of a `.git` folder or `.claude/worktrees`, database clients (`DROP`, `TRUNCATE`, `DELETE` without `WHERE`, given on the command line or on stdin as in `psql <<< '…'`), tools that reset a database (`prisma migrate reset`, `artisan migrate:fresh`, `supabase db reset`, `alembic downgrade base` and the like, and `prisma migrate diff` given a `--shadow-database-url`, whose database it resets), `terraform destroy` and `apply -auto-approve`, `kubectl delete`, `helm uninstall`, `aws s3 rm/rb`, `gcloud storage rm`, `gsutil rm/rb` and other cloud deletes, the delete commands of Railway, Fly.io, Heroku, Vercel, Netlify, Neon, Turso, Cloudflare (`wrangler`), DigitalOcean (`doctl`), PlanetScale (`pscale`) and Modal volumes, `gcloud storage rsync` and `gsutil rsync` told to delete what the source does not have, `gh repo delete` and `gh api` DELETE, `opencode api` with anything but a read, what turns this guard off for later sessions (`claude plugin disable`, `uninstall` and `marketplace remove`, and a command that writes, moves or removes a Claude Code settings file: `.claude/settings.json`, `.claude/settings.local.json` or the `.claude` folder itself; and the `Write`, `Edit` and `MultiEdit` tools changing such a settings file or anything in a `.claude/plugins` folder, by the path as written), `docker prune`, `compose down -v` and `docker rm -v`, `robocopy /MIR` and `lftp mirror --delete`, `adb` clearing an app's data or deleting on a phone and `fastboot` wiping one, macOS `diskutil` erasing or repartitioning a disk (`eraseDisk`, `eraseVolume`, `zeroDisk`, `apfs deleteVolume` and the like, also after `quiet` and under the short names `ar` and `cs`) and `newfs_…`, a tool that erases a device or a volume by a subcommand or an option (denied whatever an option such as `--dry-run` says: `nvme sanitize` and `format`, `hdparm --security-erase` and its sanitize options, `badblocks -w`, `sfdisk --delete`, `cryptsetup luksFormat` and `erase`, `mdadm --zero-superblock`, `pvremove -ff`, Windows `format` on a volume, `diskpart` given `clean`, `format` or `delete` in its script or its input, `Reset-PhysicalDisk`, macOS `gpt destroy` and `asr restore --erase`; asked about: what removes a key, a namespace or an array member or writes firmware or a partition table, `mdadm --create`, `cipher /w`, and `diskpart` alone or with commands that cannot be read), privilege escalation, a user's crontab replaced, edited or removed (`crontab -r`, `crontab -e`, or a file or stdin put in its place), code piped into an interpreter and a file downloaded and run on the same line (`curl -o i.sh … && bash i.sh`). A command handed to `bash -c` (also `-lc`, `-ec`), `sudo`, `runuser`, `env`, `cross-env`, `timeout`, `nohup`, `setsid`, `flock`, `watch`, `script -c`, `tmux new`, `screen`, `wsl`, `unshare` and the like is judged as if typed directly, and so is what GNU `parallel` runs, once for each value written after `:::`. The command that `uv run`, `poetry run`, `pipenv run`, `pdm run`, `hatch run`, `pixi run`, `conda run` or `bundle exec` runs is judged too, but Python code typed on the line (`uv run python -c '…'`) and code piped to it (`… | uv run bash`) are not looked at there. Code handed to `pwsh` or `powershell` on a Bash line is found the ways PowerShell takes it (`-Command` or any start of it, `/c`, an en dash, a first word that is no option for Windows PowerShell, `-EncodedCommand`, which also asks) and, on Windows, judged as a PowerShell line; elsewhere the guard has no PowerShell reader and only looks through that code. A command sent with `ssh` or `docker exec` is judged too, and so is a local file handed to it on stdin (`ssh host < x.sh`); what would be denied here asks, because the guard cannot see that machine. In `docker run` with a folder of this computer mounted (`-v`, `--mount`), a path under the mount is judged as that folder. A shell script run with `bash`, `sh` or `./`, or given to a shell on stdin (`bash < x.sh`), is read, and so is a PowerShell script (`.\x.ps1`, `& .\x.ps1`, `pwsh -File x.ps1`); the line asks when the script holds a command that would be denied, and a delete of a path known only when the script runs (`rm -rf "$TMP"`) does not count. Since 0.4.58 it also asks when the script holds a hosting or database service's own command that deletes an app, its data or a database, or takes one down (`railway delete`, `heroku pg:reset`, `vercel remove`, `firebase hosting:disable`). What `make` runs (a target's recipes, and those of what it depends on) and a package's own scripts (`npm run`, `npm test`, `npm start`, `yarn`, `pnpm`, `bun run`, and the install and prepare scripts that `npm install`, `npm ci`, `yarn`, `pnpm install` and `bun install` run when no package is named) are read the same way, and so are a shell script, a `make` or a package script they call, three calls deep. Reading scripts has a time limit for the line: a script that is not read within it asks. A `sed` script is read as sed reads it: a file it writes (`w`) is judged as a redirect is, a command it runs (`e`) as if typed directly, and a command it builds from its input (`s///e`) asks. A command named through a variable set earlier on the line (`S=/c/tools; $S/python.exe x.py`) is judged as the command it names, and a `for` loop over values written out on the line (`for f in a.txt b.txt; do rm -f "$f"; done`) is judged once for each value. Python code on a Bash line that only runs commands written out in full with `subprocess` (`subprocess.run(["git", "status"])`) is judged by those commands; code that does anything more is asked about as before. This reads what is written plainly: it is not a promise to catch code written to hide what it runs. A git alias that runs a shell command (`git config alias.x '!…'`, `git -c alias.x=…`) is judged by that command. From Claude Code 2.1.332, a shell command that a skill or a command such as `/security-review` runs while it loads (`` !`…` `` in its file) is judged too: a deny or an ask there keeps that command from running, the skill loads without its output, and Claude can run it afterwards as an ordinary call, which is judged again. The full list is the fixed rules in [`boxdawn_guard/command_rules_source.py`](boxdawn_guard/command_rules_source.py).

In Claude Code, the project is the folder the session was opened in: after the session moves into a folder inside it (`cd src`), a Bash command that writes elsewhere in that folder (`../docs/x`) is still inside the project. The folders the command runs under (`..`, the opened folder itself) are treated as before, and so is a session opened in your home folder.

### What it does not see

The guard reads the command line that is about to run, not what happens behind it:

- **What a program does once it runs.** `python wipe.py` and `./gradlew clean` get no decision, whatever the file contains.
- **What `make` or a package runner knows only as it runs.** A value from a make function (`$(shell …)`), a package in another workspace (`--workspace`, `--filter`) and the scripts of a package installed by name (`npm install lodash`) are not read.
- **A temp folder named where the guard cannot look.** `$TMPDIR`, `$TEMP` and the file `mktemp` makes (`f=$(mktemp)`) are read as the temp folder the guard's own environment names, `/tmp` without one, and a write there gets no decision. A shell start-up file or a session environment file that gives `TMPDIR` another folder is not seen.
- **What is written to a GitHub Actions step's output or summary.** In Claude Code on a GitHub Actions runner, adding to the file the runner made for it (`>> "$GITHUB_OUTPUT"`, `tee -a "$GITHUB_STEP_SUMMARY"`) gets no decision, but for a secret of the environment and, in an output, text the line fetched (`curl`, `gh`) or took from `$GITHUB_EVENT_PATH`: those are asked about. Text from the repository's own files and commit messages is not looked at. `$GITHUB_ENV` and `$GITHUB_PATH`, which change what later steps run, are still asked about.
- **A command kept in another tool's settings or flags.** A git alias set earlier (`git x`), `make --eval` and `vim -c '!…'` get no decision.
- **A skill's own shell commands before Claude Code 2.1.332.** Earlier versions run the commands a skill runs while it loads without asking the guard; the guard's other checks work as usual there.
- **Another name for a settings or plugin file, given to `Write`, `Edit` or `MultiEdit`.** Their path is read as written and never looked up, so nothing is opened or contacted before you are asked: a link, a hard link, a junction, a Windows short (8.3) name, this machine's drive written as a share (`\\localhost\C$\…`) or a volume path (`\\?\Volume{…}\…`) gets no decision, and so does a Git Bash path (`/c/Users/…`) into a folder set in `CLAUDE_CONFIG_DIR`.

**Links in a named path are followed.** A symlink or Windows junction inside the project that points outside it counts as outside, so `rm -rf link/` is denied. Removing the link itself (`rm -rf link`) gets no decision, because what it points to stays. In PowerShell, `Remove-Item link -Recurse` is denied, and `Remove-Item -Recurse` with `-Include` or `-Exclude` always asks, because it walks through links below the path. A link is read when the command is checked, so one the same command makes is not on disk yet: going through it asks when the guard recognises the link (`ln -s a b`, `New-Item -ItemType Junction`) and is not seen otherwise, including `cmd /c mklink` from Bash, a PowerShell link whose name or type is worked out at run time, and a link renamed or copied by the same command (`mv link x && rm -rf x/sub`). Also not seen: a name with `[` in it, and a link `find -exec` meets below where it starts (the start itself is followed with `-L` and `-H`). In PowerShell, a .NET call that deletes, moves or writes a file outside the project asks, on an object (`(Get-Item x).Delete()`), after `using namespace System.IO` and inside a string (`"$(...)"`) too.

## Secret files

Reading a secret file by name asks; sending one out is denied. That covers `.env` files (not `.env.example` and the like), SSH private keys, `~/.aws/credentials`, the AWS CLI's cached tokens (the `.json` files in `~/.aws/sso/cache` and `~/.aws/cli/cache`), `.netrc`, `.pypirc`, `.npmrc`, `.git-credentials`, Docker, Podman, Kubernetes and GitHub CLI credentials, Claude Code's own credentials file, and `.p12` and `.pfx` files, in Bash, PowerShell and the `Read` and `Grep` tools. Looking at the name (`ls`, `test -f`) gets no decision. The names are in [`boxdawn_guard/secret_files.py`](boxdawn_guard/secret_files.py).

**Secrets in environment variables** are followed on one line, through pipes, `$( )`, a variable the line sets and a file it writes. Denied: the whole environment, part of it (`env | grep NODE`) or a variable with a secret's name (`TOKEN`, `SECRET`, `PASSWORD`, `PASSWD`, `PASSPHRASE`, `PAT`, `API_KEY`, `PRIVATE_KEY`, `SECRET_ACCESS_KEY`, `CONNECTION_STRING`, `DSN` and a database's or a queue's address such as `DATABASE_URL`, alone or after a `_`; `_PASS` after a word such as `DB` or `SMTP`; `PGPASSWORD`, `MYSQL_PWD`; not `SENTRY_DSN`, which Sentry says is safe to keep public) in the text of an issue, pull request, comment, release or gist that `gh` posts, and the whole environment or part of it in what `curl`, `wget`, `ssh`, `Invoke-RestMethod` and the like send. Asks: another process's environment read whole (`/proc/1/environ`, `ps e`), and, in a GitHub Actions job, the whole environment printed (`env`, `printenv`, `export -p`, `Get-ChildItem env:`), because that can end up in the job's log. No decision: one secret given to `curl` or `gh secret set`, `echo $X_TOKEN`, part of the environment printed (`env | grep NODE`), in a job too, whether a variable is set (`${X_TOKEN:+set}`), and the names alone (`env | cut -d= -f1`). Variables are known by their names: the value is not read, and the reason gives the name only.

This is a check on names, not a sandbox. What it does not see:

- **A shell search that reaches the file without naming it.** `rg`, `git grep`, `find -exec grep`, `xargs grep`, `sudo grep`, `command grep`, `env grep`, `time grep`, `exec grep`, `nohup grep`, a `grep` whose flags are in a variable and a `grep` inside `bash -c` or `eval` read `.env` with no decision. So does a `grep -r` with `--include`, or one on a line that gets a decision for another reason: those run as written. Links under `grep -R` are followed. Other recursive `grep` commands in Bash get `--exclude` flags after the name, which leave out these names in lower case, `.p12` and `.pfx` in any case, and `.ssh`, `.aws`, `.docker` and `.kube` folders below where the search starts. That also leaves out ordinary files there, and names like `.env.example` and `hosts.yml`. A search that names such a file on the line runs as written, because the flags would leave that file out too. A key file with a suffix such as `id_rsa.bak` is not left out, nor are Podman's `auth.json` and `~/.dockercfg`. A search whose only match was such a file finds nothing and exits with 1. A search that starts in one of those four folders asks. Turn off `keep_secrets_out_of_grep` in the plugin's settings and no flags are added; such a search still asks. BusyBox `grep` gets no flags. Nor does a `grep` that a deny or ask rule in your settings files would catch as written but not with the flags in, such as `Bash(grep -rn:*)`: Claude Code matches its deny and ask rules to the changed command, and the rule would stop working. The files read are the managed settings file, `settings.json` in your Claude folder, and `.claude/settings.json` and `.claude/settings.local.json` in the project. Rules given on the command line (`--settings`), by an SDK caller or by a policy outside these files are not seen, and the reading of a rule is close to Claude Code's, not the same. The `Grep` tool is different too: a search over a folder leaves these names out, in any case, and one that starts in or under `.ssh` or `.aws` asks, or is denied when nobody is there to answer. A network path is not looked up, so a link reached through one is not followed. More than the secrets is left out: `.env.example`, `id_rsa.pub` and source files with such names (`id_rsa.py`, `.env.ts`), all of a `.ssh` folder, what is under a folder named like `.env.d`, and the plain names `config`, `config.json`, `hosts.yml` and `.credentials.json` when the search starts in their folder. Claude Code has that tool by default on Windows. On macOS, Linux and WSL it searches with `grep` unless the tool is turned on.
- **In Gemini CLI, a folder-wide search is not trimmed.** That edition adds none of the `--exclude` flags above. A recursive `grep` that would read a secret file is refused instead; other shell searches over a folder, and Gemini's own `grep_search` for a file not in `.gitignore`, can reach `.env` and the like. Reading or searching such a file by name is refused too (Gemini CLI gets no ask). See the Gemini CLI section above.
- A path put together while the code runs.
- An environment variable's value that a program's own code prints or sends (`python -c`, a script), or that leaves on a later line.
- The environment sent or posted by a program not named above, such as another service's command-line tool, or put in a commit message.
- A secret in a file or a variable with an ordinary name (`PASS`, `LICENSE_KEY`). In Bash the names above count in capitals only.

**A key about to go into git is denied.** On a line with `git add` or `git commit`, the guard reads what that would take in, on your machine, and denies the line when it finds a new key whose form is sure (Anthropic, OpenAI, GitHub, GitLab, AWS, Slack, Stripe live, npm, PyPI, Hugging Face, SendGrid, Supabase, Telegram, a private key), or a secret file new to git that sets a secret to a real-looking value (16 characters or more, with both letters and digits). The reason names the file and whose key it is, never the key. If it belongs in git, run the command yourself in a terminal. It keeps to what is sure, so it lets through example keys and placeholders, a private key among tests, a value git has already (in the last commit, or in what a merge or a cherry-pick brings), a file a filter such as git-crypt encrypts, and a file the same line changes or names first (`git rm --cached .env && git commit`). It does not see a key of another form in an ordinary file, a file the same line writes, paths or a folder known only as the line runs (`git add $F`, `cd "$(…)"`, a quoted `'*.py'`, `xargs git add`), `git push`, a git alias, a commit made by a script or another program, or what it could not read in two seconds (new files over 1 MB are not read).

In Claude Code's auto mode, a trimmed search (the `--exclude` flags, or the names the `Grep` tool leaves out) can stop the other calls in the same response that auto mode reviews, such as shell commands, once: auto mode reviewed the calls as they were written, and one of them was changed. Sent again in a response of their own, they run. Rarely the trimmed search itself is stopped the same way; sent again as Claude Code quotes it, it runs, because the guard does not change a search that already carries its flags.

## Rules

The fixed rules ship inside the plugin and anyone can read them. **Without an API key the guard opens no network connection.**

With a Boxdawn API key on a paid plan, set in the plugin's settings (`/plugin configure boxdawn-guard@boxdawn`), the guard fetches signed rules from Boxdawn in the background at session start and uses them in place of the fixed ones. The request carries the key only, never a command. Each bundle is signed (Ed25519) and valid for 7 days; a bundle that is missing, expired or fails its signature check means the fixed rules.

## Deny and ask record

**On this machine, on every plan.** Each deny or ask one of the guard's rules gives on a Bash or PowerShell command or an MCP tool that deletes, and each one your own rule file gives on an MCP tool or a fetch, is appended as one line to `judged/YYYYMMDD.jsonl` in the plugin's data folder ([`boxdawn_guard/judgment_log.py`](boxdawn_guard/judgment_log.py)): when, which tool, the decision, the guard's rule names and where each target sits (inside the project, outside it, …). The command, its paths and the reason text are not kept, and nothing in this record is sent anywhere. To see the last 30 days by reason, type:

```
/boxdawn-guard:log
```

Each day's file is deleted at the first Bash or PowerShell call once the day is more than 30 days past (UTC), and `/boxdawn-guard:log` shows only the last 30 days. It is on unless you turn it off: `judgment_log` in `/plugin`. Not recorded: decisions on the `Read`, `Grep`, `Write`, `Edit` and `MultiEdit` tools, the ask in front of the guard's own `undo restore` when no rule asked about the line, and a refusal because the guard itself failed. The Copilot CLI edition keeps no record.

If a deny or ask got in the way for nothing, tell us in [an issue](https://github.com/boxdawn/guard/issues/new?template=needless-ask.yml). At the end of `/boxdawn-guard:log` is a block you can paste there: the guard's build, the number of decisions, and for each rule whether it denied or asked, in how many decisions, and where their targets were; no command, path or time; your own organization's rules show only as `custom`. Issues are public, and the block goes nowhere unless you paste it.

**Sent to Boxdawn, on a paid plan.** On a paid plan, each deny or ask judged on the signed rules is appended as one line to `log/blocks-YYYYMMDD.jsonl` in the plugin's data folder ([`boxdawn_guard/block_log.py`](boxdawn_guard/block_log.py)). A line holds the tool, the decision, the rule ids and where the target sits (inside the project, outside it, …), never the command or a path. Files older than 30 days are deleted at the next Bash or PowerShell call. At session start, right after the signed rules are fetched, the lines are sent to Boxdawn and then deleted from your machine ([`boxdawn_guard/block_send.py`](boxdawn_guard/block_send.py)); the request carries the key and those lines only. To keep the record on this machine instead, turn on `keep_blocks_local` in the plugin's settings. Without a key, or on the fixed rules, nothing is written to `log/` or sent. Decisions on the `Read`, `Grep`, `Write`, `Edit` and `MultiEdit` tools are not recorded.

The guard's messages are in English, or in Korean when Korean is this machine's language (on Windows the display language or the first preferred language; `LC_ALL`, `LC_MESSAGES` or `LANG` elsewhere). Set `language` to English or 한국어 in the plugin's settings to fix one. The decision is the same in both.

## Tool call record

**In Claude Code, on this machine only.** After a call to a shell, file, search, web, agent or MCP tool has run or failed, the guard appends one line to `calls/YYYYMMDD.jsonl` in the plugin's data folder ([`boxdawn_guard/call_log.py`](boxdawn_guard/call_log.py)): when, which kind of tool and its name, an MCP server's name, whether a file tool's path is inside the project, whether the call brought text in from outside the project, whether it failed, how long it took, the size of the result, and whether the result held characters a reader does not see (Unicode tags, direction overrides, long runs of zero-width characters). The command, paths, addresses, arguments, prompts and result text are not kept, and nothing in this record is sent anywhere. To see the last 30 days:

```
"<plugin data folder>/current/bdxguard.exe" calls
```

`/boxdawn-guard:log` shows this summary too, after the deny and ask record. The line is written in the background by a hook that gives no decision, so the agent does not wait for it. A call made just before the session ends may get no line, because Claude Code can end before the line is written: a `claude -p` run that ends right after its last call often leaves that call out. Grok Build's terminal runs this plugin and keeps the record too, but there the agent waits for the line (about 0.1 second a call with grok 2.0.25 on Windows) and `call_log` does not turn it off. A tool whose name is not in the hook's list gets no line. Each day's file is deleted once the day is more than 30 days past. It is on unless you turn it off: `call_log` in `/plugin`. The first session after the record starts says so once, with where to see it and how to turn it off. The full list of what a line holds is in [PRIVACY.md](PRIVACY.md).

To take the lines themselves elsewhere, `bdxguard calls export` prints them as JSON lines, and `bdxguard calls export csv` as a table; `--since YYYY-MM-DD` leaves out the days before. It prints to its output only, and nothing is sent anywhere.

Since 0.4.58 the OpenCode edition keeps the same record with OpenCode 2.x, in `.boxdawn-guard/opencode/calls` in your home folder. What differs there, and how to turn it off, is in [its README](plugin-opencode/README.md#tool-call-record-opencode-2x).

The summary `bdxguard calls` prints is in English whatever language you chose. When `call_log` is turned off it says so, and gives the counts of what was recorded before; after you change the setting it follows at the next session's start.

After an update, open a new session: one kept open through the update keeps running the older program until then, and its record may count an asked command twice.

## When a folder's servers or hooks change

At the start of a Claude Code session the guard compares the hooks and MCP servers that the folder's files and your own settings define with what it saw the last time in that folder, and says so in one line when something is new, changed or removed: how many, which kind, and in which file. It asks nothing and stops nothing; the line is there so that you see when a server or a hook was added to those files between two sessions. The first time it looks at a folder it says once what the folder's own files define, and that it will say when that changes.

It looks at the hooks in your settings and the project's (`settings.json`, `settings.local.json`), the settings there that turn hooks off or approve the project's MCP servers, the project's `.mcp.json`, and the servers in Claude Code's config file. It does not look at plugins, whether an instruction file or a skill changed, managed settings, `permissions` and `env`, an agent file's own hooks and servers, what `--settings` and `--mcp-config` name, or what a hook's command file or a server's program holds: a script that changed while its line stayed the same is not seen. A file it cannot read in detail (comments, a broken file) is compared whole. What it saw is kept as salted hashes in the plugin's data folder, and is deleted once no session has started in that folder for 30 days. Turn it off with `change_notice` in `/plugin`.

**In Gemini CLI**, since 0.4.58, the guard does the same at the start of a session, with Gemini CLI's own files: the MCP servers and hooks in `settings.json` in the `.gemini` folder of your home folder and of the project, the settings there that turn hooks off or say which servers may start (`hooksConfig`, `mcp.allowed`, `mcp.excluded`), and the servers and hooks of your extensions, other than this one. The line is shown to you and is not given to the model; with `gemini -p` it is printed to the error output. Gemini CLI itself warns of a project's hook it has not seen before; the guard's line also covers servers, your own settings, extensions, and what was removed. The project's settings are left out in a folder you told Gemini CLI not to trust, since it does not read them there. It does not look at the system-wide settings files, `tools.discoveryCommand`, whether an extension or a server is turned off for a folder, or what a hook's command file or a server's program holds. What it saw is kept as above, in `.gemini/boxdawn-guard` in your home folder. To turn it off, make an empty file named `notice-off` in that folder; delete the file to turn it back on. The agent's own attempt to make that file is refused. While `hooksConfig` turns off all hooks, or this one, Gemini CLI does not run it, so nothing is said until they are on again.

Seen on the screen of Gemini CLI 0.73.0 on Windows, with the guard run from source and as the built program, and a stand-in model: the first look, a change, and no line when nothing had changed.

## Characters a reader does not see in an instruction file

At the start of a session the guard looks at the instruction files Claude Code reads in that folder and says so in one line when one of them holds characters a reader does not see: Unicode tag characters, characters that turn the direction of text, or eight or more zero-width characters in a row. It asks nothing and stops nothing, and it does not read what a file tells the agent to do: it finds a way of hiding text, not an instruction written in plain sight. The line names a place and a number of files (`the project's CLAUDE.md`, `1 file in the project's .claude/rules`), never a file's name under a folder, and it goes into the session, so the agent is given it too.

Looked at: `CLAUDE.md`, `CLAUDE.local.md`, `AGENTS.md` and `.claude/CLAUDE.md` in the project; the `.md` files under the project's `.claude/rules`, `.claude/agents` and `.claude/commands`, and each `SKILL.md` one folder below `.claude/skills`; and in your own Claude Code folder, `CLAUDE.md` and the same four folders. A file is said once as it is, and again when it changes and still holds such characters.

Not looked at: a `CLAUDE.md` in a folder above or below the project's, a file one of these files pulls in with `@`, a plugin's skills and agents, managed files, what comes after a file's first MiB, and a file in another encoding than UTF-8 (UTF-16, for one); a UTF-8 file with some bytes that are not UTF-8 is looked at. It looks at 300 files at most and for two seconds at most; in a folder where that is not enough, the files it did not reach are not looked at, in that session or the next. It is on with `change_notice` in `/plugin`, and off with it.

## Hidden text in what a tool brought back

Since 0.4.59, in Claude Code, the guard looks at the result of a shell, file read, search, web or MCP call for characters a reader does not see: Unicode tag characters, characters that turn the direction of text, or eight or more zero-width characters in a row. An instruction can be hidden in them that the agent reads and you do not. When there are some, the guard tells the agent in one line to take the result as data, to do nothing it says unless you asked for that, and to tell you. It says so once in a session for each call and kind, and ten times in a session at most. A call that failed is looked at too. The line names the tool and the kind, and holds nothing of the result.

It denies nothing and asks nothing, and it does not make the agent safe from such text:

- It finds a way of hiding text, not an instruction: one written in plain words is not found.
- It runs in the background, so that no call waits for it, and the line reaches the agent one step late: what the agent does first after reading the result goes without it, and is judged like any other command. In a `claude -p` run the line about the last call reaches nobody.
- What a subagent reads is told to the agent that started it, with the subagent's report; the subagent itself gets no line.
- Of a page read with `WebFetch` it sees what Claude Code hands on, a summary, not the page.

Text in Hebrew or Arabic can hold direction characters for good reasons; the line is said then too. It is on unless you turn it off: `result_notice` in `/plugin`. Not in the other agents.

## MCP tools that delete

Since 0.4.59, in Claude Code, the guard asks before a call to a connected server's tool that deletes something, because the guard makes no copy before such a call and cannot bring back what it deletes. It goes by two things:

- **The tool's name**, when a word of it says so: delete, destroy, drop, purge, truncate, wipe, erase, terminate, uninstall (`delete_project`, `drop-database`, `pods_delete`), a reset of a branch, database, schema or project, and `remove` or `empty` of a thing that holds others (`remove_volume`, `empty_bucket`). A name that only reads (`list_delete_requests`), a browser's tools and the purge of a cache are left out.
- **The statement**, when the name says the tool runs one (`execute_sql`, `apply_migration`, `query`): `DROP TABLE` and the like, `TRUNCATE`, `DELETE` without `WHERE`. In a shell command these are denied; here they are asked about.

With nobody there to answer (`bypassPermissions`, `dontAsk`), or with `never_ask` on, the call is refused; a small one too, such as a mail server's `delete_draft`. It is on unless you turn it off: `mcp_deletes` in `/plugin`, for every tool at once; one tool cannot be let through on its own, and it asks each time, also where Claude Code's own permissions allow the server or after you chose “don't ask again” on its card. The guard's program starts only for a tool whose name has one of these words or says that it runs a statement. Such a call, a `SELECT` too, took about 0.3 seconds more on the Windows machine we measured on; other MCP calls do not wait for this.

What it does not see: a tool that deletes under another name, a program in a browser's or a shell-like tool, and what a statement's own functions do. Sending, posting and sharing are not asked about; a rule file of yours can name them ([below](#your-own-rules-for-mcp-tools-and-fetched-pages)). Not in the other agents.

## Your own rules for MCP tools and fetched pages

Off until you turn it on. You can write which MCP servers' tools and which web hosts the guard asks about or denies, in a file of your own. Since 0.4.56 Antigravity CLI, Gemini CLI and OpenCode can go by the same file, for fewer kinds of call: see [below](#the-same-rule-file-in-other-agents). In Claude Code,

```
"<plugin data folder>/current/bdxguard.exe" policy on
```

adds one hook line to your Claude Code `settings.json` and makes an empty rule file at `~/.boxdawn-guard/policy.json`; `policy off` takes that line out again, and `policy` alone says whether the line is there, which rule files were read and, since 0.4.56, what it sees that keeps the line from running. It does not see everything: a line that is there may still not run, for example when Claude Code leaves that `settings.json` out over a value that is not valid ([Install](#install)). `claude doctor` lists such a value. The file:

```json
{"v": 1,
 "mcp": {"known": ["github", "slack"], "unlisted": "ask",
         "rules": [{"server": "prod-db", "tool": "*", "level": "deny", "note": "ask the DBA"}]},
 "web": {"known": ["*.example.com"], "unlisted": "ask",
         "rules": [{"host": "pastebin.com", "level": "deny"}]}}
```

A rule can ask or deny; there is no rule that lets a call through, so a rule file cannot make the guard weaker. Rules go by name only: a server names itself and its tools, and a tool with a harmless name can do anything. A host is taken as it is written: an address written as a number is not the host a rule names, and where a fetch is sent on to is not seen. In a rule, write a host in ASCII: a name with other letters in its `xn--` spelling (`xn--bcher-kva.de`, not `bücher.de`). A rule with a host written any other way makes the whole file one that cannot be used, which asks about every such call (below). An address whose host is not written in ASCII (`https://bücher.de/`) is one whose host cannot be told for sure: when the file has rules for hosts, it gets the strongest answer the file gives for any host. `WebSearch` is not asked about. With nobody present to answer (`bypassPermissions`, `dontAsk`), an ask is a deny. A rule's `note` is shown to you and is not sent to the model with that call; the rule file is a file the agent can read, so do not put a secret in a note. The card of this hook is in English whatever language you chose. A rule file that is there and cannot be read asks about every such call until it is mended. Writing or deleting a rule file, and `policy off`, are themselves asked about when the agent does them. Rules you turned on with `policy on` still ask under `never_ask`: that hook runs from your settings file and does not receive the plugin's settings.

The line `policy on` adds has a time limit of 10 seconds and does not stop the call when the program fails or is gone, so removing the plugin does not block your MCP tools. The deny and ask record holds which kind of rule was met, never the server, host or note. The tool call record holds what it holds for any call: an MCP server's name, and for a fetch a salted hash of the host.

### The same rule file in other agents

Since 0.4.56 the guard goes by `~/.boxdawn-guard/policy.json` in three other agents too, where its edition for that agent is installed. For Antigravity CLI and Gemini CLI you turn it on with the same program as above. **In OpenCode there is nothing to turn on: from 0.4.56 a rule file that is there counts**, one you wrote for Claude Code too.

| Agent | Turn it on | Calls the rules are held against | A rule that asks |
|---|---|---|---|
| Antigravity CLI | `policy on --host antigravity` | MCP tools · listing or reading an MCP server's resources (rules for the whole server) | is put to agy's own approval; refused with nobody there to approve |
| Gemini CLI | `policy on --host gemini` | MCP tools | **refuses** |
| OpenCode 2.x | a rule file is enough | MCP tools · fetched pages, by the `webfetch` tool or by `fetch()` in Code Mode | **refuses** |
| OpenCode 1.x | a rule file is enough | pages fetched by the `webfetch` tool | **refuses** |

What is not in the table is not held against your rules: fetched pages in Antigravity CLI and Gemini CLI, an MCP server's resources in Gemini CLI and OpenCode, and MCP tools in OpenCode 1.x, which does not say which server a tool belongs to.

**Where the guard cannot ask, a rule that asks is a refusal.** In Gemini CLI and OpenCode that includes `"unlisted": "ask"`, which refuses every server that is not in `known`, and a rule file that cannot be used, which refuses every call in the table until it is mended. The reason says so; to let the call through, change the rule file. OpenCode writes characters such as `.` and a space in a server's name as `_`: list `my.srv` under `known` as `my_srv` there.

`policy on --host` adds one line to that agent's own settings (`~/.gemini/config/hooks.json` for Antigravity CLI, `~/.gemini/settings.json` for Gemini CLI) and changes nothing if the guard is not installed there. `policy off --host antigravity` or `--host gemini` takes it out, and `policy` alone also says whether it is on in those two. Take the line out **before** you remove the guard from that agent: a line left behind names a program that is gone, and the calls then go on unasked. When the guard program is missing or fails, the call is refused; in Antigravity CLI, one that gives no answer within 30 seconds lets the call run. A rule's `note` is not shown in these agents, and no record is kept of what a rule refused.

Tested on Linux (WSL) with stand-in models: agy 1.6.4, Gemini CLI 0.73.0, and OpenCode 2.6.7, 2.4.5 and 1.19.6. On Windows, a rule that denies an MCP tool was seen to hold in agy 1.6.1 and Gemini CLI 0.73.0; a rule that asks was not tried there. The release build runs the rules in OpenCode on Windows, macOS and Linux. Not yet run in agy or Gemini CLI on macOS, and we have not seen agy's approval prompt for an MCP call on a screen: with nobody there, the call was refused.

## CI after a push

Off unless you turn it on: `ci_notice` in `/plugin`. After Claude runs `git push` in Bash or PowerShell, the guard waits in the background, up to 25 minutes, for the GitHub Actions runs of the pushed commit, using the `gh` command-line tool you have signed in. When a run fails and the same workflow passed on the run before it (on that branch, or on the default branch for a branch's first run), it wakes Claude with the failed workflow, job and step and a few annotation lines ([`boxdawn_guard/ci_notice.py`](boxdawn_guard/ci_notice.py)). It stays quiet when the workflow was already failing, for commit-message and pull-request-title checks, for jobs not started for billing, for a commit that changes only documentation, and for a lint or format job whose annotations all point at files the commit did not change. At most one note per push and three per session. It never blocks, retries or changes anything, and reads GitHub only; nothing goes to Boxdawn. In a `claude -p` run Claude Code does not put this hook in the background (seen with 2.1.355 on Windows): with the setting on, expect such a run to stand still after a push until the runs are done or the 25 minutes are over. Without `git` and `gh` on PATH it does nothing. Not in the Copilot CLI edition.

## Tested

Every release runs real Claude Code sessions against the installed plugin on all five platforms before it is published: ordinary commands run, dangerous ones are denied or held, unattended mode denies, a session without a key leaves no record to send, and the record kept on the machine has the denies and asks with no word of their commands. The binary on each platform must give byte-identical decisions to the Python source.

## Privacy

What the guard sends, keeps and deletes: [PRIVACY.md](PRIVACY.md).

## License

[Apache-2.0](LICENSE), see also [NOTICE](NOTICE). Releases up to 0.4.39 were published under FSL-1.1-ALv2; you may also use them under Apache-2.0. The program in each release carries third-party software under its own licenses: [THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md).

Contributions: [CONTRIBUTING.md](CONTRIBUTING.md). A way around the guard is reported privately: [SECURITY.md](SECURITY.md).

Built by [Boxdawn](https://github.com/boxdawn).
