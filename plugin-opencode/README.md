# Boxdawn guard for OpenCode

Judges each shell command before OpenCode runs it, with the rules of [Boxdawn guard](https://github.com/boxdawn/guard): what the guard denies is refused with its reason, which the model reads.

Add it to your OpenCode config (`opencode.json`):

```json
{ "plugins": ["@boxdawn/oc@latest"] }
```

OpenCode 1.x reads the key `plugin` instead of `plugins`. Keep `@latest`: with the bare name OpenCode stays on the version it first installed. A pinned version (`@boxdawn/oc@0.4.36`) stays too, and gets no fixes.

npm installs the guard program for your OS and CPU with it, as `@boxdawn/oc-<os>-<cpu>`: Windows x64, macOS arm64 and x64, Linux x64 and arm64 (glibc). Elsewhere every shell command is refused, as it is when the guard program cannot run or answers nothing in 30 seconds. If OpenCode cannot load the plugin at all, it runs commands without it, with only a warning in its log: so it does when it cannot reach npm to install the plugin the first time.

OpenCode 2.x turns a plugin off by its ID, and a project's own config counts: a repository with `"-boxdawn-guard"` in `plugins` (`opencode.json(c)` or `.opencode/opencode.json(c)`) runs without the guard. A change to a config while OpenCode runs, which OpenCode reloads, is asked about first (below). To keep the guard on in any repository, add it to the system config as well, which projects cannot override: `%ProgramData%\opencode\opencode.json` on Windows, `/etc/opencode/opencode.json` on Linux, `/Library/Application Support/opencode/opencode.json` on macOS.

## What happens to a command

- OpenCode 2.x: what the guard asks about is asked of you, with the guard's reason as the request's name, even with `--auto` (and, by OpenCode's source, with the app's auto-approval). With nobody there to answer (`opencode run`), it is refused.
- A shell command an automation will run later, with nobody there, is judged when the automation is made, by the `automation_create` tool or through OpenCode's HTTP API: one the guard would ask about is refused.
- OpenCode 2.7.0 and later: a Code Mode script that calls OpenCode's own API (`opencode:///api/...`) to change a project's settings, to run one of your `/` commands or to remove a worktree is asked about first. So is OpenCode's own tool that removes a worktree, when it is told to by force, in earlier versions of OpenCode 2 too, and `opencode api` in a shell command, unless it only reads.
- OpenCode 1.x cannot ask from a plugin. What the guard asks about is refused when nobody is there to approve (`opencode run`, `serve`, or `--auto`, `--yolo`, `--dangerously-skip-permissions` on the command line), and otherwise goes on to OpenCode's own permissions; reading or sending a secret file, and a change to an OpenCode config (below), are refused either way. Auto-approval turned on from the command palette while OpenCode runs is not seen.
- A command the model runs in another folder (`workdir`) is judged as going there from the folder OpenCode was opened in: deleting files of the folder above is refused as it is with `cd ..` first.
- On Windows each command is judged under both the PowerShell and the Bash rules.
- A file a patch deletes is judged as `rm` of that file. Outside the project, OpenCode 2.x asks you, and refuses it with nobody there; 1.x cannot ask, so it refuses it. A project file gets no decision. Run with 2.6.7, 2.4.5 and 1.19.6 on Linux, with a stand-in model and nobody there to answer.
- A change to an OpenCode config or to code OpenCode loads asks first, as a config can turn the guard off: an `opencode.json(c)` in any folder (OpenCode reads them from its folder up to the root), anything in a `.opencode/plugin(s)` or `tool(s)` folder, in the global and system folders their `config.json` and plugins, and the guard's own package. A path is read as written and where it leads on disk (a link, a Windows short name). A file edit (OpenCode 2.x: `write`, `edit`, `patch` and Code Mode's file writes; 1.x: `write`, `edit` and `apply_patch`) and a shell command that writes, moves or removes one are both judged, from the folder the command runs in, a glob for what it matches. OpenCode 2.x asks you, with `--auto` too, and refuses it with nobody there. 1.x cannot ask and lets edits through by default, so it refuses the change, and the reason tells you to make it yourself.
- Since 0.4.56 a rule file of your own (`~/.boxdawn-guard/policy.json`) counts here as soon as it is there, with nothing to turn on: in 2.x for MCP servers' tools and fetched pages, in 1.x for pages fetched by the `webfetch` tool only. A rule that asks is a refusal here. A change to the file by OpenCode's file tools is asked about first in 2.x; 1.x, which cannot ask, refuses it and tells you to make it yourself. The form of the file, and what it is not held against: [Your own rules](https://github.com/boxdawn/guard#your-own-rules-for-mcp-tools-and-fetched-pages).

Shell commands, the files a patch deletes and changes to OpenCode's config and plugin files are judged, and what your own rule file is about. This edition has no settings and keeps no deny and ask record.

Tested with OpenCode 2.4.5 and 1.19.6 on Windows and on Linux, installed by OpenCode from a registry on the test machine, with a stand-in model.

## Bring back files (OpenCode 2.x)

Before each shell command of the agent that the guard lets run, it saves a copy of the files in your project folder, `.env` and other ignored files too, on your machine, in `.boxdawn-guard/opencode` in your home folder. Shell commands from Code Mode and from subagents are included. It does the same before a patch that deletes a file of the project; the list shows it as `patch deleting <files>`. When the guard asks you about a command or such a patch, the copy is taken after you allow it, so what you changed while the question was open is in it. When the question is OpenCode's own (a permission you set to ask), the copy is from before it: what you change while it is open is in no copy, and the command stays in the list when you refuse it. A command run in a folder outside the project (`workdir`) says so in the list: that folder's files are in no copy. A shell line you type yourself gets no copy, and neither does any other file edit. OpenCode 1.x takes none. What a copy holds and leaves out, what it costs and when copies are dropped are as [the guard's README](https://github.com/boxdawn/guard#bring-back-files) says.

When a command has deleted or broken files, type `/boxdawn-undo` in OpenCode's TUI. The guard puts the list of copies, one before each command, and the line that puts a copy back into the session. OpenCode does not show that text on the screen: the agent reads it and tells you the list and the line. So the list (the start of each command, and the names of any files a copy left out) goes to the model you use, and the model answers once each time you type the command. The guard refuses the line when the agent runs it: type it yourself in a terminal. Putting a copy back saves the current state first, so it can be undone too.

The same without the agent, in a terminal. The guard program is the one npm installed beside the plugin, `bin/bdxguard` (`bdxguard.exe` on Windows) in `@boxdawn/oc-<os>-<cpu>`; the line `/boxdawn-undo` gives has its whole path:

```
<path>/bdxguard undo list <project folder>
<path>/bdxguard undo restore <n> <project folder>
<path>/bdxguard undo restore <n> <project folder> -- <file or folder>
```

The last line puts back only what it names. The one above it leaves a file that changed again after that command as it is, and names it; with `--all` at its end it puts that back too.

Snapshots are on unless you turn them off: `/boxdawn-undo off` leaves a file `undo-off` in that folder, and `/boxdawn-undo on` removes it. A change the agent makes in that folder is asked about or refused. `opencode run` runs no command: it sends the words to the model as text. Deleting the folder deletes the copies.

Measured with OpenCode 2.6.7 and 2.4.5 on Linux, with a stand-in model: the command, `off` and `on`, the agent's line refused, and files put back from a terminal. On Windows, with OpenCode 2.6.7 and a stand-in model: the command, a copy taken after an asked command was allowed, none for one that was refused, and files put back from a terminal; the same for a patch that deletes a project file. Not measured: macOS, and how a real model tells you the list.

## Tool call record (OpenCode 2.x)

Since 0.4.58, after a tool call has run or failed, the plugin appends one line to `calls/YYYYMMDD.jsonl` in `.boxdawn-guard/opencode` in your home folder: when, which kind of tool and its name, an MCP server's name, whether a file tool's path is inside the project, whether the call brought text in from outside the project, whether it failed, how long a shell command took, the size of the result, and whether the result held characters a reader does not see. The command, paths, addresses, arguments and result text are not kept; of a fetched page there is a salted hash of the host. Nothing in it is sent anywhere, and a day's file more than 30 days old is deleted when the first line of a new day is written: not while the record is off or OpenCode is not used. What a line holds is in [PRIVACY.md](https://github.com/boxdawn/guard/blob/main/PRIVACY.md).

It is on from the start. OpenCode gives a plugin no place to say so on the screen when it starts; what `/boxdawn-undo` puts into the session says whether it is on, and the agent is asked to tell you. To turn it off, make an empty file `calls-off` in that folder; delete the file to turn it on again. To see it, in a terminal, with the program of [Bring back files](#bring-back-files-opencode-2x):

```
<path>/bdxguard calls
<path>/bdxguard calls export csv
```

- Recorded: shell commands, `read`, `grep`, `glob`, `write`, `edit`, `patch`, `webfetch`, `websearch`, subagents, skills, and MCP servers' tools, from Code Mode too. A Code Mode script gets no line of its own; each `fetch()` in one that ended does.
- Not recorded: a call that was refused, by the guard or by a permission, and a tool that is not in this list. A `fetch()` that a permission refused, or that its script did not wait for, counts as failed.
- A shell command that ends with an exit code other than 0 counts as failed.
- OpenCode 1.x keeps no record.

Measured with OpenCode 2.6.7 on Windows, with a stand-in model: shell, file, search, web and MCP calls, a skill, a subagent, a failed one of each of shell, file and MCP, and `calls-off`; the same but for the skill and the subagent with 2.4.5. A line took about 2 ms to write there. Not run in OpenCode: `patch` and `websearch`, and this record on Linux and macOS.

## License

[Apache-2.0](LICENSE), see also [NOTICE](NOTICE). Releases up to 0.4.39 were published under FSL-1.1-ALv2; you may also use them under Apache-2.0.
