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
- A change to an OpenCode config or to code OpenCode loads asks first, as a config can turn the guard off: an `opencode.json(c)` in any folder (OpenCode reads them from its folder up to the root), anything in a `.opencode/plugin(s)` or `tool(s)` folder, in the global and system folders their `config.json` and plugins, and the guard's own package. A path is read as written and where it leads on disk (a link, a Windows short name). A file edit (OpenCode 2.x: `write`, `edit`, `patch` and Code Mode's file writes; 1.x: `write`, `edit` and `apply_patch`) and a shell command that writes, moves or removes one are both judged, from the folder the command runs in, a glob for what it matches. OpenCode 2.x asks you, with `--auto` too, and refuses it with nobody there. 1.x cannot ask and lets edits through by default, so it refuses the change, and the reason tells you to make it yourself.
- Since 0.4.56 a rule file of your own (`~/.boxdawn-guard/policy.json`) counts here as soon as it is there, with nothing to turn on: in 2.x for MCP servers' tools and fetched pages, in 1.x for pages fetched by the `webfetch` tool only. A rule that asks is a refusal here. A change to the file by OpenCode's file tools is asked about first in 2.x; 1.x, which cannot ask, refuses it and tells you to make it yourself. The form of the file, and what it is not held against: [Your own rules](https://github.com/boxdawn/guard#your-own-rules-for-mcp-tools-and-fetched-pages).

Shell commands and changes to OpenCode's config and plugin files are judged, and what your own rule file is about. This edition has no settings, takes no snapshots and keeps no record.

Tested with OpenCode 2.4.5 and 1.19.6 on Windows and on Linux, installed by OpenCode from a registry on the test machine, with a stand-in model.

## License

[Apache-2.0](LICENSE), see also [NOTICE](NOTICE). Releases up to 0.4.39 were published under FSL-1.1-ALv2; you may also use them under Apache-2.0.
