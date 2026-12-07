# Boxdawn guard for OpenCode

Judges each shell command before OpenCode runs it, with the rules of [Boxdawn guard](https://github.com/boxdawn/guard): what the guard denies is refused with its reason, which the model reads.

Add it to your OpenCode config (`opencode.json`):

```json
{ "plugins": ["@boxdawn/oc@latest"] }
```

OpenCode 1.x reads the key `plugin` instead of `plugins`. Keep `@latest`: with the bare name OpenCode stays on the version it first installed. A pinned version (`@boxdawn/oc@0.4.36`) stays too, and gets no fixes.

npm installs the guard program for your OS and CPU with it, as `@boxdawn/oc-<os>-<cpu>`: Windows x64, macOS arm64 and x64, Linux x64 and arm64 (glibc). Elsewhere every shell command is refused, as it is when the guard program cannot run or answers nothing in 30 seconds. If OpenCode cannot load the plugin at all, it runs commands without it, with only a warning in its log: so it does when it cannot reach npm to install the plugin the first time.

## What happens to a command

- OpenCode 2.x: what the guard asks about is asked of you, with the guard's reason as the request's name, even with `--auto` (and, by OpenCode's source, with the app's auto-approval). With nobody there to answer (`opencode run`), it is refused.
- A shell command an automation (`automation_create`) will run later, with nobody there, is judged when the automation is made: one the guard would ask about is refused.
- OpenCode 1.x cannot ask from a plugin. What the guard asks about is refused when nobody is there to approve (`opencode run` without `--interactive`, `serve`, or `--auto`, `--yolo`, `--dangerously-skip-permissions` on the command line), and otherwise goes on to OpenCode's own permissions; reading or sending a secret file is refused either way. Auto-approval turned on from the command palette while OpenCode runs is not seen.
- On Windows each command is judged under both the PowerShell and the Bash rules.

Only shell commands are judged. This edition has no settings, takes no snapshots and keeps no record.

Tested with OpenCode 2.4.5 and 1.19.6 on Windows and on Linux, installed by OpenCode from a registry on the test machine, with a stand-in model.

## License

[FSL-1.1-ALv2](LICENSE.md)
