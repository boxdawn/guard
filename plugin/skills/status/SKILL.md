---
name: status
description: Say whether the Boxdawn guard is on in a Claude Code session opened now, off, or cannot be told, with the reason. Part of the Boxdawn guard plugin.
disable-model-invocation: true
allowed-tools: Bash("${CLAUDE_PLUGIN_DATA}/current/bdxguard.exe" status *)
---

Tell the person whether Boxdawn guard is on in this project.

Run this with the Bash tool (or PowerShell, with `&` in front), with the path in double quotes exactly as written, the folder Claude Code was started in as the last word, in double quotes, and nothing else on the line:

`"${CLAUDE_PLUGIN_DATA}/current/bdxguard.exe" status "<project folder>"`

Show the person what it printed, in their language: in Grok, first that the answer is about Claude Code and that it cannot tell about Grok; then the answer, then the reason, then when it last ran. It has three answers: on, off, and cannot tell. Give the one it printed. Never turn "cannot tell" into on or off, and do not say that the guard is on in this session or another that is already open: the answer is about a session opened now.

If it says off or cannot tell, say what the reason names and stop there: do not change a settings file unless the person asks. If the program is not there, say so plainly: it comes with the Boxdawn guard plugin, installed as https://github.com/boxdawn/guard describes.
