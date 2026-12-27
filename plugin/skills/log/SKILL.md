---
name: log
description: Show the guard's deny and ask decisions on this machine over the last 30 days, grouped by reason, and a summary of its record of tool calls. Part of the Boxdawn guard plugin, which keeps both records.
disable-model-invocation: true
allowed-tools: Bash("${CLAUDE_PLUGIN_DATA}/current/bdxguard.exe" log), Bash("${CLAUDE_PLUGIN_DATA}/current/bdxguard.exe" calls)
---

Boxdawn guard keeps a record on this machine of each command one of its rules denied or asked about. Show it to the person.

Run this with the Bash tool (or PowerShell, with `&` in front), with the path in double quotes exactly as written, and nothing else on the line:

`"${CLAUDE_PLUGIN_DATA}/current/bdxguard.exe" log`

Show the person what it printed, in their language: first the reasons that came up most and what each one is about, then the latest decisions. If they asked something about it ($ARGUMENTS), answer that from the record. Do not guess which command a line was: the record keeps no command, path or reason text, only when, which tool, the decision, the guard's rule names and where each target sat (inside the project, outside it, ...). Say so if they ask for the command.

Last, show the indented lines under "To share" exactly as printed, in a code block, not translated, and the link printed above them. Say in their language that if a deny or ask got in the way for nothing, they can paste that block into the linked GitHub issue, which is public, and that nothing is sent unless they do. Do not post it or open the link yourself.

Then run this the same way, by itself:

`"${CLAUDE_PLUGIN_DATA}/current/bdxguard.exe" calls`

It prints a summary of the guard's other record on this machine: the tool calls that ran, by kind of tool and by tool, with no command, path, address or result text. Show the person the counts it printed, in their language. If it says nothing is recorded yet, or that the record is turned off, say that plainly: this record is on by default and is turned off with `call_log` in `/plugin`.

If the first command says nothing was recorded, say so plainly: the record is on by default and is turned off with `judgment_log` in `/plugin`; Read, Grep, Write, Edit and MultiEdit decisions are not in it. If the program is not there, say so plainly: the program and the record come with the Boxdawn guard plugin, so this skill needs the plugin, installed as https://github.com/boxdawn/guard describes.
