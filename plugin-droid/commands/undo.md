---
description: Show the guard's snapshots of this project and the line that puts one back, to bring back files an earlier command deleted or changed.
---

[boxdawn-guard undo command]
The person asked for: [$ARGUMENTS]

Boxdawn guard keeps a snapshot of the project's files before each shell command. Help the person bring files back from one.

The guard has already put what you need into this conversation, in a note that starts with "Boxdawn guard undo": the snapshot list, the project folder and the line that restores a snapshot. Work only from that note. Do not run `undo list` yourself and do not look for the guard's program anywhere. If the note is not there, tell the person the guard's note is missing and stop.

If the person asked for `off` or `on`, the note says what the guard did: tell them in their language and stop. If they asked in other words to turn snapshots off or on, the note says nothing was turned off or on: tell them so, give them the exact command, and stop.

1. Each numbered row of the list is the project as it was just before the command shown on it. `NO SNAPSHOT` rows are commands that ran without one. One of them with a number such as `p3` still has the files its command named to delete or write over: `p3` in place of the number puts back those that are gone and nothing else, and with `--all` at the end of the line those that were written over too, so when that is the command that lost them, pick it. Show the person the rows that matter, in their language, and say which one you would pick and why. If they named what they lost (what they asked for, above), pick the row just before the command that lost it.
2. Ask the person which number to go back to.
3. Do not run the restore line yourself: Droid cannot put the guard's question to the person, so the guard refuses it. Give the person the restore line from the note, with their number in place of `<n>`, to run themselves in a terminal (on Windows, in PowerShell). Going back takes a snapshot of the state just before it, so a restore can itself be undone with the number it prints.

If the list says there are no snapshots, say so plainly. Snapshots are on by default; `/undo off` turns them off and `/undo on` back on. They cover files inside the project folder only, not its .git folder, node_modules and similar folders, Python virtual environments the project does not track, files over 50 MB, databases or anything outside the folder.
