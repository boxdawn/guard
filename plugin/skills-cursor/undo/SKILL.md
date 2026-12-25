---
name: undo
description: Show the guard's snapshots of this project and put one back, to bring back files an earlier command deleted or changed. Part of the Boxdawn guard plugin, which takes the snapshots.
---

Boxdawn guard takes a snapshot of the project's files before a shell command Grok Build runs, when it can (in a window with several folders, of the first one only). Help the person bring files back from one.

When this conversation began, the guard put a note into it that starts with "Boxdawn guard undo" and ends with one shell line. Run that line exactly as written: it prints the snapshot list, the project folder and the restore line. Do not look for the guard's program anywhere else and do not build the line yourself. If the note is not in this conversation, tell the person so and that a new conversation brings it, and stop; the note and the snapshots come with the Boxdawn guard plugin, so if it may not be installed, say that this skill needs it, installed as https://github.com/boxdawn/guard describes.

If the person asked to turn snapshots off or on: do not run anything. Only the person does that, and the guard refuses the line from you. Tell them to type, in a terminal of their own, the guard's program exactly as the note's line names it, followed by `cursor-undo off` (or `cursor-undo on`), and stop.

1. Each numbered row of the list is the project as it was just before the command shown on it. `NO SNAPSHOT` rows are commands that ran without one. Show the person the rows that matter, in their language, and say which one you would pick and why. If they named what they lost, pick the row just before the command that lost it.
2. When the person has chosen a row, run the restore line from the output exactly as written, with that number in place of `<n>`. The guard asks the person before it runs: only they decide to put files back. Going back takes a snapshot of the state just before it, so a restore can itself be undone with the number it prints.

If the list says there are no snapshots, say so plainly. Snapshots are on by default. They cover files inside the project folder only, not its .git folder, node_modules and similar folders, Python virtual environments the project does not track, files over 50 MB, databases or anything outside the folder.
