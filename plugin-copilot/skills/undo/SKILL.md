---
name: undo
description: Show the guard's snapshots of this project and put one back, to bring back files an earlier command deleted or changed. Part of the Boxdawn guard plugin, which takes the snapshots.
disable-model-invocation: true
---

[boxdawn-guard undo skill]
The person asked for: [$ARGUMENTS]

Boxdawn guard keeps a snapshot of the project's files before each shell command. Help the person bring files back from one.

The guard has already put what you need into this message, in a note that starts with "Boxdawn guard undo": the snapshot list, the project folder and the line that restores a snapshot. Work only from that note. Do not run `undo list` yourself and do not look for the guard's program anywhere. If the note is not there, tell the person the guard's note is missing and stop; the note and the snapshots come with the Boxdawn guard plugin, so if it may not be installed, say that this skill needs it, installed as https://github.com/boxdawn/guard describes.

If the person asked for `off` or `on`, the note says what the guard did: tell them in their language and stop. If they asked in other words to turn snapshots off or on, the note says nothing was turned off or on: tell them so, give them the exact command, and stop.

1. Each numbered row of the list is the project as it was just before the command shown on it. `NO SNAPSHOT` rows are commands that ran without one. One of them with a number such as `p3` still has the files its command named to delete or write over: `p3` in place of the number puts back those that are gone and nothing else, and with `--all` at the end of the line those that were written over too, so when that is the command that lost them, pick it. Show the person the rows that matter, in their language, and say which one you would pick and why. If they named what they lost (what they asked for, above), pick the row just before the command that lost it.
2. Ask the person which number to go back to. Do not restore before they answer.
3. Run the restore line from the note exactly as written, with the number in place of `<n>`, and nothing else on the same line. The guard asks the person to approve this line; that is expected. If it is refused instead (autopilot, or a run with nobody to ask), do not write the line another way: give the person the line to run themselves, with `!` in front. Report what the command printed, in their language. Going back takes a snapshot of the state just before it, so a restore can itself be undone with the number it prints. A file that changed again after that command is left as it is, and what the command prints names it: show the person those names, and run the line again with `--all` at its end only when they choose to put those back too. For some files only, end the line with `--` and their paths in the project, each in single quotes.

If the list says there are no snapshots, say so plainly. Snapshots are on by default; `/boxdawn-guard:undo off` turns them off and `/boxdawn-guard:undo on` back on. They cover files inside the project folder only, not its .git folder, node_modules and similar folders, Python virtual environments the project does not track, files over 50 MB, databases or anything outside the folder.
