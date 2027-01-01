---
name: undo
description: Show the guard's snapshots of this project and put one back, to bring back files an earlier command deleted or changed. Part of the Boxdawn guard plugin, which takes the snapshots.
---

Boxdawn guard takes a snapshot of the project's files before a shell command Grok Build runs, when it can (in a window with several folders, of the first one only). Help the person bring files back from one.

Run one line in the project's folder, exactly as written here, to print the snapshot list, the project folder and the restore line. Do not look for the guard's program anywhere else and do not build a line yourself.

- Windows (PowerShell): `& (Get-Content -Encoding UTF8 "$HOME\.cursor\boxdawn-guard\program.txt") cursor-undo`
- macOS and Linux: `"$(cat "$HOME/.cursor/boxdawn-guard/program.txt")" cursor-undo`

If what you were given when this conversation began holds text that starts with "Boxdawn guard undo" and ends with one shell line, run that line instead. If the line fails because the file is not there, tell the person so and stop: the file and the snapshots come with the Boxdawn guard plugin, so say that this skill needs it, installed as https://github.com/boxdawn/guard describes.

If the person asked to turn snapshots off or on: do not run anything. Only the person does that, and the guard refuses the line from you. Tell them to type, in a terminal of their own, the line above for their system with ` off` (or ` on`) added at its end, and stop.

1. Each numbered row of the list is the project as it was just before the command shown on it. `NO SNAPSHOT` rows are commands that ran without one. One of them with a number such as `p3` still has the files its command named to delete or write over: `p3` in place of the number puts back those that are gone and nothing else, and with `--all` at the end of the line those that were written over too, so when that is the command that lost them, pick it. Show the person the rows that matter, in their language, and say which one you would pick and why. If they named what they lost, pick the row just before the command that lost it.
2. When the person has chosen a row, run the restore line from the output exactly as written, with that number in place of `<n>`. The guard asks the person before it runs: only they decide to put files back. Going back takes a snapshot of the state just before it, so a restore can itself be undone with the number it prints. A file that changed again after that command is left as it is, and what the command prints names it: show the person those names, and run the line again with `--all` at its end only when they choose to put those back too. For some files only, end the line with `--` and their paths in the project, each in single quotes.

If the list says there are no snapshots, say so plainly. Snapshots are on by default. They cover files inside the project folder only, not its .git folder, node_modules and similar folders, Python virtual environments the project does not track, files over 50 MB, databases or anything outside the folder.
