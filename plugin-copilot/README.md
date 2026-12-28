# Boxdawn guard for GitHub Copilot CLI

Checks each command Copilot CLI runs with its `bash` and `powershell` tools before it runs, and denies or asks about the destructive ones (deleting outside the project, force-pushing, dropping a database) with the reason. Before each command it does not deny, it saves a copy of your project folder on your machine, so `/boxdawn-guard:undo` can bring back files a command deleted or broke.

```
copilot plugin marketplace add boxdawn/guard
copilot plugin install boxdawn-guard@boxdawn
```

## What it judges

- Commands from the `bash` and `powershell` tools: deny or ask, with the reason, or no decision. Typing into a shell that is already running (`write_bash`, `write_powershell`) always asks.
- A command or file tool that changes Copilot CLI's settings or plugin files, turns a Copilot plugin off, or changes the guard's data folder asks first.
- A file an `apply_patch` deletes is judged as `rm` of that file: outside the project it asks, a project file gets no decision. Run with Copilot CLI 1.0.114 on Windows, with a stand-in model in `copilot -p --yolo`.
- Copilot's other tools, its own file viewing and search among them, get no decision.
- A command is read the way the shell would read it and judged by the paths it would touch. A shell or PowerShell script it runs, a `make` recipe and a package script (`npm run`, `npm test` and the like) are read too. What a program does once it runs is not: `python wipe.py` gets no decision, whatever the file holds.
- When the guard fails, Copilot refuses the command. When a hook runs past Copilot's time limit, Copilot lets the command through, so the guard refuses on its own after 10 seconds.

It is meant for an agent's mistakes, not an agent working against you: an agent set on getting past it can still find a way it does not read.

## Bring back files

Type `/boxdawn-guard:undo`. The guard hands the agent the list of copies, one before each command, so listing runs nothing; putting a copy back asks you once, and is refused in `copilot -p` and autopilot. Putting a copy back saves the current state first, so it can be undone too.

- Not copied: the project's `.git` folder, `node_modules` and similar folders, databases, files over 50 MB, and anything outside the project folder. A session opened in your home folder, a drive, your Desktop, Documents or Downloads folder, or a OneDrive folder itself, takes no copies; a project folder inside them does.
- `/boxdawn-guard:undo off` (and `on`) in an interactive session turns copies off for every later session, `copilot -p` included.
- Copilot CLI 1.0.128 does not load `/boxdawn-guard:undo`; the checks and copies still run there.

## Good to know

- No settings: it uses fixed rules. Messages are in English, or in Korean on a Korean system (Korean has not been run under Copilot CLI yet).
- It opens no network connection.
- Size: installing downloads about 80 MB and takes about 650 MB on disk: about 280 MB for the plugin, and about 360 MB for the copy Copilot CLI keeps of the repository the plugin comes from. Updating or uninstalling the plugin leaves the old copies in place (those of version 0.4.48 and earlier take up to about 1.2 GB each); in our test, deleting them did not affect the installed guard. Measured with Copilot CLI 1.0.129 on Windows.
- Tested with Copilot CLI 1.0.106, 1.0.121, 1.0.128 and 1.0.129 on Windows. Each release build also runs Copilot CLI 1.0.121 on macOS and Linux with a stand-in model.

Source, the full list of what is judged, and its limits: [boxdawn/guard](https://github.com/boxdawn/guard). Apache-2.0.
