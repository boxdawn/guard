# Privacy

What Boxdawn guard sends, keeps and deletes, as of version 0.4.33. This covers the guard only. Questions: contact@boxdawn.com or [an issue](https://github.com/boxdawn/guard/issues).

## In short

- The guard judges each command on your machine. Without a Boxdawn API key, which is the default, it opens no connection to Boxdawn, and the commands, paths and files it checks do not leave your machine through it.
- In Claude Code it keeps two things in the plugin's data folder on your machine: copies of your project's files, so you can bring them back, each noted with the start of the command it was taken before; and a record of its denies and asks without the commands or their paths. Neither is sent anywhere. In GitHub Copilot CLI it keeps the copies only.
- With an API key, it contacts Boxdawn at each session start. On a paid plan it fetches signed rules and sends Boxdawn a record of the denies and asks it gave on those rules, again without commands or paths.

## Downloads from GitHub

Installing and updating the guard are downloads your tool makes from Boxdawn's repositories on GitHub: [boxdawn/guard](https://github.com/boxdawn/guard), and [boxdawn/guard-copilot](https://github.com/boxdawn/guard-copilot) for GitHub Copilot CLI and OpenAI Codex CLI. The directory edition ([boxdawn/guard-plugin](https://github.com/boxdawn/guard-plugin)) instead downloads one file for your machine from a boxdawn/guard release at the first session start of each version, and uses it only if its SHA-256 matches the value written in the plugin. None of these requests carries a command, a path or a key; GitHub sees the IP address they come from.

## Kept on your machine, in Claude Code

**Snapshots** (`undo` in `/plugin`, on unless you turn it off). Before each Bash or PowerShell command it does not deny, the guard saves a copy of the project's files in the plugin's data folder, ignored files such as `.env` included. The exceptions, such as a session opened in your home folder, are in [Bring back files](README.md#bring-back-files). With each copy it keeps the first 200 characters of the command and the session's id, so the list can show which command a copy came before; a token typed into a command line is kept there too. The guard sends none of this anywhere. When you type `/boxdawn-guard:undo`, the list goes into the agent's context, and so to the model your tool uses: the time and the start of each command, and the names of any files a snapshot left out. When a session opens a project with `undo` on, that project's copies older than 7 days are dropped, and its oldest ones while they take more than 2 GB; the newest copy always stays. At every session start, with `undo` on or off, all copies of a project not used for 30 days are removed. The copies are not hidden from the agent: it can read them, `.env` included.

**Deny and ask record** (`judgment_log` in `/plugin`, on unless you turn it off). Each deny or ask one of the guard's rules gives on a Bash or PowerShell command is written as one line: when, which tool, the decision, the rule names and where each target sits (inside the project, outside it, …). The command, its paths and the reason text are not kept, and nothing in this record is sent anywhere. Each day's file is deleted, the next time the guard checks a call, once the day is more than 30 days past (UTC). `/boxdawn-guard:log` ends with a summary you can paste into a public issue; it goes nowhere unless you paste it.

**CI after a push** (`ci_notice` in `/plugin`, off unless you turn it on). After a `git push`, the guard reads the GitHub Actions runs of the pushed commit through the `gh` tool you have signed in. Those requests go to GitHub under your login; nothing goes to Boxdawn. A note about a failed run goes into the agent's context, and so to the model your tool uses. For each session the guard keeps a small file in `ci_notice/` saying how many notes it gave and which failures it already reported; it does not delete these files.

What the guard keeps on your machine is in the plugin's data folder, `~/.claude/plugins/data/boxdawn-guard-boxdawn/` in Claude Code. Deleting that folder deletes it.

## Other tools

- **GitHub Copilot CLI**: the guard takes the snapshots described above, with the same limits and the same deletions, in its data folder (`~/.copilot/plugin-data/boxdawn/boxdawn-guard/`). They are on unless you type `/boxdawn-guard:undo off`, which leaves a file `undo-off` there; `/boxdawn-guard:undo on` removes it. It keeps no deny and ask record. This edition has no setting for an API key, so it judges on the fixed rules and sends nothing to Boxdawn. (A key is used only if the environment variable `CLAUDE_PLUGIN_OPTION_API_KEY` is set by hand; then it works as below.)
- **OpenAI Codex CLI and the Grok Build desktop app**: the guard takes no snapshots and keeps no deny and ask record. These editions have no setting for an API key, so they judge on the fixed rules and send nothing to Boxdawn.
- **Grok Build terminal**: it runs the Claude Code plugin with every setting at its default and no API key, in its own data folder under `~/.grok/plugin-data/`. We have not checked there which of the copies and records above it makes.

## With a Boxdawn API key

A key is set in the plugin's settings (`/plugin configure boxdawn-guard@boxdawn`) and is meant for a paid plan.

**Rules request.** At each session start the guard sends one request in the background to Boxdawn's service, which runs on Modal. It carries the key in the `Authorization` header and a body of `{}`, along with the standard headers of any web request; no command, path or anything else from your session. Our server looks the key up by its hash and checks the project's plan; when it finds the key, it records on the key's record the time it was last used. On a paid plan it returns a signed rules bundle, which the guard saves as `rules.json` in its data folder. The bundle carries any rules your organization added on Boxdawn, and a fingerprint derived from the key (an HMAC under a key only our server holds), not the key itself: it lets us tell which key a bundle was issued to if a copy turns up elsewhere. A bundle is valid for 7 days; after that the guard goes back to its fixed rules. When our server refuses the key, as it does for a revoked key or a project not on a paid plan, the guard deletes `rules.json` and the record still waiting to be sent.

**Record sent to Boxdawn.** While the guard judges on a signed bundle, each deny or ask it gives on a Bash or PowerShell command is also written to `log/blocks-YYYYMMDD.jsonl` in its data folder: the time, the tool, the decision, whether an ask was turned into a deny, the rule ids, where each target sits, when the bundle expires and the guard's build. There is no field for the command, a path, a file name, a user or computer name, or the session. At session start, right after the rules are fetched, these lines are sent with the key and a random batch id, and deleted from your machine once our server confirms it has them; if it cannot be reached, they stay and go at the next session start. Our server keeps each line, the batch id and the line's place in it, the id of the key it came with and the time it arrived, in your project. A daily job deletes lines older than the project's detail retention period, counted from when the command was judged: it is set by the project's plan, up to 365 days. Deleting the project deletes its lines. Members of the project can read these lines in Boxdawn's web app. To keep the record on your machine only, turn on `keep_blocks_local`; there, files older than 30 days are deleted.

**What else our server sees.** Like any server, Boxdawn's service receives the IP address a request comes from; for these two requests our code does not read or store it. If a lookup or a store fails, the server writes one line to its log naming the kind of error, without the key, a command or a path. Whether Modal's own request logs keep these requests, and for how long, we have not confirmed.

**Deleting.** A revoked key is refused at the next session start, so both requests stop. Email contact@boxdawn.com from the address of the account the key belongs to, and we delete that key's record within seven days. Lines a deleted key sent stay with the project until its retention period or the project's deletion removes them.

## Changes

This file changes with the guard. Its history on GitHub is the record of what changed and when.
