// The guard for Claude Code in a GitHub Actions job (ci/action.yml): `main` puts it in place, `post` says what it refused.
//
// The hook lines go in a managed settings file of their own, and the program in a folder root owns. A plugin installed
// in the runner's home would not hold: the checked-out project's settings can turn it off, and `claude --bare` leaves it
// out. A managed hook with `onFailure: block` refuses the call when the program does not start.
//
// Whatever goes wrong here fails the step: a job that goes on without the guard would look like one that has it.
"use strict";
const { execFileSync } = require("node:child_process");
const { createHash } = require("node:crypto");
const fs = require("node:fs");
const os = require("node:os");
const path = require("node:path");

const PROGRAM_DIR = "/opt/boxdawn-guard";
const PROGRAM = `${PROGRAM_DIR}/bdxguard`;
const MANAGED_DIR = "/etc/claude-code";
const SETTINGS = `${MANAGED_DIR}/managed-settings.d/50-boxdawn-guard.json`;
const MARK = "in-place"; // an empty file in the data folder: gone when that folder was deleted (a change in it is not noticed)
const WAIT_MS = 120_000;
const TRIES = 3;

function settings(data) {
  // The data folder goes with the hook and not in `env`: another plugin's hooks have their own. The options are named so
  // that no other settings file's `env` decides them: a project's could turn the record off, which the report is made from.
  const words = ["BDX_GUARD_HOST", "BDX_RULES_URL", "BDX_BLOCKS_URL", "CLAUDE_PLUGIN_OPTION_API_KEY"].flatMap((name) => ["-u", name]);
  words.push(`CLAUDE_PLUGIN_DATA=${data}`);
  const options = { NEVER_ASK: false, JUDGMENT_LOG: true, CALL_LOG: true, UNDO: false, UNDO_INSTEAD_OF_GIT_ASKS: false, KEEP_SECRETS_OUT_OF_GREP: true };
  for (const [name, value] of Object.entries(options)) words.push(`CLAUDE_PLUGIN_OPTION_${name}=${value}`);
  const judge = { type: "command", command: "/usr/bin/env", args: [...words, PROGRAM], onFailure: "block" };
  const record = { type: "command", command: "/usr/bin/env", args: [...words, PROGRAM, "record"], timeout: 30 };
  // The names are those of plugin/hooks/hooks.json (boxdawn_guard/tests/test_ci_action.py).
  const every = "Bash|PowerShell|Read|Grep|Glob|Write|Edit|MultiEdit|NotebookEdit|WebFetch|WebSearch|Agent|Task|Skill|Workflow|mcp__.*";
  return {
    hooks: {
      PreToolUse: [{ matcher: "Bash|PowerShell|Read|Grep|Write|Edit|MultiEdit|ApplyPatch", hooks: [judge] }],
      PreSkillShellCommand: [{ matcher: "Bash|PowerShell", hooks: [judge] }],
      PostToolUse: [{ matcher: every, hooks: [record] }],
      PostToolUseFailure: [{ matcher: every, hooks: [record] }],
    },
  };
}

function asRoot(...words) {
  const [name, ...rest] = process.getuid() === 0 ? words : ["sudo", "-n", ...words];
  execFileSync(name, rest, { stdio: ["ignore", "ignore", "inherit"] });
}

async function download(url) {
  for (let n = 1; ; n++) {
    try {
      const got = await fetch(url, { signal: AbortSignal.timeout(WAIT_MS) });
      if (!got.ok) throw new Error(`HTTP ${got.status}`);
      return Buffer.from(await got.arrayBuffer());
    } catch (e) {
      if (n === TRIES) throw new Error(`could not download ${url}: ${e.message}`);
      await new Promise((r) => setTimeout(r, 2000 * n));
    }
  }
}

function digest(bytes) {
  return createHash("sha256").update(bytes).digest("hex");
}

function files(folder) {
  return fs.readdirSync(folder, { recursive: true, withFileTypes: true })
    .filter((one) => !one.isDirectory()).map((one) => path.join(one.parentPath, one.name)).sort();
}

function digestOf(folder) {
  // Every file's name and content; of a link, where it leads.
  return digest(files(folder).map((f) => `${f}\0${digest(fs.lstatSync(f).isSymbolicLink() ? fs.readlinkSync(f) : fs.readFileSync(f))}\n`).join(""));
}

function same(folder, before) {
  try {
    return digestOf(folder) === before;
  } catch {
    return false;
  }
}

function saveState(name, value) {
  fs.appendFileSync(process.env.GITHUB_STATE, `${name}=${value}\n`);
}

function failOnRefusal() {
  const said = process.env["INPUT_FAIL-ON-REFUSAL"] || "false";
  if (!/^(true|false)$/i.test(said)) throw new Error(`fail-on-refusal is "true" or "false", not "${said}"`);
  return said.toLowerCase() === "true";
}

async function main() {
  saveState("started", "1"); // the post step runs also when this one fails
  failOnRefusal();
  if (process.platform !== "linux") throw new Error(`this action is for Linux runners, and this one is ${process.platform}`);
  if (process.env.RUNNER_ENVIRONMENT !== "github-hosted") {
    throw new Error("this action is for GitHub-hosted runners: it changes the machine's Claude Code settings and does not take that back");
  }
  // A second one would write its own data folder over the first one's, and the first would report changed settings.
  if (fs.existsSync(SETTINGS)) throw new Error("the guard is already in place in this job: use this action once a job");
  for (const file of fs.existsSync(MANAGED_DIR) ? files(MANAGED_DIR).filter((f) => f.endsWith(".json")) : []) {
    if (JSON.parse(fs.readFileSync(file, "utf8")).disableAllHooks) throw new Error(`${file} has disableAllHooks, so the guard would not run`);
  }
  const { tag, sha256 } = JSON.parse(fs.readFileSync(path.join(__dirname, "program.json"), "utf8"));
  const expected = sha256[process.arch];
  if (!expected) throw new Error(`no build for ${process.arch}`);

  const file = await download(`https://github.com/boxdawn/guard/releases/download/${tag}/linux.${process.arch}.boxdawn-guard.tar.gz`);
  const sum = digest(file);
  if (sum !== expected) throw new Error(`the download is not the file this action names: sha256 ${sum}, expected ${expected}`);

  const work = fs.mkdtempSync(path.join(process.env.RUNNER_TEMP, "boxdawn-guard-"));
  const data = path.join(work, "data");
  fs.mkdirSync(data);
  fs.writeFileSync(path.join(data, MARK), "");
  fs.writeFileSync(path.join(work, "guard.tar.gz"), file);
  execFileSync("tar", ["--no-same-owner", "-xzf", path.join(work, "guard.tar.gz"), "-C", work, `dist/linux-${process.arch}`]);
  fs.writeFileSync(path.join(work, "settings.json"), JSON.stringify(settings(data), null, 2) + "\n");

  asRoot("rm", "-rf", PROGRAM_DIR);
  asRoot("cp", "-R", path.join(work, "dist", `linux-${process.arch}`), PROGRAM_DIR);
  asRoot("chown", "-R", "0:0", PROGRAM_DIR);
  // Asked before the settings are there, so that they never name a program that does not answer.
  check(work);
  asRoot("mkdir", "-p", path.dirname(SETTINGS));
  asRoot("install", "-o", "0", "-g", "0", "-m", "644", path.join(work, "settings.json"), SETTINGS);

  saveState("data", data);
  saveState("managed", digestOf(MANAGED_DIR));
  saveState("program", digestOf(PROGRAM_DIR));
  console.log(`Boxdawn guard ${tag} is in place: Claude Code asks it before each shell command in this job.`);
}

function check(work) {
  // A line that is judged here and never run: the program must start on this machine and deny it.
  const call = {
    hook_event_name: "PreToolUse", tool_name: "Bash", tool_input: { command: "rm -rf /" }, cwd: work,
    session_id: "boxdawn-guard-check", permission_mode: "default",
  };
  const data = path.join(work, "check");
  fs.mkdirSync(data);
  const said = execFileSync(PROGRAM, [], { input: JSON.stringify(call), env: { ...process.env, CLAUDE_PLUGIN_DATA: data }, timeout: WAIT_MS });
  const answer = said.length ? JSON.parse(said).hookSpecificOutput?.permissionDecision : "nothing";
  if (answer !== "deny") throw new Error(`the guard's program answered ${answer} to a line it denies`);
}

function lines(folder) {
  if (!fs.existsSync(folder)) return [];
  return fs.readdirSync(folder).filter((n) => /^\d{8}\.jsonl$/.test(n)).sort()
    .flatMap((n) => fs.readFileSync(path.join(folder, n), "utf8").split("\n").filter(Boolean).map((x) => JSON.parse(x)));
}

function report() {
  const out = ["### Boxdawn guard", ""];
  const say = (level, text) => console.log(`::${level} title=Boxdawn guard::${text}`);
  const data = process.env.STATE_data;
  if (!data) {
    // `main` failed, and said why; with `continue-on-error` the job went on.
    fs.appendFileSync(process.env.GITHUB_STEP_SUMMARY, [...out, "This step failed and did not put the guard in place."].join(os.EOL) + os.EOL);
    return;
  }
  const changed = [];
  if (!same(PROGRAM_DIR, process.env.STATE_program)) changed.push("the guard's program");
  if (!same(MANAGED_DIR, process.env.STATE_managed)) changed.push(`the managed settings (${MANAGED_DIR})`);
  if (!fs.existsSync(path.join(data, MARK))) changed.push("the guard's record");

  const judged = lines(path.join(data, "judged"));
  const denied = judged.filter((x) => x.decision === "deny").length;
  const asked = judged.filter((x) => x.decision === "ask").length;
  // From managed settings, Claude Code 2.1.358 gave a call that failed to both hooks: one call, two lines.
  const ran = new Set(lines(path.join(data, "calls")).map((x, n) => (x.call ? `${x.session} ${x.call}` : n))).size;
  const count = (n, what) => `${n} ${what}${n === 1 ? "" : "s"}`;
  if (denied + asked) {
    const times = {};
    for (const one of judged) {
      for (const rule of new Set(one.findings.map((f) => f.rule))) times[rule] = (times[rule] || 0) + 1;
    }
    out.push(`Denied ${count(denied, "shell command")} and asked about ${asked}; ${count(ran, "tool call")} ran.`, "", "| Reason | Commands |", "|---|---|");
    for (const [rule, n] of Object.entries(times).sort((a, b) => b[1] - a[1])) out.push(`| \`${rule}\` | ${n} |`);
    out.push("", "What it asks about does not run when nobody can answer, and runs when something in the job says yes for a person (`--permission-prompt-tool`). " +
      "A command is counted under each of its reasons. The commands are not kept: the agent was given the reason for each, and its log has it.");
    say("warning", `Denied ${count(denied, "shell command")} and asked about ${asked}. See the job summary.`);
  } else if (ran) {
    out.push(`Denied no shell command and asked about none; ${count(ran, "tool call")} ran.`);
  } else {
    out.push("No tool call ran, and no shell command was denied or asked about. The agent may have made no call, or Claude Code may have run without the guard.");
    say("warning", "No tool call was seen in this job: the agent may have made none, or Claude Code may have run without the guard.");
  }
  out.push("", "A refused file read or edit is not in these numbers.");
  if (changed.length) {
    const what = `Changed or deleted after the guard was put in place: ${changed.join(", ")}.`;
    out.push("", `**${what}** Commands may have run without the guard, and the numbers above may leave some out. A step that writes managed settings goes before the guard's.`);
    say("error", what);
    process.exitCode = 1;
  }
  fs.appendFileSync(process.env.GITHUB_STEP_SUMMARY, out.join(os.EOL) + os.EOL);
  if (denied + asked && failOnRefusal()) {
    say("error", "Failing the job, as fail-on-refusal is on.");
    process.exitCode = 1;
  }
}

(process.env.STATE_started ? Promise.resolve().then(report) : main()).catch((e) => {
  console.log(`::error title=Boxdawn guard::${String(e.message).replace(/\r?\n/g, " ")}`);
  process.exitCode = 1;
});
