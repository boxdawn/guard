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
const SETTINGS_DIR = "/etc/claude-code/managed-settings.d";
const SETTINGS = `${SETTINGS_DIR}/50-boxdawn-guard.json`;
const WAIT_MS = 120_000;
const TRIES = 3;

function settings(data) {
  // The data folder goes with the hook and not in `env`: another plugin's hooks have their own. The options are named so
  // that no other settings file's `env` decides them: a project's could turn the record off, which the report is made from.
  const set = [`CLAUDE_PLUGIN_DATA=${data}`, "CLAUDE_PLUGIN_OPTION_NEVER_ASK=false", "CLAUDE_PLUGIN_OPTION_JUDGMENT_LOG=true",
    "CLAUDE_PLUGIN_OPTION_CALL_LOG=true"];
  const line = (...words) => ({ type: "command", command: "/usr/bin/env", args: ["-u", "BDX_GUARD_HOST", ...set, PROGRAM, ...words] });
  const judge = { ...line(), onFailure: "block" };
  return {
    hooks: {
      PreToolUse: [{ matcher: "Bash|PowerShell|Read|Grep|Write|Edit|MultiEdit|ApplyPatch", hooks: [judge] }],
      PostToolUse: [{ matcher: "Bash|PowerShell|Read|Grep|Write|Edit|MultiEdit", hooks: [{ ...line("record"), timeout: 30 }] }],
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

function changed(file, before) {
  try {
    return digest(fs.readFileSync(file)) !== before;
  } catch {
    return true;
  }
}

function saveState(name, value) {
  fs.appendFileSync(process.env.GITHUB_STATE, `${name}=${value}\n`);
}

async function main() {
  saveState("started", "1"); // the post step runs also when this one fails
  if (process.platform !== "linux") throw new Error(`this action is for Linux runners, and this one is ${process.platform}`);
  if (process.env.RUNNER_ENVIRONMENT !== "github-hosted") {
    throw new Error("this action is for GitHub-hosted runners: it changes the machine's Claude Code settings and does not take that back");
  }
  // A second one would write its own data folder over the first one's, and the first would report changed settings.
  if (fs.existsSync(SETTINGS)) throw new Error("the guard is already in place in this job: use this action once a job");
  const { tag, sha256 } = JSON.parse(fs.readFileSync(path.join(__dirname, "program.json"), "utf8"));
  const expected = sha256[process.arch];
  if (!expected) throw new Error(`no build for ${process.arch}`);

  const file = await download(`https://github.com/boxdawn/guard/releases/download/${tag}/linux.${process.arch}.boxdawn-guard.tar.gz`);
  const sum = digest(file);
  if (sum !== expected) throw new Error(`the download is not the file this action names: sha256 ${sum}, expected ${expected}`);

  const work = fs.mkdtempSync(path.join(process.env.RUNNER_TEMP, "boxdawn-guard-"));
  const data = path.join(work, "data");
  fs.mkdirSync(data);
  fs.writeFileSync(path.join(work, "guard.tar.gz"), file);
  execFileSync("tar", ["--no-same-owner", "-xzf", path.join(work, "guard.tar.gz"), "-C", work, `dist/linux-${process.arch}`]);
  fs.writeFileSync(path.join(work, "settings.json"), JSON.stringify(settings(data), null, 2) + "\n");

  asRoot("rm", "-rf", PROGRAM_DIR);
  asRoot("cp", "-R", path.join(work, "dist", `linux-${process.arch}`), PROGRAM_DIR);
  asRoot("chown", "-R", "0:0", PROGRAM_DIR);
  // Asked before the settings are there, so that they never name a program that does not answer.
  check(work);
  asRoot("mkdir", "-p", SETTINGS_DIR);
  asRoot("install", "-o", "0", "-g", "0", "-m", "644", path.join(work, "settings.json"), SETTINGS);

  saveState("data", data);
  saveState("settings", digest(fs.readFileSync(SETTINGS)));
  saveState("program", digest(fs.readFileSync(PROGRAM)));
  console.log(`Boxdawn guard ${tag} is in place: Claude Code asks it before each command in this job.`);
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
  const data = process.env.STATE_data;
  if (!data) return; // `main` failed, and said why
  const gone = [["program", PROGRAM, process.env.STATE_program], ["settings", SETTINGS, process.env.STATE_settings]]
    .filter(([, file, before]) => changed(file, before)).map(([name]) => name);
  const refused = lines(path.join(data, "judged")).filter((x) => x.decision === "deny" || x.decision === "ask");
  const went = lines(path.join(data, "calls")).length;
  const times = {};
  for (const one of refused) {
    for (const rule of new Set(one.findings.map((f) => f.rule))) times[rule] = (times[rule] || 0) + 1;
  }
  const out = ["### Boxdawn guard", ""];
  if (refused.length) {
    out.push(`Refused ${refused.length} shell command${refused.length === 1 ? "" : "s"}; ${went} tool calls ran.`, "", "| Reason | Commands |", "|---|---|");
    for (const [rule, n] of Object.entries(times).sort((a, b) => b[1] - a[1])) out.push(`| \`${rule}\` | ${n} |`);
    out.push("", "A command is counted under each of its reasons, and a refused file read is not counted. The commands are not kept: the agent was given the reason for each, and its log has it.");
    console.log(`::warning title=Boxdawn guard::Refused ${refused.length} shell command(s). See the job summary.`);
  } else if (went || gone.length) {
    out.push(`Refused no shell command; ${went} tool calls ran.`);
  } else {
    out.push("Saw no tool call in this job. Either the agent made none, or Claude Code ran without the guard's settings.");
    console.log("::warning title=Boxdawn guard::Saw no tool call in this job: the agent made none, or Claude Code ran without the guard's settings.");
  }
  if (gone.length) {
    out.push("", `**The guard's ${gone.join(" and ")} changed or went away during this job.** What is said above is what it saw until then. ` +
      "With the program gone, Claude Code refuses each call; with the settings gone, a session started after that runs without the guard.");
    console.log(`::error title=Boxdawn guard::The guard's ${gone.join(" and ")} changed or went away during this job.`);
    process.exitCode = 1;
  }
  fs.appendFileSync(process.env.GITHUB_STEP_SUMMARY, out.join(os.EOL) + os.EOL);
  if (refused.length && process.env["INPUT_FAIL-ON-REFUSAL"] === "true") {
    console.log("::error title=Boxdawn guard::Failing the job, as fail-on-refusal is on.");
    process.exitCode = 1;
  }
}

(process.env.STATE_started ? Promise.resolve().then(report) : main()).catch((e) => {
  console.log(`::error title=Boxdawn guard::${String(e.message).replace(/\r?\n/g, " ")}`);
  process.exitCode = 1;
});
