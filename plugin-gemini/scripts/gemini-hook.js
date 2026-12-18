// Gemini CLI runs the command in hooks/hooks.json: bash runs this file with node; PowerShell (Windows)
// runs gemini-hook.cmd, which runs it with node. Gemini CLI lets a call run when its hook prints
// nothing, exits without a deny, cannot start or runs past its timeout (30 s in hooks.json), so
// anything but a clean answer from the guard program within 15 s is a deny here.
"use strict";
const { spawn } = require("child_process");
const fs = require("fs");
const path = require("path");

const DENY = JSON.stringify({ decision: "deny", reason: "Boxdawn guard: the guard program did not answer; refusing" });
// `gemini-start` (SessionStart) starts the guard's background work and has nothing to refuse: a failure there
// prints nothing. Anything else is the BeforeTool hook.
const SUB = process.argv[2] === "gemini-start" ? "gemini-start" : "gemini-hook";
const FAILED = SUB === "gemini-start" ? "" : DENY;
// A Windows on ARM runs the x64 build; so does a Mac under Rosetta, whose node says x64.
const BUILDS = {
  "win32-x64": "windows-x64/bdxguard.exe", "win32-arm64": "windows-x64/bdxguard.exe",
  "darwin-arm64": "macos-arm64/bdxguard", "darwin-x64": "macos-x64/bdxguard",
  "linux-x64": "linux-x64/bdxguard", "linux-arm64": "linux-arm64/bdxguard",
};

// Written at once and the process ended at once: not left waiting on a child of the guard program that
// still holds its output open (spawnSync waited for one on Windows, past Gemini CLI's 30 s: measured).
function finish(out) {
  try { fs.writeSync(1, out); } catch { /* nothing more to say */ }
  process.exit(0);
}

function main() {
  const build = BUILDS[`${process.platform}-${process.arch}`];
  if (!build) return finish(FAILED);
  const exe = path.join(__dirname, "..", "dist", build);
  if (process.platform !== "win32") {
    try { fs.accessSync(exe, fs.constants.X_OK); } catch { try { fs.chmodSync(exe, 0o755); } catch { /* spawn says */ } }
  }
  const input = fs.readFileSync(0);
  const child = spawn(exe, [SUB], { stdio: ["pipe", "pipe", "ignore"], windowsHide: true });
  setTimeout(() => { try { child.kill("SIGKILL"); } catch { /* gone */ } finish(FAILED); }, 15000);
  const chunks = [];
  child.on("error", () => finish(FAILED));
  child.stdin.on("error", () => { /* it may end without reading all of it: its exit code says */ });
  child.stdout.on("data", (chunk) => chunks.push(chunk));
  child.on("close", (code) => {
    if (code !== 0) return finish(FAILED);  // killed (no code) or crashed, on Windows a negative code
    const out = Buffer.concat(chunks).toString("utf8");
    try { if (out.trim()) JSON.parse(out); } catch { return finish(FAILED); }  // half an answer
    return finish(out);
  });
  child.stdin.end(input);
}

try { main(); } catch { finish(FAILED); }
