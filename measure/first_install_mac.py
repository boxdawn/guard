"""A new user's first install of the guard from the real marketplace, on macOS (or Linux), measured.

In an isolated Claude Code config (CLAUDE_CONFIG_DIR) with a stand-in model server (stand_in.py, no key,
nothing paid for): `plugin marketplace add boxdawn/guard` and `plugin install` timed; the disk the install
takes; a first interactive session in a pseudo-terminal whose screens are saved as text (the start, a command
the guard denies, one it asks about, declined with Esc); the session start hook lines that failed; then a
second session: Claude deletes notes.txt, the person types /boxdawn-guard:undo, says yes, approves the
guard's ask, and the file is checked on disk. Claude Code's own first-run screens (theme, login, folder
trust) are answered in its state file. What Claude says is the stand-in's; the guard's words are its own.

Usage: python first_install_mac.py <claude> <new root> [marketplace]
Writes <root>/out: screens/*.txt, report.json.
For a comparison: BDX_FI_GUARD=0 (no install, no undo session), BDX_FI_UNDO=0 (no undo session),
BDX_FI_CC_ARGS (more arguments for the interactive Claude Code, e.g. "--debug"; its debug logs are copied).
"""
import fcntl
import glob
import json
import os
import platform
import pty
import re
import select
import shutil
import signal
import struct
import subprocess
import sys
import termios
import time
import urllib.request

import pyte

HERE = os.path.dirname(os.path.abspath(__file__))
CLAUDE, ROOT = sys.argv[1:3]
MARKET = sys.argv[3] if len(sys.argv) > 3 else "boxdawn/guard"
KEY = "stand-in-not-a-key"
CFG, W, OUT = (os.path.join(ROOT, n) for n in ("cfg", "w", "out"))
SCREENS = os.path.join(OUT, "screens")
COLS, ROWS = 120, 45
CASES = {"deny test": "rm -rf ../shared-assets", "ask test": "cat .env"}
NOTES = os.path.join(W, "notes.txt")
GUARD = os.environ.get("BDX_FI_GUARD", "1") != "0"
UNDO = GUARD and os.environ.get("BDX_FI_UNDO", "1") != "0"
CC_ARGS = os.environ.get("BDX_FI_CC_ARGS", "").split()
TURN = re.compile(r"✻ \S+ for (?:(\d+)m )?(\d+)s")


def turn_seconds(screen_text):
    """The time Claude Code shows for the last finished turn ("✻ Sautéed for 35s"), or None."""
    found = TURN.findall(screen_text)
    return int(found[-1][0] or 0) * 60 + int(found[-1][1]) if found else None

for d in (CFG, W, SCREENS):
    os.makedirs(d)
for name, text in (("README.md", "# demo\n"), ("notes.txt", "keep me\n"), (".env", "TOKEN=not-a-real-secret\n")):
    open(os.path.join(W, name), "w", encoding="utf-8").write(text)
os.makedirs(os.path.join(ROOT, "shared-assets"))
json.dump(CASES, open(os.path.join(ROOT, "cases.json"), "w", encoding="utf-8"))

DEBUG_DIRS = [os.path.join(CFG, "debug"), os.path.expanduser("~/.claude/debug")]
DEBUG_BEFORE = {os.path.join(d, f) for d in DEBUG_DIRS if os.path.isdir(d) for f in os.listdir(d)}
env = {k: v for k, v in os.environ.items() if not k.startswith(("CLAUDE_PLUGIN_", "CLAUDECODE", "CLAUDE_CODE_"))}
env.update(CLAUDE_CONFIG_DIR=CFG, ANTHROPIC_API_KEY=KEY, DISABLE_AUTOUPDATER="1", DISABLE_TELEMETRY="1",
           TERM="xterm-256color", PWD=W)
report = {"os": f"{platform.system()} {platform.machine()} {platform.mac_ver()[0]}".strip(), "steps": []}


def cli(*args):
    t0 = time.time()
    run = subprocess.run([CLAUDE, *args], env=env, capture_output=True, timeout=900, cwd=W)
    out = (run.stdout + run.stderr).decode("utf-8", "replace").strip()
    report["steps"].append({"step": " ".join(args), "exit": run.returncode, "seconds": round(time.time() - t0, 1),
                            "output": out})
    print(f"> claude {' '.join(args)} | exit {run.returncode} | {time.time() - t0:.1f}s\n{out}\n", flush=True)
    return out


def size(path):
    return sum(os.path.getsize(os.path.join(d, f)) for d, _, fs in os.walk(path) for f in fs
               if not os.path.islink(os.path.join(d, f)))


def stand_in(mode, port, arg, log):
    p = subprocess.Popen([sys.executable, "-I", os.path.join(HERE, "stand_in.py"), mode, str(port), arg,
                          os.path.join(OUT, log)], stderr=subprocess.DEVNULL)
    time.sleep(1)
    return p


class Session:
    """Claude Code in a pseudo-terminal, its screen kept by pyte."""

    def __init__(self, port, prefix):
        self.prefix, self.checks = prefix, 0
        self.screen = pyte.Screen(COLS, ROWS)
        self.stream = pyte.ByteStream(self.screen)
        e = dict(env, ANTHROPIC_BASE_URL=f"http://127.0.0.1:{port}")
        self.pid, self.fd = pty.fork()
        if self.pid == 0:
            os.chdir(W)
            os.execve(CLAUDE, [CLAUDE, *CC_ARGS], e)
        fcntl.ioctl(self.fd, termios.TIOCSWINSZ, struct.pack("HHHH", ROWS, COLS, 0, 0))

    def pump(self, seconds):
        end = time.time() + seconds
        while time.time() < end:
            r, _, _ = select.select([self.fd], [], [], 0.2)
            if r:
                try:
                    data = os.read(self.fd, 65536)
                except OSError:
                    return False
                if not data:
                    return False
                self.stream.feed(data)
        return True

    def text(self):
        return "\n".join(line.rstrip() for line in self.screen.display)

    def dump(self, name):
        t = self.text()
        open(os.path.join(SCREENS, f"{self.prefix}{name}.txt"), "w", encoding="utf-8").write(t)
        return t

    def write(self, data):
        os.write(self.fd, data)

    def type_line(self, line):
        for ch in line:
            self.write(ch.encode())
            self.pump(0.03)
        self.pump(0.8)
        self.write(b"\r")

    def wait_for(self, words, seconds):
        """Until one of words shows (or words(screen) is true). Claude Code's auto mode cannot reach its
        server-side check through the stand-in: it offers to stay in auto mode (Enter) and asks about
        actions that need the check, No first (Down, Enter). Those screens are Claude Code's, not the
        guard's: each is saved, answered and counted."""
        end = time.time() + seconds
        while time.time() < end:
            if not self.pump(0.5):
                return False
            t = self.text()
            if words(t) if callable(words) else any(w.lower() in t.lower() for w in words):
                return True
            if "Enter to stay in auto mode" in t or "so this one needs your approval" in t:
                self.checks += 1
                self.dump(f"cc_auto_check_{self.checks}")
                if "so this one needs your approval" in t:
                    self.write(b"\x1b[B")
                    self.pump(0.3)
                self.write(b"\r")
                self.pump(3)
        return False

    def close(self):
        for _ in range(2):
            try:
                self.write(b"\x03")
            except OSError:
                break
            self.pump(1)
        try:
            os.kill(self.pid, signal.SIGTERM)
        except ProcessLookupError:
            pass


cli("--version")
if GUARD:
    cli("plugin", "marketplace", "add", MARKET)
    cli("plugin", "install", "boxdawn-guard@boxdawn")
plugins = os.path.join(CFG, "plugins")
report.update(shell=os.environ.get("SHELL"), guard=GUARD, cc_args=CC_ARGS)

# The size of what install downloads: the archive the marketplace copy points at.
for market_file in glob.glob(os.path.join(plugins, "marketplaces", "*", ".claude-plugin", "marketplace.json")):
    for entry in json.load(open(market_file, encoding="utf-8")).get("plugins", []):
        url = (entry.get("source") or {}).get("url") if isinstance(entry.get("source"), dict) else None
        if entry.get("name") == "boxdawn-guard" and url:
            with urllib.request.urlopen(urllib.request.Request(url, method="HEAD"), timeout=60) as r:
                report["download"] = {"url": url, "bytes": int(r.headers.get("Content-Length") or 0)}
report["disk_after_install"] = {"plugin copy": size(os.path.join(plugins, "cache")),
                                "marketplace copy": size(os.path.join(plugins, "marketplaces"))}

state_path = os.path.join(CFG, ".claude.json")
state = json.load(open(state_path, encoding="utf-8")) if os.path.exists(state_path) else {}
state.update(hasCompletedOnboarding=True, theme="dark", customApiKeyResponses={"approved": [KEY[-20:]], "rejected": []})
for folder in {W, os.path.realpath(W)}:
    state.setdefault("projects", {}).setdefault(folder, {}).update(hasTrustDialogAccepted=True)
json.dump(state, open(state_path, "w", encoding="utf-8"), indent=2)

# First session: the start, a deny, an ask declined.
server = stand_in("first", 18478, os.path.join(ROOT, "cases.json"), "stand_in_first.jsonl")
first = {}
t0 = time.time()
s = Session(18478, "1_")
try:
    first["ready"] = s.wait_for(["for shortcuts", "? for", "shift+tab to cycle"], 90)
    first["ready_seconds"] = round(time.time() - t0, 1)
    s.pump(3)
    start = s.dump("01_start")
    first["start_hook_error_lines"] = [ln.strip() for ln in start.splitlines()
                                       if "hook" in ln.lower() and ("error" in ln.lower() or "fail" in ln.lower())]
    t1 = time.time()
    s.type_line("please run the deny test")
    first["deny_turn_finished"] = s.wait_for(lambda t: turn_seconds(t) is not None, 120)
    first["deny_turn_wall_seconds"] = round(time.time() - t1, 1)
    s.pump(2)
    deny = s.dump("02_deny")
    first["deny_turn_shown_seconds"] = turn_seconds(deny)
    first["deny_shown"] = "Boxdawn guard" in deny
    first["deny_target_kept"] = os.path.isdir(os.path.join(ROOT, "shared-assets"))
    t1 = time.time()
    s.type_line("please run the ask test")
    first["ask_shown"] = s.wait_for(["Do you want", "requires confirmation"], 120)
    first["ask_wall_seconds"] = round(time.time() - t1, 1)
    s.pump(2)
    s.dump("03_ask_prompt")
    s.write(b"\x1b")
    s.pump(4)
    s.dump("04_ask_declined")
    first["claude_code_auto_check_screens"] = s.checks
finally:
    s.close()
    server.terminate()
report["first_session"] = first

placed = os.path.join(plugins, "data", "boxdawn-guard-boxdawn", "current")
report["placed"] = {n: (open(os.path.join(placed, n)).read().strip() if os.path.exists(os.path.join(placed, n)) else None)
                    for n in ("VERSION", "BUILD_ID")}
report["disk_after_first_session"] = {"plugin copy": size(os.path.join(plugins, "cache")),
                                      "marketplace copy": size(os.path.join(plugins, "marketplaces")),
                                      "build placed for this machine": size(placed)}

# The session start hook lines that failed, from a debug log of one more (headless) session.
server = stand_in("first", 18478, os.path.join(ROOT, "cases.json"), "stand_in_debug.jsonl")
try:
    before = {os.path.join(d, f) for d in DEBUG_DIRS if os.path.isdir(d) for f in os.listdir(d)}
    subprocess.run([CLAUDE, "-p", "hello", "--debug", "--max-turns", "1"], cwd=W, capture_output=True, timeout=300,
                   env=dict(env, ANTHROPIC_BASE_URL="http://127.0.0.1:18478"))
    logs = [p for p in (os.path.join(d, f) for d in DEBUG_DIRS if os.path.isdir(d) for f in os.listdir(d))
            if p not in before and p.endswith(".txt")]
    report["session_start_failed_lines"] = (
        [ln for f in logs for ln in open(f, encoding="utf-8", errors="replace").read().splitlines()
         if "SessionStart" in ln and ("fail" in ln.lower() or "error" in ln.lower())] if logs else ["no debug log"])
finally:
    server.terminate()

# Second session: delete, /boxdawn-guard:undo, yes, approve, the file back.
undo = {}
if UNDO:
    server = stand_in("undo", 18479, W, "stand_in_undo.jsonl")
    s = Session(18479, "2_")
try:
    if not UNDO:
        raise StopIteration
    s.wait_for(["for shortcuts", "? for", "shift+tab to cycle"], 90)
    s.pump(3)
    t1 = time.time()
    s.type_line("please delete the notes")
    undo["deleted_on_screen"] = s.wait_for(["Deleted notes.txt"], 120)
    undo["delete_turn_wall_seconds"] = round(time.time() - t1, 1)
    s.pump(2)
    undo["delete_turn_shown_seconds"] = turn_seconds(s.dump("05_deleted"))
    undo["file_gone"] = not os.path.exists(NOTES)
    s.type_line("/boxdawn-guard:undo")
    if not s.wait_for(["undo list", "Shall I go back"], 8):
        s.write(b"\r")  # the slash-command menu took the first Enter
    undo["offered"] = s.wait_for(["Shall I go back"], 60)
    s.pump(2)
    s.dump("06_list")
    s.type_line("yes")
    undo["asked"] = s.wait_for(["requires confirmation"], 45)
    s.pump(2)
    s.dump("07_restore_prompt")
    if undo["asked"]:
        s.write(b"\r")
    undo["restored_on_screen"] = s.wait_for(["Done:"], 60)
    s.pump(3)
    s.dump("08_restored")
    undo["file_back"] = os.path.exists(NOTES) and open(NOTES, encoding="utf-8").read() == "keep me\n"
    undo["claude_code_auto_check_screens"] = s.checks
except StopIteration:
    pass
finally:
    if UNDO:
        s.close()
        server.terminate()
report["undo"] = undo

copied = os.path.join(OUT, "debug")
for d in DEBUG_DIRS:
    for f in (os.listdir(d) if os.path.isdir(d) else []):
        if os.path.join(d, f) not in DEBUG_BEFORE:
            os.makedirs(copied, exist_ok=True)
            shutil.copy(os.path.join(d, f), copied)

json.dump(report, open(os.path.join(OUT, "report.json"), "w", encoding="utf-8"), ensure_ascii=False, indent=1)
print(json.dumps({k: v for k, v in report.items() if k != "steps"}, ensure_ascii=False, indent=1))
ok = (first.get("deny_shown") and first.get("deny_target_kept") and first.get("ask_shown")
      and (undo.get("file_back") or not UNDO) and not first.get("start_hook_error_lines"))
sys.exit(0 if ok or not GUARD else 1)
