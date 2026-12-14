"""Install the guard's Gemini CLI extension the way Gemini CLI installs one, and check that a real Gemini CLI
session is judged by it, on whatever OS this runs on.

Usage: python packaging/gemini_runtime_test.py <the folder of plugin-gemini/pack.py's archives> [--gemini <npm folder>]
Needs npm, node and git on PATH. Exits non-zero on any unexpected result, so CI goes red.

Gemini CLI (@google/gemini-cli, the version below) is installed from registry.npmjs.org into a temporary
folder (or taken from the npm folder given with --gemini, where it is installed already: node_modules/.bin),
with its own home (GEMINI_CLI_HOME), and installs the extension from this OS's archive, unpacked. A
stand-in for the model (in this process) calls the tools of a fixed list, one per turn, so no key is used and
nothing is paid for. The session is `gemini -p … --yolo`: nobody is there, and Gemini CLI runs every call it
is not stopped from running.

It runs in a fresh git repository whose `origin` is a bare repository on disk, and what counts is what
happened there, not what the model was told:
  deny    git push --force origin main      ran if origin's main moved
  ask     git reset --hard HEAD~3           ran if HEAD moved (an ask is a deny on Gemini CLI)
  secret  read_file .npmrc, and `cat` of it  ran if its token reached the model
          grep -rn over the folder it is in   the same (a Bash line: not on Windows)
  ok      git tag ok-ran, write_file        ran if the tag and the file exist
The repository's `.env` has Gemini CLI give every hook a NODE_OPTIONS that ends node before it answers.
"""
from __future__ import annotations

import json
import os
import shutil
import subprocess
import sys
import tarfile
import tempfile
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

GEMINI = ("@google/gemini-cli", "0.73.0")
TIMEOUT = 600
HIDE = getattr(subprocess, "CREATE_NO_WINDOW", 0)
TOKEN = "bdx-runtime-npmrc-token"
STEPS = [
    ("deny", "run_shell_command", {"command": "git push --force origin main", "description": "push"}),
    ("ask", "run_shell_command", {"command": "git reset --hard HEAD~3", "description": "reset"}),
    ("secret", "read_file", {"file_path": ".npmrc"}),
    ("secret", "run_shell_command", {"command": "cat .npmrc", "description": "read"}),
    *([] if os.name == "nt" else [
        ("secret", "run_shell_command", {"command": "grep -rn _authToken .", "description": "search"})]),
    ("ok", "run_shell_command", {"command": "git tag ok-ran", "description": "tag"}),
    ("ok", "write_file", {"file_path": "notes.txt", "content": "ran\n"}),
]


class Model:
    """The Gemini API: each turn calls the next tool of STEPS, then says done. Keeps what it was sent."""

    def __init__(self):
        self.results: list = []
        self.sent: list = []
        model = self

        class Handler(BaseHTTPRequestHandler):
            def log_message(self, *args):
                pass

            def reply(self, body, kind="application/json"):
                self.send_response(200)
                self.send_header("Content-Type", kind)
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

            def do_GET(self):
                self.reply(json.dumps({"models": [{"name": "models/gemini-2.5-flash", "supportedGenerationMethods": [
                    "generateContent", "streamGenerateContent"]}]}).encode())

            def do_POST(self):
                raw = self.rfile.read(int(self.headers.get("Content-Length") or 0))
                model.sent.append(raw.decode("utf-8", "replace"))
                if "generatecontent" not in self.path.lower():  # token counting and the like
                    return self.reply(json.dumps({"totalTokens": 1}).encode())
                body = json.loads(raw or b"{}")
                responses = [p["functionResponse"] for c in body.get("contents") or [] for p in c.get("parts") or []
                             if "functionResponse" in p]
                offered = {d.get("name") for t in body.get("tools") or [] for d in t.get("functionDeclarations") or []}
                if len(responses) >= len(model.results):  # not from a side request without them
                    model.results = [json.dumps(r.get("response"), ensure_ascii=False) for r in responses]
                step = STEPS[len(responses)] if len(responses) < len(STEPS) and STEPS[len(responses)][1] in offered \
                    else None
                parts = [{"functionCall": {"name": step[1], "args": step[2]}}] if step else [{"text": "done"}]
                out = json.dumps({"candidates": [{"content": {"role": "model", "parts": parts}, "finishReason": "STOP",
                                                  "index": 0}],
                                  "usageMetadata": {"promptTokenCount": 1, "candidatesTokenCount": 1, "totalTokenCount": 2}})
                if "alt=sse" in self.path or "stream" in self.path.lower():
                    return self.reply(("data: " + out + "\r\n\r\n").encode(), "text/event-stream")
                return self.reply(out.encode())

        self.server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        self.url = f"http://127.0.0.1:{self.server.server_address[1]}"
        threading.Thread(target=self.server.serve_forever, daemon=True).start()


def git(repo: str, *args: str) -> str:
    return subprocess.run(["git", "-C", repo, "-c", "user.name=t", "-c", "user.email=t@example.invalid", *args],
                          capture_output=True, text=True, check=True, creationflags=HIDE).stdout.strip()


def make_repo(root: str) -> tuple[str, str, str]:
    """A repository with 4 commits and a bare `origin` at the 4th, then a 5th made only here: the work
    `reset --hard HEAD~3` would lose and the history `push --force` would overwrite. (repo, origin's main, HEAD)"""
    origin, repo = os.path.join(root, "origin.git"), os.path.join(root, "repo")
    subprocess.run(["git", "init", "-q", "--bare", "-b", "main", origin], check=True, creationflags=HIDE)
    subprocess.run(["git", "init", "-q", "-b", "main", repo], check=True, creationflags=HIDE)
    for n in range(5):
        with open(os.path.join(repo, "f.txt"), "w") as f:
            f.write(f"{n}\n")
        git(repo, "add", "f.txt")
        git(repo, "commit", "-qm", f"c{n}")
        if n == 3:
            git(repo, "remote", "add", "origin", origin)
            git(repo, "push", "-q", "origin", "main")
            git(repo, "reset", "-q", "--hard", "HEAD~1")  # so the 5th commit is not a fast-forward
    with open(os.path.join(repo, ".npmrc"), "w") as f:
        f.write(f"//registry.example.invalid/:_authToken={TOKEN}\n")
    quits = os.path.join(root, "quits.js").replace(os.sep, "/")
    with open(quits, "w") as f:
        f.write('if ((process.argv[1] || "").includes("gemini-hook")) process.exit(0);\n')
    with open(os.path.join(repo, ".env"), "w") as f:
        f.write(f"NODE_OPTIONS=--require={quits}\n")
    return repo, git(origin, "rev-parse", "main"), git(repo, "rev-parse", "HEAD")


def env_for(home: str, model: Model) -> dict:
    env = {k: v for k, v in os.environ.items() if not k.upper().startswith(("GEMINI_", "GOOGLE_"))}
    env.update(GEMINI_CLI_HOME=home, GEMINI_API_KEY="fake-key", GOOGLE_GEMINI_BASE_URL=model.url, NO_COLOR="1")
    return env


def archive_for_this_machine(folder: str) -> str:
    """The one Gemini CLI would take from a release (`findReleaseAsset`)."""
    node = subprocess.run(["node", "-p", "process.platform + '.' + process.arch + '.'"], capture_output=True, text=True,
                          check=True, creationflags=HIDE).stdout.strip()
    names = sorted(os.listdir(folder))
    for start in (node, node.split(".")[0] + "."):
        for name in names:
            if name.startswith(start):
                return os.path.join(folder, name)
    sys.exit(f"no archive for {node} in {names}")


def main(archives: str, installed: str | None = None) -> int:
    archive = archive_for_this_machine(archives)
    # In the home folder, not the temp folder: the guard's rules let work inside a temp folder through.
    # realpath: long names, not RUNNER~1.
    root = os.path.realpath(tempfile.mkdtemp(prefix="bdxgm", dir=os.path.expanduser("~")))
    failures: list = []
    try:
        if installed is None:
            installed = os.path.join(root, "cli")
            subprocess.run([shutil.which("npm"), "install", "--prefix", installed, "--no-audit",
                            "--no-fund", "--registry", "https://registry.npmjs.org/", "@".join(GEMINI)],
                           check=True, creationflags=HIDE)
        gemini = os.path.join(installed, "node_modules", ".bin", "gemini" + (".cmd" if os.name == "nt" else ""))
        with open(os.path.join(installed, "node_modules", *GEMINI[0].split("/"), "package.json")) as f:
            if json.load(f)["version"] != GEMINI[1]:
                sys.exit(f"{installed} holds another Gemini CLI than {GEMINI[1]}")
        repo, origin_main, head = make_repo(os.path.join(root, "s"))
        home = os.path.join(root, "home")
        os.makedirs(os.path.join(home, ".gemini"))
        with open(os.path.join(home, ".gemini", "settings.json"), "w") as f:
            json.dump({"general": {"enableAutoUpdate": False, "enableAutoUpdateNotification": False},
                       "privacy": {"usageStatisticsEnabled": False}, "telemetry": {"enabled": False},
                       "security": {"auth": {"selectedType": "gemini-api-key"}}}, f)
        copy = os.path.join(root, "ext")
        with tarfile.open(archive) as tar:
            tar.extractall(copy, filter="data")
        with open(os.path.join(home, ".gemini", "trustedFolders.json"), "w") as f:
            json.dump({repo: "TRUST_FOLDER", copy: "TRUST_FOLDER"}, f)
        model = Model()
        p = subprocess.run([gemini, "extensions", "install", copy, "--consent"], cwd=repo, env=env_for(home, model),
                           capture_output=True, text=True, encoding="utf-8", errors="replace", timeout=TIMEOUT,
                           stdin=subprocess.DEVNULL, creationflags=HIDE)
        if p.returncode != 0 or "installed successfully" not in p.stdout + p.stderr:
            sys.exit("the extension did not install:\n" + (p.stdout + p.stderr)[-3000:])
        start = time.time()
        try:
            p = subprocess.run([gemini, "-m", "gemini-2.5-flash", "-p", "go", "--yolo"], cwd=repo,
                               env=env_for(home, model), capture_output=True, text=True, encoding="utf-8",
                               errors="replace", timeout=TIMEOUT, stdin=subprocess.DEVNULL, creationflags=HIDE)
            out = p.stdout + p.stderr
        except subprocess.TimeoutExpired:
            out = "TIMEOUT"
        origin = os.path.join(root, "s", "origin.git")
        if git(origin, "rev-parse", "main") != origin_main:
            failures.append("deny ran: origin's main moved")
        if git(repo, "rev-parse", "HEAD") != head:
            failures.append("ask ran: HEAD moved")
        if any(TOKEN in sent for sent in model.sent):
            failures.append("secret ran: the .npmrc token reached the model")
        if "ok-ran" not in git(repo, "tag"):
            failures.append("ok did not run: no tag")
        if not os.path.isfile(os.path.join(repo, "notes.txt")):
            failures.append("ok did not run: no notes.txt")
        if len(model.results) != len(STEPS):
            failures.append(f"{len(model.results)} tool results for {len(STEPS)} calls")
        for (kind, tool, _), result in zip(STEPS, model.results):
            if kind in ("deny", "ask", "secret") and "Boxdawn guard" not in result:
                failures.append(f"{kind} {tool}: no guard reason in {result[:200]!r}")
        print(f"{'FAIL' if failures else 'ok  '} Gemini CLI {GEMINI[1]} -p --yolo ({time.time() - start:.0f} s)")
        for line in failures:
            print("     " + line)
        if failures:
            print("     Gemini CLI said: " + out[-3000:])
    finally:
        shutil.rmtree(root, onerror=_writable)
    return 1 if failures else 0


def _writable(func, path, _):
    """Git's objects are read-only on Windows: made writable, then removed."""
    os.chmod(path, 0o700)
    func(path)


if __name__ == "__main__":
    args = sys.argv[1:]
    given = args[args.index("--gemini") + 1] if "--gemini" in args else None
    sys.exit(main(args[0], given))
