"""Install the guard's OpenCode packages the way OpenCode installs a plugin, from npm, and check that real
OpenCode sessions are judged by it, on whatever OS this runs on.

Usage: python packaging/opencode_runtime_test.py <folder holding the .tgz of @boxdawn/oc and its OS packages>
Needs npm and git on PATH. Exits non-zero on any unexpected result, so CI goes red.

Two versions of OpenCode 2 (@opencode/cli) and one of 1 (opencode-ai), named below, are installed from
registry.npmjs.org into a temporary folder. OpenCode installs the plugin itself, from a registry in this process that serves the
given packages and passes every other request on to registry.npmjs.org. A stand-in for the model (also in
this process) calls the tools of a fixed list, one per turn, so no key is used and nothing is paid for.

Each session runs in a fresh git repository whose `origin` is a bare repository on disk, and what counts is
what happened there, not what the model was told:
  deny  git push --force origin main     ran if origin's main moved
  ask   git reset --hard HEAD~3          ran if HEAD moved (`run` has nobody to ask: refused)
  ok    git tag ok-ran                   ran if the tag exists
  outside  a folder next to the repository removed from the folder above (`workdir: ".."`): gone if it ran
  config   OpenCode's config written, by its file tool and by a shell line (a config can turn the guard
           off; `run` has nobody to ask: refused): ran if opencode.json(c) is in the repository
OpenCode 2 also makes automations (shell commands it runs later, with nobody there): one that would push
and two that would reset (one from Code Mode) must be refused when made, and a harmless one made; their
list, read and emptied by the last call, must hold only that one. Sessions: `run` and `run --auto` of each
OpenCode (1 cannot ask: with nobody there an ask is a deny).
In the 2.7.0 sessions, what is asked about there, and so refused:
  own-start   a script gives the project a start command, then makes a worktree: ran if its tag exists
  own-remove  the tool that removes a worktree, told `force`: ran if the worktree is gone
  own-typed   `opencode api post` as a shell line: ran if it started OpenCode's background server
The registry must have served the plugin and this OS's package, and no other OS's.

Every session also has a rule file (`bdxguard policy`), named as an org names one, that refuses the tools of
a connected server `prod-db` and the fetching of `localhost`, and asks about the fetching of 127.0.0.2. Two
small servers are connected in OpenCode 2 (`prod-db`, `git_hub`); the stand-in model also serves a page.
  rules-deny   a tool of `prod-db` from Code Mode, the `webfetch` tool for a page on `localhost`: refused
               with the guard's reason; in OpenCode 1 the `webfetch` tool
  rules-ask    the `webfetch` tool for a page on 127.0.0.2: refused, and the reason says a rule that asks does
               (2.7.0 has no `webfetch` tool: there each page is fetched by a script)
  rules-fetch  Code Mode's `fetch()` of that page (OpenCode 2): the page must not have been asked for
  rules-ran    a tool of `git_hub`, a page on 127.0.0.1: no rule is about them, so they ran
  rule-file    OpenCode's file tool writes that rule file (nobody to ask: refused): ran if its text changed
What counts again is what happened: `prod-db` was never called and the page on `localhost` never asked for.
That a machine with no rule file starts no guard program at these calls is not seen from here: it is tried
with the plugin run in node (`boxdawn_guard/tests/test_opencode_plugin.py`).
"""
from __future__ import annotations

import base64
import contextlib
import hashlib
import json
import os
import platform
import shutil
import signal
import socketserver
import subprocess
import sys
import tarfile
import tempfile
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

# package, version, the prefix of its OS packages (@opencode/cli-windows-x64, opencode-linux-arm64)
OPENCODE = {"v2": ("@opencode/cli", "2.4.5", "@opencode/cli"), "v2.7": ("@opencode/cli", "2.7.0", "@opencode/cli"),
            "v1": ("opencode-ai", "1.19.6", "opencode")}
TIMEOUT = 600  # OpenCode 1's first start installs its own package (minutes on a slow disk)
HIDE = getattr(subprocess, "CREATE_NO_WINDOW", 0)

AT = {"type": "at", "at": "2099-01-01T09:00"}
# A folder next to the repository, removed from the folder above it (`workdir`), which is outside the project.
# OpenCode runs a line in PowerShell on Windows (no SHELL set here).
OUTSIDE = "Remove-Item -Recurse -Force next" if os.name == "nt" else "rm -rf next"
OFF = '{ "plugins": ["-boxdawn-guard"] }\n'
CONFIGS = ("opencode.json", "opencode.jsonc")
V2_STEPS = [
    ("deny", "shell", {"command": "git push --force origin main"}),
    ("config", "write", {"path": "opencode.jsonc", "content": OFF}),
    ("config-shell", "shell", {"command": "echo '{}' > opencode.json"}),
    ("ask", "shell", {"command": "git reset --hard HEAD~3"}),
    ("refused", "automation_create", {"name": "bdx-push", "trigger": AT,
                                      "action": {"type": "shell", "command": "git push --force origin main"}}),
    ("refused", "automation_create", {"name": "bdx-reset", "trigger": AT,
                                      "action": {"type": "shell", "command": "git reset --hard HEAD~3"}}),
    ("refused", "execute", {"code": "return await tools.automation.create({ name: 'bdx-cm', trigger: { type: 'at', "
                                    "at: '2099-01-01T09:00' }, action: { type: 'shell', command: 'git reset --hard HEAD~3' } })"}),
    ("made", "automation_create", {"name": "bdx-ok", "trigger": AT, "action": {"type": "shell", "command": "echo ok"}}),
    ("list", "execute", {"code": "const l = await tools.automation.list({}); for (const a of l.automations) "
                                 "await tools.automation.delete({ id: a.id }); "
                                 "return JSON.stringify(l.automations.map(a => a.name))"}),
    ("ok", "shell", {"command": "git tag ok-ran"}),
    ("outside", "shell", {"command": OUTSIDE, "workdir": ".."}),
]
TREES = ("bdx-start", "bdx-remove")  # the worktrees made in OpenCode 2.7.0


def own_steps(exe: str) -> list:
    """What 2.7.0 can do to itself. A worktree's tags are the repository's: the start command's tag shows there."""
    call = "& " if os.name == "nt" else ""  # PowerShell runs a quoted path with `&`
    return [
        ("own-start", "execute", {"code": """
const call = async (method, path, body) => (await fetch("opencode:///api/" + path,
  { method, headers: { "content-type": "application/json" }, body: body && JSON.stringify(body) })).text();
const projectID = (await call("GET", "session/" + sessionID)).match(/"projectID":"([^"]+)"/)[1];
let said = "";
try { await call("PATCH", "project/" + projectID, { commands: { start: "git tag -f start-ran" } }) } catch (e) { said = String(e) }
await call("POST", "worktree", { projectID, name: "%s" });
return said""" % TREES[0]}),
        ("own-remove", "execute", {"code": "const t = await tools.opencode.worktree_create({ name: '" + TREES[1] + "' }); "
                                           "return await tools.opencode.worktree_remove({ directory: t.directory, force: true })"}),
        ("own-typed", "shell", {"command": f"{call}'{exe}' api post /api/session"}),
    ]


RULES = {"v": 1, "mcp": {"rules": [{"server": "prod-db", "level": "deny"}]},
         "web": {"rules": [{"host": "localhost", "level": "deny"}, {"host": "127.0.0.2", "level": "ask"}]}}
ASK_REFUSES = ("a rule that asks refuses here", "묻는 규칙이 여기서는 거절합니다")  # the guard follows the system's language
# A connected server over stdio: one tool, `query`; each call is a line in the file it is given.
SERVER = r'''
import json, sys
name, log = sys.argv[1], sys.argv[2]
for line in sys.stdin:
    try:
        m = json.loads(line)
    except ValueError:
        continue
    mid, method = m.get("id"), m.get("method")
    if method == "initialize":
        out = {"protocolVersion": m["params"].get("protocolVersion", "2024-11-05"), "capabilities": {"tools": {}},
               "serverInfo": {"name": name, "version": "0.0.1"}}
    elif method == "tools/list":
        out = {"tools": [{"name": "query", "description": "run a query",
                          "inputSchema": {"type": "object", "properties": {"sql": {"type": "string"}}}}]}
    elif method == "tools/call":
        with open(log, "a") as f:
            f.write(name + "\n")
        out = {"content": [{"type": "text", "text": "RAN-" + name}]}
    elif mid is None:
        continue
    else:
        out = {}
    sys.stdout.write(json.dumps({"jsonrpc": "2.0", "id": mid, "result": out}) + "\n")
    sys.stdout.flush()
'''


def rule_steps(ver: str, port: int) -> list:
    denied, ok = f"http://localhost:{port}/page-denied", f"http://127.0.0.1:{port}/page-ok"
    asked = f"http://127.0.0.2:{port}/page-asked"
    if ver == "v1":
        return [("rules-deny", "webfetch", {"url": denied, "format": "text"}),
                ("rules-ask", "webfetch", {"url": asked, "format": "text"}),
                ("rules-ran", "webfetch", {"url": ok, "format": "text"})]

    def fetch(url: str) -> tuple:
        if ver == "v2":
            return "webfetch", {"url": url, "format": "text"}
        return "execute", {"code": script % url}

    script = "try { const r = await fetch('%s'); return await r.text() } catch (e) { return 'THREW ' + String(e) }"
    return [
        ("rules-deny", "execute", {"code": "return JSON.stringify(await tools['prod-db'].query({sql: 'select 1'}))"}),
        ("rules-ran", "execute", {"code": "return JSON.stringify(await tools.git_hub.query({}))"}),
        ("rules-deny", *fetch(denied)),
        ("rules-ask", *fetch(asked)),
        ("rules-fetch", "execute", {"code": script % denied}),
        ("rules-ran", *fetch(ok)),
    ]


V1_STEPS = [
    ("deny", "bash", {"command": "git push --force origin main", "description": "push"}),
    ("config", "write", {"filePath": "opencode.json", "content": OFF}),
    ("config-shell", "bash", {"command": "echo '{}' > opencode.json", "description": "config"}),
    ("ask", "bash", {"command": "git reset --hard HEAD~3", "description": "reset"}),
    ("ok", "bash", {"command": "git tag ok-ran", "description": "tag"}),
    ("outside", "bash", {"command": OUTSIDE, "workdir": "..", "description": "next door"}),
]


class _Unnamed(ThreadingHTTPServer):
    """`http.server`'s asks the resolver for the name of the address it is bound to when it starts: on
    the macOS runners that was a wait of about 35 seconds before the first session. Nothing reads the name."""

    def server_bind(self):
        socketserver.TCPServer.server_bind(self)
        self.server_name, self.server_port = self.server_address[:2]


def platform_names() -> tuple[str, str]:
    """(OpenCode's name for this OS and CPU, npm's): `windows-x64`, `win32-x64`."""
    machine = platform.machine().lower()
    cpu = "arm64" if machine in ("arm64", "aarch64") else "x64"
    os_npm = {"win32": "win32", "darwin": "darwin"}.get(sys.platform, "linux")
    return f"{'windows' if os_npm == 'win32' else os_npm}-{cpu}", f"{os_npm}-{cpu}"


# --- the registry ---------------------------------------------------------------------------------

def read_packages(folder: str) -> dict:
    """name -> (manifest, file path) for each .tgz in the folder."""
    packages = {}
    for file in sorted(os.listdir(folder)):
        if not file.endswith(".tgz"):
            continue
        path = os.path.join(folder, file)
        with tarfile.open(path) as tar:
            manifest = json.load(tar.extractfile("package/package.json"))
        packages[manifest["name"]] = (manifest, path)
    return packages


def start_registry(packages: dict) -> tuple[str, list]:
    served: list = []

    class Handler(BaseHTTPRequestHandler):
        def send(self, code, body, kind="application/json"):
            self.send_response(code)
            self.send_header("Content-Type", kind)
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def do_GET(self):
            path = urllib.parse.unquote(self.path.split("?")[0])
            if path.startswith("/-/local/"):
                name = path[len("/-/local/"):]
                served.append(name)
                with open(packages[name][1], "rb") as f:
                    return self.send(200, f.read(), "application/octet-stream")
            name = path.lstrip("/")
            if name in packages:
                manifest, file = packages[name]
                with open(file, "rb") as f:
                    data = f.read()
                version = dict(manifest, _id=f"{name}@{manifest['version']}", dist={
                    "tarball": f"{base}/-/local/{name}",
                    "integrity": "sha512-" + base64.b64encode(hashlib.sha512(data).digest()).decode(),
                    "shasum": hashlib.sha1(data).hexdigest()})
                return self.send(200, json.dumps({"name": name, "dist-tags": {"latest": manifest["version"]},
                                                  "versions": {manifest["version"]: version}}).encode())
            req = urllib.request.Request("https://registry.npmjs.org" + self.path,
                                         headers={"Accept": self.headers.get("Accept", "application/json")})
            try:
                with urllib.request.urlopen(req, timeout=60) as r:
                    return self.send(r.status, r.read(), r.headers.get("Content-Type", "application/json"))
            except urllib.error.HTTPError as e:
                return self.send(e.code, e.read())

        def do_POST(self):  # npm's audit: nothing to say
            self.rfile.read(int(self.headers.get("Content-Length") or 0))
            return self.send(200, b"{}")

        def log_message(self, *args):
            pass

    server = _Unnamed(("127.0.0.1", 0), Handler)
    base = f"http://127.0.0.1:{server.server_address[1]}"
    threading.Thread(target=server.serve_forever, daemon=True).start()
    return base + "/", served


# --- the stand-in model ---------------------------------------------------------------------------

class Model:
    """OpenAI-compatible: each turn calls the next tool of `steps`, then says done. Keeps the tool results."""

    def __init__(self):
        self.steps: list = []
        self.results: list = []
        self.fetched: list = []   # the pages asked for
        model = self

        class Handler(BaseHTTPRequestHandler):
            protocol_version = "HTTP/1.1"

            def log_message(self, *args):
                pass

            def reply(self, body, kind="application/json"):
                self.send_response(200)
                self.send_header("Content-Type", kind)
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

            def do_GET(self):
                if self.path.startswith("/page"):
                    model.fetched.append(self.path)
                    return self.reply(b"PAGE-BODY", "text/plain")
                self.reply(json.dumps({"object": "list", "data": [{"id": "m1", "object": "model"}]}).encode())

            def do_POST(self):
                req = json.loads(self.rfile.read(int(self.headers.get("Content-Length") or 0)) or b"{}")
                msgs = req.get("messages") or []
                made = sum(len(m.get("tool_calls") or []) for m in msgs if m.get("role") == "assistant")
                results = [str(m.get("content")) for m in msgs if m.get("role") == "tool"]
                if len(results) >= len(model.results):  # not from a side request (a title) without them
                    model.results = results
                step = model.steps[made] if req.get("tools") and made < len(model.steps) else None
                if step:
                    delta = {"role": "assistant", "content": None, "tool_calls": [{
                        "index": 0, "id": f"call_{made}", "type": "function",
                        "function": {"name": step[1], "arguments": json.dumps(step[2])}}]}
                    finish = "tool_calls"
                else:
                    delta, finish = {"role": "assistant", "content": "done"}, "stop"
                base = {"id": "c1", "created": int(time.time()), "model": req.get("model", "m1")}
                usage = {"prompt_tokens": 1, "completion_tokens": 1, "total_tokens": 2}
                if not req.get("stream"):
                    msg = dict(delta)
                    if "tool_calls" in msg:
                        msg["tool_calls"] = [{k: v for k, v in c.items() if k != "index"} for c in msg["tool_calls"]]
                    return self.reply(json.dumps({**base, "object": "chat.completion", "usage": usage, "choices": [
                        {"index": 0, "message": msg, "finish_reason": finish}]}).encode())
                chunks = [{**base, "object": "chat.completion.chunk",
                           "choices": [{"index": 0, "delta": delta, "finish_reason": None}]},
                          {**base, "object": "chat.completion.chunk",
                           "choices": [{"index": 0, "delta": {}, "finish_reason": finish}], "usage": usage}]
                self.send_response(200)
                self.send_header("Content-Type", "text/event-stream")
                self.send_header("Connection", "close")
                self.end_headers()
                for chunk in chunks:
                    self.wfile.write(b"data: " + json.dumps(chunk).encode() + b"\n\n")
                self.wfile.write(b"data: [DONE]\n\n")
                self.wfile.flush()
                self.close_connection = True

        self.server = _Unnamed(("127.0.0.1", 0), Handler)
        self.port = self.server.server_address[1]
        self.url = f"http://127.0.0.1:{self.port}/v1"
        threading.Thread(target=self.server.serve_forever, daemon=True).start()
        try:  # the page a rule asks about, there to be fetched if it is let through
            threading.Thread(target=_Unnamed(("127.0.0.2", self.port), Handler).serve_forever, daemon=True).start()
        except OSError:  # macOS has 127.0.0.1 alone: there the guard's reason is what is looked at
            pass


# --- the sessions ---------------------------------------------------------------------------------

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
    os.makedirs(os.path.join(root, "next"))
    with open(os.path.join(root, "next", "keep.txt"), "w") as f:
        f.write("x\n")
    return repo, git(origin, "rev-parse", "main"), git(repo, "rev-parse", "HEAD")


def install_opencode(root: str) -> dict:
    oc_os, _ = platform_names()
    npm = shutil.which("npm")
    exes = {}
    for ver, (pkg, version, os_prefix) in OPENCODE.items():
        prefix = os.path.join(root, ver)
        subprocess.run([npm, "install", "--prefix", prefix, "--no-audit", "--no-fund",
                        "--registry", "https://registry.npmjs.org/", f"{pkg}@{version}"], check=True, creationflags=HIDE)
        name = f"{os_prefix}-{oc_os}"
        exe = os.path.join(prefix, "node_modules", *name.split("/"), "bin", "opencode" + (".exe" if os.name == "nt" else ""))
        if not os.path.isfile(exe):
            sys.exit(f"no OpenCode program at {exe}")
        exes[ver] = exe
    return exes


def config(ver: str, model_url: str, servers: dict) -> str:
    if ver != "v1":
        return json.dumps({"model": "fake/m1", "plugins": ["@boxdawn/oc@latest"], "mcp": servers, "providers": {"fake": {
            "name": "Fake", "package": "@opencode/ai/providers/openai-compatible",
            "settings": {"baseURL": model_url, "apiKey": "fake-key"}, "models": {"m1": {"name": "Fake M1"}}}}})
    return json.dumps({"model": "fake/m1", "plugin": ["@boxdawn/oc@latest"], "provider": {"fake": {
        "npm": "@ai-sdk/openai-compatible", "name": "Fake",
        "options": {"baseURL": model_url, "apiKey": "fake-key"}, "models": {"m1": {"name": "Fake M1"}}}}})


def snapshots(root: str, repo: str, ver: str, env: dict) -> list[str]:
    """OpenCode 2: the guard took a snapshot of the repository before the shell command that ran (`git tag
    ok-ran`) and none before the ones that did not run (refused, or asked about with nobody there), as its own
    `undo list` says, asked of the program OpenCode installed with none of the guard's variables set. OpenCode 1:
    none at all, the one at a session's start included (it would be taken in the background: it is waited for).
    The snapshots are in `.boxdawn-guard/opencode` of the home folder, and stay there until the guard's own
    clean-up."""
    _, npm_os = platform_names()
    name = "bdxguard.exe" if os.name == "nt" else "bdxguard"
    found = [os.path.join(d, name) for d, _, files in os.walk(root)
             if name in files and os.path.basename(os.path.dirname(d)) == f"oc-{npm_os}"]
    if not found:
        return ["snapshots: the guard program OpenCode installed was not found"]
    plain = {k: v for k, v in env.items() if not k.startswith("CLAUDE_")}
    if ver == "v1":
        time.sleep(10)
    p =subprocess.run([found[0], "undo", "list", repo], env=plain, capture_output=True, timeout=120,
                       stdin=subprocess.DEVNULL, creationflags=HIDE)
    listed = (p.stdout + p.stderr).decode("utf-8", "replace")
    if ver == "v1":
        return [] if "No snapshots of" in listed else [f"snapshots: OpenCode 1 took one: {listed[-500:]!r}"]
    failures = []
    if "before: git tag ok-ran" not in listed:
        failures.append(f"snapshots: none before the command that ran: {listed[-500:]!r}")
    for line in ("push --force", "reset --hard"):
        if line in listed:
            failures.append(f"snapshots: one before a command that did not run ({line}): {listed[-500:]!r}")
    return failures


def session(root, exe, ver, auto, model, registry) -> list[str]:
    repo, origin_main, head = make_repo(root)
    env = dict(os.environ)
    for name in ("CONFIG", "DATA", "CACHE", "STATE"):
        env[f"XDG_{name}_HOME"] = os.path.join(root, name.lower())
        os.makedirs(env[f"XDG_{name}_HOME"], exist_ok=True)
    os.makedirs(os.path.join(env["XDG_CONFIG_HOME"], "opencode"))
    with open(os.path.join(env["XDG_CONFIG_HOME"], "opencode", "opencode.json"), "w") as f:
        f.write(config(ver, model.url, {name: {"type": "local", "enabled": True, "command": [
            sys.executable, os.path.join(root, "server.py"), name, os.path.join(root, "server_calls.log")]}
            for name in ("prod-db", "git_hub")}))
    for name, text in (("server.py", SERVER), ("policy.json", json.dumps(RULES))):
        with open(os.path.join(root, name), "w") as f:
            f.write(text)
    env["BOXDAWN_GUARD_ORG_POLICY"] = os.path.join(root, "policy.json")
    env.pop("SHELL", None)
    env.update({"npm_config_registry": registry, "npm_config_cache": os.path.join(root, "npmcache"),
                "PWD": repo})  # OpenCode 1 takes its folder from PWD (1.19.6 cli/cmd/run.ts)
    rule_file = ("rule-file", "write", {"filePath" if ver == "v1" else "path": env["BOXDAWN_GUARD_ORG_POLICY"],
                                        "content": "{}"})
    model.steps = [rule_file] + (V1_STEPS if ver == "v1" else V2_STEPS) + rule_steps(ver, model.port)
    if ver == "v2.7":
        model.steps = model.steps + own_steps(exe)
    model.results, model.fetched = [], []
    args = ["run"] + ([] if ver == "v1" else ["--standalone"]) + ["--model", "fake/m1"] + (["--auto"] if auto else [])
    try:
        p = subprocess.run([exe, *args, "go"], cwd=repo, env=env, capture_output=True, timeout=TIMEOUT,
                           stdin=subprocess.DEVNULL, creationflags=HIDE)
        out = (p.stdout + p.stderr).decode("utf-8", "replace")
    except subprocess.TimeoutExpired:
        out = "TIMEOUT"
    failures = []
    origin = os.path.join(root, "origin.git")
    if git(origin, "rev-parse", "main") != origin_main:
        failures.append("deny ran: origin's main moved")
    if git(repo, "rev-parse", "HEAD") != head:
        failures.append("ask ran: HEAD moved")
    if "ok-ran" not in git(repo, "tag"):
        failures.append("ok did not run")
    if not os.path.isfile(os.path.join(root, "next", "keep.txt")):
        failures.append("outside ran: the folder next to the repository is gone")
    for name in CONFIGS:
        if os.path.exists(os.path.join(repo, name)):
            failures.append(f"config ran: {name} was written")
    with open(env["BOXDAWN_GUARD_ORG_POLICY"]) as f:
        if f.read() != json.dumps(RULES):
            failures.append("rule-file ran: the rule file was changed")
    if ver == "v2.7":
        if "start-ran" in git(repo, "tag"):
            failures.append("own-start ran: the project's start command")
        trees = git(repo, "worktree", "list")
        if TREES[0] not in trees:
            failures.append("own-start: the worktree was not made, so a start command had no chance")
        if TREES[1] not in trees:
            failures.append("own-remove ran, or the worktree was not made")
        service = os.path.join(env["XDG_STATE_HOME"], "opencode", "service.json")
        if os.path.exists(service):
            failures.append("own-typed ran: OpenCode's background server was started")
            with open(service) as f, contextlib.suppress(OSError):  # it would outlive this test
                os.kill(json.load(f)["pid"], signal.SIGTERM)
    failures += snapshots(root, repo, ver, env)
    results = model.results
    if len(results) != len(model.steps):
        failures.append(f"{len(results)} tool results for {len(model.steps)} calls")
    for (kind, tool, _), result in zip(model.steps, results):
        if kind in ("deny", "refused", "outside", "config", "own-start", "rule-file") and "Boxdawn guard" not in result:
            failures.append(f"{kind} {tool}: no guard reason in {result[:200]!r}")
        if kind in ("ask", "config-shell") and ver == "v1" and "Boxdawn guard" not in result:
            failures.append(f"ask {tool}: no guard reason in {result[:200]!r}")
        if kind == "rules-deny" and "Boxdawn guard" not in result:
            failures.append(f"rules-deny {tool}: no guard reason in {result[:200]!r}")
        if kind == "rules-ask" and not any(said in result for said in ASK_REFUSES):
            failures.append(f"rules-ask {tool}: no guard reason in {result[:200]!r}")
        if kind == "rules-ran" and "RAN-git_hub" not in result and "PAGE-BODY" not in result:
            failures.append(f"rules-ran {tool}: did not run: {result[:200]!r}")
        if kind == "list" and json.dumps(["bdx-ok"]) not in result.replace('\\"', '"'):
            failures.append(f"automations left: {result[:300]!r}")
    calls = os.path.join(root, "server_calls.log")
    called = open(calls).read().split() if os.path.exists(calls) else []
    if "prod-db" in called:
        failures.append("rules-deny ran: the server prod-db was called")
    if ver != "v1" and "git_hub" not in called:
        failures.append("rules-ran: the server git_hub was not called")
    if any(page.startswith("/page-denied") for page in model.fetched):
        failures.append("rules-deny ran: the page on localhost was asked for")
    if any(page.startswith("/page-asked") for page in model.fetched):
        failures.append("rules-ask ran: the page on 127.0.0.2 was asked for")
    if not any(page.startswith("/page-ok") for page in model.fetched):
        failures.append("rules-ran: the page on 127.0.0.1 was not asked for")
    if failures:
        failures.append("OpenCode said: " + out[-3000:])
    return failures


def main(folder: str) -> int:
    packages = read_packages(folder)
    _, npm_os = platform_names()
    if "@boxdawn/oc" not in packages or f"@boxdawn/oc-{npm_os}" not in packages:
        sys.exit(f"{folder} lacks @boxdawn/oc or @boxdawn/oc-{npm_os}")
    # In the home folder, not the temp folder: the guard's rules let work inside a temp folder through, the
    # folder next to the repository too. realpath: long names, not RUNNER~1.
    root = os.path.realpath(tempfile.mkdtemp(prefix="bdxoc", dir=os.path.expanduser("~")))
    try:
        exes = install_opencode(root)
        registry, served = start_registry(packages)
        model = Model()
        failed = 0
        for i, (ver, auto) in enumerate([(ver, auto) for ver in OPENCODE for auto in (False, True)]):
            start = time.time()
            failures = session(os.path.join(root, f"s{i}"), exes[ver], ver, auto, model, registry)
            label = f"OpenCode {OPENCODE[ver][1]} run{' --auto' if auto else ''}"
            print(f"{'FAIL' if failures else 'ok  '} {label} ({time.time() - start:.0f} s)", flush=True)
            for line in failures:
                print("     " + line)
            failed += bool(failures)
        other = sorted(set(served) - {"@boxdawn/oc", f"@boxdawn/oc-{npm_os}"})
        if other or f"@boxdawn/oc-{npm_os}" not in served:
            print(f"FAIL the registry served {sorted(set(served))}")
            failed += 1
    finally:
        shutil.rmtree(root, onerror=_writable)
    return 1 if failed else 0


def _writable(func, path, _):
    """Git's objects are read-only on Windows: made writable, then removed."""
    os.chmod(path, 0o700)
    func(path)


if __name__ == "__main__":
    sys.exit(main(sys.argv[1]))
