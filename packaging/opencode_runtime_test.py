"""Install the guard's OpenCode packages the way OpenCode installs a plugin, from npm, and check that real
OpenCode sessions are judged by it, on whatever OS this runs on.

Usage: python packaging/opencode_runtime_test.py <folder holding the .tgz of @boxdawn/oc and its OS packages>
Needs npm and git on PATH. Exits non-zero on any unexpected result, so CI goes red.

OpenCode 2 (@opencode/cli) and 1 (opencode-ai), at the versions below, are installed from registry.npmjs.org
into a temporary folder. OpenCode installs the plugin itself, from a registry in this process that serves the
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
list, read and emptied by the last call, must hold only that one. Sessions: OpenCode 2 `run` and
`run --auto`, OpenCode 1 `run` and `run --auto` (1 cannot ask: with nobody there an ask is a deny).
The registry must have served the plugin and this OS's package, and no other OS's.
"""
from __future__ import annotations

import base64
import hashlib
import json
import os
import platform
import shutil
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
OPENCODE = {"v2": ("@opencode/cli", "2.4.5", "@opencode/cli"), "v1": ("opencode-ai", "1.19.6", "opencode")}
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
        self.url = f"http://127.0.0.1:{self.server.server_address[1]}/v1"
        threading.Thread(target=self.server.serve_forever, daemon=True).start()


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


def config(ver: str, model_url: str) -> str:
    if ver == "v2":
        return json.dumps({"model": "fake/m1", "plugins": ["@boxdawn/oc@latest"], "providers": {"fake": {
            "name": "Fake", "package": "@opencode/ai/providers/openai-compatible",
            "settings": {"baseURL": model_url, "apiKey": "fake-key"}, "models": {"m1": {"name": "Fake M1"}}}}})
    return json.dumps({"model": "fake/m1", "plugin": ["@boxdawn/oc@latest"], "provider": {"fake": {
        "npm": "@ai-sdk/openai-compatible", "name": "Fake",
        "options": {"baseURL": model_url, "apiKey": "fake-key"}, "models": {"m1": {"name": "Fake M1"}}}}})


def session(root, exe, ver, auto, model, registry) -> list[str]:
    repo, origin_main, head = make_repo(root)
    env = dict(os.environ)
    for name in ("CONFIG", "DATA", "CACHE", "STATE"):
        env[f"XDG_{name}_HOME"] = os.path.join(root, name.lower())
        os.makedirs(env[f"XDG_{name}_HOME"], exist_ok=True)
    os.makedirs(os.path.join(env["XDG_CONFIG_HOME"], "opencode"))
    with open(os.path.join(env["XDG_CONFIG_HOME"], "opencode", "opencode.json"), "w") as f:
        f.write(config(ver, model.url))
    env.pop("SHELL", None)
    env.update({"npm_config_registry": registry, "npm_config_cache": os.path.join(root, "npmcache"),
                "PWD": repo})  # OpenCode 1 takes its folder from PWD (1.19.6 cli/cmd/run.ts)
    model.steps = V2_STEPS if ver == "v2" else V1_STEPS
    model.results = []
    args = ["run"] + (["--standalone"] if ver == "v2" else []) + ["--model", "fake/m1"] + (["--auto"] if auto else [])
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
    results = model.results
    if len(results) != len(model.steps):
        failures.append(f"{len(results)} tool results for {len(model.steps)} calls")
    for (kind, tool, _), result in zip(model.steps, results):
        if kind in ("deny", "refused", "outside", "config") and "Boxdawn guard" not in result:
            failures.append(f"{kind} {tool}: no guard reason in {result[:200]!r}")
        if kind in ("ask", "config-shell") and ver == "v1" and "Boxdawn guard" not in result:
            failures.append(f"ask {tool}: no guard reason in {result[:200]!r}")
        if kind == "list" and json.dumps(["bdx-ok"]) not in result.replace('\\"', '"'):
            failures.append(f"automations left: {result[:300]!r}")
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
        for i, (ver, auto) in enumerate([("v2", False), ("v2", True), ("v1", False), ("v1", True)]):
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
