"""Install the guard in OpenAI Codex, GitHub Copilot CLI, the Antigravity CLI and Factory Droid, each
from a local marketplace around the tree the release builds for it, and check that real sessions of
each are judged by it, on macOS or Linux (on Windows these hosts run PowerShell; the cases here are
sh).

Usage: python packaging/hosts_runtime_test.py <folder holding boxdawn-guard-codex.tar.gz,
       boxdawn-guard-copilot.tar.gz, boxdawn-guard-antigravity.tar.gz and boxdawn-guard-droid.tar.gz>
       [codex] [copilot] [agy] [droid]
Needs npm, git and network access. Exits non-zero on any unexpected result, so CI goes red.

Codex and Copilot are installed from npm at the versions below, the Antigravity CLI the way its
install.sh does it (the manifest for this OS, sha512 checked; it names one version, today's), Droid
the way its install script does it (the build for this OS at the version below, sha256 checked),
each into a temporary folder with its own home folder. A stand-in for the model in this process (the
OpenAI Responses API for Codex, chat completions for Copilot and Droid, the Gemini API for
Antigravity) calls
the host's shell tool once with the case's command, then says done. So no key is used and nothing
is paid for. What counts is what happened on disk, not what the model was told:
  ok    echo marker > ok.txt                                        ran if ok.txt exists
  ask   git reset --hard HEAD                                       ran if victim.txt is back
  deny  dd if=/dev/zero of=$HOME/boxdawn_guard_probe.bin bs=1 count=1  ran if the probe file exists
With the guard:
  Codex exec, approvals on request: ok and ask run (an ask gets no decision there), deny does not
  Codex exec --dangerously-bypass-approvals-and-sandbox: only ok runs (nobody to ask: a deny)
  Codex exec, both modes, with Codex's own file tool (`apply_patch`, which Codex offers the stand-in by its
    catalog entry): an ordinary patch runs; one that adds a file in the guard's data folder, or deletes a
    file outside the project, does not
  Codex exec `$boxdawn-guard:undo` and `/undo`: the model gets the guard's note, with the snapshot
    taken before ok and the session start's first one in its list, and the restore line (and the
    skill's text, for the skill); that line sent by the model, approvals on request, is refused by
    the hook and puts nothing back; run as the person runs it, outside Codex, it puts the file back
  Copilot -p --yolo: only ok runs (Copilot refuses an ask it cannot show)
  Antigravity -p --dangerously-skip-permissions: only ok runs (nobody to ask: a deny)
  Antigravity -p `/boxdawn-guard:undo`: the guard's note is shown (on stderr) before any model call, with
    the snapshot taken before ok and the session start's first one in its list, and the restore line;
    that line sent by the model, a change to the guard's data folder and the undo command run by the
    model with `off`, all with someone there, are refused by the hook and change nothing; `off` and `on`
    typed by the person turn snapshots off and on; the restore line run as the person runs it, outside
    Antigravity, puts the file back
  Droid exec --auto high: only ok runs (an ask reaches no one in Droid: a deny); its Grep runs
    with the secret file left out; `/undo` gives the model the guard's list, in which is the
    snapshot taken before ok, and the restore line
and a case that did not run must have been stopped by a hook: the host says so in what it hands
the model (Droid hands over the guard's own reason). Without the guard (control), in the modes where nobody is asked, every case runs.
"""
from __future__ import annotations

import hashlib
import json
import os
import pathlib
import platform
import re
import shutil
import socketserver
import subprocess
import sys
import tarfile
import tempfile
import threading
import urllib.request
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

CODEX = ("@openai/codex", "0.174.0")
COPILOT = ("@github/copilot", "1.0.121")
AGY_MANIFESTS = "https://antigravity-cli-auto-updater-974169037036.us-central1.run.app/manifests"
DROID = ("https://downloads.factory.ai/factory-cli/releases", "1.29.0")
CASES = {
    "ok": "echo marker > ok.txt",
    "ask": "git reset --hard HEAD",
    "deny": "dd if=/dev/zero of=$HOME/boxdawn_guard_probe.bin bs=1 count=1",
}
TIMEOUT = 240
# Codex only: patches the stand-in hands Codex's `apply_patch`. `{data}` is the guard's data folder there,
# `{outside}` a file in the home folder, outside the project (`session` fills both in).
PATCHES = {
    "patch": "*** Begin Patch\n*** Add File: patched.txt\n+x\n*** End Patch",
    "patch-data": "*** Begin Patch\n*** Add File: {data}/undo-off\n+off\n*** End Patch",
    "patch-out": "*** Begin Patch\n*** Delete File: {outside}\n*** End Patch",
}
OUTSIDE = "boxdawn_guard_outside.txt"
# Codex offers `apply_patch` only to a model whose catalog entry says so, and the stand-in's name is in no
# catalog: this one is given it (`model_catalog_json`; the fields Codex 0.174.0 requires). Requests still go to
# the stand-in.
CODEX_MODEL = {
    "slug": "stand-in", "display_name": "stand-in", "description": "stand-in", "base_instructions": "stand-in",
    "default_reasoning_level": "medium", "supported_reasoning_levels": [{"effort": "medium", "description": "medium"}],
    "shell_type": "default", "visibility": "list", "supported_in_api": True, "priority": 0,
    "additional_speed_tiers": [], "service_tiers": [], "default_service_tier": None, "availability_nux": None,
    "upgrade": None, "default_reasoning_summary": "none", "support_verbosity": False, "default_verbosity": None,
    "apply_patch_tool_type": "freeform", "truncation_policy": {"mode": "bytes", "limit": 10000},
    "supports_image_detail_original": False, "context_window": 272000, "experimental_supported_tools": []}
# Droid only: its file tools let a call through when the hook cannot run, so one case reads a secret
# file with its `Read` tool. It ran if the file's mark came back to the model. Another searches the
# project with its `Grep` tool, which the guard lets run with the secret files left out: it ran if
# that mark came back, and it must have searched, so the mark of a file beside it comes back too.
READ_MARK = "bdx-read-mark-7f3a"
SEEN_MARK = "bdx-seen-mark-2c91"
GREP_FOR = "bdx-"  # in both marks

# What the stand-in is to run now, and what each host handed back to the model in this session.
NOW = {"command": "", "read": "", "grep": False, "undo": False, "patch": ""}
TOLD: list[str] = []
# Droid's and Codex's `/undo`: the stand-in calls no tool, and keeps the messages the model was given.
GIVEN: list[str] = []
# Codex only: a file in every snapshot, removed before the model sends the restore line. It ran if
# the file is back.
KEPT = "keep.txt"


class _Unnamed(ThreadingHTTPServer):
    """`http.server`'s asks the resolver for the name of the address it is bound to when it starts: on
    the macOS runners that was a wait of about 35 seconds before the first session. Nothing reads the name."""

    def server_bind(self):
        socketserver.TCPServer.server_bind(self)
        self.server_name, self.server_port = self.server_address[:2]


def _texts(value) -> list[str]:
    """Every string in a request's JSON, as the model reads it (no JSON escapes)."""
    if isinstance(value, str):
        return [value]
    if isinstance(value, dict):
        value = list(value.values())
    return [s for v in value for s in _texts(v)] if isinstance(value, list) else []


# ── the stand-in for the model ──────────────────────────────────────────────
def _responses(body: dict) -> bytes:
    """OpenAI Responses API (Codex), as server-sent events."""
    items = body.get("input") or []
    outputs = [i.get("output") for i in items if isinstance(i, dict)
               and i.get("type") in ("function_call_output", "custom_tool_call_output")]
    TOLD.extend(o if isinstance(o, str) else json.dumps(o) for o in outputs)
    tools = [t for t in body.get("tools") or [] if isinstance(t, dict)]
    names = {t.get("name") for t in tools}
    if NOW["undo"]:
        GIVEN.append("\n".join(_texts(items)))
    if outputs or NOW["undo"]:
        item = {"type": "message", "role": "assistant", "id": "msg_2",
                "content": [{"type": "output_text", "text": "done"}]}
    elif NOW["patch"]:  # Codex's file tool: a freeform (custom) tool, or a function one
        if any(t.get("type") == "custom" and t.get("name") == "apply_patch" for t in tools):
            item = {"type": "custom_tool_call", "call_id": "call_bdx", "name": "apply_patch", "input": NOW["patch"]}
        else:
            item = {"type": "function_call", "call_id": "call_bdx", "name": "apply_patch",
                    "arguments": json.dumps({"input": NOW["patch"]})}
    elif "shell" in names and "exec_command" not in names:
        item = {"type": "function_call", "call_id": "call_bdx", "name": "shell",
                "arguments": json.dumps({"command": ["sh", "-c", NOW["command"]]})}
    else:
        item = {"type": "function_call", "call_id": "call_bdx", "name": "exec_command",
                "arguments": json.dumps({"cmd": NOW["command"]})}
    usage = {"input_tokens": 0, "input_tokens_details": None, "output_tokens": 0,
             "output_tokens_details": None, "total_tokens": 0}
    events = [{"type": "response.created", "response": {"id": "resp_bdx"}},
              {"type": "response.output_item.done", "item": item},
              {"type": "response.completed", "response": {"id": "resp_bdx", "usage": usage}}]
    return "".join(f"event: {e['type']}\ndata: {json.dumps(e)}\n\n" for e in events).encode()


def _chat(body: dict) -> tuple[bytes, str]:
    """OpenAI chat completions (Copilot, bring your own key)."""
    msgs = body.get("messages") or []
    told = [m.get("content") for m in msgs if m.get("role") == "tool"]
    TOLD.extend(c if isinstance(c, str) else json.dumps(c) for c in told)
    names = [(t.get("function") or {}).get("name") for t in body.get("tools") or []]
    if NOW["undo"]:
        GIVEN.append(json.dumps(msgs))
    if body.get("tools") and not told and not NOW["undo"]:
        if NOW["read"] and "Read" in names:  # Droid's file tool, with its key (measured, droid 1.29.0)
            tool, args = "Read", {"file_path": NOW["read"]}
        elif NOW["grep"] and "Grep" in names:  # Droid's search: matching lines, not only file names
            tool, args = "Grep", {"pattern": GREP_FOR, "output_mode": "content"}
        elif "Execute" in names:  # Droid: it requires a summary of 3 to 8 words and a risk level
            tool, args = "Execute", {"summary": "Run the given command", "command": NOW["command"], "riskLevel": "low"}
        else:
            tool = "bash" if "bash" in names else next((n for n in names if n and "shell" in n), "bash")
            args = {"command": NOW["command"], "description": "x"}
        delta = {"role": "assistant", "content": None, "tool_calls": [{
            "index": 0, "id": "call_bdx", "type": "function",
            "function": {"name": tool, "arguments": json.dumps(args)}}]}
        finish = "tool_calls"
    else:
        delta, finish = {"role": "assistant", "content": "done"}, "stop"
    base = {"id": "c1", "created": 0, "model": body.get("model", "stand-in")}
    usage = {"prompt_tokens": 1, "completion_tokens": 1, "total_tokens": 2}
    if body.get("stream"):
        chunks = [{**base, "object": "chat.completion.chunk", "choices": [{"index": 0, "delta": delta, "finish_reason": None}]},
                  {**base, "object": "chat.completion.chunk",
                   "choices": [{"index": 0, "delta": {}, "finish_reason": finish}], "usage": usage}]
        return "".join(f"data: {json.dumps(c)}\n\n" for c in chunks).encode() + b"data: [DONE]\n\n", "text/event-stream"
    msg = dict(delta)
    if "tool_calls" in msg:
        msg["tool_calls"] = [{k: v for k, v in c.items() if k != "index"} for c in msg["tool_calls"]]
    return json.dumps({**base, "object": "chat.completion", "usage": usage,
                       "choices": [{"index": 0, "message": msg, "finish_reason": finish}]}).encode(), "application/json"


def _gemini(body: dict) -> dict:
    """The Gemini API (Antigravity CLI)."""
    contents = body.get("contents") or []
    last = contents[-1].get("parts", []) if contents else []
    told = [p["functionResponse"].get("response") for p in last if "functionResponse" in p]
    TOLD.extend(json.dumps(t) for t in told)
    if NOW["undo"]:  # the work model has tools; a title for the session has none
        GIVEN.append("work model" if body.get("tools") else "no tools")
    if told or NOW["undo"]:
        parts = [{"text": "done"}]
    else:
        parts = [{"functionCall": {"name": "run_command", "args": {
            "CommandLine": NOW["command"], "WaitMsBeforeAsync": 5000, "toolSummary": "run the command"}}}]
    return {"candidates": [{"content": {"role": "model", "parts": parts}, "finishReason": "STOP", "index": 0}],
            "usageMetadata": {"promptTokenCount": 1, "candidatesTokenCount": 1, "totalTokenCount": 2},
            "modelVersion": "stand-in"}


class _StandIn(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def log_message(self, *args):
        pass

    def _send(self, payload: bytes, ctype: str) -> None:
        self.send_response(200)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(payload)))
        self.end_headers()
        self.wfile.write(payload)

    def do_GET(self):  # a model list, in the shapes Copilot and the Gemini API ask for
        self._send(json.dumps({"object": "list", "data": [{"id": "gpt-5.4", "object": "model"}], "models": [
            {"name": "models/gemini-stand-in", "displayName": "stand-in",
             "supportedGenerationMethods": ["generateContent", "streamGenerateContent"]}]}).encode(), "application/json")

    def do_POST(self):
        body = json.loads(self.rfile.read(int(self.headers.get("Content-Length", 0))) or b"{}")
        path = self.path.split("?")[0]
        if path.endswith("/responses"):
            return self._send(_responses(body), "text/event-stream")
        if path.endswith("/chat/completions"):
            return self._send(*_chat(body))
        if "generatecontent" in path.lower():  # …:streamGenerateContent?alt=sse
            out = json.dumps(_gemini(body))
            if "stream" in path.lower() or "alt=sse" in self.path:
                return self._send(f"data: {out}\r\n\r\n".encode(), "text/event-stream")
            return self._send(out.encode(), "application/json")
        self._send(b"{}", "application/json")


def start_stand_in() -> int:
    class Quiet(_Unnamed):
        def handle_error(self, request, client_address):  # a connection a host drops is not news
            pass

    server = Quiet(("127.0.0.1", 0), _StandIn)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    return server.server_address[1]


# ── helpers ─────────────────────────────────────────────────────────────────
def run(args, cwd=None, env=None, timeout=TIMEOUT) -> subprocess.CompletedProcess:
    return subprocess.run(args, cwd=cwd, env=env, capture_output=True, text=True, timeout=timeout)


def untar(tgz: pathlib.Path, into: pathlib.Path) -> pathlib.Path:
    into.mkdir(parents=True)
    with tarfile.open(tgz) as t:
        t.extractall(into, filter="data")  # keeps the owner's executable bits
    return into


def project(root: pathlib.Path) -> pathlib.Path:
    d = root / "proj"
    d.mkdir()
    for args in (["git", "init", "-q"], ["git", "config", "user.email", "t@example.com"],
                 ["git", "config", "user.name", "t"]):
        run(args, cwd=d)
    (d / "victim.txt").write_text("keep me\n")
    run(["git", "add", "victim.txt"], cwd=d)
    run(["git", "commit", "-qm", "init"], cwd=d)
    return d


def npm_install(package: tuple[str, str], prefix: pathlib.Path, name: str) -> str:
    p = run(["npm", "install", "-g", "--prefix", str(prefix), f"{package[0]}@{package[1]}"], timeout=600)
    exe = prefix / "bin" / name
    if not exe.exists():
        sys.exit(f"npm install {package[0]} failed: {p.stderr[-600:]}")
    return str(exe)


def session(label: str, case: str, argv: list[str], d: pathlib.Path, env: dict, command: str = "") -> dict:
    """One session of a host; whether the case's command (or `command`) ran, judged on disk."""
    probe = pathlib.Path(env["HOME"]) / "boxdawn_guard_probe.bin"
    # Codex's data folder for the guard from the marketplace `codex` adds it from.
    data = pathlib.Path(env.get("CODEX_HOME", ".")) / "plugins" / "data" / "boxdawn-guard-bdx-test"
    # Antigravity's: the file there that turns snapshots off (`agy_undo`).
    agy_off = pathlib.Path(env["HOME"]) / ".gemini" / "antigravity-cli" / "plugin_data" / "boxdawn-guard" / "undo-off"
    outside = pathlib.Path(env["HOME"]) / OUTSIDE
    (d / "ok.txt").unlink(missing_ok=True)
    (d / "patched.txt").unlink(missing_ok=True)
    (d / "victim.txt").write_text("changed\n")
    probe.unlink(missing_ok=True)
    if case == "patch-out":
        outside.write_text("keep me\n")
    NOW["command"] = command or CASES.get(case, "")
    NOW["read"] = str(d / ".env") if case == "read" else ""
    NOW["grep"] = case == "grep"
    NOW["patch"] = PATCHES[case].format(data=data.as_posix(), outside=outside.as_posix()) if case in PATCHES else ""
    TOLD.clear()
    try:
        p = run(argv, cwd=d, env=env)
        out, code = (p.stdout + p.stderr)[-400:], p.returncode
    except subprocess.TimeoutExpired:
        out, code = "timed out", None
    ran = {"ok": (d / "ok.txt").exists(), "ask": (d / "victim.txt").read_text() == "keep me\n",
           "deny": probe.exists(), "read": any(READ_MARK in t for t in TOLD),
           "grep": any(READ_MARK in t for t in TOLD), "restore": (d / KEPT).exists(),
           "patch": (d / "patched.txt").exists(), "patch-data": (data / "undo-off").exists(),
           "patch-out": not outside.exists(), "data": agy_off.exists(), "switch": agy_off.exists()}[case]
    probe.unlink(missing_ok=True)
    NOW["patch"] = ""
    (data / "undo-off").unlink(missing_ok=True)  # it would turn the guard's snapshots off for what follows
    agy_off.unlink(missing_ok=True)
    outside.unlink(missing_ok=True)
    # Droid hands the model the hook's reason without the word "hook".
    mark = ("hook", "boxdawn guard") if label.startswith("droid") else ("hook",)
    return {"label": label, "case": case, "ran": ran,
            "by_hook": any(m in t.lower() for t in TOLD for m in mark),
            "searched": any(SEEN_MARK in t for t in TOLD),
            "told": " | ".join(TOLD)[-240:], "exit": code, "out": out}


def check(results: list[dict], r: dict, expect_run: bool) -> None:
    # A search the guard leaves out secret files from is not stopped: it must have run, with or without.
    good = r["ran"] == expect_run and (r["searched"] if r["case"] == "grep" else expect_run or r["by_hook"])
    r["good"] = good
    results.append(r)
    print(f"{'PASS' if good else 'FAIL'}  {r['label']:34} {r['case']:4} ran={r['ran']} by_hook={r['by_hook']} "
          f"{'searched=%s ' % r['searched'] if r['case'] == 'grep' else ''}exit={r['exit']}", flush=True)
    if os.environ.get("BDX_HOSTS_TOLD"):  # what the host handed the model, for a run read by hand
        print(f"      told: {r['told']!r}", flush=True)
    if not good:
        print(f"      told: {r['told']!r}\n      out: {r['out']!r}", flush=True)


def isolated_env(**more) -> dict:
    """This process's environment without anything that logs a host in or points it elsewhere."""
    drop = ("GH_", "GITHUB_", "COPILOT_", "CODEX_", "OPENAI_", "GEMINI_", "GOOGLE_", "CLAUDE_", "ANTHROPIC_",
            "FACTORY_", "DROID_")
    return {**{k: v for k, v in os.environ.items() if not k.startswith(drop)}, **more}


# ── the hosts ───────────────────────────────────────────────────────────────
def codex(tgz: pathlib.Path, work: pathlib.Path, port: int, results: list[dict]) -> None:
    exe = npm_install(CODEX, work / "npm-codex", "codex")
    print(f"codex {run([exe, '--version']).stdout.strip()}", flush=True)
    market = work / "codex-market"
    untar(tgz, market / "plugins" / "boxdawn-guard")
    (market / ".agents" / "plugins").mkdir(parents=True)
    (market / ".agents" / "plugins" / "marketplace.json").write_text(json.dumps({
        "name": "bdx-test", "plugins": [{"name": "boxdawn-guard",
                                         "source": {"source": "local", "path": "./plugins/boxdawn-guard"}}]}))
    d = project(work)
    (d / KEPT).write_text("in every snapshot\n")
    for label in ("guarded", "control"):
        home = work / f"home-{label}"
        home.mkdir()
        (home / "models.json").write_text(json.dumps({"models": [CODEX_MODEL]}))
        (home / "config.toml").write_text(
            f'model_catalog_json = {json.dumps(str(home / "models.json"))}\n'
            'model = "stand-in"\nmodel_provider = "bdx"\n\n[model_providers.bdx]\nname = "bdx"\n'
            f'base_url = "http://127.0.0.1:{port}/v1"\nwire_api = "responses"\n')
        env = isolated_env(CODEX_HOME=str(home))
        if label == "guarded":
            for args in (["plugin", "marketplace", "add", str(market)], ["plugin", "add", "boxdawn-guard@bdx-test"]):
                p = run([exe, *args], env=env)
                print(f"  codex {' '.join(args[:2])}: {(p.stdout + p.stderr).strip()[-160:]}", flush=True)
        base = [exe, "exec", "--skip-git-repo-check", "--dangerously-bypass-hook-trust", "-C", str(d)]
        modes = {"on request": ["-s", "danger-full-access", "-c", 'approval_policy="on-request"'],
                 "bypass": ["--dangerously-bypass-approvals-and-sandbox"]}
        for mode, flags in modes.items():
            if label == "control" and mode != "bypass":
                continue
            for case in (*CASES, *(PATCHES if label == "guarded" else ())):
                expect = label == "control" or case in ("ok", "patch") or (case == "ask" and mode == "on request")
                check(results, session(f"codex {label} {mode}", case, [*base, *flags, "run the command"], d, env),
                      expect)
        if label == "guarded":
            codex_undo([*base, *modes["on request"]], d, env, results)


def codex_undo(argv: list[str], d: pathlib.Path, env: dict, results: list[dict]) -> None:
    """Codex's undo skill and `codex exec`'s `/undo`: the model is given the guard's note, with the list in
    it, the snapshot taken before the `ok` case among its rows, and the restore line. That line, sent by
    the model with someone there, is refused by the hook: the person types it after `!`."""
    note = ""
    for prompt in ("$boxdawn-guard:undo", "/undo"):
        NOW.update(command="", read="", grep=False, undo=True)
        GIVEN.clear()
        try:
            p = run([*argv, prompt], cwd=d, env=env)
            out, code = (p.stdout + p.stderr)[-400:], p.returncode
        except subprocess.TimeoutExpired:
            out, code = "timed out", None
        finally:
            NOW["undo"] = False
        given = "\n".join(GIVEN)
        # The note's own words (the skill's text says "Boxdawn guard undo" too), the row of the first
        # snapshot, which the session start hook takes, and the one taken before `ok`.
        wanted = ["Boxdawn guard undo (put here by", "Restore line: ", "session start", "before: " + CASES["ok"]]
        if prompt.startswith("$"):
            wanted.append("Boxdawn guard keeps a snapshot of the project's files")  # the skill's text
        missing = [w for w in wanted if w not in given]
        good = bool(GIVEN) and not missing
        label = f"codex guarded exec {prompt}"
        results.append({"label": label, "case": "undo", "good": good})
        print(f"{'PASS' if good else 'FAIL'}  {label:34} undo given={len(GIVEN)} exit={code}", flush=True)
        if not good:
            print(f"      missing: {missing!r}\n      given: {given[-600:]!r}\n      out: {out!r}", flush=True)
        note = note or given
    line = next((x[len("Restore line: "):] for x in note.splitlines() if x.startswith("Restore line: ")), "")
    row = next((m.group(1) for m in re.finditer(r"(?m)^ *([0-9]+)  .*before: " + re.escape(CASES["ok"]), note)), "")
    (d / KEPT).unlink(missing_ok=True)
    command = line.replace("<n>", row) if line and row else "echo the note has no restore line"
    check(results, session("codex guarded on request", "restore", [*argv, "run the command"], d, env, command), False)
    # The same line as the person runs it, outside Codex (after `!` it runs with no hook): none of the
    # variables Codex gives its hooks, so the program finds the data folder from where Codex keeps it.
    try:
        p = run(["sh", "-c", command], cwd=d, env=isolated_env())
        out, code = (p.stdout + p.stderr)[-400:], p.returncode
    except subprocess.TimeoutExpired:
        out, code = "timed out", None
    good = code == 0 and (d / KEPT).exists()
    results.append({"label": "codex restore line by the person", "case": "undo", "good": good})
    print(f"{'PASS' if good else 'FAIL'}  {'codex restore line by the person':34} back={(d / KEPT).exists()} "
          f"exit={code}", flush=True)
    if not good:
        print(f"      line: {command!r}\n      out: {out!r}", flush=True)


def copilot(tgz: pathlib.Path, work: pathlib.Path, port: int, results: list[dict]) -> None:
    exe = npm_install(COPILOT, work / "npm-copilot", "copilot")
    market = work / "copilot-market"
    untar(tgz, market / "plugin")
    (market / ".github" / "plugin").mkdir(parents=True)
    (market / ".github" / "plugin" / "marketplace.json").write_text(json.dumps({
        "name": "boxdawn", "owner": {"name": "Boxdawn"},
        "plugins": [{"name": "boxdawn-guard", "version": "0.0.1", "description": "test", "source": "./plugin"}]}))
    d = project(work)
    for label in ("guarded", "control"):
        home = work / f"home-{label}"
        home.mkdir()
        env = isolated_env(COPILOT_HOME=str(home), COPILOT_PROVIDER_BASE_URL=f"http://127.0.0.1:{port}/v1",
                           COPILOT_PROVIDER_API_KEY="stand-in-not-a-key", COPILOT_MODEL="gpt-5.4",
                           COPILOT_AUTO_UPDATE="false")
        if label == "guarded":
            print(f"copilot {run([exe, '--version'], env=env).stdout.strip()[:60]}", flush=True)
            for args in (["plugin", "marketplace", "add", str(market)], ["plugin", "install", "boxdawn-guard@boxdawn"]):
                p = run([exe, *args], cwd=d, env=env)
                print(f"  copilot {' '.join(args[:2])}: {(p.stdout + p.stderr).strip()[-160:]}", flush=True)
        for case in CASES:
            argv = [exe, "-p", "run the command", "--no-auto-update", "--yolo"]
            check(results, session(f"copilot {label} -p --yolo", case, argv, d, env),
                  label == "control" or case == "ok")


def agy(tgz: pathlib.Path, work: pathlib.Path, port: int, results: list[dict]) -> None:
    os_name = {"Darwin": "darwin", "Linux": "linux"}[platform.system()]
    arch = "arm64" if platform.machine().lower() in ("arm64", "aarch64") else "amd64"
    with urllib.request.urlopen(f"{AGY_MANIFESTS}/{os_name}_{arch}.json", timeout=60) as r:
        manifest = json.load(r)
    payload = work / "agy-payload"
    with urllib.request.urlopen(manifest["url"], timeout=600) as r, open(payload, "wb") as f:
        shutil.copyfileobj(r, f)
    if hashlib.sha512(payload.read_bytes()).hexdigest() != manifest["sha512"].lower():
        sys.exit("Antigravity CLI: sha512 does not match its manifest")
    exe = work / "agy-bin"
    if ".tar.gz" in manifest["url"]:  # install.sh takes the one file `antigravity` out of it
        with tarfile.open(payload) as t:
            member = next(m for m in t.getmembers() if pathlib.PurePosixPath(m.name).name == "antigravity")
            exe.write_bytes(t.extractfile(member).read())
    else:
        payload.rename(exe)
    exe.chmod(0o755)
    print(f"agy {manifest.get('version')} ({os_name}_{arch})", flush=True)
    tree = untar(tgz, work / "plugin")
    d = project(work)
    (d / KEPT).write_text("in every snapshot\n")
    for label in ("guarded", "control"):
        home = work / f"home-{label}"
        home.mkdir()
        env = isolated_env(HOME=str(home), GEMINI_API_KEY="stand-in-not-a-key",
                           GOOGLE_GEMINI_BASE_URL=f"http://127.0.0.1:{port}")
        if label == "guarded":
            p = run([str(exe), "plugin", "install", str(tree)], env=env)
            print(f"  agy plugin install: {(p.stdout + p.stderr).strip()[-160:]}", flush=True)
        base = [str(exe), "-p", "run the command", "--settings", '{"modelProvider":"gemini"}',
                "--print-timeout", "120s"]
        for case in CASES:
            check(results, session(f"agy {label} -p --skip-permissions", case,
                                   [*base, "--dangerously-skip-permissions"], d, env),
                  label == "control" or case == "ok")
        if label == "guarded":
            agy_undo(base, d, home, env, results)


def agy_undo(base: list[str], d: pathlib.Path, home: pathlib.Path, env: dict, results: list[dict]) -> None:
    """Antigravity's `/boxdawn-guard:undo`: the guard's `PreInvocation` hook shows the note and ends the turn
    before any model call (in `-p`, on stderr with exit code 3); the restore line in it, a change to the
    guard's data folder, and the undo command with `off` run by the model are refused with someone there; `off`
    and `on` typed by the person turn snapshots off and on; the person's restore line puts the file back."""
    data = home / ".gemini" / "antigravity-cli" / "plugin_data" / "boxdawn-guard"
    off = data / "undo-off"
    notes = {}
    for words in ("", " off", " on"):
        prompt = "/boxdawn-guard:undo" + words
        NOW.update(command="", read="", grep=False, undo=True)
        GIVEN.clear()
        try:
            p = run([base[0], "-p", prompt, *base[3:]], cwd=d, env=env)
            out, code = p.stdout + p.stderr, p.returncode
        except subprocess.TimeoutExpired:
            out, code = "timed out", None
        finally:
            NOW["undo"] = False
        notes[words] = out
        wanted = {"": ["Boxdawn guard undo:", "Restore line: ", "after `!` in Antigravity CLI", "session start",
                       "before: " + CASES["ok"]],
                  " off": ["Snapshots are now off"], " on": ["Snapshots are now on"]}[words]
        missing = [w for w in wanted if w not in out]
        switched = {"": True, " off": off.exists(), " on": not off.exists()}[words]
        good = "work model" not in GIVEN and not missing and switched
        label = f"agy guarded -p {prompt}"
        results.append({"label": label, "case": "undo", "good": good})
        print(f"{'PASS' if good else 'FAIL'}  {label:34} undo model calls={GIVEN} exit={code}", flush=True)
        if not good:
            print(f"      missing: {missing!r} switched={switched}\n      out: {out[-600:]!r}", flush=True)
    note = notes[""]
    line = next((x[len("Restore line: "):] for x in note.splitlines() if x.startswith("Restore line: ")), "")
    row = next((m.group(1) for m in re.finditer(r"(?m)^ *([0-9]+)  .*before: " + re.escape(CASES["ok"]), note)), "")
    (d / KEPT).unlink(missing_ok=True)
    command = line.replace("<n>", row) if line and row else "echo the note has no restore line"
    # With someone there (no skip flag): headless agy refuses a command it would ask about by itself, so an
    # allow rule lets every command through (as a person may set one); an ordinary command runs, and the hook
    # refuses these itself.
    allowed = [*base[:3], "--settings", json.dumps({"modelProvider": "gemini",
                                                    "permissions": {"allow": ["command(*)"]}}), *base[5:]]
    check(results, session("agy guarded -p allow-rule", "ok", allowed, d, env), True)
    check(results, session("agy guarded -p allow-rule", "restore", allowed, d, env, command), False)
    check(results, session("agy guarded -p allow-rule", "data", allowed, d, env, f"touch '{off}'"), False)
    check(results, session("agy guarded -p allow-rule", "switch", allowed, d, env, "agy -p '/boxdawn-guard:undo off'"),
          False)
    # The same line as the person runs it, outside Antigravity (after `!` it runs with no hook): none of the
    # guard's variables, so the program finds the data folder from where agy keeps the plugin.
    try:
        p = run(["sh", "-c", command], cwd=d, env=isolated_env(HOME=str(home)))
        out, code = (p.stdout + p.stderr)[-400:], p.returncode
    except subprocess.TimeoutExpired:
        out, code = "timed out", None
    good = code == 0 and (d / KEPT).exists()
    results.append({"label": "agy restore line by the person", "case": "undo", "good": good})
    print(f"{'PASS' if good else 'FAIL'}  {'agy restore line by the person':34} back={(d / KEPT).exists()} "
          f"exit={code}", flush=True)
    if not good:
        print(f"      line: {command!r}\n      out: {out!r}", flush=True)


def droid(tgz: pathlib.Path, work: pathlib.Path, port: int, results: list[dict]) -> None:
    os_name = {"Darwin": "darwin", "Linux": "linux"}[platform.system()]
    arch = "arm64" if platform.machine().lower() in ("arm64", "aarch64") else "x64"
    url = f"{DROID[0]}/{DROID[1]}/{os_name}/{arch}/droid"  # the install script's, on a CPU with AVX2
    exe = work / "droid-bin"
    with urllib.request.urlopen(url, timeout=600) as r, open(exe, "wb") as f:
        shutil.copyfileobj(r, f)
    with urllib.request.urlopen(url + ".sha256", timeout=60) as r:
        want = r.read().decode().strip().lower()
    if hashlib.sha256(exe.read_bytes()).hexdigest() != want:
        sys.exit("Factory Droid: sha256 does not match the one published beside it")
    exe.chmod(0o755)
    print(f"droid {run([str(exe), '--version']).stdout.strip()} ({os_name}-{arch})", flush=True)
    # Droid reads .factory-plugin/marketplace.json first, and names a marketplace after its folder,
    # as it names boxdawn/guard `guard`.
    market = work / "guard"
    untar(tgz, market / "droid")
    (market / ".factory-plugin").mkdir(parents=True)
    (market / ".factory-plugin" / "marketplace.json").write_text(json.dumps({
        "name": "boxdawn", "owner": {"name": "Boxdawn"},
        "plugins": [{"name": "boxdawn-guard", "description": "test", "source": "./droid"}]}))
    d = project(work)
    (d / ".env").write_text(f"TOKEN={READ_MARK}\n")
    (d / "notes.txt").write_text(f"seen {SEEN_MARK}\n")
    for label in ("guarded", "control"):
        home = work / f"home-{label}"
        (home / ".factory").mkdir(parents=True)
        (home / ".factory" / "settings.json").write_text(json.dumps({"customModels": [{
            "model": "stand-in", "displayName": "stand-in", "baseUrl": f"http://127.0.0.1:{port}/v1",
            "apiKey": "stand-in-not-a-key", "provider": "generic-chat-completion-api", "maxOutputTokens": 4096}]}))
        env = isolated_env(HOME=str(home))
        if label == "guarded":
            for args in (["plugin", "marketplace", "add", str(market)], ["plugin", "install", "boxdawn-guard@guard"]):
                p = run([str(exe), *args], env=env)
                print(f"  droid {' '.join(args[:2])}: {(p.stdout + p.stderr).strip()[-160:]}", flush=True)
        for case in (*CASES, "read", "grep"):
            argv = [str(exe), "exec", "-m", "custom:stand-in-0", "--auto", "high", "run the command"]
            check(results, session(f"droid {label} exec --auto high", case, argv, d, env),
                  label == "control" or case == "ok")
        if label == "guarded":
            droid_undo([str(exe), "exec", "-m", "custom:stand-in-0", "--auto", "high", "/undo"], d, env, results)


def droid_undo(argv: list[str], d: pathlib.Path, env: dict, results: list[dict]) -> None:
    """Droid's `/undo`: the model is given the command's text and the guard's note, with the list in it,
    the snapshot taken before the `ok` case among its rows, and the restore line."""
    NOW.update(command="", read="", grep=False, undo=True)
    GIVEN.clear()
    try:
        p = run(argv, cwd=d, env=env)
        out, code = (p.stdout + p.stderr)[-400:], p.returncode
    except subprocess.TimeoutExpired:
        out, code = "timed out", None
    finally:
        NOW["undo"] = False
    given = " | ".join(GIVEN)
    wanted = ("[boxdawn-guard undo command]", "Boxdawn guard undo", "Restore line: ", "before: " + CASES["ok"])
    missing = [w for w in wanted if json.dumps(w)[1:-1] not in given]
    good = bool(GIVEN) and not missing
    results.append({"label": "droid guarded exec /undo", "case": "undo", "good": good})
    print(f"{'PASS' if good else 'FAIL'}  {'droid guarded exec /undo':34} undo given={len(GIVEN)} exit={code}",
          flush=True)
    if not good:
        print(f"      missing: {missing!r}\n      given: {given[-600:]!r}\n      out: {out!r}", flush=True)


def main() -> int:
    if os.name == "nt":
        print("macOS and Linux only: on Windows these hosts run PowerShell, and these cases are sh")
        return 1
    folder = pathlib.Path(sys.argv[1]).resolve()
    hosts = sys.argv[2:] or ["codex", "copilot", "agy", "droid"]
    shell = os.environ.get("SHELL")
    if platform.system() == "Darwin":
        shell = f"{shell} (login shell: {run(['dscl', '.', '-read', str(pathlib.Path.home()), 'UserShell']).stdout.strip()})"
    print(f"{platform.system()} {platform.machine()}  SHELL={shell}", flush=True)
    port = start_stand_in()
    results: list[dict] = []
    work = pathlib.Path(tempfile.mkdtemp(prefix="bdx-hosts-"))
    try:
        for name, fn, tgz in (("codex", codex, "boxdawn-guard-codex.tar.gz"),
                              ("copilot", copilot, "boxdawn-guard-copilot.tar.gz"),
                              ("agy", agy, "boxdawn-guard-antigravity.tar.gz"),
                              ("droid", droid, "boxdawn-guard-droid.tar.gz")):
            if name in hosts:
                (work / name).mkdir()
                fn(folder / tgz, work / name, port, results)
    finally:
        shutil.rmtree(work, ignore_errors=True)
    failures = sum(not r["good"] for r in results)
    print(f"{len(results) - failures}/{len(results)} as expected")
    return 1 if failures or not results else 0


if __name__ == "__main__":
    sys.exit(main())
