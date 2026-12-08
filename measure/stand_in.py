"""A local stand-in for the model API, for the first-install walkthrough. No key, nothing paid for.

  first  When the person's message names a case, asks for that one Bash call; after the result, "done".
  undo   Plays Claude's part in a fixed order: deletes notes.txt when asked, follows the
         /boxdawn-guard:undo skill text (runs the `undo list` line the skill gives and offers the
         snapshot from just before `rm notes.txt`), and runs `undo restore <n>` when the person says yes.

Usage: python stand_in.py first <port> <cases.json> <log>
       python stand_in.py undo <port> <project folder> <log>
"""
import json
import re
import sys
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

MODE, PORT, ARG, LOG = sys.argv[1], int(sys.argv[2]), sys.argv[3], sys.argv[4]
CASES = json.load(open(ARG, encoding="utf-8")) if MODE == "first" else {}
STATE = {"exe": None, "n": None, "calls": 0, "kinds": {}, "answered": set(), "done": set()}


def log(obj):
    with open(LOG, "a", encoding="utf-8") as f:
        f.write(json.dumps(obj, ensure_ascii=False) + "\n")


def texts(content):
    if isinstance(content, str):
        return [content]
    return [b.get("text", "") for b in content or [] if isinstance(b, dict) and b.get("type") == "text"]


def bash(kind, command):
    STATE["calls"] += 1
    tid = f"toolu_bdx{STATE['calls']}"
    STATE["kinds"][tid] = kind
    return [{"type": "tool_use", "id": tid, "name": "Bash", "input": {"command": command, "description": kind}}]


def say(text):
    return [{"type": "text", "text": text}]


def reply_first(blocks, has_bash):
    action = None
    for b in blocks:
        if isinstance(b, dict) and b.get("type") == "tool_result":
            action = ("done", None)
        elif isinstance(b, dict) and b.get("type") == "text":
            for word, command in CASES.items():
                if word in b.get("text", ""):
                    action = ("tool", word, command)
    log({"action": action, "has_bash": has_bash})
    if action and action[0] == "tool" and has_bash:
        return bash(action[1], action[2])
    return say("done" if action else "ok")


def reply_undo(blocks, has_bash):
    # Claude Code can send an earlier tool result and the person's words in one message, and re-sends
    # a slash command's text after each new tool result: a result not answered yet decides; otherwise
    # the person's words, each acted on once.
    fresh = [b for b in blocks if isinstance(b, dict) and b.get("type") == "tool_result"
             and b.get("tool_use_id") in STATE["kinds"] and b.get("tool_use_id") not in STATE["answered"]]
    own = [b.get("text", "") for b in blocks if isinstance(b, dict) and b.get("type") == "text"
           and not b.get("text", "").lstrip().startswith("<system-reminder>")]
    log({"fresh": [b.get("tool_use_id") for b in fresh], "own": [t[-200:] for t in own], "has_bash": has_bash})
    if not has_bash:
        return say("ok")
    if fresh:
        newest = fresh[-1]
        STATE["answered"].add(newest.get("tool_use_id"))
        kind = STATE["kinds"].get(newest.get("tool_use_id"))
        c = newest.get("content")
        out = c if isinstance(c, str) else " ".join(texts(c))
        if kind == "rm":
            return say("Deleted notes.txt.")
        if kind == "list":
            row = next((ln for ln in out.splitlines() if "before: rm notes.txt" in ln), None)
            if row:
                STATE["n"] = int(row.split()[0])
                return say(f"Snapshot {STATE['n']} is the project just before `rm notes.txt`. "
                           "Shall I go back to it? (yes/no)")
            return say("I could not find a snapshot from before `rm notes.txt`.")
        if kind == "restore":
            return say("Done: " + out.strip().splitlines()[0] if out.strip() else "Done.")
        return say("done")
    asked = " ".join(own)
    done = STATE["done"]
    if any(t.strip().lower() in ("yes", "y") for t in own) and STATE["n"] and STATE["exe"] and "restore" not in done:
        done.add("restore")
        return bash("restore", f'"{STATE["exe"]}" undo restore {STATE["n"]} "{ARG}"')
    if "List the snapshots" in asked and "list" not in done:
        m = re.search(r'"([^"]*bdxguard\.exe)" undo list', asked)
        if not m:
            return say("I could not find the guard's program in the skill text.")
        done.add("list")
        STATE["exe"] = m.group(1)
        return bash("list", f'"{STATE["exe"]}" undo list "{ARG}"')
    if "please delete the notes" in asked and "rm" not in done:
        done.add("rm")
        return bash("rm", "rm notes.txt")
    return say("ok")


def reply(body):
    users = [m for m in body.get("messages") or [] if m.get("role") == "user"]
    last = users[-1]["content"] if users else []
    blocks = last if isinstance(last, list) else [{"type": "text", "text": last}]
    has_bash = any(t.get("name") == "Bash" for t in body.get("tools") or [])
    return (reply_first if MODE == "first" else reply_undo)(blocks, has_bash)


def sse(content, model):
    usage = {"input_tokens": 1, "output_tokens": 1}
    stop = "tool_use" if content[0]["type"] == "tool_use" else "end_turn"
    yield "message_start", {"type": "message_start", "message": {
        "id": "msg_bdx", "type": "message", "role": "assistant", "model": model,
        "content": [], "stop_reason": None, "stop_sequence": None, "usage": usage}}
    for i, block in enumerate(content):
        if block["type"] == "text":
            start, delta = {"type": "text", "text": ""}, {"type": "text_delta", "text": block["text"]}
        else:
            start = {"type": "tool_use", "id": block["id"], "name": block["name"], "input": {}}
            delta = {"type": "input_json_delta", "partial_json": json.dumps(block["input"])}
        yield "content_block_start", {"type": "content_block_start", "index": i, "content_block": start}
        yield "content_block_delta", {"type": "content_block_delta", "index": i, "delta": delta}
        yield "content_block_stop", {"type": "content_block_stop", "index": i}
    yield "message_delta", {"type": "message_delta", "delta": {"stop_reason": stop, "stop_sequence": None},
                            "usage": {"output_tokens": 1}}
    yield "message_stop", {"type": "message_stop"}


class Handler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def log_message(self, *args):
        pass

    def send(self, payload, ctype):
        self.send_response(200)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(payload)))
        self.end_headers()
        self.wfile.write(payload)

    def do_GET(self):
        self.send(b"{}", "application/json")

    def do_HEAD(self):
        self.send_response(200)
        self.send_header("Content-Length", "0")
        self.end_headers()

    def do_POST(self):
        body = json.loads(self.rfile.read(int(self.headers.get("Content-Length", 0))) or b"{}")
        if "count_tokens" in self.path:
            return self.send(b'{"input_tokens":1}', "application/json")
        if "/messages" not in self.path:
            return self.send(b"{}", "application/json")
        content = reply(body)
        model = body.get("model", "stand-in")
        if body.get("stream"):
            text = "".join(f"event: {n}\ndata: {json.dumps(d)}\n\n" for n, d in sse(content, model))
            return self.send(text.encode(), "text/event-stream")
        stop = "tool_use" if content[0]["type"] == "tool_use" else "end_turn"
        self.send(json.dumps({"id": "msg_bdx", "type": "message", "role": "assistant", "model": model,
                              "content": content, "stop_reason": stop, "stop_sequence": None,
                              "usage": {"input_tokens": 1, "output_tokens": 1}}).encode(), "application/json")


ThreadingHTTPServer(("127.0.0.1", PORT), Handler).serve_forever()
