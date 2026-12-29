// The record of the agent's tool calls in OpenCode 2, on this machine only: the same lines, in the same kind of
// file, as the guard keeps in Claude Code (`boxdawn_guard/call_log.py`, which says what a line may hold and
// reads them back: `bdxguard calls`). Which kind of tool, its name, when, and a few facts about the call; no
// command, path, address, argument or result text. Written here and not by the guard program, so that a call
// starts no process for it. `test_opencode_calls.py` holds the two to the same answers.
//
// What OpenCode's hook after a call gives, as measured with 2.6.7 on Windows (12-29) and Linux (12-28), and with 2.4.5 on Windows (12-29):
// - It comes for a call that ran and for one that failed (`status` "error"), and for one a permission refused
//   (`error.error._tag` "Permission.…"): that one did not run and gets no line. One this plugin refused does not come.
// - A shell command that ends with another code than 0 is "completed", with the code in `result.output.exitCode`.
// - Only the shell says how long it took (`result.output.wallTimeSeconds`).
// - A server's tool called from Code Mode comes by itself, before the `execute` it was in. A `fetch()` there
//   does not: it is in the `result.output.toolCalls` of that `execute`. "error" there may be a refusal too, and
//   "interrupted" is one the script did not wait for: neither brought anything back, so both are failed.
//
// On unless the data folder holds a file `calls-off`. Nothing here throws, and nothing opens a connection.
import { createHash, randomBytes } from "node:crypto"
import * as fs from "node:fs"
import { isIPv6 } from "node:net"
import { homedir } from "node:os"
import path from "node:path"

const KEEP_DAYS = 30
const SALT_BYTES = 32
const HOST_MOST = 253
const KINDS = {
  shell: "shell",
  read: "file_read",
  grep: "search",
  glob: "search",
  write: "file_write",
  edit: "file_write",
  patch: "file_write",
  webfetch: "web",
  websearch: "web",
  subagent: "agent",
  skill: "agent",
}
const EFFECTS = { shell: "run", file_read: "read", search: "read", file_write: "write", web: "read", agent: "run", mcp: "unknown" }
const NAME = /^[A-Za-z0-9_.:-]{1,120}$/ // no free text
const HIDDEN = [
  // Not the flags of England, Scotland and Wales: a black flag, `gbeng`, `gbsct` or `gbwls` in tags, the end tag.
  ["tags", /(?<![\u{1F3F4}\u{E0000}-\u{E007F}])[\u{E0000}-\u{E007F}]|\u{1F3F4}(?=[\u{E0000}-\u{E007F}])(?!\u{E0067}\u{E0062}(?:\u{E0065}\u{E006E}\u{E0067}|\u{E0073}\u{E0063}\u{E0074}|\u{E0077}\u{E006C}\u{E0073})\u{E007F}(?![\u{E0000}-\u{E007F}]))/u],
  ["bidi", /[\u202A-\u202E\u2066-\u2069]/u],
  ["zero_width_run", /[\u200B-\u200D\u2060-\u2064\uFEFF]{8,}/u],
]
// eslint-disable-next-line no-control-regex
const ODD_IN_URL = /[\\\x00-\x20\x7f\x85\xa0\u1680\u2000-\u200a\u2028\u2029\u202f\u205f\u3000]/

export const dataDir = () => path.join(homedir(), ".boxdawn-guard", "opencode")

const named = (value) => (typeof value === "string" && NAME.test(value) ? value : undefined)

export const hidden = (text) => HIDDEN.filter(([, found]) => found.test(text)).map(([kind]) => kind)

// The host a fetch of `url` goes to; undefined when it cannot be told for sure (`call_log.web_host`).
export function webHost(url) {
  if (typeof url !== "string" || ODD_IN_URL.test(url)) return undefined
  const parts = /^https?:\/\/([^/?#]*)/i.exec(url)
  if (!parts) return undefined
  const place = parts[1].slice(parts[1].lastIndexOf("@") + 1)
  let host
  if (/[[\]]/.test(parts[1])) {
    const six = /^\[([^[\]]*)\](?::.*)?$/.exec(place)
    if (!six || !isIPv6(six[1])) return undefined
    host = six[1]
  } else host = place.split(":")[0]
  // eslint-disable-next-line no-control-regex
  if (!host || host.includes("%") || /[^\x00-\x7f]/.test(host) || host.length > HOST_MOST) return undefined
  return host.toLowerCase().replace(/\.+$/, "") || undefined
}

export function hostHash(host, salt) {
  if (!host || !salt || salt.length !== SALT_BYTES) return undefined
  return createHash("sha256").update(salt).update(host).digest("hex").slice(0, 16)
}

// Inside the project or outside it, by the path as text: nothing is looked up on disk.
export function where(input, project) {
  const file = [input.path, input.filePath].find((p) => typeof p === "string" && p.trim())
  if (file === undefined || !project || file.trim().startsWith("~")) return "unknown"
  const fold = (p) => (process.platform === "win32" ? p.toLowerCase() : p)
  const root = fold(path.resolve(project))
  const full = fold(path.resolve(root, fold(file)))
  return full === root || full.startsWith(root.endsWith(path.sep) ? root : root + path.sep) ? "inside" : "outside"
}

// What the model was given back.
function textOf(result) {
  if (Array.isArray(result.content))
    return result.content.map((part) => (part && typeof part.text === "string" ? part.text : "")).join("\n")
  return typeof result.output === "string" ? result.output : JSON.stringify(result.output ?? "")
}

// The lines for one input of the hook: none, one, or one for each `fetch()` of a script. `server`: what
// index.js's `serverTool` says of the call. `salt`: a function, asked only when there is a host to hash.
export function linesFor(ev, { project, server, now, salt }) {
  const input = ev.input || {}
  const result = ev.result || {}
  const output = result.output || {}
  const line = (phase, kind, tool) => ({
    v: 1,
    t: Math.round(now) / 1000,
    agent_host: "opencode",
    phase,
    kind,
    tool,
    effect: EFFECTS[kind],
  })
  const ids = (l) => {
    if (named(ev.sessionID)) l.session = ev.sessionID
    if (named(ev.id)) l.call = ev.id
    return l
  }
  const web = (l, url) => {
    l.where = "remote"
    const host = webHost(url)
    const hash = host && hostHash(host, salt())
    if (hash) l.host = hash
    l.from = "web"
    return l
  }
  if (ev.tool === "execute" && server === undefined)
    return (Array.isArray(output.toolCalls) ? output.toolCalls : [])
      .filter((call) => call && call.tool === "fetch")
      .map((call) => ids(web(line(call.status === "completed" ? "post" : "post_failed", "web", "fetch"), (call.input || {}).url)))
  const kind = server !== undefined ? "mcp" : Object.hasOwn(KINDS, ev.tool) ? KINDS[ev.tool] : undefined
  if (!kind || !named(ev.tool)) return []
  if (ev.status !== "completed" && ev.status !== "error") return []
  const why = ev.status === "error" && ev.error && ev.error.error && ev.error.error._tag
  if (typeof why === "string" && why.startsWith("Permission.")) return [] // refused: it did not run
  const failed = ev.status === "error" || (kind === "shell" && typeof output.exitCode === "number" && output.exitCode !== 0)
  const l = line(failed ? "post_failed" : "post", kind, ev.tool)
  if (kind === "mcp") {
    if (server && named(server.server)) l.server = server.server
    l.from = "mcp"
  } else if (kind === "web") web(l, input.url)
  else if (kind === "file_read" || kind === "file_write" || kind === "search") {
    l.where = where(input, project)
    if (l.where === "outside" && kind !== "file_write") l.from = "file_outside"
  }
  ids(l)
  const took = kind === "shell" ? output.wallTimeSeconds * 1000 : NaN
  if (took >= 0 && took < 2 ** 32) l.took_ms = Math.trunc(took)
  if (!failed) {
    const text = textOf(result)
    l.chars = text.length - (text.match(/[\uD800-\uDBFF][\uDC00-\uDFFF]/g) || []).length
    const kinds = hidden(text)
    if (kinds.length) l.hidden = kinds
  }
  return [l]
}

// This machine's salt for host hashes, made at the first call for it (`call_log.salt`): written whole beside
// its place, then given its name only if nothing has it. undefined when it cannot be read whole: no hash then.
export function saltOf(data) {
  const at = path.join(data, "call_salt")
  try {
    if (!fs.existsSync(at)) {
      const made = `${at}.${process.pid}.${randomBytes(4).toString("hex")}.tmp`
      try {
        fs.writeFileSync(made, randomBytes(SALT_BYTES), { flag: "wx", mode: 0o600 })
        fs.linkSync(made, at)
      } catch {
      } finally {
        fs.rmSync(made, { force: true })
      }
    }
    const there = fs.statSync(at) // looked at before it is read: a pipe would be waited on, a large file read whole
    if (!there.isFile() || there.size !== SALT_BYTES) return undefined
    const salt = fs.readFileSync(at)
    return salt.length === SALT_BYTES ? salt : undefined
  } catch {
    return undefined
  }
}

const dayOf = (ms) => new Date(ms).toISOString().slice(0, 10).replaceAll("-", "")

function prune(folder, now) {
  const oldest = dayOf(now - KEEP_DAYS * 86400000)
  for (const name of fs.readdirSync(folder))
    if (/^\d{8}\.jsonl$/.test(name) && name.slice(0, 8) < oldest)
      try {
        fs.rmSync(path.join(folder, name), { force: true })
      } catch {} // held open by another program: it goes another day, and today's line is written
}

// Appends this call's line. Never throws.
export function record(ev, { project, server, data = dataDir(), now = Date.now() }) {
  try {
    if (!ev || fs.existsSync(path.join(data, "calls-off"))) return
    let read // the salt, read once for all the fetches of a script
    const salt = () => {
      if (!read) {
        fs.mkdirSync(data, { recursive: true })
        read = { salt: saltOf(data) }
      }
      return read.salt
    }
    const lines = linesFor(ev, { project, server, now, salt })
    if (!lines.length) return
    const folder = path.join(data, "calls")
    fs.mkdirSync(folder, { recursive: true })
    const file = path.join(folder, `${dayOf(now)}.jsonl`)
    if (!fs.existsSync(file)) prune(folder, now)
    // Each write lands at the file's end, with other processes writing too. O_NONBLOCK: a FIFO in the
    // file's place fails at once.
    const c = fs.constants
    const flags = process.platform === "win32" ? "a" : c.O_WRONLY | c.O_APPEND | c.O_CREAT | c.O_NONBLOCK
    const fd = fs.openSync(file, flags, 0o600)
    try {
      fs.writeSync(fd, lines.map((l) => JSON.stringify(l) + "\n").join(""))
    } finally {
      fs.closeSync(fd)
    }
  } catch {}
}
