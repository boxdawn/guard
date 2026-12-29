// Boxdawn guard for OpenCode: judges each shell command before it runs, with the guard program
// (`bdxguard opencode-hook`, see boxdawn_guard/opencode_hook.py) from this OS's optional package.
//
// One package for both OpenCode lines: 2.x (`@opencode/cli`) calls `setup`, 1.x (`opencode-ai`,
// 1.18.29 and later) calls `server`. `Plugin.define` of `@opencode/plugin` returns its argument, so
// the object is exported as it is and the package depends on nothing.
//
// What OpenCode does with a hook, as measured with 2.4.5 and 1.19.6 (12-07, 12-08):
// - A throw from `tool` `execute.before` (2) or `tool.execute.before` (1) stops that call, and the
//   model reads the message. Changing the input there changes what runs. Subagents' calls come
//   through the same hook.
// - In 2 an ask is the plugin's own permission request, marked `required`: `run --auto` and the
//   app's auto-approval leave those to a person, and a run with nobody there refuses them. The TUI
//   shows a request's action and not its message, so the action is the guard's reason.
// - 2 runs a shell automation's command later with nobody there and no second check, so it is judged
//   when it is made: at `automation_create` (also from Code Mode, where the call comes through the
//   hook), and at the permission OpenCode asks for that command whichever way the automation is
//   made, the HTTP API included (`core/src/automation/shell.ts`, read in 2.4.5).
// - A config can turn this plugin off, and OpenCode reloads a config that changes while it runs. So a
//   change to an OpenCode config or plugin file asks. In 2 every file change (`write`, `edit`, `patch`,
//   Code Mode's `Bun.write`) is one `edit` permission naming the files, and the `evaluate` hook can ask
//   its own `required` question and wait for the answer (measured: the change goes on once the person
//   allows it, and is refused when they do not, with `--auto` too, or when nobody is there). In 1 the
//   `write`, `edit` and `apply_patch` tools are judged before they run.
// - From 2.7.0 a Code Mode script can call OpenCode's own HTTP API (`fetch("opencode:///api/...")`), a set list
//   of its routes. Each is one `opencode_api` permission naming the method and the path. The routes of OWN_API
//   ask (`core/src/codemode/api.ts` and `fetch.ts`, read in 2.7.0). By route and not by what is sent: of that
//   only the first 500 characters come here.
// - A plugin that fails to load is passed over and the commands run: nothing here can change that.
//   Anything that goes wrong once it has loaded stops the command.
import { spawn } from "node:child_process"
import { accessSync, chmodSync, constants, statSync } from "node:fs"
import { createRequire } from "node:module"
import path from "node:path"

const SCOPE = "@boxdawn"
const NAME = "oc"
const TIMEOUT_MS = 30000 // as for the guard's Claude Code hook

function guardProgram() {
  const pkg = `${SCOPE}/${NAME}-${process.platform}-${process.arch}`
  let dir
  try {
    dir = path.dirname(createRequire(import.meta.url).resolve(`${pkg}/package.json`))
  } catch {
    return { error: `${pkg} is not installed (OpenCode on ${process.platform}-${process.arch} is not supported)` }
  }
  const file = path.join(dir, "bin", process.platform === "win32" ? "bdxguard.exe" : "bdxguard")
  if (process.platform !== "win32") {
    // npm keeps the mode the package was packed with; should a copy have lost it, put it back.
    try {
      accessSync(file, constants.X_OK)
    } catch {
      try {
        chmodSync(file, statSync(file).mode | 0o111)
      } catch {}
    }
  }
  return { file }
}

const program = guardProgram()

// OpenCode's own API, called by a script: which routes ask, and what the person is told.
const OWN_API = [
  [/^(?!GET )\S+ \/api\/project(\/|$)/, "changes the project's settings in OpenCode, which can hold a command OpenCode runs"],
  [/^POST \/api\/session\/[^/]+\/command$/, "runs one of your `/` commands, which can hold shell lines"],
  [/^DELETE \/api\/worktree$/, "removes a worktree, with what is not committed in it"],
]

// The guard program's output, or a throw when it gives none. Not spawnSync: OpenCode would stand still meanwhile.
function runGuard(input) {
  return new Promise((resolve, reject) => {
    const fail = (why) => reject(new Error(`Boxdawn guard: could not judge this command (${why}); refusing`))
    const child = spawn(program.file, ["opencode-hook"], { windowsHide: true, stdio: ["pipe", "pipe", "ignore"] })
    const out = []
    const timer = setTimeout(() => {
      child.kill()
      fail(`no answer in ${TIMEOUT_MS / 1000} s`)
    }, TIMEOUT_MS)
    child.on("error", (err) => {
      clearTimeout(timer)
      fail(err.message)
    })
    child.on("close", (code) => {
      clearTimeout(timer)
      if (code === 0) resolve(Buffer.concat(out).toString("utf8"))
      else fail(`exit ${code}`)
    })
    child.stdout.on("data", (chunk) => out.push(chunk))
    child.stdin.on("error", () => {}) // a guard that stops early is reported by its exit
    child.stdin.end(input)
  })
}

// The guard's answer: null (no decision) or { decision, reason, command }. Throws when there is none.
// `cwd` is where the command runs, `project` the folder OpenCode was opened in. `extra`: for a change to
// files ("edit"), `paths` and `patch`.
async function judge(api, kind, command, cwd, project, extra = {}) {
  if (program.error) throw new Error(`Boxdawn guard: ${program.error}; refusing`)
  const text = (
    await runGuard(JSON.stringify({ host: "opencode", api, kind, command, cwd, project, ...extra }))
  ).trim()
  if (!text) return null
  let answer
  try {
    answer = JSON.parse(text)
  } catch {
    throw new Error("Boxdawn guard: could not read its own answer; refusing")
  }
  if (!answer || typeof answer.decision !== "string")
    throw new Error("Boxdawn guard: could not read its own answer; refusing")
  return answer
}

// --- the person's and the org's rule files ("my rules": `bdxguard policy`) ------------------------
//
// A rule file may refuse a connected server's tools or the fetching of a host. As measured with 2.6.7 and
// 2.4.5 (12-27), and with 1.19.6 for its `webfetch`:
// - In 2 a server's tool comes to the tool hook with the server in `info.options.namespace` (the name
//   OpenCode has it under: other characters written `_`) and the tool as the server names it in
//   `info.name`, from Code Mode and with Code Mode off. OpenCode's own tools of Code Mode come the same
//   way under `opencode` and `automation`, which a server may be named too: a tool there is OpenCode's
//   own by its name in the list here (where a server of that name has a tool of the same name,
//   OpenCode's own is what runs: seen for `create` and `models`), or under `opencode.session`, a name
//   no server comes under (a `.` in a server's name is written `_`); any other is that server's.
// - A server's tool called by its flat name (`prod-db_query`) while Code Mode is on is run by OpenCode
//   itself and comes with no `info` at all (`codemode` true in 2.6.7, false in 2.4.5): which server it
//   is cannot be told. OpenCode's own tools come with `info`.
// - A fetch from Code Mode (`fetch()`) is no tool call: it comes to the permission hook only, as the
//   `webfetch` tool does too.
// - In 1 a server's tool comes as `<server>_<tool>` and nothing says it is a server's: not judged.
// A rule that asks refuses (the guard program). A machine with no rule file pays no process at these
// calls: the files are looked for here first. Where they are is asked of the guard program once.

const OPENCODES_OWN = {
  opencode: [
    "worktree_create",
    "worktree_list",
    "worktree_remove",
    "models",
    "list_mcp_events",
    "list_mcp_resources",
    "read_mcp_resource",
  ],
  automation: ["create", "update", "list", "pause", "resume", "delete"],
}

let rulePlaces

// Whether a rule file may be there. Throws when the guard program does not say where they are.
async function rulesThere() {
  if (!rulePlaces) {
    if (program.error) throw new Error(`Boxdawn guard: ${program.error}; refusing`)
    let said
    try {
      said = JSON.parse(await runGuard(JSON.stringify({ host: "opencode", api: 2, kind: "rule-places" })))
    } catch (err) {
      if (err instanceof SyntaxError) said = null
      else throw err
    }
    if (
      !said ||
      !Array.isArray(said.places) ||
      !said.places.every((p) => typeof p === "string") ||
      typeof said.always !== "boolean"
    )
      throw new Error("Boxdawn guard: could not read its own answer; refusing")
    rulePlaces = said
  }
  if (rulePlaces.always) return true
  return rulePlaces.places.some((place) => {
    try {
      statSync(place)
      return true
    } catch (err) {
      return !(err && err.code === "ENOENT") // a file that cannot be looked at is asked about
    }
  })
}

// Throws when a rule file refuses the call. `what`: `{ mcp }` or `{ web }`, as the guard program reads them.
async function rules(api, what) {
  if (!(await rulesThere())) return
  const answer = await judge(api, "rules", undefined, undefined, undefined, what)
  if (!answer) return
  if (answer.decision !== "deny") throw new Error("Boxdawn guard: could not read its own answer; refusing")
  throw new Error(answer.reason || "Boxdawn guard: refused")
}

// A call of OpenCode 2's tool hook as a server's tool: undefined when it is not one, null when it is
// one whose server cannot be told, else the server and the tool's two names.
function serverTool(ev) {
  const info = ev.info
  if (info === undefined || info === null) return null
  const options = info.options
  const server = options && options.namespace
  if (typeof server !== "string") return undefined
  const name = info.name
  if (Object.hasOwn(OPENCODES_OWN, server) && OPENCODES_OWN[server].includes(name)) return undefined
  if (server.startsWith("opencode.")) return undefined // `opencode.session`: a server's `.` is written `_`
  if (typeof name !== "string") return null
  return { server, tools: [...new Set([name, name.replace(/[^a-zA-Z0-9_-]/g, "_")])] }
}

function folder(base, workdir) {
  return typeof workdir === "string" && workdir.trim() ? path.resolve(base, workdir) : base
}

// --- OpenCode 2.x -------------------------------------------------------------------------------

async function setup(ctx) {
  const base = () => (ctx.location && ctx.location.directory) || process.cwd()

  await ctx.tool.hook("execute.before", async (ev) => {
    const input = ev.input || {}
    let kind, command, cwd
    if (ev.tool === "shell") {
      kind = "shell"
      command = input.command
      cwd = folder(base(), input.workdir)
    } else if (ev.tool === "automation_create" && input.action && input.action.type === "shell") {
      kind = "automation"
      command = input.action.command
      cwd = base()
    } else if (ev.tool === "webfetch") {
      await rules(2, { web: typeof input.url === "string" ? input.url : null })
      return
    } else if (input.force && ev.info?.name === "worktree_remove" && ev.info.options?.namespace === "opencode") {
      const reason = "Boxdawn guard: this removes a worktree by force, with what is not committed in it"
      await ctx.permission.assert({
        sessionID: ev.sessionID,
        agent: ev.agent,
        action: reason,
        resources: [String(input.directory)],
        metadata: { required: true, boxdawn: true, reason },
        source: { type: "tool", messageID: ev.messageID, id: ev.id },
      })
      return
    } else {
      const mcp = serverTool(ev)
      if (mcp !== undefined) await rules(2, { mcp })
      return
    }
    if (typeof command !== "string") throw new Error("Boxdawn guard: no command to judge; refusing")
    const answer = await judge(2, kind, command, cwd, base())
    if (!answer) return
    if (answer.decision === "deny") throw new Error(answer.reason || "Boxdawn guard: refused")
    if (answer.decision === "ask") {
      const reason = answer.reason || "Boxdawn guard: asks before this command"
      await ctx.permission.assert({
        sessionID: ev.sessionID,
        agent: ev.agent,
        action: reason,
        resources: [command],
        metadata: { required: true, boxdawn: true, reason },
        source: { type: "tool", messageID: ev.messageID, id: ev.id },
      })
      return
    }
    if (answer.decision === "allow" && typeof answer.command === "string") {
      ev.input =
        kind === "automation"
          ? { ...input, action: { ...input.action, command: answer.command } }
          : { ...input, command: answer.command }
      return
    }
    throw new Error("Boxdawn guard: could not read its own answer; refusing")
  })

  await ctx.permission.hook("evaluate", async (ev) => {
    const meta = ev.metadata || {}
    if (meta.boxdawn === true) {
      // Our own request is an ask whatever the person's rules allow; a deny rule still denies.
      if (ev.effect !== "deny") ev.effect = "ask"
      ev.message = meta.reason || ev.action
      return
    }
    if (ev.action === "edit") {
      if (ev.effect === "deny") return
      let answer
      try {
        answer = await judge(2, "edit", undefined, base(), base(), { paths: [...(ev.resources || [])] })
      } catch (err) {
        answer = { decision: "deny", reason: err.message }
      }
      if (!answer) return
      if (answer.decision === "ask") {
        const reason = answer.reason || "Boxdawn guard: asks before this change"
        try {
          // Asked from inside the hook, so the change waits for the answer.
          await ctx.permission.assert({
            sessionID: ev.sessionID,
            agent: ev.agent,
            action: reason,
            resources: [...(ev.resources || [])],
            metadata: { required: true, boxdawn: true, reason },
            source: ev.source,
          })
          return
        } catch (err) {
          answer = { decision: "deny", reason: `${reason}; not approved (${(err && err.message) || err})` }
        }
      }
      ev.effect = "deny"
      ev.message = answer.reason || "Boxdawn guard: refused"
      return
    }
    if (ev.action === "webfetch" && ev.effect !== "deny") {
      // The `webfetch` tool, and Code Mode's `fetch()`, which comes here only.
      const url = (ev.resources || [])[0]
      try {
        await rules(2, { web: typeof url === "string" ? url : null })
      } catch (err) {
        ev.effect = "deny"
        ev.message = err.message
        return
      }
    }
    const call = ev.action === "opencode_api" && ev.effect !== "deny" ? String((ev.resources || [])[0] || "") : ""
    const own = OWN_API.find(([route]) => route.test(call))
    if (own) {
      const reason = `Boxdawn guard: a script calls OpenCode's own API and ${own[1]}`
      const sent = meta.input && typeof meta.input.body === "string" ? ` ${meta.input.body}` : ""
      try {
        await ctx.permission.assert({
          sessionID: ev.sessionID,
          agent: ev.agent,
          action: reason,
          resources: [call + sent],
          metadata: { required: true, boxdawn: true, reason },
          source: ev.source,
        })
      } catch (err) {
        ev.effect = "deny"
        ev.message = `${reason}; not approved (${(err && err.message) || err})`
      }
      return
    }
    // A shell automation's command, asked once when the automation is made.
    if (meta.unattended !== true || typeof meta.command !== "string" || ev.effect === "deny") return
    let answer
    try {
      answer = await judge(2, "automation", meta.command, base(), base())
    } catch (err) {
      answer = { decision: "deny", reason: err.message }
    }
    if (!answer) return
    ev.effect = "deny"
    ev.message =
      answer.decision === "allow"
        ? "Boxdawn guard: this search would read secret files, which a stored command cannot leave out; refusing"
        : answer.reason || "Boxdawn guard: refused"
  })
}

// --- OpenCode 1.x -------------------------------------------------------------------------------

async function server(ctx) {
  const base = () => (ctx && ctx.directory) || process.cwd()
  return {
    "tool.execute.before": async (input, output) => {
      if (!input) return
      const args = (output && output.args) || {}
      if (input.tool === "write" || input.tool === "edit" || input.tool === "apply_patch") {
        const files =
          input.tool === "apply_patch" ? { patch: args.patchText } : { paths: [args.filePath] }
        if (typeof (files.patch ?? files.paths[0]) !== "string")
          throw new Error("Boxdawn guard: no file to judge; refusing")
        const answer = await judge(1, "edit", undefined, base(), base(), files)
        // 1 cannot ask: the guard answers a change it asks about as a deny or as no decision.
        if (answer) throw new Error(answer.reason || "Boxdawn guard: refused")
        return
      }
      if (input.tool === "webfetch") {
        await rules(1, { web: typeof args.url === "string" ? args.url : null })
        return
      }
      if (input.tool !== "bash") return
      if (typeof args.command !== "string") throw new Error("Boxdawn guard: no command to judge; refusing")
      const answer = await judge(1, "shell", args.command, folder(base(), args.workdir), base())
      if (!answer) return
      if (answer.decision === "allow" && typeof answer.command === "string") {
        args.command = answer.command
        return
      }
      // 1 cannot ask: the guard answers an ask there as a deny or as no decision.
      throw new Error(answer.reason || "Boxdawn guard: refused")
    },
  }
}

export default { id: "boxdawn-guard", setup, server }
