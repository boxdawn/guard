// Runs the OpenCode plugin's hooks on a list of steps, with a stand-in for OpenCode: see test_opencode_plugin.py.
// argv: the plugin's index.js, the steps (a JSON file), the file the stand-in guard program writes a line to per call.
import { readFileSync, writeFileSync, existsSync } from "node:fs"
import { pathToFileURL } from "node:url"

const [pluginFile, stepsFile, log] = process.argv.slice(2)
const plugin = (await import(pathToFileURL(pluginFile).href)).default

let toolHook, permissionHook
let approves = false // a step's `approves`: the person says yes to what is asked from then on
const asked = []
await plugin.setup({
  location: { directory: process.cwd() },
  tool: { hook: async (name, fn) => name === "execute.before" && (toolHook = fn) },
  permission: {
    hook: async (name, fn) => (permissionHook = fn),
    assert: async (request) => {
      asked.push(request)
      if (!approves) throw new Error("asked")
    },
  },
})
const v1 = (await plugin.server({ directory: process.cwd() }))["tool.execute.before"]

const calls = () => (existsSync(log) ? readFileSync(log, "utf8").split("\n").filter(Boolean) : [])
const out = []
for (const step of JSON.parse(readFileSync(stepsFile, "utf8"))) {
  const said = {}
  try {
    if (step.put) writeFileSync(step.put, step.text)
    else if (step.mode !== undefined) process.env.BDX_TEST_MODE = step.mode
    else if (step.approves !== undefined) approves = step.approves
    else if (step.tool) await toolHook(step.tool)
    else if (step.permission) {
      await permissionHook(step.permission)
      said.effect = step.permission.effect
      said.message = step.permission.message
    } else if (step.v1) await v1(step.v1.input, step.v1.output)
  } catch (err) {
    said.threw = String((err && err.message) || err)
  }
  said.calls = calls()
  said.asked = asked.splice(0)
  out.push(said)
}
process.stdout.write(JSON.stringify(out))
