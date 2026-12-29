// New Psychoscript GUI plugin validation: manifest, package exports, CJS bundle registration and render.
import test from "node:test"
import assert from "node:assert/strict"
import fs from "node:fs"
import path from "node:path"
import { fileURLToPath } from "node:url"

const here = path.dirname(fileURLToPath(import.meta.url))
const root = path.resolve(here, "..")
const initPath = path.join(here, "init.js")
const manifestPath = path.join(here, "plugin.toml")

function manifestFields(text) {
  const fields = {}
  for (const line of text.split(/\r?\n/)) {
    const match = line.match(/^([a-z_]+)\s*=\s*(.+)$/)
    if (match) fields[match[1]] = match[2].trim()
  }
  return fields
}

function makeUi() {
  const calls = []
  const proxy = new Proxy(
    {},
    {
      get(_target, property) {
        const name = String(property)
        return (...args) => {
          if (name === "hex") return { type: "hex", value: args[0] }
          if (name === "each") return args[0].map((item, index) => args[3](item, index))
          if (name === "text" || name === "rich") {
            const node = { type: "text", content: args[0], props: args[1] || {}, children: [] }
            calls.push(node)
            return node
          }
          const props = args[0] && typeof args[0] === "object" && !Array.isArray(args[0]) ? args[0] : {}
          let children = []
          for (const argument of args.slice(1)) {
            if (Array.isArray(argument)) children.push(...argument.flat(Infinity))
            else if (argument !== null && argument !== undefined) children.push(argument)
          }
          const node = { type: name, props, children }
          calls.push(node)
          return node
        }
      },
    },
  )
  return { ui: proxy, calls }
}

function collect(node, out = []) {
  if (Array.isArray(node)) {
    for (const item of node) collect(item, out)
    return out
  }
  if (!node || typeof node !== "object") return out
  if (node.type) out.push(node)
  if (node.children) collect(node.children, out)
  return out
}

function loadBundle() {
  const source = fs.readFileSync(initPath, "utf8")
  const { ui, calls } = makeUi()
  let setup = null
  const pluginStub = {
    defineWindow(callback) {
      setup = callback
      return { half: "window" }
    },
    defineApp() {
      throw new Error("app half is not expected")
    },
  }
  const module = { exports: {} }
  const requireStub = (id) => {
    if (id === "@opencode/plugin") return pluginStub
    if (id === "@opencode/ui") return ui
    throw new Error(`unexpected require: ${id}`)
  }
  new Function("require", "module", "exports", source)(requireStub, module, module.exports)
  assert.equal(typeof setup, "function", "bundle must register a window half")
  return { exports: module.exports, setup, ui, uiCalls: calls }
}

function makeView() {
  const keys = []
  return {
    dark: false,
    reducedMotion: false,
    keys,
    Memo(key, version, build) {
      keys.push([key, version])
      return build()
    },
    Handler(callback) {
      return callback
    },
  }
}

test("manifest and package export the new Psychoscript GUI", () => {
  const pkg = JSON.parse(fs.readFileSync(path.join(root, "package.json"), "utf8"))
  assert.equal(pkg.version, "0.9.0")
  assert.equal(pkg.exports["./gui-experimental"], "./gui/plugin.toml")
  for (const file of ["gui/plugin.toml", "gui/init.js", "gui/init.ts", "gui/format.js", "gui/tsconfig.json"]) {
    assert.ok(pkg.files.includes(file), `package files must include ${file}`)
  }
  const fields = manifestFields(fs.readFileSync(manifestPath, "utf8"))
  assert.equal(fields.id, '"tethergate"')
  assert.equal(fields.name, '"Tethergate"')
  assert.equal(fields.version, '"0.9.0"')
  assert.equal(fields.contract, '"1.22"')
  assert.equal(fields.entry, '"init.js"')
  assert.equal(fields.capabilities, '["server-rpc"]')

  const compiled = fs.readFileSync(initPath, "utf8")
  assert.match(compiled, /require\("@opencode\/plugin"\)/)
  assert.match(compiled, /require\("@opencode\/ui"\)/)
  assert.doesNotMatch(compiled, /solid-js/)
})

test("window half registers the Tethergate panel and loads the RPC snapshot", async () => {
  const { setup } = loadBundle()

  const spawned = []
  const originalTask = globalThis.task
  globalThis.task = {
    spawn(callback) {
      const result = callback()
      if (result && typeof result.then === "function") spawned.push(result)
      return { cancel() {} }
    },
  }

  try {
    const snapshot = {
      sessionID: "ses_test",
      defaultAccess: "deny",
      grantAll: false,
      grantNodes: ["aptai2"],
      fileNodes: ["aptai2"],
      expiresAt: null,
      nodes: [
        {
          id: "n1",
          name: "aptai2",
          online: true,
          status: "active",
          labels: { role: "web", site: "lab" },
          agent_version: "0.8.1",
          cert_days_left: 100,
        },
        {
          id: "n2",
          name: "rm1",
          online: false,
          status: "active",
          labels: {},
          agent_version: "0.7.1",
          cert_days_left: 2,
        },
      ],
    }
    const calls = []
    const server = {
      calls,
      async RpcAsync(rpcId, method, input) {
        calls.push([rpcId, method, input])
        if (rpcId === "tethergate" && method === "snapshot") {
          return { ok: true, status: 200, json: snapshot, text: "" }
        }
        if (rpcId === "tethergate" && method === "freeze") {
          return { ok: true, status: 200, json: { state: "on", output: "" }, text: "" }
        }
        return { ok: false, status: 404, text: "not found" }
      },
    }
    const panels = []
    const signal = {
      version: 0,
      Fire() {
        this.version += 1
      },
      Version() {
        return this.version
      },
      Connect() {},
      Once() {},
      Wait() {
        return Promise.resolve()
      },
    }
    const ctx = {
      id: "tethergate",
      half: "window",
      contract: "1.22",
      options: {},
      CreateSignal() {
        return signal
      },
      GetService(name) {
        if (name === "Server") return server
        throw new Error(`unexpected service: ${name}`)
      },
      AddPanel(spec) {
        panels.push(spec)
        return {}
      },
    }
    setup(ctx)

    assert.equal(panels.length, 1)
    const panel = panels[0]
    assert.equal(panel.id, "overview")
    assert.equal(panel.title, "Tethergate")
    assert.equal(panel.first, true)
    assert.deepEqual(panel.mobile, { title: "Tethergate", order: 50, kind: "menu" })
    assert.equal(typeof panel.render, "function")
    assert.equal(typeof panel.onFocus, "function")

    const view = makeView()
    const props = { sessionId: "ses_test", directory: "/", active: true, placement: "side", width: 300, height: 600 }

    const loadingTree = panel.render(view, props)
    assert.ok(loadingTree, "render must return a node")
    assert.match(JSON.stringify(loadingTree), /Loading Tethergate/)

    await Promise.all(spawned)
    assert.deepEqual(calls[0], ["tethergate", "snapshot", { sessionID: "ses_test" }])
    assert.deepEqual(calls[1], ["tethergate", "freeze", { sessionID: "ses_test", state: "status" }])

    const tree = panel.render(view, props)
    const nodes = collect(tree)
    const texts = nodes.filter((node) => node.type === "text").map((node) => node.content)
    const badges = nodes.filter((node) => node.type === "badge").map((node) => node.props.text)
    const labels = nodes.filter((node) => node.type === "box").map((node) => node.props.label)
    assert.ok(texts.includes("Tethergate"))
    assert.ok(texts.includes("aptai2"))
    assert.ok(texts.includes("0.8.1 · role=web site=lab"))
    assert.ok(texts.includes("rm1"))
    assert.ok(labels.includes("offline"))
    assert.ok(labels.includes("online"))
    assert.ok(texts.includes("not granted"))
    assert.ok(texts.includes("aptai2 · no expiry"))
    assert.ok(badges.includes("FILES"))
    assert.ok(badges.includes("frozen"))
    assert.ok(badges.includes("commands blocked"))

    const refresh = nodes.find((node) => node.type === "button" && node.props.text === "Refresh")
    assert.ok(refresh, "refresh button must be rendered")
    assert.equal(refresh.props.disabled, false)
    await refresh.props.onPress()
    assert.equal(calls.filter((call) => call[1] === "snapshot").length, 2)
  } finally {
    globalThis.task = originalTask
  }
})
