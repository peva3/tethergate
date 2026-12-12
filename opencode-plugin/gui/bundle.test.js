import assert from "node:assert/strict"
import { readFileSync, statSync } from "node:fs"
import Module, { createRequire } from "node:module"
import { test } from "node:test"

const root = new URL("../", import.meta.url)

function read(path) {
  return readFileSync(new URL(path, root), "utf8")
}

test("the GUI bundle is built and exported", () => {
  const bundle = new URL("dist/gui-experimental.cjs", root)
  const stats = statSync(bundle)
  assert.ok(stats.size > 5_000, `bundle is only ${stats.size} bytes`)

  const packageJson = JSON.parse(read("package.json"))
  assert.equal(
    packageJson.exports["./gui-experimental"],
    "./dist/gui-experimental.cjs",
  )
  assert.ok(packageJson.files.includes("dist/gui-experimental.cjs"))
})

test("the bundle keeps app-provided modules external", () => {
  const source = read("dist/gui-experimental.cjs")
  assert.match(source, /require\("@opencode\/plugin\/gui"\)/)
  assert.match(source, /require\("solid-js"\)/)
  assert.match(source, /require\("@opencode\/plugin\/rpc"\)/)
  // The RPC contract is inlined, not required as a second chunk.
  assert.match(source, /session_grants|defaultAccess/)
})

test("the bundle registers a read-only side panel", () => {
  const requireBundle = createRequire(import.meta.url)
  const originalLoad = Module._load
  const panelToken = Symbol("panel")
  Module._load = function load(request, parent, isMain) {
    if (request === "solid-js" || request === "solid-js/web") {
      // Solid hoists template creation and event delegation to module scope, so
      // every export the bundle touches must be callable. Nothing is rendered.
      return new Proxy({}, { get: () => () => () => ({}) })
    }
    if (request === "@opencode/plugin/gui") {
      return { Panel: panelToken, Plugin: { define: (definition) => definition } }
    }
    if (request === "@opencode/plugin/rpc") {
      return { Rpc: { define: (definition) => definition } }
    }
    return originalLoad.call(this, request, parent, isMain)
  }
  try {
    const definition = requireBundle("../dist/gui-experimental.cjs").default
    assert.equal(typeof definition.setup, "function")

    const registered = []
    definition.setup({
      add: (registry, build) => registered.push({ registry, part: build() }),
      client: {},
      t: (value) => value,
    })
    assert.equal(registered.length, 1)
    assert.equal(registered[0].registry, panelToken)
    const panel = registered[0].part
    assert.equal(panel.id, "overview")
    assert.equal(panel.region, "side")
    assert.equal(panel.title, "Tethergate")
    assert.equal(typeof panel.render, "function")
    const tabs = panel.list({ session: { id: "ses_x" }, screen: {}, open: [] })
    assert.equal(tabs.length, 1)
    assert.equal(tabs[0].id, "overview")
  } finally {
    Module._load = originalLoad
  }
})
