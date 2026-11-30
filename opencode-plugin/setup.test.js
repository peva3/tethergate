import assert from "node:assert/strict"
import { readFileSync } from "node:fs"
import test from "node:test"

import { formatError, setupTethergate } from "./setup.js"

function fakeHarness({ denyPermission = false } = {}) {
  const calls = {
    permissions: [],
    synthetic: [],
    service: [],
  }
  let permissionHook
  let toolHook
  let shellHook
  let commandExecute
  const handlers = {}
  const rpcDefinition = { id: "tethergate" }

  const snapshot = {
    sessionID: "ses_test-one",
    defaultAccess: "deny",
    grantAll: false,
    grantNodes: [],
    expiresAt: null,
    nodes: [
      { id: "n1", name: "node-a", online: true, status: "active" },
    ],
  }
  const service = {
    async snapshot(sessionID) {
      return { ...snapshot, sessionID }
    },
    async grantAll() {
      calls.service.push("grantAll")
      return { ...snapshot, grantAll: true }
    },
    async grantNodes(_sessionID, nodes) {
      calls.service.push(`grantNodes:${nodes.join(",")}`)
      return { ...snapshot, grantNodes: nodes }
    },
    async revoke() {
      calls.service.push("revoke")
      return snapshot
    },
    async nodeList() {
      return snapshot.nodes
    },
    async nodeAdd(name) {
      calls.service.push(`nodeAdd:${name}`)
      return { name, command: `curl https://example/install/${name}`, expiresAt: 123 }
    },
    async nodeRevoke(node) {
      calls.service.push(`nodeRevoke:${node}`)
      return { node }
    },
    async nodeReactivate(node) {
      calls.service.push(`nodeReactivate:${node}`)
      return { node }
    },
    async fleetAdd(label, ttl, maxUses) {
      calls.service.push(`fleetAdd:${label}:${ttl}:${maxUses}`)
      return {
        id: "flt_test",
        label,
        command: "curl https://example/fleet/install/token",
        expiresAt: 123,
        maxUses,
      }
    },
    async setDefault(mode) {
      calls.service.push(`setDefault:${mode}`)
      return { default: mode }
    },
    describe() {
      return "granted"
    },
  }

  const ctx = {
    options: {},
    permission: {
      async hook(name, callback) {
        if (name === "evaluate") permissionHook = callback
      },
      async assert(request) {
        calls.permissions.push(request)
        if (denyPermission) throw new Error("denied by user")
      },
    },
    tool: {
      async hook(name, callback) {
        if (name === "execute.before") toolHook = callback
      },
    },
    shell: {
      async hook(name, callback) {
        if (name === "create.before") shellHook = callback
      },
    },
    rpc: Object.assign(
      (definition) =>
        new Proxy(
          {},
          {
            get(_target, method) {
              return async (input) => {
                if (!handlers[method]) throw new Error(`no RPC ${String(method)}`)
                return handlers[method](input)
              }
            },
          },
        ),
      {
        async register(definition, implementation) {
          assert.equal(definition, rpcDefinition)
          Object.assign(handlers, implementation)
          return { dispose: async () => {} }
        },
      },
    ),
    command: {
      async transform(callback) {
        const editor = {
          add(definition) {
            assert.equal(definition.name, "tethergate")
            commandExecute = definition.execute
          },
        }
        await callback(editor)
      },
    },
    session: {
      async synthetic(message) {
        calls.synthetic.push(message)
      },
    },
  }

  return {
    calls,
    ctx,
    rpcDefinition,
    get commandExecute() {
      return commandExecute
    },
    setCommand(fn) {
      commandExecute = fn
    },
    get permissionHook() {
      return permissionHook
    },
    get toolHook() {
      return toolHook
    },
    get shellHook() {
      return shellHook
    },
    handlers,
    service,
  }
}

async function setup(options) {
  const harness = fakeHarness(options)
  await setupTethergate(harness.ctx, harness.service, harness.rpcDefinition)
  return harness
}

test("forces Ask for every tethergate permission action", async () => {
  const harness = await setup()
  const event = { action: "tethergate.session.grant", effect: "allow" }
  harness.permissionHook(event)
  assert.equal(event.effect, "ask")
  assert.match(event.message, /explicit approval/)
  const other = { action: "edit", effect: "allow" }
  harness.permissionHook(other)
  assert.equal(other.effect, "allow")
  const denied = { action: "tethergate.session.grant", effect: "deny" }
  harness.permissionHook(denied)
  assert.equal(denied.effect, "deny")
})

test("grant RPC requires an OpenCode permission approval", async () => {
  const harness = await setup()
  await harness.handlers.grantAll({ sessionID: "ses_test-one" })
  assert.equal(harness.calls.permissions.length, 1)
  assert.equal(harness.calls.permissions[0].action, "tethergate.session.grant")
  assert.deepEqual(harness.calls.permissions[0].resources, [
    "ses_test-one",
    "scope:all",
  ])
  assert.deepEqual(harness.calls.service, ["grantAll"])
})

test("cancelled permission stops the grant before the daemon is called", async () => {
  const harness = await setup({ denyPermission: true })
  await assert.rejects(
    () => harness.handlers.grantNodes({ sessionID: "ses_test-one", nodes: ["node-a"] }),
    /denied by user/,
  )
  assert.deepEqual(harness.calls.service, [])
})

test("the /tethergate command uses the same gated RPC path", async () => {
  const harness = await setup()
  await harness.commandExecute({
    sessionID: "ses_test-one",
    prompt: { text: "grant all" },
  })
  assert.equal(harness.calls.permissions.length, 1)
  assert.equal(harness.calls.permissions[0].action, "tethergate.session.grant")
  assert.deepEqual(harness.calls.synthetic, [
    { sessionID: "ses_test-one", text: "granted" },
  ])
})

test("default policy changes also require approval", async () => {
  const harness = await setup()
  await harness.handlers.setDefault({
    sessionID: "ses_test-one",
    mode: "deny",
    confirm: false,
  })
  assert.equal(harness.calls.permissions[0].action, "tethergate.default.set")
  assert.deepEqual(harness.calls.service, ["setDefault:deny"])
})

test("quarantined node re-enable goes through approval", async () => {
  const harness = await setup()
  await harness.handlers.nodeReactivate({
    sessionID: "ses_test-one",
    node: "node-a",
  })
  assert.equal(harness.calls.permissions[0].action, "tethergate.node.change")
  assert.deepEqual(harness.calls.service, ["nodeReactivate:node-a"])
})

test("fleet installer creation goes through approval", async () => {
  const harness = await setup()
  const result = await harness.handlers.fleetAdd({
    sessionID: "ses_test-one",
    label: "tailnet",
    ttlSeconds: 3600,
    maxUses: 50,
  })
  assert.match(result.command, /^curl /)
  assert.equal(harness.calls.permissions[0].action, "tethergate.node.change")
  assert.deepEqual(harness.calls.service, ["fleetAdd:tailnet:3600:50"])
})

test("node add command goes through approval and prints the installer", async () => {
  const harness = await setup()
  const result = await harness.handlers.nodeAdd({
    sessionID: "ses_test-one",
    name: "node-a",
  })
  assert.match(result.command, /^curl /)
  assert.equal(harness.calls.permissions[0].action, "tethergate.node.change")
  assert.deepEqual(harness.calls.service, ["nodeAdd:node-a"])
})

test("model shell attempts to authorize are blocked", async () => {
  const harness = await setup()
  assert.throws(
    () =>
      harness.toolHook({
        tool: "bash",
        input: { command: "docker exec tethergate tethergate session grant ses_x --all" },
      }),
    /\/tethergate/,
  )
  assert.throws(
    () => harness.shellHook({ command: "tethergate access default all --yes" }),
    /\/tethergate/,
  )
  assert.doesNotThrow(() =>
    harness.toolHook({ tool: "bash", input: { command: "git status" } }),
  )
})

test("the /tethergate command prints every option when called without a subcommand", async () => {
  const harness = await setup()
  await harness.commandExecute({
    sessionID: "ses_test-one",
    prompt: { text: "" },
  })
  assert.deepEqual(harness.calls.permissions, [])
  assert.deepEqual(harness.calls.service, [])
  const text = harness.calls.synthetic[0].text
  for (const expected of [
    "/tethergate help",
    "/tethergate status",
    "/tethergate grant all",
    "/tethergate grant NODE[,NODE]",
    "/tethergate revoke",
    "/tethergate default deny",
    "/tethergate default all --yes",
    "/tethergate node list",
    "/tethergate node add NAME",
    "/tethergate node revoke NAME",
    "/tethergate node reset NAME",
    "/tethergate node rename OLD NEW",
    "/tethergate node retire NAME",
    "/tethergate node update NAME",
    "/tethergate node rollback NAME",
    "/tethergate node uninstall NAME",
    "/tethergate fleet add [LABEL]",
    "/tethergate fleet list",
    "/tethergate fleet revoke ID",
  ]) {
    assert.ok(text.includes(expected), `missing ${expected}`)
  }
})

test("the /tethergate status command shows the current access", async () => {
  const harness = await setup()
  await harness.commandExecute({
    sessionID: "ses_test-one",
    prompt: { text: "status" },
  })
  assert.deepEqual(harness.calls.synthetic, [
    { sessionID: "ses_test-one", text: "granted" },
  ])
})

test("the /tethergate fleet add command prints the installer one-liner", async () => {
  const harness = await setup()
  await harness.commandExecute({
    sessionID: "ses_test-one",
    prompt: { text: "fleet add tailnet" },
  })
  assert.deepEqual(harness.calls.synthetic, [
    {
      sessionID: "ses_test-one",
      text: "curl https://example/fleet/install/token",
    },
  ])
})

test("the /tethergate node add command prints the installer one-liner", async () => {
  const harness = await setup()
  await harness.commandExecute({
    sessionID: "ses_test-one",
    prompt: { text: "node add node-a" },
  })
  assert.deepEqual(harness.calls.synthetic, [
    { sessionID: "ses_test-one", text: "curl https://example/install/node-a" },
  ])
})

test("an unknown /tethergate command prints the full help", async () => {
  const harness = await setup()
  await harness.commandExecute({
    sessionID: "ses_test-one",
    prompt: { text: "wat" },
  })
  const text = harness.calls.synthetic[0].text
  assert.match(text, /Unknown command: wat/)
  assert.match(text, /\/tethergate node uninstall NAME/)
})

test("RPC schemas avoid unsupported pattern keywords", () => {
  const source = readFileSync(new URL("./rpc.js", import.meta.url), "utf8")
  assert.doesNotMatch(source, /\bpattern\s*:/)
})

test("formatError keeps RPC failures readable", () => {
  assert.equal(formatError(new Error("node is offline")), "node is offline")
  assert.equal(formatError("node is offline"), "node is offline")
  assert.equal(formatError({ message: "node is offline" }), "node is offline")
  assert.equal(
    formatError({ data: { message: "node is offline" } }),
    "node is offline",
  )
  assert.equal(formatError({ data: "node is offline" }), "node is offline")
  assert.equal(
    formatError({ _tag: "StoreError", code: "offline" }),
    '{"_tag":"StoreError","code":"offline"}',
  )
})
