import assert from "node:assert/strict"
import test from "node:test"

import { TethergateService } from "./service.js"

function fakeRunner() {
  const state = {
    defaultAccess: "deny",
    grants: new Map(),
    nodes: [
      { id: "n1", name: "node-a", online: true, status: "active" },
      { id: "n2", name: "workstation", online: false, status: "active" },
    ],
    calls: [],
  }
  async function run(args) {
    state.calls.push(args)
    if (args[0] === "node" && args[1] === "list") {
      return JSON.stringify(state.nodes)
    }
    if (args[0] === "node" && args[1] === "add") {
      return JSON.stringify({
        name: args[2],
        command: `curl https://example/install/${args[2]}`,
        expires_at: 123,
      })
    }
    if (args[0] === "node" && args[1] === "revoke") {
      return ""
    }
    if (args[0] === "node" && args[1] === "reset") {
      return ""
    }
    if (args[0] === "node" && ["rename", "retire", "uninstall"].includes(args[1])) {
      return `node ${args[1]} ${args[2]}`
    }
    if (args[0] === "node" && args[1] === "update") {
      return `node update ${args[2]}`
    }
    if (args[0] === "auto" && args[1] === "status") {
      return "Enabled: yes\nState: waiting"
    }
    if (args[0] === "auto" && ["pause", "resume", "run"].includes(args[1])) {
      return `auto ${args[1]}`
    }
    if (args[0] === "fleet" && args[1] === "add") {
      return JSON.stringify({
        id: "flt_test",
        label: "tailnet",
        command: "curl https://example/fleet/install/token",
        expires_at: 123,
        max_uses: 50,
      })
    }
    if (args[0] === "fleet" && args[1] === "list") {
      return JSON.stringify([
        {
          id: "flt_test",
          label: "tailnet",
          uses: 2,
          max_uses: 50,
          valid: true,
          expires_at: 123,
        },
      ])
    }
    if (args[0] === "fleet" && args[1] === "revoke") {
      return ""
    }
    if (args[0] === "access" && args[1] === "show") {
      return JSON.stringify({
        default: state.defaultAccess,
        session_grants: [...state.grants.values()],
      })
    }
    if (args[0] === "session" && args[1] === "grant") {
      const sessionID = args[2]
      const all = args.includes("--all")
      const names = []
      for (let index = 3; index < args.length; index += 1) {
        if (args[index] === "--node") names.push(args[index + 1])
      }
      const fileNames = []
      for (let index = 3; index < args.length; index += 1) {
        if (args[index] === "--file-node") fileNames.push(args[index + 1])
      }
      state.grants.set(sessionID, {
        session_id: sessionID,
        all_nodes: all,
        node_ids: all ? [] : names.map((name) => `id-${name}`),
        node_names: names,
        file_node_ids: fileNames.map((name) => `id-${name}`),
        file_node_names: fileNames,
        expires_at: null,
      })
      return ""
    }
    if (args[0] === "session" && args[1] === "revoke") {
      state.grants.delete(args[2])
      return ""
    }
    if (args[0] === "access" && args[1] === "default") {
      state.defaultAccess = args[2]
      return ""
    }
    throw new Error(`unexpected command ${args.join(" ")}`)
  }
  return { state, service: new TethergateService(run) }
}

test("snapshot defaults to deny with no grant", async () => {
  const { service } = fakeRunner()
  const data = await service.snapshot("ses_test-one")
  assert.equal(data.defaultAccess, "deny")
  assert.equal(data.grantAll, false)
  assert.deepEqual(data.grantNodes, [])
  assert.equal(data.nodes.length, 2)
})

test("grant all, subset, and revoke use argv-safe CLI calls", async () => {
  const { state, service } = fakeRunner()
  let data = await service.grantAll("ses_test-one")
  assert.equal(data.grantAll, true)
  assert.ok(
    state.calls.some(
      (args) => args.join(" ") === "session grant ses_test-one --all",
    ),
  )

  data = await service.grantNodes("ses_test-one", ["node-a", "workstation"])
  assert.equal(data.grantAll, false)
  assert.deepEqual(data.grantNodes, ["node-a", "workstation"])
  assert.ok(
    state.calls.some(
      (args) =>
        args.join(" ") ===
        "session grant ses_test-one --node node-a --node workstation",
    ),
  )

  data = await service.revoke("ses_test-one")
  assert.equal(data.grantAll, false)
  assert.deepEqual(data.grantNodes, [])
})

test("default-all requires explicit confirmation and changes effective access", async () => {
  const { service } = fakeRunner()
  await assert.rejects(() => service.setDefault("all", false), /confirmation/)
  const result = await service.setDefault("all", true)
  assert.equal(result.default, "all")
  const data = await service.snapshot("ses_any-session")
  assert.equal(data.defaultAccess, "all")
  assert.equal(data.grantAll, true)
  assert.equal(data.grantNodes.length, 0)
})

test("node enrollment returns the installer command and revoke is argv-safe", async () => {
  const { state, service } = fakeRunner()
  const created = await service.nodeAdd("node-a")
  assert.equal(created.name, "node-a")
  assert.match(created.command, /^curl /)
  assert.equal(created.expiresAt, 123)
  assert.ok(
    state.calls.some(
      (args) => args.join(" ") === "node add node-a --json",
    ),
  )
  await service.nodeRevoke("node-a")
  assert.ok(
    state.calls.some((args) => args.join(" ") === "node revoke node-a"),
  )
})

test("fleet installer uses argv-safe CLI arguments", async () => {
  const { state, service } = fakeRunner()
  const fleet = await service.fleetAdd("tailnet", 3600, 50)
  assert.equal(fleet.id, "flt_test")
  assert.match(fleet.command, /\/fleet\/install\//)
  assert.ok(
    state.calls.some(
      (args) =>
        args.join(" ") ===
        "fleet add --json --label tailnet --ttl 3600 --max-uses 50",
    ),
  )
})

test("fleet installers can be listed and revoked from the UI", async () => {
  const { state, service } = fakeRunner()
  const tokens = await service.fleetList()
  assert.equal(tokens.length, 1)
  assert.equal(tokens[0].label, "tailnet")
  assert.equal(tokens[0].uses, 2)

  await assert.rejects(() => service.fleetRevoke("bad-id"), /fleet installer/)
  await service.fleetRevoke("flt_test")
  assert.ok(
    state.calls.some(
      (args) => args.join(" ") === "fleet revoke flt_test",
    ),
  )
})

test("automatic update controls are argv-safe", async () => {
  const { state, service } = fakeRunner()
  assert.match((await service.autoStatus()).output, /State: waiting/)
  assert.match((await service.autoPause("maintenance")).output, /pause/)
  assert.match((await service.autoResume()).output, /resume/)
  assert.match((await service.autoRun()).output, /run/)
  const calls = state.calls.map((args) => args.join(" "))
  assert.ok(calls.includes("auto status"))
  assert.ok(calls.includes("auto pause --reason maintenance"))
  assert.ok(calls.includes("auto resume"))
  assert.ok(calls.includes("auto run --yes"))
})

test("invalid session ids and node names are rejected before spawning", async () => {
  const { state, service } = fakeRunner()
  await assert.rejects(() => service.snapshot("not-a-session"), /session id/)
  await assert.rejects(
    () => service.grantNodes("ses_test-one", ["../etc"]),
    /invalid node name/,
  )
  assert.equal(state.calls.length, 0)
})

test("node lifecycle and update commands are argv-safe", async () => {
  const { state, service } = fakeRunner()
  await service.nodeRename("node-a", "node-a-new")
  await service.nodeRetire("node-a-new")
  const updated = await service.nodeUpdate("node-a", false)
  assert.equal(updated.rollback, false)
  await service.nodeUpdate("node-a", true)
  await service.nodeUninstall("node-a")
  const calls = state.calls.map((args) => args.join(" "))
  assert.ok(calls.includes("node rename node-a node-a-new"))
  assert.ok(calls.includes("node retire node-a-new"))
  assert.ok(calls.includes("node update node-a"))
  assert.ok(calls.includes("node update node-a --rollback"))
  assert.ok(calls.includes("node uninstall node-a"))
  await assert.rejects(
    () => service.nodeRename("node-a", "../bad"),
    /invalid node name/,
  )
})

test("snapshot exposes per-node file transfer permissions", async () => {
  const { state, service } = fakeRunner()
  state.grants.set("ses_test-one", {
    session_id: "ses_test-one",
    all_nodes: false,
    node_ids: ["id-node-a"],
    node_names: ["node-a"],
    file_node_ids: ["id-node-a"],
    file_node_names: ["node-a"],
    expires_at: null,
  })
  const data = await service.snapshot("ses_test-one")
  assert.deepEqual(data.fileNodes, ["node-a"])
  assert.match(service.describe(data), /file transfer: node-a/)
})
