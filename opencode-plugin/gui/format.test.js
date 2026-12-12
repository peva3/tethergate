import assert from "node:assert/strict"
import { test } from "node:test"

import {
  errorMessage,
  expiryLabel,
  fileEnabled,
  freezeLabel,
  grantLabel,
  isFrozen,
  isGranted,
  nodeMeta,
  sortNodes,
  statusColor,
  statusLabel,
} from "./format.js"

const nodes = [
  { id: "b", name: "beta", online: false, status: "active" },
  { id: "a", name: "alpha", online: true, status: "active" },
  { id: "c", name: "gamma", online: true, status: "quarantined" },
]

test("sortNodes puts online nodes first and sorts by name", () => {
  assert.deepEqual(
    sortNodes(nodes).map((node) => node.name),
    ["alpha", "gamma", "beta"],
  )
  assert.deepEqual(sortNodes(undefined), [])
})

test("grant and file labels follow the snapshot", () => {
  assert.equal(grantLabel(null), "no access")
  assert.equal(grantLabel({ grantAll: true }), "all nodes")
  assert.equal(grantLabel({ defaultAccess: "all" }), "all nodes")
  assert.equal(grantLabel({ grantAll: false, grantNodes: [] }), "no access")
  assert.equal(grantLabel({ grantAll: false, grantNodes: ["rm1"] }), "rm1")
  assert.equal(
    grantLabel({ grantAll: false, grantNodes: ["rm1", "aptai2"] }),
    "2 nodes",
  )

  const snapshot = { grantAll: false, grantNodes: ["rm1"], fileNodes: ["rm1"] }
  assert.equal(isGranted(snapshot, { name: "rm1" }), true)
  assert.equal(isGranted(snapshot, { name: "aptai2" }), false)
  assert.equal(isGranted({ grantAll: true }, { name: "aptai2" }), true)
  assert.equal(fileEnabled(snapshot, { name: "rm1" }), true)
  assert.equal(fileEnabled(snapshot, { name: "aptai2" }), false)
})

test("nodeMeta shows the agent version and labels", () => {
  assert.equal(
    nodeMeta({ agent_version: "0.7.1", labels: { role: "web", site: "lab" } }),
    "0.7.1 · role=web site=lab",
  )
  assert.equal(nodeMeta({ agent_version: "0.7.1" }), "0.7.1")
  assert.equal(nodeMeta({}), "")
})

test("status helpers describe offline, active, and quarantined nodes", () => {
  assert.equal(statusLabel({ online: true, status: "active" }), "online")
  assert.equal(statusLabel({ online: false, status: "active" }), "offline")
  assert.equal(statusLabel({ online: true, status: "quarantined" }), "quarantined")
  assert.equal(statusColor({ online: true, status: "active" }), "#22c55e")
  assert.equal(statusColor({ online: false, status: "active" }), "#94a3b8")
  assert.equal(statusColor({ online: true, status: "quarantined" }), "#f59e0b")
})

test("expiryLabel reads seconds and reports expiry", () => {
  assert.equal(expiryLabel(null), "no expiry")
  assert.equal(expiryLabel(undefined), "no expiry")
  assert.equal(expiryLabel(1_700_000_000, 1_700_000_001_000), "expired")
  assert.match(expiryLabel(1_700_000_000, 1_600_000_000_000), /^expires \d{4}-\d{2}-\d{2}$/)
})

test("freezeLabel handles explicit state and CLI output", () => {
  assert.equal(freezeLabel(null), "freeze unknown")
  assert.equal(freezeLabel({ state: "on" }), "frozen")
  assert.equal(freezeLabel({ state: "off" }), "open")
  assert.equal(freezeLabel({ state: "status", output: "frozen: true" }), "frozen")
  assert.equal(freezeLabel({ state: "status", output: "frozen: false" }), "open")
  assert.equal(freezeLabel({ state: "status", output: "frozen" }), "freeze unknown")
  assert.equal(isFrozen("frozen"), true)
  assert.equal(isFrozen("open"), false)
})

test("errorMessage unwraps RPC failures", () => {
  assert.equal(errorMessage("boom"), "boom")
  assert.equal(errorMessage({ denied: { message: "not granted" } }), "not granted")
  assert.equal(errorMessage({ failed: { message: "offline" } }), "offline")
  assert.equal(errorMessage(new Error("socket closed")), "socket closed")
  assert.equal(errorMessage({}), "Tethergate request failed")
  assert.equal(errorMessage(undefined), "")
})
