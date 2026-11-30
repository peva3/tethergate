import assert from "node:assert/strict"
import test from "node:test"

import { Tethergate, formatRpcError, withRpcErrors } from "./rpc.js"

test("every RPC method declares the shared failure errors", () => {
  for (const [name, method] of Object.entries(Tethergate.methods)) {
    assert.ok(method.errors, `${name} must declare errors`)
    assert.ok(method.errors.failed, `${name} must declare failed`)
    assert.ok(method.errors.denied, `${name} must declare denied`)
    assert.equal(method.errors.failed.properties.message.type, "string")
  }
})

test("RPC handlers surface thrown messages through declared errors", async () => {
  const calls = []
  const context = {
    error(type, message, data) {
      calls.push({ type, message, data })
      return { type, message, data }
    },
  }
  const handlers = withRpcErrors({
    ok: async () => ({ node: "node-a" }),
    bad: async () => {
      throw new Error("node is offline")
    },
  })
  assert.deepEqual(await handlers.ok({}, context), { node: "node-a" })
  const result = await handlers.bad({}, context)
  assert.equal(result.type, "failed")
  assert.equal(result.message, "node is offline")
  assert.equal(calls[0].data.message, "node is offline")
})

test("RPC permission declines become a stable denied error", async () => {
  const calls = []
  const context = {
    error(type, message, data) {
      calls.push({ type, message, data })
      return { type, message, data }
    },
  }
  const handlers = withRpcErrors({
    grant: async () => {
      throw Object.assign(new Error("declined"), { _tag: "Permission.DeclinedError" })
    },
  })
  const result = await handlers.grant({}, context)
  assert.equal(result.type, "denied")
  assert.equal(result.message, "permission declined; no changes were made")
})

test("formatRpcError reads nested data and falls back", () => {
  assert.equal(formatRpcError({ data: { message: "nested" } }), "nested")
  assert.equal(formatRpcError("boom"), "boom")
  assert.equal(formatRpcError(null), "operation failed")
})
