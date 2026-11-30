import assert from "node:assert/strict"
import test from "node:test"

import { buildMenuOptions } from "./menu.js"

function data(overrides = {}) {
  return {
    defaultAccess: "deny",
    grantAll: false,
    grantNodes: [],
    nodes: [],
    ...overrides,
  }
}

test("grant-all is last and lives in the advanced section", () => {
  const options = buildMenuOptions(data())
  const last = options.at(-1)
  assert.equal(last.value, "all")
  assert.equal(last.category, "Advanced")
  assert.equal(
    options.filter((option) => option.value === "all").length,
    1,
  )
})

test("choose nodes comes first; revoke appears only when a grant exists", () => {
  const plain = buildMenuOptions(data())
  assert.equal(plain[0].value, "choose")
  assert.equal(plain.some((option) => option.value === "revoke"), false)

  const granted = buildMenuOptions(
    data({ grantAll: true, grantNodes: ["node-a"] }),
  )
  assert.equal(granted[0].value, "choose")
  assert.equal(granted[1].value, "revoke")
  assert.equal(granted.at(-1).value, "all")
})

test("advanced section keeps default before grant-all", () => {
  const options = buildMenuOptions(data({ defaultAccess: "all" }))
  const advanced = options.filter((option) => option.category === "Advanced")
  assert.deepEqual(
    advanced.map((option) => option.value),
    ["default", "all"],
  )
})
