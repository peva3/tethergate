import assert from "node:assert/strict"
import test from "node:test"

import { approvalFor } from "./approval.js"

test("approval resources include the session and requested scope", () => {
  const approval = approvalFor("ses_test-one", "grant", ["scope:all"], "grant all")
  assert.equal(approval.action, "tethergate.session.grant")
  assert.deepEqual(approval.resources, ["ses_test-one", "scope:all"])
  assert.equal(approval.metadata.plugin, "tethergate")
  assert.throws(
    () => approvalFor("ses_test-one", "nonsense", [], ""),
    /unknown approval/,
  )
})
