import assert from "node:assert/strict"
import test from "node:test"

import {
  approvalFor,
  assertNoAdminShell,
  commandFromInput,
} from "./guard.js"

test("blocks direct and docker-exec authorization paths", () => {
  for (const command of [
    "tethergate session grant ses_abc --all",
    "sudo tethergate access default all --yes",
    "docker exec tethergate tethergate session grant ses_abc --all",
    "docker exec -i tethergate tethergate node add workstation",
    "docker compose exec tethergate tethergate access default all",
    "podman run --rm tethergate tethergate session grant ses_abc --all",
    "tethergate fleet add --label tailnet",
  ]) {
    assert.throws(() => assertNoAdminShell(command), /\/tethergate/)
  }
})

test("does not block ordinary shell use", () => {
  for (const command of [
    "grep -R tethergate README.md",
    "docker compose ps",
    "systemctl status tethergate-agent",
  ]) {
    assert.doesNotThrow(() => assertNoAdminShell(command))
  }
})

test("extracts the command field from shell tool input", () => {
  assert.equal(commandFromInput({ command: "uname -a" }), "uname -a")
  assert.equal(commandFromInput({ cmd: "id" }), "id")
  assert.equal(commandFromInput("pwd"), "pwd")
})

test("blocks path, module, argv, and wrapper variants", () => {
  for (const command of [
    "/usr/local/bin/tethergate session grant ses_abc --all",
    "bash -c '/usr/local/bin/tethergate access default all --yes'",
    "python3 -m tethergate.cli session grant ses_abc --all",
    "docker exec -i 0123456789ab tethergate session grant ses_abc --all",
    "docker exec tethergate /usr/local/bin/tethergate node revoke workstation",
  ]) {
    assert.throws(() => assertNoAdminShell(command), /\/tethergate/)
  }
  assert.throws(
    () =>
      assertNoAdminShell(
        commandFromInput({ argv: ["bash", "-lc", "tethergate fleet add x"] }),
      ),
    /\/tethergate/,
  )
})

test("blocks wrapper and heredoc execution paths", () => {
  for (const command of [
    "timeout 5 tethergate session grant ses_abc --all",
    "xargs tethergate access default all --yes",
    "flock /tmp/lock tethergate node add workstation",
    "watch -n 1 tethergate session grant ses_abc --all",
    "timeout --signal KILL 5 tethergate session grant ses_abc --all",
    "flock --timeout 5 /tmp/lock tethergate node revoke n1",
    "script -c 'tethergate fleet add x' /dev/null",
    "stdbuf -o L tethergate auto run",
    "chrt -f 1 tethergate access default all --yes",
    "bash <<'EOF'\ntethergate session grant ses_abc --all\nEOF",
    "sh -s <<EOF\ntethergate access default all --yes\nEOF",
  ]) {
    assert.throws(() => assertNoAdminShell(command), /\/tethergate/)
  }
  for (const command of [
    "cat <<'EOF'\ntethergate session grant ses_abc --all\nEOF",
    "python3 - <<'PY'\nprint('tethergate session grant')\nPY",
  ]) {
    assert.doesNotThrow(() => assertNoAdminShell(command))
  }
})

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
