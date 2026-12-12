# OpenCode setup

OpenCode talks to `tethergate` over stdio. The bridge process runs inside the
`tethergate` container and forwards requests to the daemon's `mcp.sock`. That socket
cannot run admin mutations; the separate `control.sock` is used only by the local admin
CLI and the plugin. See [FLEET.md](FLEET.md) before running a hostile model as the same
OS user as the Docker socket.

## Configuration

Add this to a project `opencode.json` or to `~/.config/opencode/opencode.json`:

```json
{
  "$schema": "https://opencode.ai/config.json",
  "plugins": ["opencode-tethergate"],
  "mcp": {
    "servers": {
      "tethergate": {
        "type": "local",
        "command": ["docker", "exec", "-i", "tethergate", "tethergate", "mcp"],
        "enabled": true
      }
    }
  }
}
```

The plugin is required for administration. It adds a TUI `/tethergate` panel and a
server-side `/tethergate` slash command for the web and desktop clients. Every access
change goes through OpenCode's native permission prompt; the model cannot approve it.
Operators can also grant from the terminal with `tethergate session grant` when the
OpenCode UI is unavailable; every grant is audited.

Important:

- Use `-i`, not `-it`. A TTY corrupts MCP's JSON stream.
- The `docker exec` in the MCP config is only the stdio launch path for the local
  bridge. It is not an authorization step; access changes go through `/tethergate`.
- The container name must match Compose (`tethergate`).
- The Docker CLI must be available to the process running OpenCode and must be able to
  reach the Docker daemon that runs the container. If OpenCode runs on a different host,
  point `DOCKER_HOST` at the daemon or run the bridge on the server and use a local
  command there.
- Do not run the MCP bridge over a network socket. It is intentionally local.

Restart OpenCode after changing MCP configuration.

## Desktop panel (experimental)

`opencode-tethergate` also ships a GUI part (`./gui-experimental`) that adds a
**Tethergate** tab to the session side region in OpenCode Desktop and the web app.
It shows:

- the session's access scope and expiry,
- every enrolled node with online state, agent version, and labels,
- which nodes allow file transfer for this session,
- the global freeze state.

The panel is read-only and refreshes on demand. Change access, file-transfer
permissions, or freeze state in the Tethergate web UI or with `/tethergate`.
On narrow screens (the mobile web app) it appears in the view switcher's **More**
menu; desktop shows it as a pinned side tab.

Requirements and caveats:

- The host must provide the GUI API (`@opencode/plugin` 2.4.3 or newer). A current
  install already does; no OpenCode upgrade is required.
- GUI parts load in Desktop and the web app only. The terminal UI stays text-only.
- The GUI API is marked experimental upstream, so the panel may need updates when
  OpenCode changes it.
- The bundle is prebuilt into `dist/gui-experimental.cjs` at publish time; a source
  install needs `npm run build:gui` before the panel appears.

## Tools

## Per-session access (deny by default)

OpenCode sends the invoking session id in `tools/call` metadata:
`_meta["ai.opencode/sessionID"]`. The MCP bridge forwards it; the daemon refuses
node-facing calls unless that session has an explicit grant. Calls without a session id
are refused. This is a UX authorization gate, not authentication: the session id is a
correlation value, and the node hard floor remains the security boundary.

Use the OpenCode UI:

```text
/tethergate                        show this help
/tethergate help                   show this help
/tethergate status                 show this session's access and nodes
/tethergate grant all              grant this session every enrolled node
/tethergate grant NODE[,NODE]      grant this session specific nodes
/tethergate grant KEY=VALUE        grant active nodes matching a label
/tethergate revoke                 revoke this session's node access
/tethergate default deny           new sessions get no node access
/tethergate default all --yes      new sessions get every node
/tethergate node list              list enrolled nodes
/tethergate node labels NAME K=V   set labels for group selection
/tethergate node add NAME          create a one-command enrollment token
/tethergate node revoke NAME       revoke a node
/tethergate node reset NAME        clear quarantine and re-enable a node
/tethergate node rename OLD NEW    rename a node
/tethergate node retire NAME       retire a node and free its name
/tethergate node update NAME       update a node agent to this server version
/tethergate node rollback NAME     roll back a node agent
/tethergate node uninstall NAME    remove the agent from a node
/tethergate auto status            show automatic agent update state
/tethergate auto pause [REASON]    stop future automatic agent updates
/tethergate auto resume            resume automatic agent updates
/tethergate auto run               skip the delay and start the rollout now
/tethergate freeze on [REASON]     stop all remote execution
/tethergate freeze off             reopen remote execution
/tethergate freeze status          show the freeze state
/tethergate fleet add [LABEL]      create a reusable fleet installer
/tethergate fleet list             list fleet installers
/tethergate fleet revoke ID        revoke a fleet installer
```

In the TUI, `/tethergate` opens a menu for grants and node lifecycle; newer controls
such as freeze, labels, and audit search use `/tethergate` arguments. Every grant, node
enrollment, node revoke, quarantine reset, and default change forces a native OpenCode
permission prompt. The plugin sets the permission effect to **ask** for `tethergate.*` actions even
if the agent's normal rules would auto-allow them; the model cannot answer the prompt.
The plugin does not intercept arbitrary shell calls: the local shell hooks were
removed in 0.4.2 because they gave a false sense of isolation. Keep the model away
from the admin CLI and `docker exec` through OpenCode permissions and the
deployment guidance in `SECURITY.md`.

Shells, interpreters, `git`, `docker`, and build tools are allowed on nodes. A local
tripwire scans their payloads for destructive operations. If it fires, the command is
not executed, the node is quarantined, its agent connection is closed, and the session
receives a timeout/unknown-status result. Review the audit, then use
`/tethergate node reset NAME` to re-enable it.

The TUI panel and web command are specified in
[SESSION-GATING.md](SESSION-GATING.md) and implemented in
[`opencode-plugin/`](../opencode-plugin/README.md). The backend gate is enforced
without either UI, so a missing menu cannot silently grant access. A browser GUI panel
is a follow-up; the TUI menu and `/tethergate` command are available now.

OpenCode may namespace tool names with the server name (for example
`tethergate_remote_node_exec`). The underlying tools are:

### `remote_list_nodes`

Returns the nodes granted to the calling session with `online`, `status`, `hostname`,
`agent_version`, `connected_ip`, labels, inventory facts, and `last_seen`. A subset
grant filters the list; no grant returns a tool error. Call this first.

### `remote_bulk_exec`

Runs one command on up to 20 granted nodes selected by explicit `nodes` or a `labels`
selector such as `{"role":"web"}`. Each result is independently checked against the
session grant, node status, global freeze, command policy, and tripwire.

### `remote_get_file` / `remote_put_file`

Read or atomically write a file under the agent's allowlisted roots. Transfers are
capped at 512 KiB, checked with SHA-256 on both sides, and refuse credential stores,
SSH material, account databases, and persistence paths. `remote_put_file` takes
`content_base64` and `sha256`.

File transfer is allowed only on nodes explicitly marked for it in the session
grant. Tick **Files** next to a node on the web UI Sessions popup, or use
`tethergate session grant --file-node NAME`. Omitting the file list when re-granting
preserves the existing selection, and `--no-file-transfer` clears it.

### `remote_node_exec`

Arguments:

```json
{
  "node": "workstation",
  "command": "uname -a",
  "timeout_seconds": 30,
  "idempotency_key": "deploy-check-2026-12-01"
}
```

`idempotency_key` is optional. Repeating a key returns the stored result instead of
running the command again, after rechecking the grant, node status, and freeze.

The node must be in the calling session's grant. Runs as root. It is not a shell:
`|`, `>`, `&&`, and `$()` are literal arguments.
To run multiple commands, make multiple tool calls. The default timeout is 30 s; the
maximum is 300 s. Output is capped at 1 MiB per stream.

The result contains `exit_code`, `stdout`, `stderr`, `timed_out`, and `truncated`.
A policy denial returns `isError: true` with a reason such as:

```text
blocked: delete would modify protected path /
```

### `remote_policy_check`

Checks a command without executing it. This is a server-side precheck; the node agent
re-evaluates with symlink/glob resolution and trusted-binary checks, so the node has
the final word.

### `remote_audit_tail`

Returns recent decrypted audit entries for the granted nodes and the hash-chain
verification result. A subset grant filters entries to those node ids; output is capped
at 50 entries.

### `remote_audit_search`

Filters audit entries for granted nodes by node, action, outcome, actor, or time range,
with `limit`/`offset` paging. Results never include nodes outside the session grant.

All eight tools publish MCP annotations (`readOnlyHint`, `destructiveHint`,
`idempotentHint`, `openWorldHint`) so clients can choose approval UX.

## Operator actions are not tools

There is intentionally no `remote_node_add`, `remote_node_revoke`, or policy-editing
tool, so a model cannot grant itself access through MCP or weaken the hard floor.
The UI path is permission-gated. See
[SESSION-GATING.md](SESSION-GATING.md#the-limits-of-a-same-user-ui-gate) for the
same-OS-user limitation; run OpenCode as a dedicated user if the model is hostile.
Use the OpenCode UI:

```text
/tethergate node add workstation
/tethergate node list
/tethergate node revoke workstation
/tethergate node reset workstation
/tethergate node rename old new
/tethergate node retire old
/tethergate node update workstation
/tethergate node rollback workstation
/tethergate node uninstall workstation
/tethergate fleet add tailnet
/tethergate fleet list
/tethergate fleet revoke flt_...
```

Node enrollment, revocation, and quarantine reset force an OpenCode permission prompt
as well. The local
CLI remains for tests and break-glass recovery, but it is not the documented operator
path; keep model shell access away from it with OpenCode permissions.

## Suggested agent workflow

1. `remote_list_nodes`
2. Pick an online node.
3. `remote_policy_check` for unusual commands.
4. `remote_node_exec` with a short, specific command.
5. Inspect stdout/stderr/exit code before the next step.
6. Use `remote_audit_tail` if a command was denied or timed out.

## Troubleshooting

| Symptom | Cause / fix |
|---------|-------------|
| `control socket … not found` | Container is not running: `docker compose up -d`. |
| `permission denied` on socket | The MCP process is not the same UID as the daemon; use `docker exec` into the same container. |
| `node … is offline` | Agent service down or network blocked; check `systemctl status tethergate-agent` on the node and `docker logs tethergate`. |
| MCP server not listed | Invalid JSON config or OpenCode not restarted. Run `opencode mcp list` if your version supports it. |
| `MCP server process exited with code 137` | The container was restarted or recreated while the MCP child was connected. Reconnect Tethergate in `/mcps` (or restart OpenCode). Exit 137 is the `docker exec` child being killed with the container, not a bridge crash. |
| Tool call hangs | The node is executing a long command or is unreachable; the server returns a timeout after `timeout + 10s`. |
| `certificate is not active` | Node was revoked. Enroll under a new name. |
| `no tethergate grant` | Run `/tethergate` and grant this session; MCP exposes no grant tool. |
| Installer fails TLS | Server certificate SAN does not match `TETHER_PUBLIC_HOST`; set it to the address nodes use and restart. |

## Security expectations for agents

Treat every command as a privileged root action. Prefer read-only diagnostics first.
The hard floor prevents the most destructive classes, but it does not prevent data
exfiltration through allowed read commands, package installation, or misuse of allowed
services. See [COMMAND-POLICY.md](COMMAND-POLICY.md) and [SECURITY.md](../SECURITY.md).
