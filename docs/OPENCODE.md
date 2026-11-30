# OpenCode setup

OpenCode talks to `remote-mcp` over stdio. The bridge process runs inside the
`remote-mcp` container and forwards requests to the daemon's Unix socket.

## Configuration

Add this to a project `opencode.json` or to `~/.config/opencode/opencode.json`:

```json
{
  "$schema": "https://opencode.ai/config.json",
  "plugins": ["/app/plugins/remote-mcp/opencode-plugin"],
  "mcp": {
    "remote-mcp": {
      "type": "local",
      "command": ["docker", "exec", "-i", "remote-mcp", "remote-mcp", "mcp"],
      "enabled": true
    }
  }
}
```

The plugin is optional; without it, use the CLI grant commands below. It adds a
TUI `/remote-mcp` panel and a server-side `/remote-mcp` slash command for the web
and desktop clients. The plugin invokes the same CLI and cannot bypass the daemon.

Important:

- Use `-i`, not `-it`. A TTY corrupts MCP's JSON stream.
- The container name must match Compose (`remote-mcp`).
- The Docker CLI must be available to the process running OpenCode and must be able to
  reach the Docker daemon that runs the container. If OpenCode runs on a different host,
  point `DOCKER_HOST` at the daemon or run the bridge on the server and use a local
  command there.
- Do not run the MCP bridge over a network socket. It is intentionally local.

Restart OpenCode after changing MCP configuration.

## Tools

## Per-session access (deny by default)

OpenCode sends the invoking session id in `tools/call` metadata:
`_meta["ai.opencode/sessionID"]`. The MCP bridge forwards it; the daemon refuses
node-facing calls unless that session has an explicit grant. Calls without a session id
are refused. This is a UX authorization gate, not authentication: the session id is a
correlation value, and the node hard floor remains the security boundary.

```bash
docker exec remote-mcp remote-mcp session grant ses_... --all
docker exec remote-mcp remote-mcp session grant ses_... --node workstation --ttl 3600
docker exec remote-mcp remote-mcp session revoke ses_...
docker exec remote-mcp remote-mcp session list
docker exec remote-mcp remote-mcp access show
# explicit opt-in only:
docker exec remote-mcp remote-mcp access default all --yes
```

Get the current id from the TUI `/remote-mcp` panel when available, or from
`/sessions`/the session URL. The CLI rejects malformed ids.

The TUI panel and web command are specified in
[SESSION-GATING.md](SESSION-GATING.md) and implemented in
[`opencode-plugin/`](../opencode-plugin/README.md). The backend gate is enforced
without either UI, so a missing menu cannot silently grant access. A footer status
pill and a browser GUI panel are follow-ups; the TUI menu and `/remote-mcp` command
are available now.

OpenCode may namespace tool names with the server name (for example
`remote-mcp_remote_node_exec`). The underlying tools are:

### `remote_list_nodes`

Returns the nodes granted to the calling session with `online`, `status`, `hostname`,
`agent_version`, and `last_seen`. A subset grant filters the list; no grant returns a
tool error. Call this first.

### `remote_node_exec`

Arguments:

```json
{
  "node": "workstation",
  "command": "uname -a",
  "timeout_seconds": 30
}
```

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

## Operator actions are not tools

There is intentionally no `remote_node_add`, `remote_node_revoke`, or policy-editing
tool. A model cannot grant itself access to a new machine or weaken the hard floor.
Use the local CLI:

```bash
docker exec remote-mcp remote-mcp node add workstation
docker exec remote-mcp remote-mcp node revoke workstation
docker exec remote-mcp remote-mcp audit tail --limit 20
docker exec remote-mcp remote-mcp audit verify
```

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
| `node … is offline` | Agent service down or network blocked; check `systemctl status remote-mcp-agent` on the node and `docker logs remote-mcp`. |
| MCP server not listed | Invalid JSON config or OpenCode not restarted. Run `opencode mcp list` if your version supports it. |
| Tool call hangs | The node is executing a long command or is unreachable; the server returns a timeout after `timeout + 10s`. |
| `certificate is not active` | Node was revoked. Enroll under a new name. |
| `no remote-mcp grant` | Grant this OpenCode session: `remote-mcp session grant ses_... --all`. |
| Installer fails TLS | Server certificate SAN does not match `REMOTE_MCP_PUBLIC_HOST`; set it to the address nodes use and restart. |

## Security expectations for agents

Treat every command as a privileged root action. Prefer read-only diagnostics first.
The hard floor prevents the most destructive classes, but it does not prevent data
exfiltration through allowed read commands, package installation, or misuse of allowed
services. See [COMMAND-POLICY.md](COMMAND-POLICY.md) and [SECURITY.md](../SECURITY.md).
