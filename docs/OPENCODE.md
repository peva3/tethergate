# OpenCode setup

OpenCode talks to `remote-mcp` over stdio. The bridge process runs inside the
`remote-mcp` container and forwards requests to the daemon's Unix socket.

## Configuration

Add this to a project `opencode.json` or to `~/.config/opencode/opencode.json`:

```json
{
  "$schema": "https://opencode.ai/config.json",
  "mcp": {
    "remote-mcp": {
      "type": "local",
      "command": ["docker", "exec", "-i", "remote-mcp", "remote-mcp", "mcp"],
      "enabled": true
    }
  }
}
```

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

OpenCode may namespace tool names with the server name (for example
`remote-mcp_remote_node_exec`). The underlying tools are:

### `remote_list_nodes`

Returns enrolled nodes with `online`, `status`, `hostname`, `agent_version`, and
`last_seen`. Call this first.

### `remote_node_exec`

Arguments:

```json
{
  "node": "workstation",
  "command": "uname -a",
  "timeout_seconds": 30
}
```

Runs as root. It is not a shell: `|`, `>`, `&&`, and `$()` are literal arguments.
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

Returns recent decrypted audit entries and the hash-chain verification result. Output
is capped at 50 entries.

### `remote_containers_list`

Lists containers with image, state, ports, mounts, and Compose project/service labels.
Read-only.

### `remote_containers_update`

Arguments:

```json
{"node": "workstation", "project": "ollama", "dry_run": true}
```

`dry_run` defaults to **true**. It returns the Compose projects and images that would be
pulled/recreated. Applying requires `dry_run: false`. Only Compose-managed containers
are updated; unmanaged containers are reported but not touched. The tool refuses
projects outside protected, non-writable paths.

### `remote_backup_plan`

Lists named volumes (with sizes), bind mounts, Compose projects, and any projects that
could not be validated. Use this before creating a backup.

### `remote_backup_create`

Arguments:

```json
{
  "node": "workstation",
  "volumes": ["app_data"],
  "bind_mounts": [],
  "include_compose": true
}
```

Creates an encrypted tar.gz on the node and uploads it to the server-configured
S3-compatible bucket. If `volumes` is omitted, all named volumes are selected; prefer
an explicit list. Bind mounts must be exact source paths from the plan. The result
contains `backup_id`, `object_key`, `size_bytes`, and `sha256`.

### `remote_backup_list` / `remote_backup_restore`

List recorded backups, or download/verify/decrypt a backup into
`/var/lib/remote-mcp/restores/remote-mcp-restore-<id>` on the node. Restore does not
overwrite live volumes.

See [DOCKER-AND-BACKUPS.md](DOCKER-AND-BACKUPS.md) for the full strategy.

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
| Installer fails TLS | Server certificate SAN does not match `REMOTE_MCP_PUBLIC_HOST`; set it to the address nodes use and restart. |

## Security expectations for agents

Treat every command as a privileged root action. Prefer read-only diagnostics first.
The hard floor prevents the most destructive classes, but it does not prevent data
exfiltration through allowed read commands, package installation, or misuse of allowed
services. See [COMMAND-POLICY.md](COMMAND-POLICY.md) and [SECURITY.md](../SECURITY.md).
