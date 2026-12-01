# opencode-tethergate

OpenCode plugin for [Tethergate](https://github.com/peva3/tethergate): secure remote
node access over mutual TLS, with per-session grants and a permission-gated
`/tethergate` menu.

The plugin never connects to a node directly. Its server component calls the local
Tethergate daemon through the admin control socket, and the daemon remains the
enforcement point. You do not need to run the Tethergate CLI or `docker exec` to
authorize a session.

Every authorization RPC first calls `ctx.permission.assert`. The plugin registers a
permission hook that forces **Ask** for `tethergate.*` actions even when the agent's
normal rules would auto-allow them. The model cannot answer the prompt.

## Requirements

- A running Tethergate server (normally in Docker) with the MCP bridge configured.
- OpenCode 2.4.x or newer.
- Node.js 20 or newer.

## Install

```sh
opencode plugin add opencode-tethergate
```

Or add it manually to the global or project `opencode.json(c)`:

```jsonc
{
  "$schema": "https://opencode.ai/config.json",
  "plugins": ["opencode-tethergate"]
}
```

Configure the Tethergate MCP bridge in the same config:

```jsonc
{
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

Use `-i`, not `-it`; a TTY corrupts MCP's JSON stream. If your container or CLI path
differs, pass it as a plugin option:

```jsonc
{
  "plugins": [
    {
      "package": "opencode-tethergate",
      "options": {
        "command": ["docker", "exec", "-i", "my-tethergate", "tethergate"]
      }
    }
  ]
}
```

The command can also be a direct CLI, for example `["/usr/local/bin/tethergate"]` when
the daemon and CLI run on the same host.

## TUI

Run `/tethergate`:

- **Choose nodes…** — toggle a subset; offline nodes are disabled.
- **Revoke this session** — remove this session's grant.
- **Enroll a node…** — create a one-time installer and display the command.
- **Create fleet installer…** — create one reusable one-liner for all machines.
- **Manage fleet installers…** — review use counts and revoke a reusable one-liner.
- **Revoke a node…** — disable a node certificate immediately.
- **Re-enable a quarantined node…** — appears when a tripwire has isolated a node.
  Review the audit entry before clearing the quarantine.
- **Default for new sessions** — toggle deny/all. Switching to all requires a
  confirmation dialog and a permission prompt.
- **Grant all nodes** — last in the Advanced section; this session may use every
  enrolled node.

Each change triggers a native OpenCode permission prompt. The menu uses the current
session from `ctx.ui.router.current()` and native `ctx.ui.dialog.select` /
`ctx.ui.dialog.confirm` dialogs.

The plugin does not inspect local shell commands. The immutable command policy and
tripwire apply only to commands sent through the MCP server's `remote_node_exec`
path. Use `/tethergate` for access changes.

## Slash commands and web/desktop

The server plugin registers a `/tethergate` command. It runs on the server, not through
the model, so it works wherever server commands are exposed:

```text
/tethergate
/tethergate status
/tethergate grant all
/tethergate grant node-a,node-b
/tethergate grant role=web
/tethergate revoke
/tethergate default deny
/tethergate default all --yes
/tethergate node list
/tethergate node labels node-a role=web
/tethergate freeze on maintenance
/tethergate freeze off
/tethergate node add node-a
/tethergate node revoke node-a
/tethergate node reset node-a
/tethergate node rename node-a node-b
/tethergate node retire node-a
/tethergate node update node-a
/tethergate node rollback node-a
/tethergate node uninstall node-a
/tethergate fleet add tailnet
/tethergate fleet list
/tethergate fleet revoke ID
```

Third-party GUI panels in the browser web UI are still experimental in OpenCode
2.4.x. The slash command is the supported web/desktop path until upstream GUI
plugin loading is stable. The same RPC contract can back a `gui-experimental` panel.

## Development

```sh
cd opencode-plugin
node --check index.js
node --check tui.js
node --check rpc.js
node --test
```

The service tests run the real CLI orchestration against a fake runner and cover
grant/revoke/default-all, argv safety, and validation. The TUI dialogs require a
live OpenCode TUI session to exercise interactively.

## Security notes

- Grant/revoke calls are argv vectors, never shell strings. Session ids and node
  names are validated before spawning.
- Grant, revoke, node enrollment, node revocation, and default-all all call
  `ctx.permission.assert`. The `permission.hook("evaluate")` forces **Ask** for
  `tethergate.*`, so agent auto-allow rules do not silently authorize access.
- `default all` is refused without explicit `--yes` / a confirmation dialog and is
  audited by the daemon.
- Local shell and Docker commands are not inspected by the plugin. Policy and
  tripwire enforcement happens when a command is sent through `remote_node_exec`.
- The session id is supplied by OpenCode as `_meta["ai.opencode/sessionID"]`. It is a
  correlation value, not an authentication token. The node hard floor remains the
  security boundary; see the Tethergate security documentation.

## License

MIT
