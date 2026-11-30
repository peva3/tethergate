# Tethergate OpenCode plugin

Adds the session-access menu to OpenCode and a server-side `/tethergate` command.

The plugin never talks to a node directly. It calls the local `tethergate` CLI
(`docker exec -i tethergate tethergate …` by default), which uses the daemon's
Unix control socket. The daemon remains the enforcement point.

## Install

Add the plugin directory to `plugins` in the global or project
`opencode.json(c)` (absolute path is simplest):

```jsonc
{
  "$schema": "https://opencode.ai/config.json",
  "plugins": [
    "the repository/opencode-plugin"
  ],
  "mcp": {
    "tethergate": {
      "type": "local",
      "command": ["docker", "exec", "-i", "tethergate", "tethergate", "mcp"]
    }
  }
}
```

If your container has a different name, pass the CLI command as plugin options:

```jsonc
{
  "plugins": [
    {
      "package": "the repository/opencode-plugin",
      "options": {
        "command": ["docker", "exec", "-i", "my-tethergate", "tethergate"]
      }
    }
  ]
}
```

The command can also be a direct CLI, for example
`["/usr/local/bin/tethergate"]` when the daemon and CLI run on the same host.

## TUI

Run `/tethergate`:

- **Grant all nodes** — this session may use every currently enrolled node.
- **Choose nodes…** — toggle a subset; offline nodes are disabled.
- **Revoke this session** — remove the explicit grant.
- **Default for new sessions** — toggle deny/all. Switching to all requires a
  second confirmation dialog and is audited.

The menu is modeled on the DCP plugin's TUI part: a keymap palette command, the
current session from `ctx.ui.router.current()`, and native
`ctx.ui.dialog.select` / `confirm` dialogs. It uses the session RPC so the TUI
does not need host access to the Docker socket or database.

## Web and desktop

The server plugin registers a `/tethergate` command. It runs on the server, not
through the model, so it works wherever server commands are exposed:

```text
/tethergate
/tethergate grant all
/tethergate grant node-a,workstation
/tethergate revoke
/tethergate default deny
/tethergate default all --yes
```

The server-side command is the compatibility path. Third-party GUI panels in
the browser web UI are still experimental in OpenCode 2.4.x (upstream GUI web
support is pending); do not depend on a web panel yet. The same RPC contract can
back a `gui-experimental` panel when that loader is stable.

## Test

```bash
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
- The plugin cannot enroll or revoke nodes, change policy, or read the audit
  database directly.
- `default all` is refused without explicit `--yes` / a confirmation dialog and
  is audited by the daemon.
- The session id is supplied by OpenCode as `_meta["ai.opencode/sessionID"]`.
  It is a correlation value, not an authentication token. The node hard floor is
  still the security boundary; see [../docs/SESSION-GATING.md](../docs/SESSION-GATING.md).
