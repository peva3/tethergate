# Tethergate OpenCode plugin

Adds the session-access menu to OpenCode and a server-side `/tethergate` command.

The plugin never talks to a node directly. Its server part calls the local
`tethergate` daemon through the control socket and the daemon remains the enforcement
point. You do not run `docker exec` or the CLI to authorize a session; that path is
internal and blocked for model shell tools.

Every authorization RPC first calls `ctx.permission.assert`. The plugin registers a
permission hook that forces **Ask** for `tethergate.*` actions even if the agent's
normal rules auto-allow them. The model cannot answer the prompt.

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
    "servers": {
      "tethergate": {
        "type": "local",
        "command": ["docker", "exec", "-i", "tethergate", "tethergate", "mcp"]
      }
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

- **Choose nodes…** — toggle a subset; offline nodes are disabled.
- **Revoke this session** — remove the explicit grant.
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

Each change triggers a native OpenCode permission prompt. The menu is modeled on the
DCP plugin's TUI part: a keymap palette command, the current session from
`ctx.ui.router.current()`, and native `ctx.ui.dialog.select` / `confirm` dialogs.

The plugin also installs `tool.execute.before` and shell guards. A model that tries
`tethergate session …`, `tethergate access …`, `tethergate node …`, or
`docker exec … tethergate …` through a shell is blocked with a message pointing at
`/tethergate`.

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
/tethergate node add node-a
/tethergate node list
/tethergate node revoke node-a
/tethergate node reset node-a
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
- Grant, revoke, node enrollment, node revocation, and default-all all call
  `ctx.permission.assert`. The `permission.hook("evaluate")` forces **Ask** for
  `tethergate.*`, so agent auto-allow rules do not silently authorize access.
- `default all` is refused without explicit `--yes` / a confirmation dialog and
  is audited by the daemon.
- Model shell attempts to invoke the admin CLI or `docker exec` are rejected by
  `tool.execute.before` and `shell.hook("create.before")`.
- The session id is supplied by OpenCode as `_meta["ai.opencode/sessionID"]`.
  It is a correlation value, not an authentication token. The node hard floor is
  still the security boundary; see [../docs/SESSION-GATING.md](../docs/SESSION-GATING.md).
