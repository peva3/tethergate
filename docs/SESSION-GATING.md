# Per-session access gating

Status: implemented in the daemon, CLI, and `opencode-plugin/`; the TUI dialog
flow and server-side web command are included. Live interactive TUI validation
still needs a real terminal session.

## Goal

Every OpenCode session starts with **no access** to remote nodes. The operator
explicitly grants a session either all enrolled nodes or a named subset. A
second, explicit setting can change the default for new sessions to
"allow all", but that is off by default and is an operator action.

The gate must be visible in the terminal UI, practical from the web UI, and
must not depend on the model volunteering to behave.

## What OpenCode gives us

### MCP calls carry the OpenCode session id

For calls made on behalf of a session, OpenCode sends:

```json
{
  "method": "tools/call",
  "params": {
    "name": "remote_node_exec",
    "arguments": { "node": "node-a", "command": "uname -a" },
    "_meta": { "ai.opencode/sessionID": "ses_..." }
  }
}
```

Source: <https://opencode.ai/docs/mcp-servers#context>.

The field is absent for calls without session context. OpenCode explicitly
documents it as an opaque **correlation** value and says: "Do not use it by
itself for authentication or authorization." We therefore use it for
per-session UX policy, while the node's hard-floor command policy remains the
security boundary. An arbitrary MCP client that can talk to the server can
forge this field; it still cannot exceed the node policy.

### TUI plugins can build the menu DCP uses

The DCP plugin's `/dcp` panel is a TUI part:

- `tui.tsx` exports a `TuiPluginModule` and registers a command.
- `lib/v2/tui.tsx` uses `ctx.keymap.layer(...)` for the palette/slash command,
  `ctx.ui.router.current()` to get the active session, and
  `ctx.ui.dialog.show(...)` for custom JSX dialogs.
- `ctx.ui.dialog.select(...)`, `ctx.ui.dialog.confirm(...)`, and
  `ctx.ui.toast.show(...)` provide the native menu primitives.
- `ctx.ui.slot({ append: "prompt.footer.status", ... })` can show the current
  grant state next to the composer.
- `ctx.storage.store(...)` persists small settings.

Sources: <https://opencode.ai/docs/build/plugins/cli>,
<https://opencode.ai/docs/build/plugins/server>, and the installed
`@tarquinen/opencode-dcp@3.2.1` sources under
`~/.cache/opencode/npm/@tarquinen/opencode-dcp@3.2.1/.../lib/v2/tui.tsx`.

### Server plugins can see the real session id

A server plugin hook receives `sessionID`:

```ts
"tool.execute.before"?: (input: {
  tool: string
  sessionID: string
  callID: string
}, output: { args: any }) => Promise<void>
```

It can throw to reject a tool call, and `ctx.session.update({ sessionID,
permissions: [...] })` can replace session-scoped permission rules. The MCP
docs also describe native permission rules matching `<server>_<tool>` names.
This is a useful second layer, but it is not required for the first version:
the MCP server can enforce the same grant from `_meta` and does not need the
OpenCode server to be trusted.

### Web UI menu support is not stable yet

The GUI plugin API (`./gui-experimental`) is documented for OpenCode Desktop.
The browser web UI uses the same app code, but loading third-party GUI plugin
bundles in web tabs is still experimental: open PRs
[#61950](https://github.com/anomalyco/opencode/pull/61950) and
[#62608](https://github.com/anomalyco/opencode/pull/62608), plus an
`experimental.plugin_gui_web` opt-in used by early third-party plugins. Do not
make web access depend on that in 2.4.x.

For the first version:

- TUI: full menu and status pill.
- Web/Desktop: slash command plus CLI/HTTP-free RPC. A GUI panel can be added
  when web GUI plugin loading is stable.
- Everywhere: `remote-mcp session ...` CLI as the source of truth.

## Data model

Add to the encrypted SQLite store:

```sql
CREATE TABLE session_grants (
  session_id TEXT PRIMARY KEY,
  all_nodes INTEGER NOT NULL DEFAULT 0,
  node_ids TEXT NOT NULL DEFAULT '[]',
  label TEXT,
  created_at INTEGER NOT NULL,
  updated_at INTEGER NOT NULL,
  expires_at INTEGER
);
```

`meta` key `session_default_access` is `deny` (default) or `all`. No session
row means the default applies. `all_nodes=1` means every currently and
future-enrolled node. `node_ids` stores node ids, not names, so a rename does
not silently move a grant.

## Semantics

| State | `remote_list_nodes` | `remote_node_exec` | `remote_audit_tail` |
|---|---|---|---|
| no session id / unknown session | deny | deny | deny |
| no grant, default deny | deny | deny | deny |
| grant all | all nodes | any active node | entries for all nodes |
| grant subset | only granted nodes | only granted nodes | only granted nodes |
| default allow all | all nodes | any active node | all entries |
| grant expired/revoked | deny | deny | deny |
| node revoked | hidden/unusable | denied | still visible in history if grant all |

`remote_policy_check` is not gated: it does not contact a node and reveals only
the public policy.

Local operator CLI commands (`status`, `node ...`, `session ...`,
`audit ...`) are not session-gated. The Unix control socket is local-only and
mode 0600.

## CLI

```bash
remote-mcp access show
remote-mcp access default deny            # explicit, default
remote-mcp access default all --yes       # explicit opt-in for all sessions
remote-mcp session list
remote-mcp session grant ses_... --all
remote-mcp session grant ses_... --node node-a --node workstation --ttl 3600
remote-mcp session revoke ses_...
```

`session grant` prints the session, scope, expiry, and the node names. It never
grants by session title alone; the id is required.

## TUI

`/remote-mcp` opens a panel modeled on DCP:

- Header: current session id, current grant, default policy.
- Actions: **Grant all**, **Choose nodes**, **Revoke**, **Default for new
  sessions**.
- **Choose nodes** uses a checkbox-style list (custom JSX or repeated
  `dialog.select`) and allows selecting multiple nodes.
- Changing the default requires a confirmation dialog with the exact text
  "Allow every new session to access every node?".
- A footer status pill shows `remote: off`, `remote: 2 nodes`, or
  `remote: all`.
- Grant changes go through the server plugin RPC, which invokes the local
  `remote-mcp` control client. The TUI never writes the database directly.

## Web/Desktop

In 2.4.x, web gets a server-registered slash command:

```text
/remote-mcp                     show current grant
/remote-mcp grant all
/remote-mcp grant node-a
/remote-mcp revoke
```

The command executes in the server plugin, not through the model. When web GUI
plugin support becomes stable, the same RPC methods power a GUI panel.

## Why not use OpenCode permissions only?

Permissions are a good defense-in-depth layer, but they cannot express
"session A may use only node X" because MCP permission matching covers the
normalized tool name, not arbitrary tool arguments. We still recommend adding a
server plugin hook that denies `remote-mcp_*` for ungranted sessions. It makes
the denial immediate and removes the tools from the model's effective list, but
the MCP server repeats the check so a plugin failure cannot grant access.

## Failure behavior

- Missing `_meta`: deny with "call did not include an OpenCode session id".
- Unknown/expired session: deny and suggest `/remote-mcp`.
- Default all: log an audit event when enabled and on every new session's first
  privileged call, so the opt-in is visible.
- Grant changes audit `session_grant`, `session_revoke`, and
  `session_default_change` with actor `operator:local`.
- Denials audit `session_denied` with the session id encrypted in the payload.
