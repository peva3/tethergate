# Per-session access gating

Status: implemented in the daemon and `opencode-plugin/`; the TUI dialog flow,
server-side web command, forced-ask permission gate, and MCP exec policy are included.
Live interactive TUI validation still needs a real terminal session.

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
    "arguments": { "node": "workstation", "command": "uname -a" },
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

- TUI: full `/tethergate` menu with access and node management.
- Web/Desktop: the same actions through the server-side `/tethergate` command. A GUI
  panel can be added when web GUI plugin loading is stable.
- Everywhere: the plugin RPC is the only supported authorization surface. It calls
  `ctx.permission.assert` and forces an **Ask** prompt for every `tethergate.*` action.
  There is no supported terminal grant command.

## Data model

Add to the encrypted SQLite store:

```sql
CREATE TABLE session_grants (
  session_id TEXT PRIMARY KEY,
  all_nodes INTEGER NOT NULL DEFAULT 0,
  node_ids TEXT NOT NULL DEFAULT '[]',
  file_node_ids TEXT NOT NULL DEFAULT '[]',
  label TEXT,
  created_at INTEGER NOT NULL,
  updated_at INTEGER NOT NULL,
  expires_at INTEGER
);
```

`meta` key `session_default_access` is `deny` (default) or `all`. No session
row means the default applies. `all_nodes=1` means every currently and
future-enrolled node. `node_ids` stores node ids, not names, so a rename does
not silently move a grant. `file_node_ids` lists the nodes whose file transfer is
enabled for that session; it is empty by default, and an empty list means uploads and
downloads are refused even when exec is granted.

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

The local Unix control socket (and the break-glass CLI that uses it) is not
session-gated; it is local-only, mode 0600, and never exposed through MCP. The
supported operator path is the permission-gated OpenCode plugin.

### The limits of a same-user UI gate

**Same-user limitation:** the socket trusts the local OS user. The plugin does not
inspect local shell commands, and every UI action asks through OpenCode permissions,
but the plugin cannot distinguish the plugin from a script run by a model that
already has the same OS user. A model that can write files or run a shell
as that user can use the CLI directly. For a genuinely untrusted model, run OpenCode
as a dedicated unprivileged user without Docker socket access, and keep the node hard
floor as the last line of defense. Do not run OpenCode as root on a host that also
runs Tethergate.

## Authorization surface

The supported surface is the OpenCode plugin, not the CLI:

```text
/tethergate                     show this session's access
/tethergate grant all
/tethergate grant workstation
/tethergate revoke
/tethergate default deny
/tethergate default all --yes
/tethergate node add workstation
/tethergate node list
/tethergate node revoke workstation
/tethergate node reset workstation
/tethergate fleet add tailnet
```

The server plugin resolves the **real session id** from the command context or the
active TUI session; the user never types a `ses_...` id. Every grant, revoke, node
change, and default-policy change calls `ctx.permission.assert` with an action such as
`tethergate.session.grant`. The plugin registers a `permission.hook("evaluate")` that
changes any non-deny `tethergate.*` decision to **ask**, so an agent-level "allow all"
rule cannot silently approve it. An explicit user deny still wins.

The plugin does not register local shell guards. Access changes remain
permission-gated, and the immutable command policy and tripwire run only when a
command is sent through the MCP server's `remote_node_exec` path.

The local CLI still exists for tests, packaging, and break-glass recovery, but it is
not documented as an operator path. It is not reachable through MCP tools.

## TUI

`/tethergate` opens a panel modeled on DCP:

- Header: current session id, current grant, default policy.
- Actions: **Grant all**, **Choose nodes**, **Revoke**, **Default for new
  sessions**.
- **Choose nodes** uses a checkbox-style list (custom JSX or repeated
  `dialog.select`) and allows selecting multiple nodes.
- Changing the default requires a confirmation dialog with the exact text
  "Allow every new session to access every node?".
- The menu also has **Enroll a node…** and **Revoke a node…**.
- Grant changes go through the server plugin RPC. The RPC handler first calls
  `ctx.permission.assert`, then invokes the local `tethergate` control client. The TUI
  never writes the database directly and never runs a shell.
- **Re-enable a quarantined node…** appears when a command tripwire has isolated a
  node. It requires a permission prompt and an explicit confirmation after the operator
  reviews the audit entry.

## Web/Desktop

In 2.4.x, web gets a server-registered slash command:

```text
/tethergate                     show current grant
/tethergate grant all
/tethergate grant workstation
/tethergate revoke
/tethergate node add workstation
/tethergate node revoke workstation
```

The command executes in the server plugin, not through the model, and uses the same
permission-gated RPC methods as the TUI. When web GUI plugin support becomes stable,
the same RPC methods power a GUI panel.

## Why not use OpenCode permissions only?

Permissions are a good defense-in-depth layer, but they cannot express
"session A may use only node X" because MCP permission matching covers the
normalized tool name, not arbitrary tool arguments. We still recommend adding a
server plugin hook that denies `tethergate_*` for ungranted sessions. It makes
the denial immediate and removes the tools from the model's effective list, but
the MCP server repeats the check so a plugin failure cannot grant access.

## Rogue-model defenses

1. **No authorization tools.** MCP exposes only list, exec, policy-check, and audit.
   There is no `grant`, `revoke`, `node_add`, or `default` tool for a model to call.
2. **Human permission gate.** Every authorization RPC calls
   `ctx.permission.assert`. The plugin's permission hook forces `ask` for
   `tethergate.*`, so an agent rule that auto-allows other tools does not auto-approve
   access changes. The prompt is answered by a person in the TUI/web UI.
3. **MCP-only command policy.** Local shell commands are not inspected. The
   immutable command policy and tripwire run when a command is sent through
   `remote_node_exec`.
4. **Backend enforcement.** Even if a client calls the RPC directly, it still hits the
   permission prompt. The daemon still enforces the grant and the node still enforces
   the hard-floor policy.
5. **No grant persistence by default.** The authorization calls do not pass `save`, so
   the permission prompt does not create a durable "always allow" rule.

Residual boundary: a process running as the OpenCode user with unrestricted host shell
and Docker control is outside the plugin's trust boundary. It could call the daemon or
edit local state directly. Do not give an untrusted model unrestricted host shell or
Docker socket access; local shell and Docker use are outside the plugin boundary.
The node hard-floor policy still prevents irreversible node damage even then.

## Failure behavior

- Missing `_meta`: deny with "call did not include an OpenCode session id".
- Unknown/expired session: deny and suggest `/tethergate`.
- Default all: log an audit event when enabled and on every new session's first
  privileged call, so the opt-in is visible.
- Grant changes audit `session_grant`, `session_revoke`, and
  `session_default_change` with actor `operator:local`.
- A rejected or cancelled OpenCode permission prompt means the RPC rejects before the
  daemon changes state; no grant is written.
- Denials audit `session_denied` with the session id encrypted in the payload.
