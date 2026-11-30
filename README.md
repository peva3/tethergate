# Tethergate

Lightweight, security-first remote command access for OpenCode over a private LAN or
Tailscale network.

`tethergate` is a local MCP server plus a small node agent. The server runs beside
OpenCode (normally in Docker). Each node is enrolled with one curl command, installs
itself as a systemd service, and keeps an **outbound** mutual-TLS connection to the
server. There is no SSH daemon to expose and no inbound port on the node.

The point is simple: an OpenCode session gets authenticated root command execution on
your enrolled devices, subject to a hard safety floor, without managing SSH keys and
without opening nodes to inbound traffic.

> Status: v0.4.0 MVP, end-to-end tested on a real Ubuntu 26.04 node over Tailscale.
> See [TODO.md](TODO.md) and [SECURITY.md](SECURITY.md).

## Renamed from remote-mcp

This project was previously `remote-mcp`. GitHub redirects the old repository URL, but
local installations should migrate names:

| Old | New |
|-----|-----|
| Python package / CLI `remote-mcp` | `tethergate` |
| `REMOTE_MCP_*` environment variables | `TETHER_*` |
| `remote-mcp-agent` service and paths | `tethergate-agent` |
| `/opt/remote-mcp-agent`, `/etc/remote-mcp-agent` | `/opt/tethergate-agent`, `/etc/tethergate-agent` |
| Docker service / container / image `remote-mcp` | `tethergate` |
| OpenCode plugin `remote-mcp-opencode` | `opencode-tethergate` |
| Slash command `/remote-mcp` | `/tethergate` |

Existing enrolled agents keep working after a server rename because the CA, wire
protocol, and ports do not change. To move an existing agent to the new unit/paths,
revoke it, uninstall the old unit, create a new token, and rerun the installer. The
server still reads `REMOTE_MCP_MASTER_KEY` as a fallback and can decrypt audit entries
written under the old key-derivation label. Compose volume names changed to
`tethergate-data` and `tethergate-run`; copy old `/data` before first start if you need
to retain state.

## What you get

- Dockerized local MCP server, bound only to an explicit LAN/Tailscale address.
- One-command node installer (`curl … | sudo bash`) with automatic CSR enrollment.
- Mutual TLS on every agent connection; revocation is checked per connection.
- An OpenCode MCP bridge with four tools: list nodes, execute, policy-check, audit.
- Root command execution as an argv vector, never through a shell.
- Full admin shell/interpreter/git/Docker access, with a local tripwire for destructive
  payloads: no disk formatting, raw-device writes, boot/firmware changes, or
  protected-system-tree destruction; no copied-binary bypass.
- Encrypted-at-rest CA key and audit payloads; enrollment tokens stored as hashes.
- Versioned agent releases with checksum-verified update/rollback over the existing
  mTLS channel; no inbound update port.
- Node lifecycle: rename, retire/replace, and clean remote uninstall.
- 180-day node certificates with automatic key-rotating renewal inside a 30-day
  window; no recurring certificate maintenance. Existing nodes get key rotation after
  one `node update`.
- Encrypted state backups and HMAC-anchored audit retention.
- Administration lives inside OpenCode. The TUI `/tethergate` menu and server-side
  `/tethergate` command are the only supported authorization paths; MCP tools cannot
  enroll, revoke, grant, or re-key nodes.
- **Per-session access is deny-by-default.** A session gets no nodes until the operator
  grants it all nodes or a named subset; a global "allow all sessions" default is an
  explicit opt-in. Every authorization change forces an OpenCode permission prompt.
- A shell guard rejects model attempts to run the admin CLI or `docker exec` directly.
- Wildcard and public binds are refused at startup.

## Architecture

```text
┌─────────────────────────────── server host (Docker, host network) ──┐
│  OpenCode ──stdio──> tethergate mcp ──mcp.sock──> tethergate          │
│                                                        │             │
│                       HTTPS 8787: installer/enrollment │             │
│                       mTLS  8788: persistent agents ───┘             │
│                       control.sock: admin mutations only             │
│                       /data: CA, encrypted state, audit              │
└──────────────────────────────────────────────────────────────────────┘
             ▲ outbound TLS from each node (no inbound ports)
             │
┌────────────┴───────────────┐   ┌────────────────────────────┐
│ node A: systemd agent      │   │ node B: systemd agent      │
│ local hard-floor policy    │   │ local hard-floor policy    │
└────────────────────────────┘   └────────────────────────────┘
```

HTTPS is used only for bootstrap. The installer pins the server's SPKI public key and
verifies SHA-256 checksums for the agent bundle and CA. Persistent agent traffic uses
client certificates signed by the local CA. The control socket is local-only and
peer-UID checked.

## Quick start

### 1. Configure the server

```bash
cp .env.example .env
chmod 600 .env
# Set TETHER_BIND and TETHER_PUBLIC_HOST to the host's Tailscale IP
# for remote fleet access; a LAN-only bind makes Tailscale installers fail.
# Generate the two required secrets:
python3 -c 'import base64,secrets;print("TETHER_MASTER_KEY="+base64.urlsafe_b64encode(secrets.token_bytes(32)).decode())' >> .env
echo "TETHER_CONTROL_CAPABILITY=$(openssl rand -hex 32)" >> .env
docker compose up -d --build
docker compose ps
```

The bind must be a literal private IP. `0.0.0.0`, `::`, public addresses, and public
DNS names are rejected. Production requires `TETHER_MASTER_KEY`; set
`TETHER_ALLOW_LOCAL_KEY=1` only for a single-host development install that keeps the
key in the data volume. `TETHER_CONTROL_CAPABILITY` is a separate bearer secret used
by the local admin UI/CLI; the model never needs it.

### 2. Install the OpenCode plugin

Add the plugin beside the MCP server:

```json
{
  "plugins": ["the repository/opencode-plugin"]
}
```

The plugin is required for administration. It registers the TUI menu and the
server-side `/tethergate` command. Do not grant, revoke, or enroll from a terminal;
those paths are intentionally not part of the supported workflow.

### 3. Enroll a node from OpenCode

Open the TUI and run:

```text
/tethergate node add workstation
```

Or open `/tethergate` and choose **Enroll a node…**. Approve the OpenCode permission
prompt, then run the generated command on the node as root. It downloads the agent
over pinned TLS, enrolls a P-256 client certificate, installs
`/opt/tethergate-agent`, enables `tethergate-agent.service`, and connects back. No
further input is needed. `/tethergate node list` shows enrolled nodes.

### Fleet install (optional)

For a whole Tailscale tailnet, create one reusable installer instead of a separate
one-liner per machine:

```text
/tethergate fleet add tailnet
```

Or open `/tethergate` and choose **Create fleet installer…**. The command prints the
one-liner directly; run it on each machine. The server names each node from its
hostname and appends a suffix if
the name is already taken. The installer is reusable until its TTL expires or it reaches
the use limit (default: 1 hour, 50 uses). `/tethergate node reset` is only for
quarantined nodes. Fleet installers are listed and revoked from the TUI **Manage fleet
installers…** dialog, or with `/tethergate fleet list` and `/tethergate fleet revoke ID`.
The local admin CLI remains an operator break-glass path, not the normal workflow.

The reusable token is a bearer secret. Keep it short-lived and revoke it when the fleet
rollout is done. The existing per-node `/tethergate node add NAME` flow remains the
tightest option for a single machine.

### 4. Grant this OpenCode session access

Open `/tethergate` in the TUI and choose:

- **Choose nodes…** — select a subset; offline nodes are disabled.
- **Revoke this session** — remove this session's access.
- **Default for new sessions** — leave on `deny`, or explicitly opt in to `all`.
- **Grant all nodes** — last in the Advanced section; this session may use every
  enrolled node.

Every grant, revocation, node change, or default-policy change triggers a native
OpenCode permission prompt with **Ask** forced by the plugin. The model cannot answer
that prompt. The equivalent non-interactive command is:

```text
/tethergate grant all
/tethergate grant workstation,backup
/tethergate revoke
/tethergate default deny
/tethergate default all --yes
```

The default for a session without a grant is deny. `default all` still requires the
explicit confirmation dialog **and** the OpenCode permission prompt. See
[docs/SESSION-GATING.md](docs/SESSION-GATING.md) for the full model and the security
boundary around the session id.

### 5. Connect OpenCode

Add this to a project `opencode.json` or `~/.config/opencode/opencode.json`:

```json
{
  "$schema": "https://opencode.ai/config.json",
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

Use `-i`, **not** `-it`; a TTY corrupts MCP's JSON stream. This `docker exec` is
only how OpenCode launches the local MCP bridge; it is not an authorization step.
Restart OpenCode after changing the configuration.

Then ask OpenCode to call `remote_list_nodes`, or run:

```text
remote_node_exec(node="workstation", command="uname -a")
```

### OpenCode menu

The `opencode-plugin/` directory is the administration surface: a TUI
`/tethergate` panel plus a server-side `/tethergate` command for the web and desktop
clients. The TUI menu and command are the normal way to change access.

The server-side command runs in the plugin, not through the model. See
[opencode-plugin/README.md](opencode-plugin/README.md).

### Standalone web UI

Tethergate also ships a small admin UI for headless or remote hosts that do not have
the desktop app. It is disabled by default and talks to the daemon's admin Unix socket
server-side; the browser never receives the control capability.

```sh
# In .env
TETHER_WEB_BIND=127.0.0.1   # or a LAN/Tailscale address
TETHER_WEB_PORT=8789        # 0 disables
TETHER_WEB_TOKEN=<long-random-token>  # required when binding off loopback

# Optional: populate the session picker from the local OpenCode server
TETHER_OPENCODE_URL=http://127.0.0.1:4096
TETHER_OPENCODE_USERNAME=opencode
TETHER_OPENCODE_PASSWORD=<opencode-server-password>
```

Open `http://<host>:8789/` and paste the token. Overview, nodes, fleet installers,
session grants, and audit are available. The node table shows the address the agent
is currently connected from, which is its Tailscale IP when using Tailscale. Nodes
and fleet installers can be revoked or permanently deleted from the UI; permanent
deletion requires confirmation. A non-loopback bind is refused without a token.
Prefer a Tailscale address or an SSH tunnel; do not expose it publicly.

On the Sessions tab, the grant form loads OpenCode sessions from the local API and
shows the active nodes as a multi-select list. The OpenCode password stays in the
server process; the browser only receives session ids and titles through the
authenticated Tethergate web token.

## MCP tools

| Tool | Purpose |
|------|---------|
| `remote_list_nodes` | Nodes granted to this session, online state, hostname, agent version |
| `remote_node_exec` | Run an argv command as root on a granted node, subject to policy |
| `remote_policy_check` | Check a command without executing it (not node-gated) |
| `remote_audit_tail` | Decrypted audit entries for granted nodes plus chain status |

`remote_list_nodes`, `remote_node_exec`, and `remote_audit_tail` require a session
grant. `remote_list_nodes` returns
an error, not the full inventory, when the session has no grant. `remote_audit_tail`
filters to a subset grant so one session cannot read another node's command history.

Deliberately absent: tools to enroll, revoke, rotate, change policy, grant sessions, or
change the default. Those actions exist only as permission-gated OpenCode plugin RPC
methods. The plugin forces an **Ask** permission prompt and blocks shell attempts to
invoke the admin CLI or Docker exec. This is not a hard boundary against a model that
already runs arbitrary code as the same OS user; see
[docs/SESSION-GATING.md](docs/SESSION-GATING.md) for that limitation and the
recommended separate-user deployment.

## Using it

```bash
# Any normal root command the policy allows
remote_node_exec(node="workstation", command="systemctl status nginx")
remote_node_exec(node="workstation", command="df -h")
remote_node_exec(node="workstation", command="journalctl -u nginx -n 50 --no-pager")

# Long-running command
remote_node_exec(node="workstation", command="apt-get update", timeout_seconds=180)
```

Commands run with `cwd` set to a fresh private temporary directory. Relative paths do
not land in a system directory. stdin is `/dev/null`; output is capped at 1 MiB per
stream.

## Safety model

Commands are split with `shlex` and executed **without a shell**. Normal package,
service, user, firewall, mount, compression, archive, and diagnostic commands remain
available. Shells, language interpreters, `git`, `docker`, build tools, and remote
shells are available too, because real work needs them.

A local **tripwire** watches those commands for destructive payloads: root/protected
tree deletion, disk/partition/format/wipe operations, raw-device writes, boot/firmware
changes, kernel-module changes, and container host mounts. When it fires, the command
is not executed, the node is quarantined, the agent connection is closed, and an audit
entry is written. The session sees a timeout/unknown-status result rather than a policy
denial; an operator must re-enable the node from `/tethergate` after reviewing the audit.
Direct hard-floor commands (`rm -rf /`, `mkfs`, raw `dd`, etc.) are still denied before
execution. The executable must be root-owned and live under system binary directories,
so copying `rm` to `/tmp` and naming it `x` still does not work.

Docker is intentionally unavailable through `remote_node_exec`. If you need Docker
administration, use a command path that does not require the Docker socket, or add a
future narrow tool with its own review; the core server stays a remote shell.

The tripwire is a pattern-based safety valve, **not** a kernel sandbox. It stops the
common destructive forms and isolates the node, but a sufficiently obfuscated payload
could evade it. The immutable floor still blocks the most direct irreversible commands.
The agent runs as root by design. See [docs/COMMAND-POLICY.md](docs/COMMAND-POLICY.md)
and [SECURITY.md](SECURITY.md) for the full list and limits.

## Common operations

Use `/tethergate` for all access and node changes:

```text
/tethergate                        show this help
/tethergate help                   show this help
/tethergate status                 show this session's access and nodes
/tethergate grant all              grant this session every enrolled node
/tethergate grant NODE[,NODE]      grant this session specific nodes
/tethergate revoke                 revoke this session's node access
/tethergate default deny           new sessions get no node access
/tethergate default all --yes      new sessions get every node
/tethergate node list              list enrolled nodes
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
/tethergate fleet add [LABEL]      create a reusable fleet installer
/tethergate fleet list             list fleet installers
/tethergate fleet revoke ID        revoke a fleet installer
```

Revocation closes the live agent connection immediately and makes future mTLS
connections fail. To replace a machine or reuse its name, revoke then retire the old
record; the original name becomes available for a fresh enrollment while the audit
history remains. The MCP bridge uses a separate `mcp.sock` that rejects enrollment,
revocation, grants, and fleet-admin commands even if a caller knows the control
capability. The admin socket is for the local operator CLI and the OpenCode plugin; see
[docs/FLEET.md](docs/FLEET.md) for the dedicated-user boundary.

For container or audit-log diagnostics, `docker logs -f tethergate` is safe. The local
CLI still exists for tests, packaging, and break-glass recovery, but it is not the
supported authorization workflow and the plugin blocks model shell attempts to use it.

### Uninstall a node

From OpenCode, use `/tethergate node uninstall <name>` or the **Uninstall an agent…**
menu. The agent schedules a transient systemd unit, removes its service and files, and
exits. The server record remains until you revoke/retire it.

Manual fallback:

```bash
sudo systemctl disable --now tethergate-agent
sudo rm -f /etc/systemd/system/tethergate-agent.service
sudo rm -rf /opt/tethergate-agent /etc/tethergate-agent
sudo systemctl daemon-reload
```

## Server state

The `tethergate-data` volume contains the CA key (encrypted with the master key), the
state database, and the audit log. Keep the master key safe. Production requires
`TETHER_MASTER_KEY`; only with the explicit `TETHER_ALLOW_LOCAL_KEY=1` development
opt-in is it stored at `<data>/secrets/master.key` (0600). Losing it means losing the
CA and re-enrolling every node.

Back up and restore the encrypted state without stopping the daemon:

```bash
docker exec tethergate tethergate backup create /data/tethergate-backup.tar.gz
docker cp tethergate:/data/tethergate-backup.tar.gz ./tethergate-backup.tar.gz
docker exec tethergate tethergate backup inspect /data/tethergate-backup.tar.gz
```

Restore only while the daemon is stopped; see [docs/FLEET.md](docs/FLEET.md).

Audit retention is enabled at 90 days in Compose. It keeps the newest 1,000 rows and an
HMAC-protected anchor, so deleting the anchor or retained rows is still detected.

## Updating

```bash
git pull
docker compose up -d --build
```

The CA and state are preserved; existing nodes keep working. Push new agent code to
online nodes without re-enrollment:

```bash
docker exec tethergate tethergate node update <name>
docker exec tethergate tethergate node update <name> --rollback
```

The agent verifies the bundle SHA-256 and version, installs into a new release directory,
atomically swaps the `current` symlink, and restarts under systemd. Rollback swaps back
to the previous release. Offline nodes can be updated when they reconnect. Nodes still
running a pre-versioned layout must be reinstalled once with the current installer.

Use `/tethergate node update <name>` or the **Update node agents…** menu in OpenCode.

### Automatic agent rollout

The server can push a new agent release automatically. It is conservative by default:

1. **Local preflight** — checks the bundle size and checksum, exact file set, Python syntax,
   embedded version, and the systemd unit before any node is touched.
2. **Safety delay** — the rollout becomes eligible six hours after the server starts with a
   new bundle. This gives you time to notice a bad server release and push an emergency fix.
3. **Canary** — one node is updated first. The rest are held until it reconnects and reports
   the new version.
4. **Stop on failure** — a failed preflight, invalid audit chain, failed canary, or failed
   node update stops the rollout. The server does not continue through the fleet.

Configure it in `.env`:

```dotenv
TETHER_AUTO_UPDATE=on
TETHER_AUTO_UPDATE_DELAY_SECONDS=21600   # six hours; 0 is for testing only
TETHER_AUTO_UPDATE_STAGGER_SECONDS=60    # pause between non-canary nodes
```

Set `TETHER_AUTO_UPDATE=off` for a hard lockout. Check or control the rollout from the
web UI or the slash command:

```text
/tethergate auto status
/tethergate auto pause [REASON]
/tethergate auto resume
/tethergate auto run
```

`auto run` skips the remaining delay and starts a fresh canary pass. Pausing persists across
server restarts. The web Overview shows the state, eligible time, pending nodes, canary,
preflight result, and the last error. Manual `node update` remains available for a specific
node or a rollback. A successful manual rollback automatically pauses automatic updates so
the next scheduled pass cannot immediately reinstall the release you just backed out.

A version bump is still the normal release trigger. Agents updated by 0.4.0 or newer also
report a bundle marker, which lets a later rollout detect a same-version rebuild. Nodes
updated by an older updater report no marker until their next versioned update.

## Development

```bash
python3 -m pytest -q
python3 -m compileall -q tethergate
```

Tests cover private-bind refusal, command-policy bypasses, encrypted state and audit
tamper detection, HTTPS enrollment, real agent subprocess execution, MCP framing,
token replay, missing-client-cert rejection, and revocation. The suite does not need
Docker or a real node.

## Documentation

- [Architecture](docs/ARCHITECTURE.md)
- [Fleet deployment guide](docs/FLEET.md)
- [OpenCode setup](docs/OPENCODE.md)
- [Session gating](docs/SESSION-GATING.md)
- [Command policy](docs/COMMAND-POLICY.md)
- [Tailscale / network setup](docs/TAILSCALE.md)
- [Mesh relay scoping](docs/MESH-RELAY.md)
- [Security model and limitations](SECURITY.md)

## License

MIT
