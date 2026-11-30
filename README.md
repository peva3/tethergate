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

> Status: v0.3.0 MVP, end-to-end tested on a real Ubuntu 26.04 node over Tailscale.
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
- Immutable command denylist: no shells/interpreters, no disk formatting, no raw-device
  writes, no protected-system-tree mutations, no copied-binary bypass.
- Encrypted-at-rest CA key and audit payloads; enrollment tokens stored as hashes.
- Local-only administration. MCP tools cannot enroll, revoke, or re-key nodes.
- **Per-session access is deny-by-default.** A session gets no nodes until the operator
  grants it all nodes or a named subset; a global "allow all sessions" default is an
  explicit opt-in.
- Wildcard and public binds are refused at startup.

## Architecture

```text
┌─────────────────────────────── server host (Docker, host network) ──┐
│  OpenCode ──stdio──> tethergate mcp ──Unix socket──> tethergate      │
│                                                        │             │
│                       HTTPS 8787: installer/enrollment │             │
│                       mTLS  8788: persistent agents ───┘             │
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
# Set TETHER_BIND to the host's Tailscale or LAN IP.
docker compose up -d --build
docker compose ps
```

The bind must be a literal private IP. `0.0.0.0`, `::`, public addresses, and public
DNS names are rejected.

### 2. Enroll a node

```bash
docker exec tethergate tethergate node add workstation
```

Run the printed command on the node as root. It downloads the agent over pinned TLS,
enrolls a P-256 client certificate, installs `/opt/tethergate-agent`, enables
`tethergate-agent.service`, and connects back. No further input is needed.

```bash
docker exec tethergate tethergate node list
```

### 3. Grant the OpenCode session access

MCP calls from OpenCode include the session id (`ses_...`), and the server refuses
them unless that session has a grant:

```bash
docker exec tethergate tethergate session grant ses_... --all
# or a named subset:
docker exec tethergate tethergate session grant ses_... --node workstation --ttl 3600
docker exec tethergate tethergate session list
docker exec tethergate tethergate access show
```

The default for a session without a grant is deny. To opt in to allowing every
session by default, which is intentionally a separate explicit action:

```bash
docker exec tethergate tethergate access default all --yes
```

See [docs/SESSION-GATING.md](docs/SESSION-GATING.md) for the full model, UI plans, and
the security boundary around the session id.

### 4. Connect OpenCode

Add this to a project `opencode.json` or `~/.config/opencode/opencode.json`:

```json
{
  "$schema": "https://opencode.ai/config.json",
  "mcp": {
    "tethergate": {
      "type": "local",
      "command": ["docker", "exec", "-i", "tethergate", "tethergate", "mcp"],
      "enabled": true
    }
  }
}
```

Use `-i`, **not** `-it`; a TTY corrupts MCP's JSON stream. Restart OpenCode after
changing the configuration.

Then ask OpenCode to call `remote_list_nodes`, or run:

```text
remote_node_exec(node="workstation", command="uname -a")
```

### Optional OpenCode menu

The `opencode-plugin/` directory adds a TUI `/tethergate` panel and a server-side
slash command. Add the plugin path beside the MCP server:

```json
{
  "plugins": ["the repository/opencode-plugin"]
}
```

Use `/tethergate` in the TUI to grant all nodes, choose a subset, revoke, or opt in to
the default-all policy. In the web UI the same `/tethergate` command works through the
server plugin; a browser GUI panel is waiting on stable upstream web GUI plugin support.
See [opencode-plugin/README.md](opencode-plugin/README.md).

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
change the default. A model cannot expand its own access. Those are local CLI/socket
actions.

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

Commands are split with `shlex` and executed **without a shell**. Shells, language
interpreters, compilers, command wrappers, remote shells, container runtimes, disk
formatting tools, raw-device writes, and bootloader/firmware tools are denied. The
executable must be root-owned and live under system binary directories, so copying
`rm` to `/tmp` and naming it `x` does not work. File-mutating commands cannot touch
protected trees such as `/etc`, `/boot`, `/usr`, `/home`, `/root`, `/var/lib`, `/dev`,
`/proc`, or `/sys`.

Docker is intentionally unavailable through `remote_node_exec`. If you need Docker
administration, use a command path that does not require the Docker socket, or add a
future narrow tool with its own review; the core server stays a remote shell.

This is an accident/rogue-agent barrier, **not** a kernel sandbox. The agent runs as
root by design. See [docs/COMMAND-POLICY.md](docs/COMMAND-POLICY.md) and
[SECURITY.md](SECURITY.md) for the full list and limits.

## Common operations

```bash
docker exec tethergate tethergate status
docker exec tethergate tethergate node list
docker exec tethergate tethergate node revoke workstation
docker exec tethergate tethergate audit tail --limit 20
docker exec tethergate tethergate audit verify
docker logs -f tethergate
```

Revocation closes the live agent connection immediately and makes future mTLS
connections fail. To re-enroll a revoked name, use a new node name.

### Uninstall a node

```bash
sudo systemctl disable --now tethergate-agent
sudo rm -f /etc/systemd/system/tethergate-agent.service
sudo rm -rf /opt/tethergate-agent /etc/tethergate-agent
sudo systemctl daemon-reload
```

## Server state

The `tethergate-data` volume contains the CA key (encrypted with the master key), the
state database, and the audit log. Keep the master key safe: if `TETHER_MASTER_KEY`
is unset, it is in `<data>/secrets/master.key` (0600). Losing it means losing the CA
and re-enrolling every node.

## Updating

```bash
git pull
docker compose up -d --build
```

The CA and state are preserved; existing nodes keep working. The MVP does not push new
agent code to installed nodes; uninstall/re-enroll a node to update its agent.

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
- [OpenCode setup](docs/OPENCODE.md)
- [Session gating](docs/SESSION-GATING.md)
- [Command policy](docs/COMMAND-POLICY.md)
- [Tailscale / network setup](docs/TAILSCALE.md)
- [Mesh relay scoping](docs/MESH-RELAY.md)
- [Security model and limitations](SECURITY.md)

## License

MIT
