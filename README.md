# remote-mcp

Lightweight, security-first remote node access for OpenCode over a private LAN or
Tailscale network.

`remote-mcp` is a local MCP server plus a tiny node agent. The server runs beside
OpenCode (normally in Docker). Each node is enrolled with one curl command, installs
itself as a systemd service, and keeps an **outbound** mutual-TLS connection to the
server. There is no SSH daemon to expose and no inbound port on the node.

> Status: MVP, end-to-end tested on a real Ubuntu 26.04 node over Tailscale.
> See [TODO.md](TODO.md) and [SECURITY.md](SECURITY.md).

## Why

SSH on every device is repeated setup and a permanent inbound attack surface.
`remote-mcp` inverts the connection: nodes dial the server, present a client
certificate issued during a single-use enrollment, and execute authorized commands.
A hard-floor policy on the node blocks irreversible disk/system operations even if an
LLM tool call goes rogue.

## What you get

- Dockerized local MCP server, bound only to an explicit LAN/Tailscale address.
- One-command node installer (`curl … | sudo bash`) with automatic CSR enrollment.
- Mutual TLS on every agent connection; revocation is checked per connection.
- Encrypted-at-rest CA key and audit payloads; enrollment tokens stored as hashes.
- Local-only administration. MCP tools cannot enroll, revoke, or re-key nodes.
- Immutable command denylist: no shell, no interpreters, no disk formatting, no raw
  device writes, no protected-system-tree mutations, no trusted-binary bypass.
- Docker inventory and safe Compose image updates with a dry-run plan.
- Encrypted backup planning/creation/restore, uploaded directly to an S3-compatible
  destination with server-held credentials.
- MCP tools: list nodes, exec, policy check, audit tail, container list/update,
  backup plan/create/list/restore.
- No public bind is possible: wildcard and globally routable addresses are refused at
  startup.

## Architecture

```text
┌─────────────────────────────── server host (Docker, host network) ──┐
│  OpenCode ──stdio──> remote-mcp mcp ──Unix socket──> remote-mcp      │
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

- HTTPS is used only for bootstrap. The installer pins the server's SPKI public key
  and verifies SHA-256 checksums for the agent bundle and CA.
- Persistent agent traffic uses client certificates signed by the local CA.
- The control socket is local-only and peer-UID checked. Admin commands are never
  exposed over the network.

More detail: [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md).

## Quick start

### 1. Server prerequisites

- Linux host with Docker and Docker Compose.
- Tailscale (recommended) or a private LAN.
- The host must **not** expose this service to the public internet.

```bash
git clone git@github.com:peva3/remote-mcp.git
cd remote-mcp
cp .env.example .env
```

Edit `.env`. At minimum set the private address:

```dotenv
REMOTE_MCP_BIND=100.x.y.z          # output of: tailscale ip -4
REMOTE_MCP_PUBLIC_HOST=100.x.y.z   # or a MagicDNS name that resolves privately
```

`0.0.0.0`, `::`, public IPs, and hostnames that resolve to public addresses are
rejected. Do not port-forward this service.

### 2. Start the server

```bash
docker compose up -d --build
docker exec remote-mcp remote-mcp status
```

`status` prints the bind address, ports, CA fingerprint, SPKI pin, node counts, and
audit entry count. The container is non-root, read-only, `cap_drop: ALL`, and uses
named volumes for `/data` and `/run/remote-mcp`.

### 3. Enroll a node

```bash
docker exec remote-mcp remote-mcp node add workstation
```

Run the printed one-liner **on the node**:

```bash
curl -fsSL -k --proto '=https' --tlsv1.2 \
  --pinnedpubkey 'sha256//…' \
  https://100.x.y.z:8787/install/… | sudo bash
```

The installer:

1. Verifies the pinned TLS public key.
2. Downloads the agent bundle and CA, verifying SHA-256 checksums.
3. Generates a P-256 key and CSR with `openssl`.
4. Enrolls over CA-verified TLS and receives a client certificate.
5. Installs `/opt/remote-mcp-agent`, `/etc/remote-mcp-agent/agent.json` (0600), and a
   systemd unit; enables and starts it.

No further input is required. Node requirements: systemd, `curl`, `python3` 3.10+,
`openssl`, `tar`, `sha256sum`, and root/sudo.

Check it:

```bash
docker exec remote-mcp remote-mcp node list
```

### 4. Connect OpenCode

Add the MCP server to your OpenCode config (project `opencode.json` or
`~/.config/opencode/opencode.json`):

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

Use `-i`, **not** `-it`. The bridge speaks MCP on stdin/stdout and forwards to the
daemon over the local Unix socket. See [docs/OPENCODE.md](docs/OPENCODE.md).

Then ask OpenCode to call `remote_list_nodes`, or run:

```text
remote_node_exec(node="workstation", command="uname -a")
```

### Example task: update containers and back up data

```text
Look at the Docker containers on node "workstation".
Run a dry-run update plan, then update only the Compose-managed services.
Before updating, plan a backup of the important named volumes and upload it to the
configured encrypted S3 destination. Report sizes, hashes, and any unmanaged containers.
```

The container path is deliberately not a generic Docker shell; see
[docs/DOCKER-AND-BACKUPS.md](docs/DOCKER-AND-BACKUPS.md) for the exact safety boundary,
backup strategy, S3 setup, and restore procedure.

## MCP tools

| Tool | Purpose |
|------|---------|
| `remote_list_nodes` | Enrolled nodes, online state, hostname, agent version, last seen |
| `remote_node_exec` | Run an argv command as root on one node, subject to policy |
| `remote_policy_check` | Check a command without executing it |
| `remote_audit_tail` | Recent decrypted audit entries plus hash-chain status |
| `remote_containers_list` | Docker containers, images, state, mounts, Compose metadata |
| `remote_containers_update` | Dry-run or apply image pulls + Compose recreation for safe projects |
| `remote_backup_plan` | Named volumes, bind mounts, Compose files, and sizes |
| `remote_backup_create` | Encrypted archive uploaded to the configured S3 destination |
| `remote_backup_restore` | Download, verify, decrypt, and stage a restore on the node |
| `remote_backup_list` | Recorded backup metadata |

Deliberately absent: tools to enroll, revoke, rotate, or change policy. A model
cannot expand its own access. Those operations are local CLI/socket actions.

## Safety model in one paragraph

Commands are split with `shlex` and executed **without a shell**. Shells, language
interpreters, compilers, command wrappers, remote shells, disk formatting tools,
raw-device writes, and bootloader/firmware tools are denied. Generic `docker` remains
denied; the narrow container tools above use fixed argv vectors and protected Compose
projects. The
executable must be root-owned and live under system binary/library trees, so copying
`rm` to `/tmp` and calling it `x` does not work. File-mutating commands cannot touch
protected trees such as `/etc`, `/boot`, `/usr`, `/home`, `/root`, `/var/lib`, `/dev`,
`/proc`, or `/sys`. The full rationale and limits are in
[docs/COMMAND-POLICY.md](docs/COMMAND-POLICY.md).

This is an accident/rogue-agent barrier, **not** a kernel sandbox. The agent runs as
root by design. See [SECURITY.md](SECURITY.md) for assumptions and limitations.

## Common operations

```bash
# List and revoke
docker exec remote-mcp remote-mcp node list
docker exec remote-mcp remote-mcp node revoke workstation

# Audit
docker exec remote-mcp remote-mcp audit tail --limit 20
docker exec remote-mcp remote-mcp audit verify

# Logs
docker logs -f remote-mcp

# Stop the server (nodes stay installed and retry)
docker compose down
```

Revocation closes the live agent connection immediately and makes future mTLS
connections fail. To re-enroll a revoked name, use a new node name or remove the
revoked row from state (not exposed as an MCP tool).

### Uninstall a node

```bash
sudo systemctl disable --now remote-mcp-agent
sudo rm -f /etc/systemd/system/remote-mcp-agent.service
sudo rm -rf /opt/remote-mcp-agent /etc/remote-mcp-agent
sudo systemctl daemon-reload
```

### Backups

The `remote-mcp-data` volume contains the CA key (encrypted with the master key),
state database, and audit log. Back it up together with the master key:

- If `REMOTE_MCP_MASTER_KEY` is set in `.env`, keep it somewhere else.
- If it is unset, the key is in `<data>/secrets/master.key` (0600) and must be backed
  up with the volume.

Without the master key, the CA cannot be decrypted and enrolled nodes cannot be
authenticated. Losing the CA means re-enrolling every node.

## Updating

```bash
git pull
docker compose up -d --build
```

The CA and state are preserved. Existing nodes continue to work. The MVP does not
push new agent code to installed nodes; uninstall/re-enroll a node to update its agent.

## Development

```bash
python3 -m pytest -q
python3 -m compileall -q remote_mcp
```

Tests cover private-bind refusal, command-policy bypasses, encrypted state and audit
tamper detection, HTTPS enrollment, real agent subprocess execution, MCP framing,
token replay, missing-client-cert rejection, and revocation. The suite does not need
Docker or a real node.

## Documentation

- [Architecture](docs/ARCHITECTURE.md)
- [OpenCode setup](docs/OPENCODE.md)
- [Docker maintenance and encrypted backups](docs/DOCKER-AND-BACKUPS.md)
- [Command policy](docs/COMMAND-POLICY.md)
- [Tailscale / network setup](docs/TAILSCALE.md)
- [Security model and limitations](SECURITY.md)

## License

MIT
