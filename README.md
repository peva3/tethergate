# remote-mcp

Lightweight, security-first remote command access for OpenCode over a private LAN or
Tailscale network.

`remote-mcp` is a local MCP server plus a small node agent. The server runs beside
OpenCode (normally in Docker). Each node is enrolled with one curl command, installs
itself as a systemd service, and keeps an **outbound** mutual-TLS connection to the
server. There is no SSH daemon to expose and no inbound port on the node.

The point is simple: an OpenCode session gets authenticated root command execution on
your enrolled devices, subject to a hard safety floor, without managing SSH keys and
without opening nodes to inbound traffic.

> Status: MVP, end-to-end tested on a real Ubuntu 26.04 node over Tailscale.
> See [TODO.md](TODO.md) and [SECURITY.md](SECURITY.md).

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
- Wildcard and public binds are refused at startup.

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

HTTPS is used only for bootstrap. The installer pins the server's SPKI public key and
verifies SHA-256 checksums for the agent bundle and CA. Persistent agent traffic uses
client certificates signed by the local CA. The control socket is local-only and
peer-UID checked.

## Quick start

### 1. Configure the server

```bash
cp .env.example .env
# Set REMOTE_MCP_BIND to the host's Tailscale or LAN IP.
docker compose up -d --build
docker compose ps
```

The bind must be a literal private IP. `0.0.0.0`, `::`, public addresses, and public
DNS names are rejected.

### 2. Enroll a node

```bash
docker exec remote-mcp remote-mcp node add workstation
```

Run the printed command on the node as root. It downloads the agent over pinned TLS,
enrolls a P-256 client certificate, installs `/opt/remote-mcp-agent`, enables
`remote-mcp-agent.service`, and connects back. No further input is needed.

```bash
docker exec remote-mcp remote-mcp node list
```

### 3. Connect OpenCode

Add this to a project `opencode.json` or `~/.config/opencode/opencode.json`:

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

Use `-i`, **not** `-it`; a TTY corrupts MCP's JSON stream. Restart OpenCode after
changing the configuration.

Then ask OpenCode to call `remote_list_nodes`, or run:

```text
remote_node_exec(node="workstation", command="uname -a")
```

## MCP tools

| Tool | Purpose |
|------|---------|
| `remote_list_nodes` | Enrolled nodes, online state, hostname, agent version, last seen |
| `remote_node_exec` | Run an argv command as root on one node, subject to policy |
| `remote_policy_check` | Check a command without executing it |
| `remote_audit_tail` | Recent decrypted audit entries plus hash-chain status |

Deliberately absent: tools to enroll, revoke, rotate, or change policy. A model cannot
expand its own access. Those operations are local CLI/socket actions.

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
docker exec remote-mcp remote-mcp status
docker exec remote-mcp remote-mcp node list
docker exec remote-mcp remote-mcp node revoke workstation
docker exec remote-mcp remote-mcp audit tail --limit 20
docker exec remote-mcp remote-mcp audit verify
docker logs -f remote-mcp
```

Revocation closes the live agent connection immediately and makes future mTLS
connections fail. To re-enroll a revoked name, use a new node name.

### Uninstall a node

```bash
sudo systemctl disable --now remote-mcp-agent
sudo rm -f /etc/systemd/system/remote-mcp-agent.service
sudo rm -rf /opt/remote-mcp-agent /etc/remote-mcp-agent
sudo systemctl daemon-reload
```

## Server state

The `remote-mcp-data` volume contains the CA key (encrypted with the master key), the
state database, and the audit log. Keep the master key safe: if `REMOTE_MCP_MASTER_KEY`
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
python3 -m compileall -q remote_mcp
```

Tests cover private-bind refusal, command-policy bypasses, encrypted state and audit
tamper detection, HTTPS enrollment, real agent subprocess execution, MCP framing,
token replay, missing-client-cert rejection, and revocation. The suite does not need
Docker or a real node.

## Documentation

- [Architecture](docs/ARCHITECTURE.md)
- [OpenCode setup](docs/OPENCODE.md)
- [Command policy](docs/COMMAND-POLICY.md)
- [Tailscale / network setup](docs/TAILSCALE.md)
- [Security model and limitations](SECURITY.md)

## License

MIT
