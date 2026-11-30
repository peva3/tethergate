# remote-mcp

Lightweight, security-first remote node access for OpenCode over a private LAN or
Tailscale network.

`remote-mcp` is a local MCP server plus a tiny node agent. The server runs in Docker on
the machine with OpenCode. Each node is enrolled with one curl command, installs itself as
a systemd service, and maintains an outbound mutual-TLS connection to the server — no SSH
daemon, no inbound ports, no public exposure.

> **Status:** early implementation. See [TODO.md](TODO.md) for the current build state.

## Why

SSH on every device is repeated setup and a permanent inbound attack surface. `remote-mcp`
inverts the connection: nodes dial the server, present a client certificate issued during a
single-use enrollment, and execute explicitly authorized commands. A hard-floor denylist
protects each node from irreversible damage even if an LLM tool call goes rogue.

## Security model (summary)

- Server binds only to loopback, RFC1918, or Tailscale addresses. Wildcard and public binds
  are refused at startup.
- Bootstrap downloads use HTTPS with SPKI pinning; enrollment tokens are single-use,
  short-lived, and stored only as hashes.
- Persistent agent channels require mutual TLS. Revocation is checked on every connection.
- Commands run without a shell. Shells, interpreters, disk-format tools, raw-device writes,
  and protected-system-path mutations are denied by an immutable policy on the node itself.
- Administration (enroll/revoke) is local-only. MCP tools cannot add or remove nodes.
- Secrets and audit payloads are encrypted at rest; the CA key is encrypted with a master key.

## Planned usage

```bash
docker compose up -d --build
docker exec remote-mcp remote-mcp node add workstation
# run the printed one-liner on the node
```

Then point OpenCode at the MCP bridge (see [docs/OPENCODE.md](docs/OPENCODE.md)).

## Documentation

- [Architecture](docs/ARCHITECTURE.md)
- [OpenCode setup](docs/OPENCODE.md)
- [Command policy](docs/COMMAND-POLICY.md)
- [Security model](SECURITY.md)

## License

MIT
