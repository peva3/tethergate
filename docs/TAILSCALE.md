# Tailscale / private-network setup

`tethergate` is designed for a tailnet or a trusted LAN. It refuses public binds, but
network ACLs are still part of the security boundary.

## Server address

On the machine that will run the server:

```bash
tailscale ip -4
# e.g. 100.64.0.10
```

Set it in `.env`:

```dotenv
TETHER_BIND=100.64.0.10
TETHER_PUBLIC_HOST=100.64.0.10
```

If you use MagicDNS, set `TETHER_PUBLIC_HOST` to the server's MagicDNS name and add
it to SANs:

```dotenv
TETHER_BIND=100.64.0.10
TETHER_PUBLIC_HOST=opencode-server.tailnet-name.ts.net
TETHER_SANS=opencode-server.tailnet-name.ts.net
```

`TETHER_PUBLIC_HOST` is validated: every address it resolves to must be private.
The certificate includes the bind IP and the public host, so both IP and MagicDNS
installs work.

Restart after changing SANs:

```bash
docker compose up -d --build
docker exec tethergate tethergate status
```

Existing nodes trust the CA, so leaf certificate reissue does not require re-enrollment.

## Tailscale ACL example

Tag the server and nodes in the admin console, then allow only the bootstrap and agent
ports from nodes to the server:

```json
{
  "tagOwners": {
    "tag:opencode-server": ["autogroup:admin"],
    "tag:remote-nodes": ["autogroup:admin"]
  },
  "acls": [
    {
      "action": "accept",
      "src": ["tag:remote-nodes"],
      "dst": ["tag:opencode-server:8787"]
    },
    {
      "action": "accept",
      "src": ["tag:remote-nodes"],
      "dst": ["tag:opencode-server:8788"]
    }
  ]
}
```

This lets nodes fetch the installer and connect the agent. It does not let nodes reach
each other. Add separate rules for SSH/admin access if you need them; `tethergate`
does not require any.

If OpenCode runs on a different tailnet device from the server, allow that device to
reach the server's local control path only if you deliberately run the bridge there.
The normal setup runs `docker exec` on the server host, so no extra ACL is needed.

## Do not use Tailscale Funnel

Funnel exposes a service to the public internet. Never enable it for 8787 or 8788.
Check:

```bash
tailscale funnel status
```

The expected output is that Funnel is not enabled. `tethergate` will not bind a public
address, but Funnel could still proxy to a private bind; do not configure it.

## LAN instead of Tailscale

Set `TETHER_BIND` to the host's RFC1918 address (for example `192.168.1.10`) and
allow TCP 8787/8788 only from the node subnet in the host firewall. Do not expose
these ports on a router or public interface.

## Docker networking

Compose uses `network_mode: host` because the server must bind the host's private
address. Port mappings are not used. Verify:

```bash
docker exec tethergate tethergate status
ss -ltn | grep -E '8787|8788'
```

Both listeners should show the private IP, never `0.0.0.0` or `::`.

## Troubleshooting

| Symptom | Check |
|---------|-------|
| Node cannot reach server | `tailscale ping <server>`, `curl -k https://<server>:8787/healthz` from the node |
| TLS SAN mismatch | `TETHER_PUBLIC_HOST` must be the address used in the URL; restart to reissue the leaf |
| Server refuses to start | `TETHER_BIND` is public/wildcard; choose the Tailscale `100.x` or LAN IP |
| Agent connects then drops | `docker logs tethergate`, `journalctl -u tethergate-agent -n 50` on the node |
| ACL blocks traffic | Tailscale admin → Access controls; nodes need 8787 and 8788 to the server tag |
