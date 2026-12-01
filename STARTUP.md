# Tethergate startup instructions

These are instructions for the OpenCode agent setting up Tethergate on the
operator's machine. Read `README.md`, `SECURITY.md`, and `docs/FLEET.md` before
changing anything. Follow the steps in order and stop if a prerequisite is
missing.

## 1. Check prerequisites

Confirm:

- Linux with a working `systemd`
- Docker with the Compose plugin
- An OpenCode installation with plugin support
- A private LAN address or Tailscale address that enrolled nodes can reach

If this machine is not Linux, has no Docker, or has no private address, stop and
tell the operator exactly what is missing. Do not substitute a public address or
a wildcard bind.

## 2. Get the repository

Clone the public repository into a working directory:

```sh
git clone https://github.com/peva3/tethergate.git
cd tethergate
```

Inspect the existing files before overwriting anything. If a Tethergate
deployment already exists, stop and ask whether this is an upgrade or a new
install.

## 3. Create local configuration

```sh
cp .env.example .env
chmod 600 .env
```

Generate fresh values for the two required secrets:

```sh
python3 -c 'import base64,secrets; print(base64.urlsafe_b64encode(secrets.token_bytes(32)).decode())'
openssl rand -hex 32
```

Write the results directly into `.env` as `TETHER_MASTER_KEY` and
`TETHER_CONTROL_CAPABILITY`. Do not print them to the chat, terminal history, or
logs, and do not commit `.env`.

Ask the operator which private address nodes will use, then set both
`TETHER_BIND` and `TETHER_PUBLIC_HOST` to that address. Prefer the host's
Tailscale address when available. The bind must be a literal private address;
wildcard and public bindings are refused. Leave the web UI disabled unless the
operator asks for it.

## 4. Start and verify the server

```sh
docker compose up -d --build
```

Wait for the container to become healthy, then verify:

```sh
curl -k "https://<TETHER_PUBLIC_HOST>:8787/healthz"
```

The response must contain `"ok": true` and `"frozen": false`. Prometheus metrics
are at `/metrics` when `TETHER_METRICS_TOKEN` is set. If the server is not healthy, inspect
`docker compose logs tethergate` and fix the configuration before continuing.

For incidents, `tethergate freeze on --reason "..."` blocks all remote execution;
`tethergate freeze off` reopens it.

## 5. Install the OpenCode plugin and MCP server

```sh
opencode plugin add opencode-tethergate
```

Add a local MCP server named `tethergate` to the OpenCode configuration:

```json
{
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

Preserve unrelated configuration. See `opencode-plugin/README.md` and
`docs/OPENCODE.md` for the exact config locations. Start a new OpenCode session
after changing the MCP configuration. If the MCP server shows a stale failure
after a container restart, reconnect Tethergate in `/mcps` or restart OpenCode.

## 6. Enroll the first node

Ask the operator for:

- the first node's name
- how to run a root command on that machine

Do not guess either value. If there is no second machine, stop after the server
is healthy and tell the operator what to do next.

In OpenCode, create an enrollment token:

```text
/tethergate node add <name>
```

Run the printed `curl ... | sudo bash` one-liner as root on the target node. Do
not print the installer token in the final response.

Confirm the node is `active` and `online`:

```text
/tethergate node list
```

## 7. Grant this session access

```text
/tethergate grant <name>
```

This is a per-session grant. Do not use `docker exec` to change access, and do
not disable the permission prompt. Admin actions must go through `/tethergate`
or the admin web UI so they are permission-gated and audited.

## 8. Verify end to end

Use the Tethergate MCP tool to run a harmless command:

```text
remote_node_exec(node="<name>", command="uname -a")
```

The command must succeed and return the node's kernel information. Also check
that the audit chain is valid with the `remote_audit_tail` MCP tool, which
returns the chain status. Use `/tethergate` for access changes; the plugin monitors
only commands sent through the MCP server, not local Docker commands.

## 9. Report

Tell the operator:

- the private server address and port
- the enrolled node name and online status
- the test command result
- any remaining manual step, such as installing the OpenCode plugin on another
  client or enrolling more nodes

Never include secrets, installer tokens, private keys, or the control capability
in the response.

## Safety rules

- Do not weaken the command safety floor, tripwire, socket separation, or
  permission gating.
- Do not expose port 8787, 8788, or 8789 to the public internet.
- Do not bind to `0.0.0.0`, `::`, or a public address.
- Do not add GitHub Actions, Dependabot, or other repository automation unless
  the operator explicitly approves it.
- If a step fails, diagnose the failure and fix the cause rather than disabling
  a security control.
