# Architecture

## Components

| Component | Runs where | Responsibility |
|-----------|------------|----------------|
| `tethergate serve` | Server host, Docker | HTTPS bootstrap/enrollment, mTLS agent channel, local control socket, state, audit |
| `tethergate mcp` | Same container, launched by OpenCode via `docker exec` | MCP stdio ↔ Unix-socket bridge |
| OpenCode plugin | OpenCode server + TUI | `/tethergate` menu/command, forced-ask permissions |
| `tethergate` CLI | Same container / internal | Control-socket client used by the plugin; break-glass/tests only |
| `tethergate.agent` | Each node, root under systemd | Outbound mTLS client, local hard-floor policy, command execution |

The server is the only component with a network listener. Nodes never listen.

## Ports and bindings

| Listener | Default | Protocol | Authentication |
|----------|---------|----------|----------------|
| HTTPS | `8787` | TLS 1.2+ | Token in URL for install/enroll; health is public |
| Agent | `8788` | Mutual TLS | Client cert signed by local CA + active node row |
| Unix socket | `/run/tethergate/control.sock` | JSON lines | Filesystem mode 0600 + `SO_PEERCRED` UID check |

Both TCP listeners bind the **same explicitly configured private IP**. The config
layer rejects `0.0.0.0`, `::`, public addresses, hostnames used as bind addresses, and
public DNS results. Docker Compose uses host networking so the bind address belongs to
the host's Tailscale/LAN interface.

## Enrollment sequence

1. Operator runs `/tethergate node add NAME` in OpenCode (TUI menu or slash command)
   and approves the permission prompt. The plugin calls the local CLI; the server
   creates a 32-byte token, stores only SHA-256(token), sets a TTL (default 15
   minutes), invalidates older unused tokens for that name, and returns a one-liner
   containing the token. The TUI displays the one-liner and the server command posts it
   into the session.
2. The node runs the one-liner as root. `curl` connects with `-k` **plus**
   `--pinnedpubkey sha256//…`. Pinning authenticates the exact server public key even
   though the node does not yet trust the private CA.
3. The installer downloads `agent.tar.gz` and `ca.crt` over that pinned channel and
   verifies SHA-256 hashes embedded in the install script.
4. The installer creates `/etc/tethergate-agent` (0700), writes the CA, generates an
   EC P-256 key and CSR with `openssl`, and POSTs the CSR to `/enroll/<token>`.
5. The server validates the CSR signature/key type, signs a client certificate with
   `clientAuth` EKU, stores the cert fingerprint, and atomically consumes the token.
6. The installer writes `agent.json` (0600), installs the systemd unit, enables it, and
   starts the agent.
7. The agent dials the mTLS port, validates the server certificate against the CA and
   hostname, and sends `hello` with its node id and protocol version. The server maps
   the client certificate fingerprint to an active node row; unknown or revoked
   fingerprints are closed.

Fleet enrollment uses the same sequence through `/fleet/install/<fleet-token>` and
`/fleet/enroll/<fleet-token>`. The fleet token is reusable up to a TTL/use limit; the
server derives each node name from its hostname, appends a suffix on collision, and
issues a separate client certificate per node. The per-node token flow remains
unchanged.

Token replay, expiry, and duplicate names are rejected. Enrollment is idempotent on
the node: if config, key, and certificate already exist, re-running the one-liner
restarts the service before attempting any download (the token is single-use).

## Authorization flow

```text
TUI /tethergate menu ─┐
                      ├─> server plugin RPC
web /tethergate  ─────┘        │
                               ├─ ctx.permission.assert (forced Ask)
                               ├─ permission hook: allow/ask -> ask
                               └─ local CLI -> Unix control socket -> daemon
```

The MCP tools have no grant/revoke/enroll methods. Every `tethergate.*` permission
action is forced to **ask**, even if the agent's normal rules allow it. The model
cannot answer the prompt. The plugin does not inspect local shell commands; immutable
command policy and tripwire enforcement begin when a command is sent through the MCP
server. The daemon still enforces session grants independently of the plugin.

Residual boundary: a process with unrestricted host shell and Docker control can call
the daemon directly. Local shell and Docker use are outside the plugin boundary.

## Agent protocol

Newline-delimited JSON, one object per line, maximum 2 MiB per line.

```text
agent → server   hello {protocol_version, node_id, hostname, agent_version}
server → agent   hello_ack {node_id, server_version, protocol_version}
agent → server   heartbeat {ts}                    (every ~15 s)
server → agent   exec {request_id, command, timeout}
agent → server   result {request_id, allowed, exit_code, stdout, stderr,
                         duration_ms, timed_out, truncated}
```

The agent runs commands in a worker thread so heartbeats continue during long
commands. The server serializes executions per node with a non-blocking lock and
waits at most `timeout + 10s`. Late results are ignored. The node is marked offline
when its connection closes; the server does not rely on a heartbeat for correctness.

## Command execution

- The command is parsed by `shlex.split` and passed to `subprocess.Popen` as an argv
  vector. There is no shell, so `|`, `>`, `&&`, `$()`, and backticks are literal
  arguments and are not interpreted.
- `stdin` is `/dev/null`; `stdout`/`stderr` are capped at 1 MiB each. The working
  directory is a fresh 0700 temporary directory, so relative writes are isolated.
- The environment is minimal (`PATH` restricted to system directories, `HOME=/root`,
  `LANG=C.UTF-8`, `TERM=dumb`). Host environment secrets are not inherited.
- The process is started in a new session. On timeout the entire process group gets
  `SIGKILL`.
- Policy is evaluated on the server as an early check and again on the node with
  symlink/glob resolution and trusted-executable enforcement. The node decision is
  authoritative.

## State and secrets

`/data` layout:

```text
secrets/master.key       32-byte master key (0600) only with TETHER_ALLOW_LOCAL_KEY=1
ca/ca.key                CA private key, encrypted with the master key (0600)
ca/ca.crt                CA certificate (public, 0644)
tls/server.key           server key, encrypted with the master key (0600)
tls/server.crt           server certificate with configured SANs (0644)
state.db                 SQLite (WAL, FULL sync, 0600)
control.sock             Unix control socket (0600)
```

- Enrollment tokens: SHA-256 only; no plaintext token at rest.
- Audit payloads: Fernet (AES-CBC + HMAC) with a key derived from the master key using
  HKDF-SHA256 and the info string `tethergate/audit/v1`.
- Audit chain: each row hashes `prev_hash`, timestamp, actor, node, action, outcome,
  and encrypted payload, then stores a master-key HMAC over that entry. Head, count,
  and retention-anchor state are HMAC-protected too. `audit verify` recomputes both the
  chain and the keyed checks, so metadata edits and tail truncation are detected.
- Node metadata (names, fingerprints, hostnames, timestamps) is not secret and is
  stored in plaintext in SQLite.
- The master key can be supplied via `TETHER_MASTER_KEY` (base64url, 32 bytes) so
  it is not stored in the data volume. This is recommended if the volume is backed up
  to less-trusted storage.

The CA key is encrypted with the master key using PKCS#8 BestAvailableEncryption.
Changing the master key without re-encrypting the CA will make startup fail with a
clear error.

## Certificates

| Certificate | Key | Validity | Extensions |
|-------------|-----|----------|------------|
| CA | EC P-256 | 10 years | `CA:TRUE`, `keyCertSign`, `cRLSign`, SKI, AKI |
| Server leaf | EC P-256 | 825 days | `serverAuth`, SANs from bind/public host/extra SANs, SKI, AKI |
| Node leaf | EC P-256 (generated on node) | 180 days | `clientAuth`, CN=node UUID, SAN DNS node id + name, SKI, AKI |

The server certificate is automatically reissued (same CA) if required SANs are
missing, it is close to expiry, or it lacks an Authority Key Identifier. Existing
nodes trust the CA, so leaf reissue does not break them.

Node certificates renew automatically. Every six hours the agent checks its local
certificate; inside the final 30 days it generates a fresh P-256 key and CSR, sends
the CSR over the authenticated mTLS channel, and the server issues a new 180-day
certificate after validating the request. The agent installs the key and certificate
as a recoverable pair and reconnects. The server stages the new fingerprint and
promotes it only when the node presents it; a lost renewal response leaves the old
certificate active. The old key and fingerprint stop being accepted after that reconnect.
This works for long-lived connections because the check runs in the live
agent loop; no cron job or operator action is required. Older agents that do not send
a CSR still receive a same-key renewal during the final 30 days.

## Revocation

`node revoke` updates the node status to `revoked` and closes its live connection.
Every new mTLS connection looks up the certificate fingerprint in the active table, so
a revoked certificate cannot reconnect even though it is still cryptographically
valid. The CA itself is not reissued.

## Failure behavior

- Node network loss: agent reconnects with exponential backoff and jitter (1–60 s).
- Server restart: agents reconnect; systemd restarts the agent if it exits.
- Server down during enrollment: installer fails before enabling the service; rerun
  with a fresh token.
- Command timeout: process group is killed; server returns `timed_out: true`.
- Audit write failure: execution is refused and the caller receives an error; a
  command is never dispatched without its audit entry.
- Agent crash: systemd `Restart=always`, `RestartSec=5`.

## Scaling and non-goals

The MVP is a single daemon with SQLite, one execution per node at a time, and a maximum
command timeout of 300 seconds. It is designed for a handful to dozens of nodes. It has
no HA, no multi-tenant isolation, no remote admin API, and no shell/TTY support. These
are deliberate scope limits; see [TODO.md](../TODO.md) for future work.

Agent releases are versioned under `/opt/tethergate-agent/releases` with `current` and
`previous` symlinks. The server pushes the current bundle over mTLS; the agent verifies
its SHA-256 and version, installs a new release, and restarts. Rollback swaps the symlink
and restores the release's unit file, so an update does not require re-enrollment.

Automatic rollouts use the same push path. A new bundle target is scheduled after
`TETHER_AUTO_UPDATE_DELAY_SECONDS`, preflighted locally, then applied to one canary
node before any other node is touched. The rollout is held until the canary reconnects
with the new version, and stops on preflight, audit-chain, canary, or update failure.
The rollout state and operator pause live in the encrypted state database.
