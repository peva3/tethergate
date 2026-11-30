# Architecture

## Components

| Component | Runs where | Responsibility |
|-----------|------------|----------------|
| `remote-mcp serve` | Server host, Docker | HTTPS bootstrap/enrollment, mTLS agent channel, local control socket, state, audit |
| `remote-mcp mcp` | Same container, launched by OpenCode via `docker exec` | MCP stdio ↔ Unix-socket bridge |
| `remote-mcp` CLI | Same container / operator | Local-only enrollment, revoke, status, audit, policy check |
| `remote-mcp.agent` | Each node, root under systemd | Outbound mTLS client, local hard-floor policy, command execution |

The server is the only component with a network listener. Nodes never listen.

## Ports and bindings

| Listener | Default | Protocol | Authentication |
|----------|---------|----------|----------------|
| HTTPS | `8787` | TLS 1.2+ | Token in URL for install/enroll; health is public |
| Agent | `8788` | Mutual TLS | Client cert signed by local CA + active node row |
| Unix socket | `/run/remote-mcp/control.sock` | JSON lines | Filesystem mode 0600 + `SO_PEERCRED` UID check |

Both TCP listeners bind the **same explicitly configured private IP**. The config
layer rejects `0.0.0.0`, `::`, public addresses, hostnames used as bind addresses, and
public DNS results. Docker Compose uses host networking so the bind address belongs to
the host's Tailscale/LAN interface.

## Enrollment sequence

1. Operator runs `remote-mcp node add NAME`. The server creates a 32-byte token,
   stores only SHA-256(token), sets a TTL (default 15 minutes), invalidates older
   unused tokens for that name, and prints a one-liner containing the token.
2. The node runs the one-liner as root. `curl` connects with `-k` **plus**
   `--pinnedpubkey sha256//…`. Pinning authenticates the exact server public key even
   though the node does not yet trust the private CA.
3. The installer downloads `agent.tar.gz` and `ca.crt` over that pinned channel and
   verifies SHA-256 hashes embedded in the install script.
4. The installer creates `/etc/remote-mcp-agent` (0700), writes the CA, generates an
   EC P-256 key and CSR with `openssl`, and POSTs the CSR to `/enroll/<token>`.
5. The server validates the CSR signature/key type, signs a client certificate with
   `clientAuth` EKU, stores the cert fingerprint, and atomically consumes the token.
6. The installer writes `agent.json` (0600), installs the systemd unit, enables it, and
   starts the agent.
7. The agent dials the mTLS port, validates the server certificate against the CA and
   hostname, and sends `hello` with its node id and protocol version. The server maps
   the client certificate fingerprint to an active node row; unknown or revoked
   fingerprints are closed.

Token replay, expiry, and duplicate names are rejected. Enrollment is idempotent on
the node: if config, key, and certificate already exist, re-running the one-liner
restarts the service before attempting any download (the token is single-use).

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

## Docker and backup operations

The agent exposes fixed operational RPCs in addition to `exec`:

- `containers_list` — `docker ps -aq` + `docker inspect`, sanitized.
- `containers_update` — validates Compose labels and protected project paths, then runs
  fixed `docker compose ... pull` and `up -d --no-build` argv vectors.
- `backup_plan` — enumerates containers, named volumes (with `du` size estimates), bind
  mounts, and valid Compose projects.
- `backup_create` — builds a tar.gz on the node, encrypts it (AES-256-CTR + HMAC), and
  uploads via a server-presigned S3 PUT URL.
- `backup_restore` — downloads a presigned GET, verifies/decrypts, and extracts to a
  private `/var/tmp/remote-mcp-restore-<id>` directory.

The server derives per-backup keys from the master key and sends them only over mTLS.
S3 credentials stay on the server. See [DOCKER-AND-BACKUPS.md](DOCKER-AND-BACKUPS.md).

## State and secrets

`/data` layout:

```text
secrets/master.key       32-byte master key (0600) unless REMOTE_MCP_MASTER_KEY is set
ca/ca.key                CA private key, encrypted with the master key (0600)
ca/ca.crt                CA certificate (public, 0644)
tls/server.key           server key, encrypted with the master key (0600)
tls/server.crt           server certificate with configured SANs (0644)
state.db                 SQLite (WAL, FULL sync, 0600)
control.sock             Unix control socket (0600)
```

- Enrollment tokens: SHA-256 only; no plaintext token at rest.
- Audit payloads: Fernet (AES-CBC + HMAC) with a key derived from the master key using
  HKDF-SHA256 and the info string `remote-mcp/audit/v1`.
- Audit chain: each row hashes `prev_hash`, timestamp, actor, node, action, outcome,
  and encrypted payload. `audit verify` recomputes the chain.
- Node metadata (names, fingerprints, hostnames, timestamps) is not secret and is
  stored in plaintext in SQLite.
- The master key can be supplied via `REMOTE_MCP_MASTER_KEY` (base64url, 32 bytes) so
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
| Node leaf | EC P-256 (generated on node) | 365 days | `clientAuth`, CN=node UUID, SAN DNS node id + name, SKI, AKI |

The server certificate is automatically reissued (same CA) if required SANs are
missing, it is close to expiry, or it lacks an Authority Key Identifier. Existing
nodes trust the CA, so leaf reissue does not break them.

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
- Audit write failure: execution is refused before dispatch; results still return but
  audit failure is logged.
- Agent crash: systemd `Restart=always`, `RestartSec=5`.

## Scaling and non-goals

The MVP is a single daemon with SQLite, one execution per node at a time, and a maximum
command timeout of 300 seconds. It is designed for a handful to dozens of nodes. It has
no HA, no multi-tenant isolation, no remote admin API, no agent auto-update, and no
shell/TTY support. These are deliberate scope limits; see
[TODO.md](../TODO.md) for future work.
