# Security model

## Reporting

This is a private project. Report vulnerabilities privately to the repository owner
(`peva3`) rather than opening a public issue with exploit details. Include the version,
deployment mode, and a minimal reproduction.

## Goals

- A local OpenCode MCP server can reach enrolled nodes over a private LAN/Tailscale
  network without SSH on each node.
- Nodes make only outbound connections; no inbound service is exposed on a node.
- Enrollment is one command, authenticated by a short-lived single-use token, a pinned
  server public key, and SHA-256 checksums.
- Persistent agent traffic is mutually authenticated and revocable.
- Secrets and audit payloads are encrypted at rest.
- A rogue LLM tool call cannot trivially delete a node's root filesystem, format disks,
  rewrite protected system paths, or execute copied/renamed binaries.
- The service cannot be bound to a public interface by configuration accident.

## Non-goals

`remote-mcp` is **not** a sandbox, a multi-tenant system, or a substitute for host
security. The agent runs as root so it can perform administrative work. A local root
attacker, a compromised node, a compromised Docker host, or a stolen CA/master key can
defeat the controls. The hard floor reduces accidental and model-driven catastrophes;
it does not make root safe.

## Trust boundaries

| Principal | Trust |
|-----------|-------|
| Local operator / Docker socket | Trusted. Can read the data volume and control socket. |
| OpenCode model and MCP client | Untrusted tool caller. Cannot enroll/revoke nodes. |
| Network peer on LAN/Tailscale | Untrusted until mTLS client cert + active node row. |
| Enrolled node | Trusted to enforce policy, but assumed compromiseable; revocable. |
| Docker host / kernel | Trusted. Host root can read keys and bypass everything. |

## Transport security

- **Bootstrap:** HTTPS TLS 1.2+ with `curl --pinnedpubkey`. `-k` disables CA validation
  for the first request because the private CA is not yet installed; the SPKI pin is
  what authenticates the server. The install script embeds the pin from the local CLI,
  not from an untrusted network response.
- **Downloads:** same pinned channel, plus SHA-256 checksums for the agent bundle and
  CA embedded in the install script.
- **Enrollment:** Python stdlib TLS with the downloaded CA, hostname verification, and
  TLS 1.2 minimum.
- **Agent channel:** mutual TLS. The server requires a client certificate
  (`CERT_REQUIRED`) signed by the local CA, then maps its SHA-256 fingerprint to an
  active node row. Revoked/unknown fingerprints are rejected before the protocol
  starts.
- **Local control:** Unix socket mode 0600 in a 0700 directory, `SO_PEERCRED` UID
  check. No TCP admin API.

TLS 1.0/1.1 are disabled. Compression and renegotiation are disabled where supported.

## Address policy

`REMOTE_MCP_BIND` must be a literal loopback, RFC1918, link-local, CGNAT
(`100.64.0.0/10`, used by Tailscale), or IPv6 ULA/link-local address. Wildcard,
multicast, unspecified, and public addresses are refused. `REMOTE_MCP_PUBLIC_HOST`
may be a hostname only if **every** resolved address is private. The server never
binds `0.0.0.0` or `::`, even if all current interfaces are private, because a later
interface could expose it.

## Enrollment and revocation

- Tokens are 32 random bytes, base64url, stored only as SHA-256.
- Default TTL 15 minutes, maximum 24 hours; single use.
- Creating a new token for the same name invalidates older unused tokens.
- A token is consumed atomically after the CSR is validated and the certificate is
  signed.
- Node private keys are generated on the node and never leave it.
- Revocation updates the active-node table and closes the live connection. Future
  mTLS connections fail even if the certificate has not expired.
- A revoked name cannot be re-enrolled; use a new name or remove the state row as a
  local operator.

## At-rest encryption

- Master key: 32 bytes, from `REMOTE_MCP_MASTER_KEY` (base64url) or
  `/data/secrets/master.key` (0600).
- CA and server private keys: PKCS#8 encrypted with the master key.
- Audit payloads: Fernet (AES-CBC + HMAC) with an HKDF-SHA256-derived per-purpose key.
- Audit integrity: SHA-256 hash chain over encrypted rows; `audit verify` detects
  edits that do not recompute the chain.
- Tokens: hashes only.
- Node metadata and certificate fingerprints are plaintext; they are not secrets.

**Limitation:** if an attacker gets both the data volume and the master key, they can
decrypt the CA key and audit payloads, and can recompute the hash chain. Keep the
master key outside the data volume (environment/secret manager) and export audit
records to append-only storage if you need stronger tamper evidence.

## Command execution controls

See [docs/COMMAND-POLICY.md](docs/COMMAND-POLICY.md). Summary:

- argv execution without a shell; stdin closed; minimal environment.
- hard-floor executable denylist (shells, interpreters, compilers, wrappers, container
  runtimes, remote shells, disk/boot tools, package removal, firewall, ...).
- protected system trees cannot be mutated.
- executable must be root-owned, non-writable, and under system binary/library trees;
  symlinks resolved. This blocks copy/rename of `rm` into `/tmp`.
- argument-aware checks for `dd`, `systemctl`, `apt`/`dpkg`, `kill`, `sysctl`,
  `find`, `tar`, `curl`/`wget`, `nvme`, account tools.
- timeout kills the process group; output is capped.

Residual risks: `apt install` executes maintainer scripts as root; allowed services can
be restarted; allowed read commands can exfiltrate data; a compromised node can ignore
its agent; TOCTOU races are possible on an already-compromised node.

## Docker operations and backups

Generic `docker` remains denied to `remote_node_exec`. The agent exposes fixed
operations only (inventory, Compose pull/up, backup, restore). Compose updates are
restricted to projects whose working directory and config files are inside protected
trees and are not group/world writable. The model cannot supply Docker flags, mounts,
privileged options, or arbitrary Compose files.

This is still a high-trust capability: Docker daemon access is root-equivalent, and
`docker compose pull` executes an image supplied by the registry. The tool does not
roll back a bad image and does not quiesce databases. Back up before updating and
validate restores. S3 credentials remain server-side; the node receives only a
short-lived presigned URL for one object. Backups are encrypted on the node before
upload, with keys derived from the master key and sent over mTLS only.

## Docker hardening

The Compose service uses:

- host networking (required to bind the host's private address),
- non-root UID 10001,
- read-only root filesystem,
- `cap_drop: ALL`,
- `no-new-privileges`,
- named volumes only for `/data` and `/run/remote-mcp`,
- a healthcheck through the local control socket.

Host networking means the server sees the host's interfaces. The bind policy is the
only thing preventing public exposure, so **do not** override `REMOTE_MCP_BIND` with a
public address and **do not** port-forward the container.

## Key and incident handling

1. **Lost/stolen node:** `remote-mcp node revoke NAME`. The live connection closes and
   the certificate fingerprint is rejected. If the node is physically compromised,
   treat its data and any credentials on it as compromised.
2. **Stolen enrollment token:** tokens are single-use and short-lived. Create a new
   token for the name (invalidates older unused tokens); if it was already used by an
   attacker, revoke the enrolled node and investigate.
3. **Master key compromise:** an attacker with the data volume can decrypt the CA and
   mint client certificates. Create a new data directory/CA (new deployment), revoke
   or ignore old nodes, and re-enroll every node.
4. **CA key compromise:** same as master key compromise. There is no CRL/OCSP; the
   server's active-node table is the revocation mechanism, and a forged cert still
   needs a matching node row/fingerprint. Rotate the CA and re-enroll.
5. **Suspected audit tampering:** `audit verify` checks the chain; also compare exported
   copies. Local root can rewrite the database and chain, so keep external copies.

## Operational rules

- Never commit `.env`, data volumes, private keys, tokens, or captured install URLs.
- Do not expose the HTTPS or mTLS ports to the public internet.
- Use Tailscale ACLs or a host firewall to limit which devices can reach 8787/8788.
- Keep the Docker image, base image, Python, and `cryptography` patched.
- Back up the data volume **and** master key separately.
- Treat the Docker socket as root-equivalent; do not give it to untrusted containers.
- Use a new node name after revocation; do not reuse identities.

## Verification performed

The real-node test used an Ubuntu 26.04 host over Tailscale and verified:

- one-command install and systemd activation,
- mTLS connection and MCP `remote_node_exec`,
- allowed diagnostics (`uname`, `id`, `cat`, `systemctl is-active`, `df`),
- denied root delete, raw-device write, shell invocation, and critical-service stop,
- denied execution of a copied/renamed binary in `/tmp`,
- audit chain verification,
- revocation making the node offline and future exec fail,
- clean uninstall.

The unit/integration suite additionally covers private-bind refusal, token replay,
missing-client-cert rejection, encrypted state, audit tamper detection, and MCP framing.
