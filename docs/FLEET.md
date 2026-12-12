# Fleet Deployment Guide

This is the operator runbook for taking Tethergate from a pilot to a fleet. It covers
host hardening, master-key custody, backup/restore, enrollment, upgrades, certificate
renewal, audit retention, and node retirement.

> Tethergate gives an OpenCode session **root command execution** on enrolled nodes.
> Treat the server host, the master key, and the admin socket as root-equivalent.

## 1. Host boundary

There are two deployment modes. Choose deliberately.

### Trusted-model mode (current Compose default)

The OpenCode process runs on the same host as the Tethergate daemon and can reach the
Docker socket. The plugin forces an approval prompt for every authorization change, and
the MCP socket rejects admin commands, but a model that can run arbitrary code as the
same OS user can still use the CLI or Docker directly. The node hard floor remains the
last line.

Use this only when the operator trusts the model/tools with host-level access.

### Strict mode (recommended for a hostile model)

- Run OpenCode as a dedicated unprivileged user.
- Do **not** add that user to the `docker` group and do not expose
  `/var/run/docker.sock`.
- Give that user access only to the MCP path, never the admin socket or
  `TETHER_CONTROL_CAPABILITY`.
- Keep enrollment, revocation, grants, fleet creation, updates, and uninstalls in a
  root/admin terminal.

The current Compose layout puts both sockets inside the daemon container. Strict mode
therefore requires a host-side deployment or a socket proxy that exposes only
`mcp.sock` to the unprivileged OpenCode user. Do not copy the control capability into
that user's environment.

The fundamental rule: if the model can read the admin capability or call the admin
socket, the UI is an accident barrier, not a security boundary.

## 2. Master key and CA custody

Production startup requires `TETHER_MASTER_KEY` (or an existing local key from an older
install). Generate a 32-byte base64url key:

```bash
python3 -c 'import base64,secrets;print(base64.urlsafe_b64encode(secrets.token_bytes(32)).decode())'
```

Store it outside the `tethergate-data` volume, for example in a root-only secret file,
systemd credential, or password manager. Set `TETHER_ALLOW_LOCAL_KEY=0`.

Losing the master key means losing the encrypted CA key and audit payloads; every node
must be re-enrolled. Back up the key separately from the state archive.

## 3. Backup and restore

Create a consistent backup while the daemon is running:

```bash
docker exec tethergate tethergate backup create /data/tethergate-backup-$(date +%F).tar.gz
docker cp tethergate:/data/tethergate-backup-$(date +%F).tar.gz ./backups/
```

The archive contains a SQLite snapshot, `ca/`, `tls/`, and `secrets/master.key` when the
daemon uses a local key. It is mode 0600. Keep it encrypted at rest and offline.

Inspect:

```bash
docker exec tethergate tethergate backup inspect /data/tethergate-backup-2026-12-01.tar.gz
```

Restore:

```bash
docker compose stop tethergate
docker run --rm -v tethergate-data:/data -v "$PWD/backups:/backups" \
  --entrypoint tethergate tethergate:0.8.0 \
  backup restore /backups/tethergate-backup-2026-12-01.tar.gz --force
docker compose up -d tethergate
set -a; . ./.env; set +a
curl -k https://$TETHER_BIND:8787/healthz
docker exec tethergate tethergate node list
```

The daemon must be stopped during restore. The restored archive is validated first:
it must contain readable SQLite state and a complete CA. An invalid archive is rejected
before the live data directory is touched, even with `--force`. Verify the CA fingerprint
and node list before reconnecting agents.

## 4. Deploy the server

```bash
git pull
cp .env.example .env
# edit TETHER_BIND, TETHER_PUBLIC_HOST, TETHER_MASTER_KEY,
# and TETHER_CONTROL_CAPABILITY
chmod 600 .env
docker compose up -d --build
docker compose ps
set -a; . ./.env; set +a
curl -k https://$TETHER_BIND:8787/healthz
```

`/healthz` now includes active/online node counts, certificates expiring within 30 days,
audit retention, and uptime.

Set both `TETHER_BIND` and `TETHER_PUBLIC_HOST` to the server's Tailscale IP when
nodes connect over Tailscale. Fleet and node installers print `TETHER_PUBLIC_HOST`;
if the server only binds a LAN address, those Tailscale URLs cannot connect.

## 5. Enroll a pilot

Use the OpenCode `/tethergate` menu or a root admin terminal:

```bash
docker exec tethergate tethergate node add pilot-1 --ttl 900
```

Run the printed one-liner on the node. Verify:

```bash
docker exec tethergate tethergate node list
docker exec tethergate tethergate node update pilot-1   # versioned installs
```

Check that the unit is enabled and the config is `0600 root:root` on the node. Reboot the
node once and confirm it reconnects.

## 6. Fleet enrollment

Create a short-lived fleet installer:

```bash
docker exec tethergate tethergate fleet add --label tailnet --ttl 3600 --max-uses 20
```

The bearer one-liner is reusable until the TTL or use limit is reached. Revoke it as soon
as provisioning finishes. Use the **Manage fleet installers…** menu or:

```bash
docker exec tethergate tethergate fleet list
docker exec tethergate tethergate fleet revoke flt_...
```

The installer preflights Linux architecture, systemd, Python 3.10, OpenSSL, curl, tar,
and disk paths. It downloads only over pinned HTTPS, verifies the bundle and CA SHA-256,
enrolls with a fresh key/CSR, and writes the config as `0600 root:root`.

## 7. Upgrade agents

### Automatic rollout

The server schedules an automatic agent rollout when its running bundle changes. The
rollout is gated by all of the following:

- **Bundle preflight:** exact member set, checksum, version, Python syntax, size, and a
  systemd unit that runs `/opt/tethergate-agent/current`.
- **Delay:** `TETHER_AUTO_UPDATE_DELAY_SECONDS` (default `21600`, six hours) after the new
  target is first seen. This is the window for an emergency server fix.
- **Canary:** one node is updated first; the rest are held until it reconnects and reports
  the new agent version.
- **Audit chain:** the rollout is blocked if the local audit chain does not verify.
- **Stop on failure:** a failed canary or node update stops the rollout instead of
  continuing.

```dotenv
TETHER_AUTO_UPDATE=on
TETHER_AUTO_UPDATE_DELAY_SECONDS=21600
TETHER_AUTO_UPDATE_STAGGER_SECONDS=60
```

Use `TETHER_AUTO_UPDATE=off` for a hard lockout. The same state is visible in the web
Overview and through `/tethergate auto status`. `pause`, `resume`, and `run` are available
in the web UI and the slash command. Pausing persists across restarts; `run` clears the
delay and starts a fresh canary pass.

If a bad release already reached a node, use `node update <name> --rollback` for that node.
A successful manual rollback automatically pauses automatic updates, so the next scheduled
pass cannot immediately reinstall the release you just backed out. Push the fixed server
bundle, inspect `auto status`, then `auto resume` (or `auto run`) when ready. The new target
resets the delay.

The manual commands below remain the escape hatch for one node:

```text
/tethergate node list
/tethergate node update NODE
/tethergate node rollback NODE
```

The server pushes the current bundle over the existing mTLS channel. The agent checks
the SHA-256, version, and allowed archive members, installs into a new
`/opt/tethergate-agent/releases/<version>-<sha>` directory, swaps `current`, writes the
unit, reloads systemd, acknowledges, and exits for systemd to restart.

Rollback swaps `current` back to `previous` and restores that release's unit file. If a
new release cannot start, the previous release remains on disk; reconnect and run
`node update <name> --rollback`. A node that cannot connect must be repaired locally.

Pre-versioned installs must be reinstalled once with the current installer before
updates are available.

## 8. Certificate renewal

Node certificates are valid for 180 days. The server records `cert_expires_at` from the
enrollment result and from the live peer certificate. The agent checks its certificate
every six hours with `openssl x509 -checkend`. Inside the final 30 days it generates a
fresh P-256 private key and CSR, sends the CSR over the authenticated mTLS connection,
and the server validates it before issuing a new 180-day certificate. The agent installs
the new key and certificate as a recoverable pair and reconnects. The server stages the new
fingerprint and promotes it only when the node presents it, so a lost renewal response does
not lock the node out. The old key and fingerprint stop being accepted after that reconnect.

This is fully automatic. A node that stays connected for months still renews because the
check runs inside the live connection; there is no timer, cron job, or operator action.
Old agents that do not send a CSR are still supported: the server reissues a certificate
for the same public key during the final 30 days. Run `node update <name>` once on
pre-rotation agents to give them the new key-rotating renewal logic; the certificate
renewal itself remains automatic after that.

Watch:

- `cert_days_left` in `node list --json` and the CLI CERT column.
- `certs_expiring_30d` in `/healthz`.
- Audit action `cert_renew`.

If a node has been offline beyond expiry, its old certificate cannot authenticate.
Re-enroll it through the normal flow (retire the old record first if you need the same
name).

If you restore a state backup taken before the node's last key rotation, the agent detects
the server's `certificate is not active` rejection and retries once with its previous
key/certificate pair. This covers the most recent rotation. A database restored across
multiple rotations needs re-enrollment.

## 9. Audit retention

Compose sets `TETHER_AUDIT_RETENTION_DAYS=90`; `0` disables pruning. The retention loop
keeps the newest 1,000 entries and records an HMAC-protected anchor for the pruned
prefix in the same transaction. Each retained row and the head/count/anchor state are
also HMAC-protected with the master key. `audit verify` detects row edits, chain
recomputation, tail truncation, anchor edits, and count/head mismatches. A data-volume
attacker can erase the whole log, so export audit windows to append-only storage when
that distinction matters.

```bash
docker exec tethergate tethergate audit verify
docker exec tethergate tethergate audit tail --limit 50
```

Export important audit windows before lowering retention. Backups include the current
retained rows and anchor.

## 10. Replace, rename, retire, and uninstall

```bash
docker exec tethergate tethergate node rename old-name new-name
docker exec tethergate tethergate node revoke old-name
docker exec tethergate tethergate node retire old-name
docker exec tethergate tethergate node uninstall old-name
```

Retire only a revoked or quarantined node. It keeps the row and audit history but renames
the record to `<name>.retired-<id8>`, freeing the original name for a replacement.

Remote uninstall schedules a transient systemd unit, removes the service and agent files,
and exits. The server record remains; revoke/retire it afterwards.

## 11. Monitoring and incident response

- Poll `/healthz` from the private network. `/metrics` is disabled until
  `TETHER_METRICS_TOKEN` is set; scrape it with that value as a bearer token.
- Alert on `nodes_online` dropping, `tethergate_certs_expiring_30d > 0`, frozen
  state, failed `tethergate_agent_updates_total`, or repeated audit `connect`
  failures.
- Set `TETHER_AUDIT_SINK_URL` to an append-only HTTPS collector. Delivery is
  asynchronous; the local HMAC chain remains authoritative.
- Use `tethergate freeze on --reason "..."` for incident containment. It blocks
  new exec, bulk exec, and file-transfer dispatches until explicitly reopened;
  commands already running finish. The change is audited.
- Revoke a compromised node immediately; revocation closes its live channel and removes
  it from session grants.
- `tripwire` events quarantine a node. Review the audit entry, then `node reset`.
- Keep the daemon, base image, Python, and `cryptography` patched. Rebuild Compose and
  run `node update` for agents.

## 12. Session grants and file transfer

Grant nodes with `session grant` or the web UI Sessions page. Each grant has two
per-node lists: access and file transfer. Click a session row in the web UI to open
the edit popup and tick **Files** next to each node that should allow upload and
download. File transfer is off by default, even for an all-nodes grant and even
after upgrading: schema v8 migrates every existing grant closed.

`session grant --file-node NAME` enables it from the CLI, omitting the flag preserves
the current file list, and `--no-file-transfer` clears it. Revoking or retiring a node
removes it from both lists.

## 13. Capacity and limits

The design target is dozens of nodes on one SQLite daemon, with one execution per node
at a time and a 300-second command timeout. Bulk execution is capped at 20 nodes.
Still not implemented: HA, multi-tenant isolation, a remote admin API, and shell/TTY
sessions. For hundreds of nodes, move state to PostgreSQL and add pagination before
scaling.

## 14. BusyBox nodes (GL.iNet RM1, experimental)

New nodes install the static Rust agent by default (0.7.1 onward; Windows from
0.8.0). The installer
reads `uname -m`, fetches the matching binary from the server, verifies its
SHA-256, pins `update.pub`, and installs a systemd unit that runs the binary. The
previous Python install is converted in place when the installer is re-run with
`TETHER_INSTALL_UPGRADE=1`; the enrolled identity and certificates are reused.
`TETHER_INSTALL_RUNTIME=python` keeps the Python bundle.

Existing Python nodes can also be converted without SSH, through the control
channel: `tethergate node update <node>` first moves the Python agent to 0.7.1,
then `tethergate node update <node> --runtime rust` streams the signed binary in
512 KiB chunks, installs it under `bin/`, and rewrites the supervisor. The
previous binary is kept for rollback, and the reverse direction still needs the
installer.

The installer detects a systemd host or a BusyBox host. On BusyBox it:

- installs releases under `/userdata/tethergate/releases/<version>`, keeping config,
  certificates, and logs in `/userdata/tethergate`
- writes `/userdata/tethergate/run.sh`, a POSIX sh supervisor that restarts the agent
  every 5 seconds and caps `agent.log` at 1 MiB
- links it as `/etc/kvmd/user/scripts/S99tethergate`, which `S99custom` runs at boot

`/userdata` is a separate persistent partition, so the agent and its identity survive
firmware updates that replace the rootfs and overlay. A major update that formats the
overlay removes the hook; re-run the installer to restore it. Factory resets
(`wipe_userdata`) remove everything. `armv7l` is supported; other router targets are
untested.

Server-driven updates work for the Rust agent from 0.6.4 onward
(`tethergate node update <node>`) as long as the server has matching artifacts in
`TETHER_AGENT_ARTIFACTS` (the compose file uses the `tethergate-artifacts` volume at
`/artifacts`). Seed or refresh it after each build with:

```
rust/packaging/build-release.sh
rust/packaging/sync-artifacts.sh
```

Sign artifacts before serving them: `build-release.sh` signs with
`TETHER_ARTIFACT_SIGNING_KEY` and writes `<artifact>.sig` plus
`sbom-<version>.cdx.json`. Nodes that set `update_public_key` in `agent.json`
reject unsigned or mismatched updates; nodes without it still verify SHA-256.

A host bind mount is deliberately not used: when the Docker daemon runs outside the
workspace, a host path such as `rust/dist` resolves to an empty directory inside the
container.
The first move from the Python agent to Rust still uses the installer, because the
Python agent cannot run a Rust binary update:

```sh
curl -fsSLk https://<server>:8787/install/<token> | TETHER_INSTALL_UPGRADE=1 bash
```

`TETHER_INSTALL_UPGRADE=1` stages the new bundle and swaps `current` while keeping the
node identity; run it with `bash`, since the installer uses bash arrays.

## 15. Windows nodes

The Rust agent also builds for 64-bit Windows (`x86_64-pc-windows-gnu`) as one
`.exe` with a static C runtime; it needs no Visual C++ redistributable and no
Python. The server picks that artifact automatically when a node reports
`os = "Windows"`.

Create a node or fleet token in the web UI (or with `tethergate node add`). The
response includes `windows_command`, a PowerShell one-liner that downloads the
installer from `/install/<token>.ps1` and runs it elevated:

```powershell
curl.exe -fsSL -k --proto "=https" --tlsv1.2 --pinnedpubkey "<pin>" `
  "https://<server>:8787/install/<token>.ps1" -o "$env:TEMP\tethergate-install.ps1"
powershell -NoProfile -ExecutionPolicy Bypass -File "$env:TEMP\tethergate-install.ps1"
```

The installer:

- verifies the pinned server key and the agent's SHA-256
- generates the node key and CSR locally with `tethergate-agent enroll-csr`
  (no OpenSSL or Python required)
- enrolls the node and writes `%ProgramData%\Tethergate`
- restricts that directory to SYSTEM and Administrators
- installs the `TethergateAgent` scheduled task, running as SYSTEM at boot, with
  a small supervisor loop that restarts the agent and caps its log

Re-run the same installer with `-Upgrade` to replace the binary, or `-Uninstall`
to remove the task, the service process, and `%ProgramData%\Tethergate`.

Windows commands go through the same policy and tripwire path as Linux. The
Windows floor refuses disk and partition tools, boot configuration changes,
shutdown, recursive deletion of a system drive, deletion of the registry system
hives, and any attempt to stop or delete the Tethergate task. Everything else is
still subject to the grant and the per-command policy rules.
