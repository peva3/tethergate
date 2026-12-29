# Changelog

All notable changes to Tethergate are documented here. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and releases use
[Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [plugin 0.9.0] - 2026-12-29

OpenCode 2.7.0 GUI migration.

### Changed
- Migrated the Tethergate panel from the legacy Electron CommonJS bundle to the Psychoscript `gui/plugin.toml` + TypeScript source format (contract 1.22, prebundled `gui/init.js`).
- The panel now uses `plugin.defineWindow`, `ctx.AddPanel`, and `Server.RpcAsync` with the `server-rpc` capability; it works in OpenCode Web when the server enables `experimental.remote_gui_plugins`.
- Updated `@opencode/plugin` to `^2.7.0`; removed the SolidJS/Vite GUI build and legacy `dist/gui-experimental.cjs`.

### Removed
- Legacy `./gui-experimental` CommonJS bundle export.

## [server 0.8.1] - 2026-12-13

Server and Rust agent patch release. Linux artifacts, the wire protocol, and the enrollment flow are unchanged.

### Changed

- Direct `docker` commands are now allowed by the command policy as a temporary operator exception. `podman` and `nerdctl` remain hard-denied. The tripwire still refuses privileged containers, host bind mounts, `--pid=host`, `--device`, `--cap-add`, and direct access to the Docker socket. This is root-equivalent on the node and will be replaced by a narrower read-only gate.
- Corrected `docs/COMMAND-POLICY.md` to remove the contradictory `docker ps` examples and to state that shell wrapping does not bypass the hard floor because the tripwire re-evaluates each segment.

### Security

- The Docker exception is deliberate and temporary; it is documented as root-equivalent. The rest of the immutable safety floor is unchanged.

## [server 0.8.0] - 2026-12-13

Server and Rust agent release. Linux artifacts, the wire protocol, and the
enrollment flow are unchanged.

### Added

- Windows node support. The Rust agent now builds for
  `x86_64-pc-windows-gnu` as one dependency-free `.exe` (static CRT; imports only
  OS DLLs). It runs as the `TethergateAgent` scheduled task under SYSTEM and
  supports the same command, file, facts, certificate-renewal, and self-update
  paths as Linux.
- A Windows bootstrap at `/install/<token>.ps1`, plus a `windows_command` field
  when a node or fleet token is created. The installer verifies the pinned TLS
  key and artifact SHA-256, generates the key and CSR with
  `tethergate-agent enroll-csr`, enrolls, installs the task, and supports
  `-Upgrade` and `-Uninstall`.
- OS-aware artifacts: nodes reporting `os = "Windows"` receive
  `tethergate-agent-<version>-<arch>.exe`; Linux artifact names are unchanged.

### Security

- Windows command safety floor: disk/partition/boot tools, drive-root recursive
  deletion, registry system hives, and control of the Tethergate task are
  refused even when a grant allows the command.
- The Windows installer restricts `%ProgramData%\Tethergate` to SYSTEM and
  Administrators and pins the server's SPKI key instead of trusting the system
  certificate store.

## [0.8.2] - 2026-12-12

### Fixed

- The GUI bundle now uses `Rpc.define` (the host exposes `@opencode/plugin/rpc`
  as `{ Rpc: { define } }`), so the panel registers on load instead of throwing
  during client-side evaluation.
- The bundle is served from `dist/gui-experimental.cjs`, the path the app caches
  at plugin load from `package.json` exports. `dist/` is shipped in `files` and
  tracked by `.gitignore`; no duplicate root bundle is shipped.

## [0.8.1] - 2026-12-12

### Fixed

- The Tethergate panel now declares a mobile view, so it appears on narrow screens
  (the mobile web app) in the view switcher's More menu instead of being omitted.
  Desktop keeps the pinned side tab.

## [0.8.0] - 2026-12-12

Plugin release (`opencode-tethergate` 0.8.0); the server stayed at 0.7.1 at the
time of this plugin release.

### Added

- A desktop GUI panel. The plugin now exports `./gui-experimental`, a prebuilt
  CommonJS bundle that registers a **Tethergate** tab in the session side region
  and shows the session's access scope, expiry, enrolled nodes with online state,
  agent version, and labels, which nodes allow file transfer, and the global
  freeze state. It is read-only; changes stay in the web UI or `/tethergate`.
- Node snapshots now carry `agent_version` and `labels` for the panel and any
  other RPC consumer.
- `npm run build:gui` builds the panel bundle with the official
  `@opencode/plugin/gui/vite` preset.

## [0.7.1] - 2026-12-07

### Added

- Python agents can receive a static agent binary in verified chunks
  (`update_begin` / `update_chunk` / `update_end`). The binary is written to
  `<agent-home>/staging` with `O_EXCL|O_NOFOLLOW`, checked against the declared
  size and SHA-256, installed to `<agent-home>/bin/tethergate-agent` with the
  previous binary kept as `tethergate-agent.prev`, and the supervisor is
  rewritten to run it. This lets a node move from the Python agent to the Rust
  agent through Tethergate itself, with no SSH access.
- `tethergate node update <node> --runtime rust` performs that conversion.
  `--runtime python` is refused for a node already running the Rust agent:
  downgrading needs the installer.

## [0.7.0] - 2026-12-07

### Added

- The node installer now installs the static Rust agent by default. It resolves
  the host architecture, downloads the matching signed binary from the server
  with a SHA-256 digest check, keeps the previous binary for rollback, and writes
  a unit or BusyBox supervisor that runs it. `TETHER_INSTALL_RUNTIME=python`
  keeps the previous behaviour, and `TETHER_INSTALL_RUNTIME=rust` forces the
  static agent.
- `TETHER_UPDATE_PUBLIC_KEY` publishes the update signing key at
  `/download/<token>/update.pub`; the installer pins it in `agent.json`, so
  converted nodes require signed updates from the first restart.
- `build-release.sh` copies the signing public key into `dist/` next to the
  binaries for installers and releases.

### Changed

- New enrollments default to Rust whenever the server serves artifacts for the
  architecture. Re-running the installer on an existing Python node converts it
  in place, reusing the enrolled identity and certificates.

## [0.6.5] - 2026-12-07

Hardening release from five independent security, logic, bug, and documentation
sweeps.

### Security

- A dispatch lock now serializes grant, status, and freeze revalidation with the
  send, and freeze/revoke/retire/delete take the same lock. File transfer rechecks
  the per-node file permission inside the lock.
- Audit hardening: schema downgrades are refused once `audit_hardened` is set,
  backfill only signs rows without an HMAC and rejects a tampered state HMAC, long
  session ids are normalized into both the column and the HMAC, timestamps are
  monotonic, and the prune cutoff is read under the write lock.
- Tripwire and policy deny quoted redirects, transparent exec wrappers, interpreter
  in-place edits, and router flash commands. The Rust agent reads script files and
  resolves symlinked ancestors before the protected-path check.
- File writes are limited to `/tmp`, `/var/tmp`, `/home`, and `/srv`; shell startup
  files, `/etc/kvmd`, `/etc/ld.so.conf*`, `/etc/dropbear`, `/etc/pam.d`,
  `/etc/security`, and backup account stores are refused on Python and Rust agents.
- The web UI refuses a non-loopback plain-HTTP bind without
  `TETHER_WEB_ALLOW_INSECURE=1`; an unauthenticated control socket must be `0600`
  inside a private directory; the Rust agent rejects unsigned legacy updates, sets
  resource limits, stages updates in a private `0700` directory, validates the
  certificate/key pair at startup, and uninstalls through a transient unit.

### Fixed

- A timed-out dispatch stores an indeterminate idempotent result instead of
  abandoning the key; replay re-reads the node before replaying.
- Shutdown drains in-flight request handlers before closing the store.
- Restore runs through `docker compose run` and targets the real project volume.
- The plugin allows 150 s for `node update|rollback|uninstall`, audit export sorts
  across pages, label selectors are trimmed, zero-byte uploads are accepted, and a
  blank label no longer clears an existing grant note.
- The web UI prevents double submits, hides Revoke under default-all, ignores row
  keydowns from buttons, manages modal focus, disables "Run now" when auto-update is
  off, and announces alerts.
- The installer resolves `python3` with `command -v` instead of assuming
  `/usr/bin/python3`.
- Documentation corrections: security version table, backup encryption claim,
  installer pin location, plugin shell-guard claims, ADR BusyBox version, command
  policy examples, protected trees, audit-failure wording, `/artifacts` volume,
  session-gating grants table, and freeze wording.

## [0.6.4] - 2026-12-07

### Added

- Server-driven updates for the Rust node agent. Rust nodes identify themselves in
  `hello`, the server reads `TETHER_AGENT_ARTIFACTS`, and binaries are delivered in
  512 KiB control-channel chunks with a declared size and SHA-256. The agent
  rejects out-of-order, short, oversized, or mismatched transfers and installs
  atomically with rollback retained.
- Optional Ed25519 artifact signatures: `build-release.sh` signs every binary
  when `TETHER_ARTIFACT_SIGNING_KEY` is set, and the agent verifies the signature
  when `update_public_key` is pinned in `agent.json`.
- `build-release.sh` writes a CycloneDX SBOM alongside the binaries.

## [0.6.3] - 2026-12-07

### Fixed

- BusyBox uninstall now stops the agent process and its supervisor before removing
  the hook and release directory, so an uninstalled node cannot reconnect.
- Documented that the installer must be run with `bash` on BusyBox nodes.

## [0.6.2] - 2026-12-07

### Fixed

- Preserve the invoked program name when executing a validated binary, so
  multicall userspace (`coreutils` on Buildroot) dispatches the correct applet.
  `rm`, `cp`, `ls`, and similar commands now receive their arguments correctly
  on BusyBox/RM1 nodes.

## [0.6.1] - 2026-12-07

### Added

- BusyBox/Buildroot node support in the installer: detects `/etc/init.d/rcS`, accepts
  `armv7l`, installs under `/userdata/tethergate`, and starts through an
  `/etc/kvmd/user/scripts/S99tethergate` hook with a POSIX supervisor. Targeted at the
  GL.iNet RM1 (experimental).

### Security

- The command policy now denies router flash/reset tooling (`sysupgrade`, `mtd`,
  `firstboot`, `jffs2reset`, `fw_setenv`, `flash_erase`, `flash_eraseall`,
  `ubiformat`, `nandwrite`) and `opkg`/`uci`, treats `/userdata` as a protected tree,
  and blocks redirects to `/dev/mtd`.

## [0.6.0] - 2026-12-06

### Added

- Per-node file-transfer permission on session grants (`file_nodes`), edited with
  checkboxes in the web UI Sessions popup. One tick allows both upload and download
  on that node.
- CLI `session grant --file-node NAME` and `--no-file-transfer`; `session list` and
  `access show` report file-enabled nodes.
- Clicking a session row in the web UI opens a popup to add or remove nodes and set
  its file-transfer permissions.

### Changed

- File transfer is now off by default for every node, including all-nodes grants.
  Existing grants migrate to "no file transfer"; re-enable per node after upgrading.
- Database schema advances to v8 for `session_grants.file_node_ids`.
- Re-granting a session without a file list preserves its existing file permissions.

## [0.5.0] - 2026-12-01

### Added

- Prometheus metrics at `/metrics` (enabled by `TETHER_METRICS_TOKEN`) and a
  metrics summary in `status`; exec and file-transfer audit entries carry a
  per-request trace ID.
- Audit search by node, session, actor, action, outcome, and time range, plus
  JSON/CSV export and an optional asynchronous HTTP audit sink.
- Idempotency keys for `remote_node_exec`; a repeated key returns the original
  result instead of executing again.
- Node labels, label-selected session grants, and `remote_bulk_exec` for up to
  20 nodes.
- Audited `remote_get_file` and `remote_put_file` with allowlisted roots, a 512 KiB
  cap, SHA-256 verification, and atomic writes.
- A persisted global freeze that blocks exec, bulk exec, and file transfer.
- MCP tool annotations and node inventory facts (OS, kernel, architecture, CPU,
  memory, disk, uptime).
- `/tethergate freeze` and `/tethergate node labels`, plus CLI `freeze`,
  `node labels`, `audit search`, and `audit export`.

### Changed

- Database schema advances to v7 for labels, facts, authenticated audit session
  filters, and idempotency records. Existing databases migrate automatically.

## [0.4.2] - 2026-12-01

### Changed

- Removed the plugin's local shell hooks. The immutable command policy and tripwire
  now apply only to commands sent through the MCP server's `remote_node_exec` path.
  Local shell and Docker commands no longer trigger Tethergate access guards.
- Access changes remain permission-gated through `/tethergate`; the daemon still
  enforces session grants, the control capability, and the node policy for every MCP
  execution.

### Fixed

- Local `docker exec`, `docker run`, `docker create`, and `docker compose exec/run`
  commands no longer fail with `Tethergate access changes must be made through the
  /tethergate menu or command, not a shell`.
- The plugin no longer blocks `docker exec … tethergate mcp` or
  `python -m tethergate mcp` when starting or debugging the MCP bridge.

## [0.4.1] - 2026-11-30

### Fixed

- Hardened the command policy and tripwire against package-removal option
  bypasses, archive extraction into protected paths, archive source deletion,
  awk command execution, debugger launchers, account/group persistence,
  sysctl/nft/firewall config injection, and regex-based process kills.
- RPC errors from the OpenCode plugin now surface the real validation, permission,
  and node failure instead of a generic `RPC call failed`.
- `/tethergate` arguments now work in the TUI, matching the README and setup guide.
- The web UI can bind to IPv6 addresses, requires a token whenever enabled, and
  reports failed update, rollback, and uninstall results instead of `Done`.
- Node retire/reset/revoke actions in the web UI now match the daemon state rules
  and ask for confirmation.
- `connected_ip` is preserved through the plugin RPC schema.
- The admin Unix socket now requires the control capability for reads as well as
  mutations.
- Agent bundles are deterministic across server restarts, failed canaries stop the
  rollout, pause/resume survives in-flight ticks, and the installer records its
  bundle marker.
- Backup restore validates staged data before replacing live state, and node
  lifecycle mutations are transactional.

### Changed

- Upgraded the pinned `cryptography` dependency to 50.0.2 to address known
  advisories.
- Corrected command-policy and install documentation to match shipped behavior.

## [0.4.0] - 2026-11-30

### Added

- Standalone web administration UI with Overview, Nodes, Fleet, Sessions, and Audit
  views, token authentication, and a strict same-origin security policy.
- Live OpenCode session picker and multi-select node picker when granting access.
- Connected node IP addresses in the node inventory.
- Permanent node and fleet-installer deletion with explicit confirmation.
- Delayed, staggered canary auto-updates for node agents, with manual update and
  rollback as an escape hatch.
- Automatic 180-day node certificate renewal with fresh key generation over the
  existing mutual-TLS connection.
- Encrypted state backup and restore, plus HMAC-anchored audit retention.
- Versioned agent releases with checksum-verified update and rollback.

### Changed

- Added public repository community files, issue forms, and hardened ignore rules.
- Admin mutations are isolated from MCP tools through separate control and MCP
  Unix sockets.
- Node enrollment and fleet installers use the configured public host, including
  Tailscale addresses.
- The OpenCode plugin now publishes as `opencode-tethergate` and includes a public
  installation guide.

### Security

- Enrollment tokens are stored as SHA-256 hashes and are single-use or
  capacity-limited.
- Session access is deny-by-default and gated through the `/tethergate` command,
  TUI menu, or web UI.
- The node enforces an immutable command safety floor and reports policy violations
  through the audit chain.

## [0.3.0] - 2026-11-29

### Added

- Fleet enrollment and node lifecycle management: rename, retire, revoke, quarantine,
  remote uninstall, update, and rollback.
- Automatic certificate expiry tracking and renewal.
- Audit retention with tamper-evident anchors.
- Encrypted backup and restore commands.
- Separate admin and MCP sockets.

## [0.2.0] - 2026-11-28

### Added

- Mutual-TLS node agent, one-command enrollment, and the local MCP server.
- OpenCode TUI and slash-command administration.
- Per-session access grants with deny-by-default policy.
- Command safety floor, tripwire, and audit chain.

## [0.1.0] - 2026-11-27

### Added

- Initial local MCP server and node-agent prototype.
