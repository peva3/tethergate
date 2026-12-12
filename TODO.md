# TODO.md — Tethergate

> Lightweight, security-first remote command access for OpenCode.
> Every ✅ item is implemented, tested, and pushed.

## Legend
- ✅ Complete
- 🔄 In Progress
- ⬜ Not Started

## Scope

`tethergate` exists to give an OpenCode session authenticated root command execution on
enrolled LAN/Tailscale devices, without SSH setup or inbound ports on the nodes. The MCP
server is local; each node runs a systemd agent and dials the server over mutual TLS.

Non-goals: Docker image management, container updates, S3 storage, or generic
infrastructure orchestration. Backup and restore remain supported through the
`backup`/`restore` commands and `scripts/backup.sh`/`scripts/restore.sh`; scheduled
backups are a host concern documented in `docs/FLEET.md`.

## Current Sprint

| # | Status | Description |
|---|--------|-------------|
| C1 | ✅ | Replace the drifted Docker/backup goal with remote access/execution scope |
| C2 | ✅ | Delete container inventory/update, backup, restore, S3, and their tests/docs |
| C3 | ✅ | Remove container/backup RPCs from agent, server, MCP tools, and stored schema |
| C4 | ✅ | Rewrite docs/TODO/env/compose so no backup or container-management claims remain |
| C5 | ✅ | Run full tests, compile, lint; verify MCP exposes only the four core tools (95 tests) |
| C6 | ✅ | Reinstall the real node agent and verify remote exec, policy denials, audit, revocation |
| C7 | ✅ | Commit and push the scope reset |
| C8 | ✅ | Default-deny per-session grants keyed by OpenCode `_meta` session id; all/subset/default-all |
| C9 | ✅ | CLI `session`/`access` commands, gated MCP tools, filtered audit, 97 tests |
| C10 | ✅ | OpenCode plugin: TUI `/tethergate` dialog menu + server-side web slash command; 4 Node service tests |
| C11 | ✅ | Push session-gating/UI commit; live TUI dialog interaction needs a human terminal |
| C12 | ✅ | Rename GitHub repo, package, CLI, plugin, agent, paths, env vars, docs to Tethergate |
| C13 | ✅ | Rename verification: 99 pytest, 4 Node, ruff/compile, Docker 0.3.0, real node-a install/exec/revoke/uninstall |
| C14 | ✅ | Push v0.3.0 rename commit and confirm GitHub repository metadata |
| C15 | ✅ | Remove authorization from the docker-exec/CLI workflow; UI is the only supported path |
| C16 | ✅ | Force OpenCode **Ask** permission for every `tethergate.*` authorization RPC |
| C17 | ⚠️ | Superseded in 0.4.2: local shell hooks removed; command policy applies only to MCP `remote_node_exec` |
| C18 | ✅ | TUI/slash node enrollment and revocation; docs/README rewritten around `/tethergate` |
| C19 | ✅ | Run Node/Python tests, lint, Docker build, and verify plugin load |
| C20 | ✅ | Push the in-OpenCode authorization gate and docs rewrite |
| C21 | ✅ | Retarget policy: immutable worst-of-worst floor; allow normal admin; keep execution-bypass denials |
| C22 | ✅ | Live-test node-a edge cases, redeploy policy, commit/push |
| C23 | ✅ | Allow full shell/interpreter/git/Docker access; add payload tripwire and node quarantine |
| C24 | ✅ | Tripwire live test: bash/python/Docker payloads blocked, node quarantined, reset/reconnect |
| C25 | ✅ | Final tests, rebuild/redeploy, commit/push tripwire work |
| C26 | ✅ | Add reusable fleet installer tokens, generic `/fleet/install` one-liner, hostname-derived names |
| C27 | ✅ | Fleet add/list/revoke CLI, TUI fleet installer, fleet HTTP enrollment, tests |
| C28 | ✅ | Final fleet verification, rebuild/redeploy, commit/push |

## Security Review Remediation — 2026-11-30

Three independent reviews (server/security, execution/tripwire, plugin/fleet) found
P0/P1/P2/P3 issues. This table is the remediation ledger. A checked row has a
regression test unless noted.

### P0 — critical

| Status | Item |
|--------|------|
| ✅ | Deny privilege/context wrappers: `chroot`, `unshare`, `nsenter`, `setpriv`, `capsh`, `bwrap`, `firejail`, `systemd-run`, `su`, `busybox`, `toybox`, `mknod`, `pivot_root`, `dmsetup` |
| ✅ | Deny scheduler/build/package execution paths (`at`, `crontab`, `make`, compilers, package managers) that can hide commands |
| ✅ | Shell tripwire parses `;`, `&&`, `||`, `|`, command substitution, `if/then`, assignments, and `eval/exec/command/source` |
| ✅ | Agent refuses recursive cleanup when the command left a mount over its temporary cwd |
| ✅ | Bind/rbind/move mounts, including `mount -o bind`, are denied |
| ✅ | Plugin shell guard inspected every tool, recursive argv/object strings, absolute paths, `python -m tethergate`, and `docker exec` with container IDs (removed in 0.4.2; local shell is no longer inspected) |

### P1 — high

| Status | Item |
|--------|------|
| ✅ | Revoked/quarantined node names and IDs cannot be re-enrolled; revocation invalidates unused tokens and removes the node from session grants |
| ✅ | Revocation and quarantine cannot be cleared by token consumption |
| ✅ | Docker host-mount parser covers `-v`, `--volume=`, `-v/…`, `--mount`, `--pid host`, and host namespace forms |
| ✅ | Tripwire resolves `find` start paths with `..`/symlinks and rejects `-exec`/`-delete` under protected trees |
| ✅ | Interpreter code flags and script files are inspected on the node; `-m` module execution is quarantined |
| ✅ | Git config/alias and ssh/scp local-command injection are tripped |
| ✅ | Hardlink creation checks the source, so a protected inode cannot be linked into `/tmp` and modified |
| ✅ | `sed -i` protected-path checks resolve relative/`..` paths; pipes are scanned as command segments |
| ✅ | `tar -P/--absolute-names` and external program/checkpoint actions are denied |
| ✅ | TLS handshake runs in the worker with a 10s deadline; a stalled raw connection cannot wedge `/healthz` or agent mTLS |
| ✅ | Agent shrinks oversized stdout/stderr until the encoded result fits `MAX_LINE_BYTES` and marks `truncated` |
| ✅ | Fleet/install tokens are redacted from HTTP access logs, including `//` and absolute-form paths |
| ✅ | Fleet installer compares the stored server host/port before idempotent restart |
| ✅ | Store rejects reused node names/IDs; revocation removes node IDs from grants |

### P2 — medium

| Status | Item |
|--------|------|
| ✅ | Audit append failures fail closed for security actions |
| ✅ | Control booleans require real JSON booleans; unknown actors are rejected |
| ✅ | `default-all` cannot silently make `session revoke` a no-op |
| ✅ | Child commands get RLIMIT_CORE=0, FSIZE=256MiB, NPROC=512, NOFILE=1024 |
| ✅ | Without `TETHER_MASTER_KEY`, startup requires explicit `TETHER_ALLOW_LOCAL_KEY=1` |
| ✅ | Tripwire results return `allowed=false`; late results are audited |
| ✅ | Trusted executable lookup no longer searches `/usr/local` first |
| ✅ | systemd unit no longer makes `/home` read-only or forces mode 077 on service files |
| ✅ | Fleet label prompt cancellation does not create a token |
| ✅ | Fleet list/revoke UI: TUI **Manage fleet installers…**, `/tethergate fleet list`, `/tethergate fleet revoke ID`, permission-gated RPC |
| ⚠️ | Control-socket actor/session id is client-asserted. Same-UID callers can forge it; the real boundary is the OpenCode permission prompt plus the node hard floor. Documented in SECURITY.md. |

### P3 — low / maintainability

| Status | Item |
|--------|------|
| ✅ | Removed the duplicate/overwritten `DENY_EXECUTABLES` definition |
| ✅ | HTTP and agent sockets have explicit read timeouts; IPv6 binds use AF_INET6 |
| ✅ | `TETHER_SANS` entries are validated as private addresses/names |
| ✅ | Expired tokens are purged at startup |
| ✅ | Audit payload fields are truncated to 8 KiB |
| ✅ | Fleet revocation no longer returns the token hash |
| ✅ | Pinned `cryptography==46.0.3` and the Python base image digest; test tools pinned |
| ✅ | MCP framing: version negotiation, shutdown exit, notification-only batches, invalid batch members, 2 MiB request cap, per-line error isolation, finite integer validation |
| ✅ | Live node-a re-test: fresh installer on Ubuntu 26.04, systemd enabled/active, mTLS root exec, policy denials, tripwire quarantine/reset, revocation, audit chain valid |

## Second Sweep Remediation — 2026-11-30

A second full-codebase sweep (server/store/crypto, policy/agent/tripwire,
plugin/installer) found the following. Every confirmed item is fixed with a regression
test or a documented limitation.

| Status | Area | Item |
|--------|------|------|
| ✅ | Policy | Nested wrappers (`env`, `xargs`, `flock`, `logsave`, `watch`, `script`, `parallel`) no longer hide destructive commands; nested evaluation enforces trusted executables |
| ✅ | Policy | `mount -obind`, `cp -l` hardlinks, sed/awk/interpreter writes, curl/wget output files, tar/rsync/install/patch/openssl/ssh-keygen paths, sysctl helpers, useradd UID 0, firewall flush, and critical-unit aliases are denied |
| ✅ | Policy | `/run` and `/var/spool` are protected; shell builtins are distinguished from binaries so nested `cd`/`echo` still work |
| ✅ | Tripwire | Quote-aware segment splitting, dangerous environment assignment detection, attached interpreter flags, 2 MiB script fail-closed, Node write/unlink patterns, and server-side deny-without-quarantine |
| ✅ | Agent | Trusted executable is resolved to an absolute path before `Popen`; `timeout` can no longer parse non-numeric values; oversized results are shrunk to fit the line limit |
| ✅ | Agent | Resource limits are applied once at agent startup and inherited by every child, removing the unsafe `preexec_fn` from the threaded agent; the systemd unit also sets `LimitCORE`, `LimitFSIZE`, `LimitNPROC`, and `LimitNOFILE` |
| ✅ | Server | Audit head/count anchors detect tail truncation; audit failure releases the per-node exec lock; privileged mutations write a `requested` audit entry before touching state, so an unavailable audit log blocks the change; regression test covers add-node and default-access |
| ✅ | Server | Startup/shutdown cannot deadlock: only started listeners are stopped, with a bounded wait, and the stop path never blocks forever on a half-started serve loop |
| ✅ | Server | Control capability (`TETHER_CONTROL_CAPABILITY`) is required for privileged mutations and CLI-origin exec; actor defaults to `mcp`; ungranted sessions cannot probe node status |
| ✅ | Server | Node name/id lookup is deterministic; revoke/reactivate are atomic; node metadata strips terminal control characters; token paths are redacted from logs and errors case-insensitively |
| ✅ | Server | Audit denial spam is throttled; TLS accept loops have bounded worker semaphores; protocol buffers have an 8 MiB aggregate cap; HTTP/control sockets have timeouts |
| ✅ | Plugin | Guard blocks wrappers, heredoc-to-shell, path/module/compact forms, Docker exec/run/create, and unresolved admin verbs while allowing documentation heredocs |
| ✅ | Plugin | TUI cancellation aborts, offline nodes are disabled, `Choose nodes` is hidden under default-all, RPC input is validated, hooks are disposed on reload, installer tokens are written to a 0600 file instead of the transcript |
| ✅ | Installer | Idempotent fast path checks every agent file; `systemctl enable` failure is fatal; systemd unit adds start-rate, task, memory, CPU, and file limits |
| ✅ | Docs | README/plugin docs use the working `mcp.servers.tethergate` shape; master key and control capability requirements are documented; plugin never stores a bearer token in model-visible context |
| ⚠️ | Boundary | Same-OS-user code can still bypass text guards and reach the control socket. The capability protects mutations, and the node hard floor remains; run OpenCode as a dedicated unprivileged user without Docker access. |

Verification after this sweep:

- `pytest`: **213 passed**; Node plugin: **25 passed**; `ruff check` and
  `compileall` clean; Docker image rebuilt and Compose container healthy.
- Real node `node-c` (Ubuntu 26.04.1) enrolled with a fresh one-command installer:
  systemd `enabled` and `active`, config `0600 root:root`, verified root `id` and
  `uname -a` over mTLS.
- `rm -rf /` and `busybox rm -rf /etc` were refused by the node floor.
- A script hidden from the server precheck (`bash /tmp/evil.sh`) was caught by the
  node tripwire; the node was quarantined, then `node reset node-c` let it reconnect.
- Audit chain verified valid with 209 entries. Old `node-b` was revoked.
- The bundle test pins the exact shipped agent files.
- The final audit-ordering change was rebuilt into `tethergate:0.3.0`, the Compose
  container is healthy, `/healthz` returns 200, and `node-c` reconnected over mTLS
  after the restart.

## Post-remediation live verification — 2026-11-30

- Docker image rebuilt from the pinned base digest and recreated with Compose;
  the server reported healthy. Existing local master keys continue to load with a
  warning, so a remediation upgrade does not orphan the encrypted CA/audit data.
- Revoked the old `node-a` identity, uninstalled its agent, and ran a fresh
  per-node one-liner for `node-b` over the real node.
- Installer downloaded the signed bundle from `https://192.168.1.10:8787`,
  enrolled, wrote `/etc/tethergate-agent/agent.json` as `600 root:root`, enabled
  and started `tethergate-agent.service`.
- `uname -a` returned Linux `node-a 7.0.0-43-generic`; `id` returned
  `uid=0(root)`; `cat /etc/os-release` returned Ubuntu 26.04.1 LTS.
- Denied server-side: `rm -rf /`, `busybox rm -rf /etc`,
  `mount --bind / /tmp/m`, `chroot / /bin/rm -rf /etc`.
- Tripwire blocked `bash -c 'true; rm -rf /etc'` and quarantined the node;
  `node reset node-b` cleared quarantine and the agent reconnected.
- Audit hash chain verified valid with 181 entries after the tests.

## Fleet Readiness — 2026-12-01

Goal: close every remaining gap between the working pilot and fleet deployment.

| # | Status | Task |
|---|--------|------|
| F1 | ✅ | Add node certificate expiry tracking to the database, list/status output, and `/healthz` |
| F2 | ✅ | Automatically renew node client certificates over mTLS inside a 30-day window, accepting the previous fingerprint until the agent saves the new certificate |
| F3 | ✅ | Add `node rename` and `node retire`; retiring frees the original name for a replacement without resurrecting the old identity |
| F4 | ✅ | Add versioned agent releases (`/opt/tethergate-agent/releases/<version>` + `current`/`previous` symlinks) in the installer |
| F5 | ✅ | Push signed/checksummed agent updates over the mTLS channel; verify bundle SHA-256, version, and allowed members |
| F6 | ✅ | Add `node update` and `node update --rollback` through the CLI/server control API |
| F7 | ✅ | Add remote `node uninstall` using a transient systemd unit so the agent can remove itself cleanly |
| F8 | ✅ | Add `tethergate backup create/inspect/restore` for state, CA/TLS material, and the local master key |
| F9 | ✅ | Add safe audit retention with an HMAC-protected pruning anchor; keep the newest 1,000 entries |
| F10 | ✅ | Add installer preflight for systemd, Python 3.10, required tools, architecture, OS release, and `--uninstall` |
| F11 | ✅ | Separate the MCP and admin control sockets and document the dedicated-user host boundary |
| F12 | ✅ | Add lifecycle/update controls to the `/tethergate` TUI, slash command, RPC service, and tests |
| F13 | ✅ | Add regression tests for renewal, retire/rename, update/rollback, audit retention, backup, and uninstall |
| F14 | ✅ | Run full Python/Node/ruff/compileall checks and rebuild the Docker image |
| F15 | ✅ | Re-enroll a real node with the new versioned installer and verify update, rollback, certificate/status, and uninstall |
| F16 | ✅ | Write fleet deployment/hardening/backup/upgrade runbooks and update README/ARCHITECTURE/SECURITY/COMMAND-POLICY |
| F17 | ✅ | Commit and push each logical unit, then record live verification evidence |

## Fleet Readiness Live Verification — 2026-12-01

- `pytest`: full suite passes; Node plugin tests **53/53**; ruff/compileall clean.
- Docker image rebuilt and Compose container healthy; `/healthz` reports
  `nodes_active: 1`, `nodes_online: 1`, `certs_expiring_30d: 0`,
  `audit_retention_days: 90`.
- Versioned installer was applied to the real node (`/opt/tethergate-agent/current`
  points at `releases/0.3.0`).
- `node update node-c` created and activated `releases/0.3.0-00b891a2`; the
  release was live and the agent reconnected. `node rollback node-c` restored
  `releases/0.3.0` and the agent stayed online.
- `node uninstall node-c` removed the systemd unit, `/opt/tethergate-agent`, and
  `/etc/tethergate-agent`; the unit became `inactive`/`not-found`.
- A fresh per-node enrollment (`node-d`) installed the versioned layout from
  scratch, enrolled over pinned HTTPS, and started under systemd.
- `node rename node-d node-c` succeeded after retiring the old record; the retired
  row remains as `node-c.retired-<id>` and the original name is active again.
- MCP live calls returned the node list, executed `uname -a`, refused `rm -rf /`
  with the protected-path rule, and the audit chain verified valid.

## Automatic Agent Rollouts — 2026-12-01

- Added `tethergate/auto_update.py`: new server bundles are scheduled after a
  configurable delay, then rolled out canary-first with a stop-on-failure policy.
- Local preflight checks bundle size/checksum, exact member set, embedded version,
  Python syntax, and the systemd unit's `current` release path.
- Rollout is blocked when the audit chain is invalid; the first update is held until
  the canary reconnects with the new agent version.
- Added persisted pause/resume/run-now controls. `TETHER_AUTO_UPDATE=off` is a hard
  lockout; `TETHER_AUTO_UPDATE_DELAY_SECONDS` defaults to six hours and
  `TETHER_AUTO_UPDATE_STAGGER_SECONDS` defaults to 60 seconds.
- Added `/tethergate auto status|pause|resume|run`, the `tethergate auto` CLI, the
  standalone web Overview panel, and RPC/service wiring.
- Added `tests/test_auto_update.py` and `tests/test_bundle.py`, plus web and server
  control tests. Full suite: **251 tests**; Node plugin **58/58**; ruff, compileall,
  and `git diff --check` clean.
- Deployed 0.4.0 to the live container. `/healthz` reports six active nodes online;
  the web Overview reports `auto_update.state=waiting`, preflight `ok`, target
  `0.4.0:f9c6050e47a048e4`, and five pending nodes with a six-hour eligible delay
  after `node-c` was manually updated to 0.4.0.
- Agents now report `agent_bundle` from a marker written by the update installer, so
  a same-version code change still triggers a rollout. Existing agents without the
  marker are updated when their version changes, then report the marker thereafter.
- A successful manual rollback pauses automatic updates automatically, preventing
  the next scheduled pass from reinstalling the release that was just backed out.

## UI notes

- The daemon gate is complete and does not depend on the plugin. A missing menu cannot
  grant access; a caller without a grant is denied.
- Authorization is permission-gated in the plugin: every grant/revoke/node/default RPC
  calls `ctx.permission.assert`, and a permission hook forces **ask** for
  `tethergate.*` even when agent rules would auto-allow.
- Local shell commands are not inspected; the immutable command policy and tripwire
  apply only to commands sent through the MCP server (`remote_node_exec`).
- TUI: `/tethergate` uses `ctx.ui.router.current()`, `ctx.ui.dialog.select/confirm`,
  and `ctx.keymap.layer`, mirroring DCP's V2 TUI pattern. It also enrolls/revokes
  nodes. No footer pill yet.
- Web/Desktop: `/tethergate` with no arguments prints the full command list like
  `--help`; `/tethergate status` shows the current session's access.
- Web/Desktop: the server plugin registers `/tethergate` as a server command, so it
  works without browser GUI plugin loading. Browser GUI panels are still experimental
  upstream (OpenCode 2.4.x); do not depend on them.
- The plugin service is unit-tested with a fake CLI runner; setup.js has a fake
  OpenCode context test covering forced-ask permission, denied approval, command RPC,
  node enrollment. Live dialog/permission rendering still requires a real terminal.
- Real plugin load was verified with `opencode run --standalone` in a temporary project:
  OpenCode logged `loading plugin ... tethergate/opencode-plugin`, loaded `setup.js`,
  and produced no plugin error. The local model endpoint was unavailable, so no model
  turn ran; the permission dialog itself still needs a live TUI check.
- This sprint: **16/16 Node tests**, pytest/ruff/compileall clean, Docker
  `tethergate:0.3.0` rebuilt, Compose config valid, image runs as uid 10001.

## Fleet install — 2026-11-30

- Added reusable `fleet_tokens` (SHA-256 hashes, TTL, max uses, revocation, label).
- `tethergate fleet add` / TUI **Create fleet installer…** produces one generic
  one-liner: `curl ... /fleet/install/<token> | sudo bash`.
- Generic installer derives the node name from `hostname -s`; the server appends a
  suffix on collision. `POST /fleet/enroll/<token>` signs a separate client cert for
  each node and counts the use.
- Fleet token guarded downloads and installer script use the same pinned HTTPS channel.
- Existing per-node one-time token flow is unchanged.
- Live test: created a fleet token, fetched `/fleet/install`, enrolled two synthetic
  hostnames (`fleet-test-node`, `fleet-test-node-32cb-1`), verified node records, then
  revoked both test nodes and the fleet tokens. `node-a` remained online and unchanged.
- Tests: fleet store lifecycle, multi-node HTTP enrollment, CLI JSON, TUI/RPC tests.
- Final: full pytest/ruff/compileall clean; Node 22 tests pass; Docker rebuilt and
  recreated; `node-a` reconnected; MCP connected.

## Full-access tripwire — 2026-11-30

- Shells, interpreters, git, Docker, build tools, remote shells, and wrappers are
  allowed again. Direct disk/boot/protected-tree commands remain hard-denied.
- Added `tripwire.py`; server precheck and node agent both scan for payloads hidden in
  `bash -c`/`bash -lc`, interpreter code, `sudo`/`timeout` wrappers, `find -exec`,
  Docker host mounts/privileged flags, protected redirects, and pipes into shells.
- Tripwire does not execute the command; it quarantines the node, closes the agent
  connection, writes an audit entry, and returns a timeout/unknown result to the
  session.
- Added `quarantined` node status, `node reset` CLI, `/tethergate node reset`, TUI
  **Re-enable a quarantined node…**, and permission-gated `nodeReactivate` RPC.
- Live node-a: `bash -lc 'echo ok'`, `python3 -c 'print(42)'`, `git status`, and
  `docker ps` were allowed; `bash -lc 'rm -rf /'`, `shutil.rmtree("/")`,
  `docker run -v /:/host`, and `sudo rm -rf /etc` tripped.
- Live server test: `bash -c 'rm -rf /'` returned a timeout/unknown result, node became
  `quarantined`, `node reset` re-enabled it, and the agent reconnected.
- Full pytest, ruff, and Node tests pass (20 Node tests). Docker rebuilt/recreated;
  agent policy and tripwire redeployed.

## Policy retarget — 2026-11-30

- Removed over-broad denials of normal administration: service management, package
  removal/install, tar/zip/compression, fallocate, setcap, fuser, mounts, firewall,
  sysctl, reboot, userdel -r, and logrotate with system configs.
- Kept only irreversible disk/boot/protected-tree destruction as the immutable floor.
- Kept shells/interpreters/wrappers/build tools/remote shells/container runtimes
  denied because they can hide arbitrary commands from the floor.
- Fixed bypasses found on node-a: `systemctl kill tethergate-agent`, negative
  kill targets, old-style `tar xzf`/`xf`, `wget --config`/`-e output_document`,
  `fallocate` into `/etc`, `setcap` on protected binaries, and
  `update-alternatives` repointing trusted binaries.
- Live node policy cases: 52 evaluated; all expected decisions passed after treating
  `zip` as absent on the node.
- Full pytest + ruff + Node tests pass; Docker image rebuilt and recreated; agent
  policy redeployed.

## Verification — v0.3.0 rename

- Python: `99 passed`; `ruff check tethergate tests` clean; `python -m compileall` clean.
- Node plugin: syntax checks clean; `node --test` 4/4 passed.
- Docker: `tethergate:0.3.0` built; image runs as `uid=10001(tether)`; healthcheck and status pass.
- Compose: `TETHER_BIND=127.0.0.1 docker compose config` validated.
- Real node `node-a` over an SSH reverse tunnel: one-command installer created
  `/etc/tethergate-agent` and `/opt/tethergate-agent`, systemd
  `tethergate-agent.service` is active, agent `0.3.0` connected over mTLS.
- Remote execution: `uname -a` (Linux node-a 7.0.0-43-generic), `id` (`uid=0(root)`),
  `systemctl is-active tethergate-agent` (`active`), and `rm -rf /` denied by the
  protected-path rule.
- Session gate: MCP `remote_node_exec` succeeded with a granted session
  `ses_realtest1234` and was refused without `_meta` session id.
- Audit: hash chain valid with 14 entries; revocation made the node offline and
  subsequent exec failed with `node realnode is revoked`.
- Cleanup: agent service disabled/removed, `/opt/tethergate-agent` and
  `/etc/tethergate-agent` removed; node reported clean. Reverse tunnel/container
  removed.
- GitHub repo renamed to `peva3/tethergate` (private) and metadata updated.

## Core Sprints (completed)

| # | Status | Description |
|---|--------|-------------|
| 1 | ✅ | Scaffold private repo, project metadata, TODO, architecture notes |
| 2 | ✅ | Security primitives: private-bind enforcement, TLS CA/certs, at-rest crypto, token hashing |
| 3 | ✅ | Immutable command hard-floor policy (no shell, no interpreters, disk/system protection) |
| 4 | ✅ | Encrypted SQLite state: nodes, single-use enrollment tokens, hash-chained audit log |
| 5 | ✅ | Server daemon: pinned HTTPS installer/enrollment, mTLS agent control channel, Unix control socket |
| 6 | ✅ | MCP stdio bridge: `remote_list_nodes`, `remote_node_exec`, `remote_policy_check`, `remote_audit_tail` |
| 7 | ✅ | Node agent + one-command curl installer + systemd unit + automatic enrollment |
| 8 | ✅ | Tests: unit, policy bypass cases, TLS rejection, token replay/expiry, end-to-end agent exec |
| 9 | ✅ | Docker image + compose (host network, private bind only, non-root, read-only rootfs) |
| 10 | ✅ | Documentation: quick start, OpenCode config, Tailscale/LAN security model, command policy |
| 11 | ✅ | Real-node test: systemd, mTLS, remote exec, denials, audit chain, revocation |
| 12 | ✅ | Final hardening review, lint/type checks, full test run, push |

## Notes

- **Threat model:** OpenCode models are untrusted tool callers. The MCP server is a local
  privilege boundary; node agents are the authoritative policy enforcement point.
- **No model authorization:** MCP tools cannot grant, revoke, enroll, or re-key nodes.
  Those actions exist only as permission-gated OpenCode plugin RPCs; every change
  forces a human **Ask** prompt. The admin CLI remains for tests/break-glass but is
  blocked for model shell tools.
- **Transport:** HTTPS with SPKI pinning for bootstrap; mutual TLS for persistent agent
  channels; private-address bind validation; wildcard/public binds are refused.
- **At rest:** CA private key is encrypted with a master key; audit command/result
  payloads are encrypted; enrollment tokens are stored as SHA-256 hashes only.
- **Execution:** commands are parsed and executed without a shell. Shells and language
  interpreters are denied so the hard floor cannot be trivially bypassed. This is an
  accident/rogue-agent barrier, not an OS sandbox.
- **Test node:** `node-a` from `the test credentials file` (Ubuntu 26.04, systemd, Tailscale,
  passwordless sudo). The last full test installed over Tailscale, verified systemd,
  mTLS, remote exec, policy denial, audit, and revocation, then uninstalled the agent.


## Fleet Readiness Verification — 2026-12-01

- `pytest -q`: **226 tests** pass; Node plugin: **53/53** pass; ruff, compileall, and shell syntax checks clean.
- Docker image rebuilt; Compose container healthy; `/healthz` reports
  `{"ok":true,"nodes_active":1,"nodes_online":1,"certs_expiring_30d":0,"audit_retention_days":90}`.
- Master key moved out of the data volume into the 0600 host `.env`; the server continued
  using the same CA and the existing node reconnected.
- Real node `node-a` re-enrolled through the versioned installer:
  `/opt/tethergate-agent/current -> releases/0.3.0`, systemd active.
- Live update through the OpenCode `/tethergate` flow created
  `releases/0.3.0-00b891a2`, swapped `current`, and reconnected the agent. Rollback swapped
  `current` back to `releases/0.3.0` and reconnected.
- Remote `node uninstall` removed the unit, `/opt/tethergate-agent`, and
  `/etc/tethergate-agent`; the agent was then re-enrolled as `node-d` from a fresh
  versioned install. The server record was retired and the fresh node renamed to
  `node-c`, leaving `node-c.retired-4bec1d01` as an audited tombstone.
- Code committed as `27e34e7` and pushed to `origin/main`.
- MCP live calls through the OpenCode session listed the node and executed
  `uname -a`; `rm -rf /` was denied by the node/session floor and the audit chain
  verified valid.

## Tailscale Cutover — 2026-12-01

- Server `TETHER_BIND` and `TETHER_PUBLIC_HOST` now use the Tailscale address
  `100.64.0.10`; the old LAN-only bind no longer listens.
- The existing test node's `/etc/tethergate-agent/agent.json` now points at
  `100.64.0.10:8788`, stays mode `0600`, and reconnects successfully.
- `/healthz` over Tailscale reports `nodes_online: 1`.
- A live fleet installer created through `/tethergate` printed
  `https://100.64.0.10:8787/...`, proving fleet URLs use `TETHER_PUBLIC_HOST`.
- Added a regression test asserting fleet installers use `public_host`, not the
  LAN bind address. The temporary test installer was revoked.
- Fixed the `/tethergate fleet revoke` schema failure by removing the unsupported
  `pattern` keyword from the plugin RPC schema; id validation remains in the
  service and command layers.

## Standalone Web UI — 2026-12-01

- Added `tethergate/web.py`, a stdlib-only HTTP UI backed by the existing admin
  Unix socket. The browser never receives `TETHER_CONTROL_CAPABILITY`.
- Disabled by default. `TETHER_WEB_PORT=0` keeps it off; `TETHER_WEB_BIND`
  defaults to `127.0.0.1`; `TETHER_WEB_TOKEN` is required for non-loopback binds.
- Serves Overview, Nodes, Fleet installers, Session grants, and Audit views from
  `tethergate/webui/` with strict same-origin headers and no external assets.
- Added `tests/test_web.py` covering bind/token validation, bearer auth, control
  mapping, static serving, action whitelisting, and destructive-action confirmation.
- Packaging, Compose, `.env.example`, and the Dockerfile now include the web UI
  port and assets. Full suite: **235 tests** pass.

## Node/Fleet Deletion and IP Visibility — 2026-12-01

- `nodes.list` now includes `connected_ip`, the peer address of the live mTLS
  connection. The web node table shows it as an **IP** column; offline nodes show
  `—`. This is the Tailscale address when the agent connects over Tailscale.
- Added `nodes.delete` / `Store.delete_node`: removes the node row, expires any
  unused enrollment token for its name, and removes it from session grants. The
  audit chain keeps the `node_delete` requested/ok entries.
- Added `fleet.delete` / `Store.delete_fleet_token`: permanently removes a fleet
  installer row instead of only marking it revoked.
- Web UI: Delete buttons on every node row (including retired tombstones) and on
  every fleet installer; both require browser confirmation. `DELETE` is also
  available through the admin socket with the control capability.
- Added store and web tests for permanent deletion, confirmation enforcement,
  and the connected-IP field. Full suite: **235 tests**; Node plugin **53/53**.
- Live verification: the web node table reported Tailscale addresses for six
  online nodes (for example `node-c` at `100.64.0.11`); a temporary fleet
  installer was created and permanently deleted through the web API; the audit
  chain remained valid with 302 entries.

## Automatic Certificate Renewal — 2026-12-01

- Node client certificates are now valid for 180 days and renew inside the final
  30 days. The agent checks every six hours in its live loop, so a long-lived
  connection no longer waits for a reconnect to renew.
- Renewal now rotates the private key: the agent generates a fresh P-256 key and
  CSR, sends it over the authenticated mTLS channel, and the server validates and
  signs it with the existing CA.
- The server stages the renewed fingerprint and promotes it only when the node
  reconnects with the new certificate. A lost renewal response therefore leaves
  the old certificate active instead of locking the node out.
- The agent installs the new key and certificate as a recoverable pair, validates
  that they match, keeps `.prev` files, and restores the previous pair if startup
  finds a mismatched credential. Certificate renewal never requires cron, a
  systemd timer, or manual operator action.
- Older agents that do not send a CSR remain supported through the same-key
  hello renewal path; new agents skip that path to avoid a second rotation.
- Added store tests for staged activation and the lost-response case, crypto tests
  for 180-day issuance, and agent tests for pair validation and recovery. Full
  suite: **235 tests**; Node plugin **53/53**; ruff and compileall clean.
- Live deployment: container rebuilt; six nodes online. `node-c` updated through
  the OpenCode UI to `releases/0.3.0-7c765352` and reconnected. Existing nodes keep
  their current 365-day certificates until the final 30 days, then renew with key
  rotation; new enrollments get 180-day certificates. Commit: `a736e41`.

## Scheduled Backup Scope — host-side, not automated in-app

- Goal: once a week, archive the Tethergate config/state and node inventory to
  `opencode-plugin/backups/`, keep the newest 6, and delete the oldest first.
- Recommended implementation: a host `systemd` timer running
  `scripts/backup.sh opencode-plugin/backups`, reusing the existing encrypted
  `tethergate backup create` archive. The archive already contains the SQLite
  state, CA/TLS material, and the local master key when present.
- Retention: sort `tethergate-backup-*.tar.gz` by name/time, remove all but the
  newest 6 after each successful run. Use `umask 077`, mode `0600` files, and a
  `0700` backup directory.
- Security: the archive is as sensitive as the running server. Add
  `opencode-plugin/backups/` to `.gitignore`, never commit it, and keep the host
  filesystem access limited to the operator.
- Open decisions: exact timer time/day, whether to use the existing encrypted
  archive or a separate small JSON export, and whether to support restore from
  the web UI. Recommend the encrypted archive plus a documented CLI restore.

## Web UI Session Picker — 2026-11-30

- The web UI Sessions tab now loads OpenCode sessions from the local OpenCode API
  (`TETHER_OPENCODE_URL`, default `http://127.0.0.1:4096`) via authenticated HTTP
  Basic `TETHER_OPENCODE_USERNAME` / `TETHER_OPENCODE_PASSWORD`.
- `GET /api/opencode/sessions` is protected by the Tethergate web token and returns
  only `id`, `title`, `agent`, `parentID`, `directory`, and `updated`; the OpenCode
  password never reaches the browser.
- The grant form uses a session drop-down with a manual-id fallback and a live
  multi-select of active nodes; All nodes still disables the node picker.
- Live verification: the endpoint returned **200 sessions** with valid ids, and the
  running container includes the three `TETHER_OPENCODE_*` environment keys.
- Tests: `tests/test_web.py` **7/7**; Node plugin **58/58**; ruff, compileall, and
  JavaScript syntax checks clean.

## Web UI Session Picker — 2026-11-30

- The Sessions page grant form now loads OpenCode sessions from the local API and
  presents them as a dropdown; manual session-id entry remains available as a fallback.
- Active nodes are shown in a live multi-select list. The All nodes checkbox disables
  the node picker and grants the full active set.
- Added authenticated `GET /api/opencode/sessions`; the server calls OpenCode with
  HTTP Basic auth, maps only id/title/agent/parent/directory/updated, and never sends
  the OpenCode password to the browser.
- Config: `TETHER_OPENCODE_URL`, `TETHER_OPENCODE_USERNAME`, and
  `TETHER_OPENCODE_PASSWORD`. If the password is absent, the picker reports a clear
  error and the manual session field remains usable.
- Live verification: the recreated 0.4.0 container has the OpenCode env keys (names
  checked only), the web UI is healthy on `100.64.0.10:8789`, and the authenticated
  proxy returned 200 with 200 sessions.
- Verification: **254 Python tests**, **58/58 Node tests**, ruff/compileall/JS syntax
  and `git diff --check` clean.

## Public Repository Preparation — 2026-12-01

- MCP stdio `exit code 137` was traced to a container restart killing the
  `docker exec` child, not a bridge crash. Reconnecting the per-location MCP
  connection restored all four tools; no Tethergate code change was required.
- Current-tree scrub replaced internal node names, Tailscale/LAN addresses, and
  local credential paths in tests and the verification log with generic values.
- Added `CODE_OF_CONDUCT.md`, `SUPPORT.md`, `AGENTS.md`, `.editorconfig`,
  `.gitattributes`, `.github/CODEOWNERS`, issue forms, and a pull-request template.
- Hardened `.gitignore` for `.env.*`, `.npmrc`, `.pypirc`, SSH keys, archives,
  logs, coverage, and editor state while keeping `.env.example` tracked.
- Final verification and public visibility are recorded in the release commit.

### Public release verification

- Repository made public at <https://github.com/peva3/tethergate> after a full
  history rewrite removed internal node names and private addresses; a backup
  bundle was retained outside the repository.
- Published GitHub release <https://github.com/peva3/tethergate/releases/tag/v0.4.0>.
- Python: **238** non-integration tests plus **16** server-integration tests passed;
  Node plugin: **58/58**; ruff, compileall, and `git diff --check` clean.
- GitHub description, topics, issues, discussions, private vulnerability reporting,
  secret scanning, and push protection are enabled.

## Public Repository Published — 2026-12-01

- Repository is public at <https://github.com/peva3/tethergate> with description,
  topics, issues, discussions, private vulnerability reporting, secret scanning,
  and push protection enabled.
- GitHub Release `v0.4.0` is published:
  <https://github.com/peva3/tethergate/releases/tag/v0.4.0>.
- History was rewritten to remove internal node names, Tailscale/LAN addresses,
  and local credential paths; a fresh clone of `main` contains **47 commits** and
  none of the audited identifiers.
- Final verification: **238 non-integration Python tests**, **16 integration tests**,
  **58/58 Node plugin tests**, ruff, compileall, shell syntax, and `git diff --check`.

## Hardening Release 0.4.1 — 2026-11-30

- Multi-agent security, logic, and regression sweep completed. Fixed deterministic
  agent bundle gzip output, failed-canary resume, all-offline rollout completion,
  pause persistence, certificate restore fallback, installer bundle marker, and
  transactional node mutations.
- Added per-row audit HMACs plus keyed head/count/anchor state, migration from schema
  v4, and tamper/truncation tests; upgraded `cryptography` from 46.0.3 to 50.0.2.
- Hardened the command policy and tripwire against package-manager option bypasses,
  archive source deletion, attached extraction destinations, awk/gawk/mawk command
  execution, debugger launchers, privilege persistence, sysctl/nft config injection,
  and regex kill patterns.
- Web UI: IPv6 binds, mandatory token when enabled, retire/reset action matrix,
  revoke confirmation, visible failed update/uninstall results, and `connected_ip`.
- Plugin: declared RPC errors surface real messages and permission declines, TUI
  slash arguments execute, and `connected_ip` reaches the status output.
- Admin-role control reads now require the control capability; the MCP role remains
  allowlisted and capability-free.
- Verification: **293 Python tests** (core plus integration) pass, **62/62 Node
  plugin tests** pass, ruff/compileall/shell syntax/JS checks clean.
- Live container rebuilt as `tethergate:0.4.1`; `/healthz` reports version 0.4.1,
  six active nodes, three online, zero certificates expiring in 30 days.
- Live audit chain valid with **422 entries** after schema v5 migration; all rows
  carry HMACs. Auto-update target is stable at `0.4.1:ad84fcd812343e5e`, waiting
  for the six-hour delay with `aptai2` pending.

## Guard Scope Fix 0.4.2 — 2026-12-01

- Removed the plugin's local `tool.execute.before` and `shell.create.before` hooks.
  Tethergate command policy and tripwire now apply only to commands sent through the
  MCP server's `remote_node_exec` path, as requested.
- Local `docker exec`, `docker run`, `docker create`, `docker compose exec/run`,
  `docker exec … tethergate mcp`, and `python -m tethergate mcp` are no longer
  intercepted or reported as Tethergate access changes.
- Access changes remain permission-gated through `/tethergate`; the daemon still
  enforces session grants, the control capability, and the node hard floor.
- Removed `opencode-plugin/guard.js` and its tests; approval metadata moved to
  `opencode-plugin/approval.js`.
- Verified: **293 Python tests** pass, Node plugin **56/56** pass, ruff/compileall/
  shell/JS checks clean, and `npm pack --dry-run` includes 10 files at 0.4.2.

## 0.5.0 Feature Release

Goal: ship the eight selected gaps as one tested, documented, audited release.
Every task must include tests, docs where behavior is user-visible, and a live
verification step before the release is tagged.

### Batch A — Observability, audit access, idempotency

| ID | Status | Task |
| --- | --- | --- |
| A1 | ✅ | Add `tethergate/metrics.py`: thread-safe counters/histograms for exec, bulk exec, file transfer, policy denials, tripwire hits, online/offline transitions, updates, cert expiry, and freeze state |
| A2 | ✅ | Expose metrics as Prometheus text on `/metrics` (HTTPS and web UI) and include a compact summary in `/healthz` and `status` |
| A3 | ✅ | Add per-request trace IDs to exec/bulk/file audit records and logs |
| A4 | ✅ | Add audit filters by node, session, actor, action, outcome, and time range to the store, control API, CLI, and web API |
| A5 | ✅ | Add audit export as JSON and CSV with the same filters, bounded row counts, and no decrypted payload leakage beyond the requested export |
| A6 | ✅ | Add an optional append-only audit sink (HTTP webhook and/or syslog) with timeout, retry/backoff, failure audit, and no blocking of command paths |
| A7 | ✅ | Add idempotency keys to `remote_node_exec`: persist request id, node, command hash, state, and result; return the stored result on duplicate requests; reject conflicting reuse |
| A8 | ✅ | Expose idempotency request IDs in MCP results and audit; add expiry/retention for idempotency records |
| A9 | ✅ | Add unit, integration, and concurrency tests for metrics, filters, exports, sink failures, and duplicate execution |

### Batch B — Fleet operations and safety controls

| ID | Status | Task |
| --- | --- | --- |
| B1 | ✅ | Add node labels (validated key/value JSON) with store schema migration, list/filter support, rename/label controls, and audit entries |
| B2 | ✅ | Add group selection by label and `remote_bulk_exec` with per-node grant checks, concurrency cap, per-node timeout, and aggregated results |
| B3 | ✅ | Extend session grants to label/group selectors while preserving deny-by-default and explicit-node semantics |
| B4 | ✅ | Add audited file transfer: `remote_get_file` and `remote_put_file` with allowlisted roots, size caps, SHA-256 checks, atomic writes, and no shell |
| B5 | ✅ | Add agent `file_get`/`file_put` protocol handling, path containment checks, temp-file cleanup, and safe permissions |
| B6 | ✅ | Add a persisted global freeze with audited enable/disable, capability-gated control, CLI, `/tethergate`, web UI, and status/health display |
| B7 | ✅ | Enforce freeze before exec, bulk exec, and file transfer; return a clear refusal and audit the attempt |
| B8 | ✅ | Add tests for labels, groups, bulk grants, file path escapes, size limits, checksum mismatches, freeze enforcement, and audit coverage |

### Batch C — MCP metadata, inventory, and surfaces

| ID | Status | Task |
| --- | --- | --- |
| C1 | ✅ | Add MCP tool annotations (`title`, `readOnlyHint`, `destructiveHint`, `idempotentHint`, `openWorldHint`) to all existing and new tools |
| C2 | ✅ | Add node inventory facts: OS, kernel, architecture, uptime, CPU count, memory, disk, and capability flags collected at hello/heartbeat |
| C3 | ✅ | Persist facts in the store, expose them in `nodes.list`, CLI, status, and the web node table/detail view |
| C4 | ✅ | Update web UI for audit filters/export, labels/groups, bulk exec, file transfer, freeze, metrics summary, and facts |
| C5 | ✅ | Update `/tethergate` help, TUI menu, RPC/service, and CLI for every new command and refusal path |
| C6 | ✅ | Update README, STARTUP, SECURITY, ARCHITECTURE, COMMAND-POLICY, FLEET, OPENCODE, CHANGELOG, and TODO with the 0.5.0 behavior and limits |
| C7 | ✅ | Add static/JS/Node/Python tests covering tool annotations, facts rendering, help output, and new UI actions |

### Validation and release

| ID | Status | Task |
| --- | --- | --- |
| V1 | ✅ | Run full Python core and integration suites, Node tests, ruff, compileall, shell syntax, JS syntax, and `git diff --check` |
| V2 | ✅ | Rebuild Docker as 0.5.0; verify schema migration, `/healthz`, `/metrics`, audit verification, freeze, and node reconnect |
| V3 | ✅ | Run three independent read-only sweeps (security, logic/concurrency, bugs/regressions); verify and fix every confirmed finding |
| V4 | ✅ | Repeat full tests and live verification after sweep fixes; record evidence in this file |
| V5 | ✅ | Bump server, Python package, plugin, Docker image references, and CHANGELOG to 0.5.0 |
| V6 | ⬜ | Commit and push logical units; publish `opencode-tethergate@0.5.0` to npm; tag `v0.5.0` and create the GitHub release |


## 0.5.0 Feature Build — 2026-12-01

- Added Prometheus metrics, gauges, and a metrics summary in `status`/`/healthz`.
- Added audit filters, JSON/CSV export, and an asynchronous HTTP audit sink with
  bounded queueing and delivery counters.
- Added idempotency reservations for `remote_node_exec`; replays return the original
  result and conflicting reuse is refused.
- Added node labels, label-selected session grants, and `remote_bulk_exec` capped at
  20 nodes with per-node policy, grant, tripwire, and freeze checks.
- Added `remote_get_file`/`remote_put_file` with allowlisted roots, credential and
  account-store denials, a 512 KiB cap, SHA-256 verification, and atomic writes.
- Added a persisted global freeze blocking exec, bulk exec, and file transfer.
- Added MCP annotations to all eight tools and node inventory facts.
- Added `/tethergate freeze`, `/tethergate node labels`, CLI `freeze`,
  `node labels`, `audit search`, `audit export`, web audit filters/export, bulk
  execution, file transfer, labels, and inventory display.
- Verified live on `aptai2` running agent 0.5.0: inventory facts, label-selected
  bulk exec, 25-byte file put/get with matching SHA-256, freeze refusal, and freeze
  release all succeeded. The binary was removed after the check.
- Verification at this point: **300 Python tests**, **59 Node tests**, ruff,
  compileall, JS syntax, and `git diff --check` clean.

### Post-sweep hardening — 2026-12-01

- Security, logic/concurrency, and bug/regression sweeps were run independently.
  Confirmed findings were fixed: MCP role/actor and grant scoping, replay rechecks,
  credential-path and `O_NOFOLLOW` file protections, audit-sink HTTPS/redirect and
  credential checks, bounded metrics, token-gated `/metrics`, schema v7 audit
  `session_id` authentication, idempotency expiry and denial abandonment, MCP
  audit-search scoping, larger control responses, web control timeouts, bulk
  results rendering, plain-HTTP file uploads, sink drain, file error auditing,
  fail-closed freeze/labels, paginated audit export, MCP error flags, and web
  session-revoke errors.
- Final verification after fixes: **312 Python tests** (core + integration),
  **60 Node tests**, `ruff`, `compileall`, shell/JS syntax, and
  `git diff --check` clean.
- Docker was rebuilt as `tethergate:0.5.0` and force-recreated. `/healthz` reports
  version 0.5.0, 6 active / 6 online, and `frozen: false`; the live DB migrated to
  **schema 7** with `audit.session_id` and `entry_hmac`, 0 empty row HMACs, and
  `audit verify` reporting a valid 499-entry chain.

## Session File-Transfer Permissions — 0.6.0

Goal: replace the implicit "any granted node can transfer files" rule with an
explicit per-node file-transfer permission that operators set from the Sessions
page, and turn the Sessions page into a click-to-edit popup.

| ID | Status | Task |
| --- | --- | --- |
| F1 | ✅ | Schema v8: add `session_grants.file_node_ids` (JSON list) with migration and fail-closed default |
| F2 | ✅ | Store: accept, validate, preserve, and report per-node file permissions; clean them on node removal; add `session_can_file` |
| F3 | ✅ | Server: pass file nodes through `sessions.grant`, audit them, and deny MCP file transfer when the node is not file-enabled |
| F4 | ✅ | Web API + CLI: accept `file_nodes` / `--file-node`, show file-enabled nodes in `session list` |
| F5 | ✅ | Web UI: click a session row to open an edit popup with access and file-transfer checkboxes per node |
| F6 | ✅ | Tests: store, server integration, MCP denial, web payload, migration |
| F7 | ✅ | Docs: README, SECURITY, OPENCODE, FLEET, CHANGELOG, TODO evidence |
| F8 | ✅ | Bump to 0.6.0, rebuild Docker, live verification |
| F9 | ✅ | Commit, push, publish `opencode-tethergate@0.6.0` to npm |

### Evidence

- Schema is **v8**; `session_grants.file_node_ids` defaults to `[]`, and the
  migration adds it closed for every existing grant.
- `file_nodes` must be a subset of the session's access grant. All-nodes grants
  store an explicit selection, so newly enrolled nodes are not file-enabled.
- Omitting `file_nodes` on re-grant preserves the current file list (filtered to
  still-granted, active nodes); sending `[]` clears it.
- MCP `remote_get_file`/`remote_put_file` deny a node without the permission,
  audit `rule=file-access`, and the error reaches the tool as `isError`.
- The web UI Sessions table lists **Access**, **Nodes**, and **Files**; clicking a
  row opens a popup with per-node Access and Files checkboxes. The old inline
  grant form is gone.
- `session list` and `access show` report file-enabled nodes; `session grant`
  supports `--file-node` and `--no-file-transfer`.
- Verification: **318 Python tests** and **61 Node tests** pass; ruff, compileall,
  shell/JS syntax, and `git diff --check` are clean.
- Docker `tethergate:0.6.0` rebuilt and healthy; `/healthz` reports version 0.6.0.
  The live DB migrated to **schema 8** with `session_grants.file_node_ids`, and the
  two existing grants are fail-closed (`[]`). A web-API grant/revoke round trip
  returned `file_node_names`, and the served page contains the popup markup with no
  old inline grant form.
- `opencode-tethergate@0.6.0` is published and verified as npm `latest`; a clean
  registry install smoke test passed.

## Rust Agent Rewrite — implemented and released (0.6.4)

Goal: run on non-Debian appliances (OpenWrt routers, Buildroot images) from a
single static binary with no Python, libc, package-manager, or `openssl` CLI
dependency. The binary detects the platform, installs an init service, enrolls,
and phones home. Scope is the **agent only**; the server, web UI, and MCP tools
stay in Python.

Locked decisions:

- Rust, statically linked against musl: `aarch64-unknown-linux-musl`,
  `armv7-unknown-linux-musleabihf`, `x86_64-unknown-linux-musl`. Add mips only
  if a real target appears.
- Explicit `install` / `uninstall` / `status` / `doctor` subcommands. No silent
  persistence; `run --foreground` stays available for testing.
- Platform profiles: `debian`, `openwrt`, `buildroot-kvm`, `unknown`. `unknown`
  is fail-closed: no exec until an operator sets a profile.
- The Python agent stays the default on Debian/Ubuntu until policy parity is
  proven by a shared conformance corpus.
- Flint 3 is the tier-1 router target. RM1 is runtime-capable today (Python 3.12,
  writable overlay) and an observed recovery image flash preserved `/userdata` and
  the overlay; overlay-formatting updates remain unverified.
- On BusyBox/Buildroot images, install through an `/etc/init.d/S99` script (or the
  kvmd user-script hook) and never through `/etc/rc.local` or `/etc/crontabs/root`:
  the vendor overlay-cleanup script deletes those paths when its IOC is present.
- On RM1, keep the binary, config, and certs under `/userdata/tethergate` and
  autostart through a symlink in `/etc/kvmd/user/scripts`. An observed recovery
  image flash skipped `userdata` and preserved the overlay; an overlay-formatting
  update would still erase the hook, so `install` must be re-creatable.

### Phase R0 — Evidence and contracts

| ID | Status | Task |
| --- | --- | --- |
| R1a | ✅ | Capture the RM1 probe: firmware, arch, init, mounts, clock, tooling |
| R1b | ⬜ | Capture the same probe on a Flint 3 (or confirm the equivalents from firmware docs) |
| R1c | ✅ | Recovery flash wrote parameter/uboot/boot/rootfs/oem only and skipped `userdata`, so `/userdata` and the overlay survived; overlay-formatting updates still need `doctor`/reinstall |
| R1d | ✅ | RM1 pilot: 0.6.1 installed under `S99`, rebooted, file transfer verified, then upgraded to 0.6.2 via installer and server update |
| R2 | ✅ | Freeze protocol v1 fixtures: golden JSON lines for hello, heartbeat, exec, file get/put, facts, update from the Python agent |
| R3 | ✅ | Define crate layout, MSRV, license, binary name (`tethergate-agent`), and version alignment with the server |
| R4 | ✅ | Write the ADR: Rust, static musl, platform profiles, fail-closed unknown, dual-run migration |
| R5 | ✅ | Decide cert/key storage per profile, including excluding keys from `sysupgrade` backups |

#### RM1 probe findings — 2026-12-07

- `RK_MODEL=RM1`, `RK_VERSION=V1.10.3 release1`; Buildroot **2018.02-rc3**,
  kernel **4.19.111**, **armv7l** (4x Cortex-A7, `CPU part 0xc07`, NEON/VFPv4),
  ~973 MB RAM. glibc **2.28** armhf (`ld-linux-armhf.so.3`).
- BusyBox init (`/sbin/init -> busybox`, `/etc/inittab`) with
  `/etc/init.d/rcS` running `S*` scripts. No systemd, no procd.
- Rich userland: `bash 4.4.12`, `python3 3.12.5`, `curl`, `wget`, `openssl`,
  `sha256sum`, `tar`, `install`, `jq`, `ubus`, `uci`, `tailscale 1.98.8`.
  The previous "no package manager, no Python" assumption was wrong.
- Read-only squashfs `/rom` (141 MB) with a writable overlay:
  `upperdir=/userdata/overlay/upper`, `workdir=/userdata/overlay/work`, on
  `/dev/mmcblk0p8` (1 GB, 956 MB free). `/etc`, `/usr`, `/opt`, `/root` are all
  writable through the overlay.
- `/oem` is a 187 MB ext4 config partition; `/userdata/media` is 5.8 GB exfat.
- Clock is correct and NTP runs (`S49ntp`); there is a fake-hwclock script and a
  watchdog (`/dev/watchdog0`) but no visible RTC device.
- Tailscale is up with MagicDNS resolving through connman; kvmd, dropbear, ttyd,
  nginx, and the vendor `S*` services share the box.

Implications:

- The stock installer is blocked by exactly two policy checks: `uname -m` is
  `armv7l` (not in `x86_64|aarch64|arm64`) and `/run/systemd/system` is absent.
  Every other dependency it checks is present.
- The Python agent should run unmodified on this device; `python3` is 3.12.5 and
  `ssl`, `resource`, and `platform.freedesktop_os_release()` are available.
- "Drop a binary in the bin folder" works and persists through reboot because
  `/usr` writes land in the `/userdata` overlay; `/userdata` is on a separate
  partition from the squashfs rootfs.
- BusyBox init has no service supervision for `S*` scripts. Persistence needs an
  `/etc/init.d/S99` start/stop pair plus either an `/etc/inittab` `respawn` entry
  or a wrapper loop for crash restart.
- Rust target must be `armv7-unknown-linux-musleabihf`; glibc 2.28 is irrelevant
  to a static build but confirms hard-float.

Second probe (2026-12-07):

- Python runtime is confirmed: **3.12.5** with **OpenSSL 1.1.1u**, and
  `platform.freedesktop_os_release()` returns the Buildroot dict. The stock
  Python agent has no missing runtime dependency.
- `/etc/init.d/rcS` starts `S[0-8][0-9]*` and `S9[0-8]*` sequentially, then starts
  every `S99*` in parallel and waits. An `S99tethergate` script must retry until
  the network and Tailscale are actually up; ordering against `S99tailscale` is not
  guaranteed.
- The vendor exposes `/etc/kvmd/user/scripts/S??*` through `S99custom`, with
  `start`/`stop`/`restart` dispatch. That directory is overlay-backed and is the
  cleanest supported hook if it runs as root.
- `S22overlayfs` explicitly removes `etc/rc.local`, `etc/crontabs/root`, and
  `usr/bin/netstat` from the overlay upper layer when a gl-helper IOC is present.
  Those three paths are therefore unsuitable for persistence.
- Update tooling is present: `/usr/bin/updateEngine` and `/usr/bin/update`;
  `S99_bootcontrol` runs `updateEngine --misc=now` on every boot. `/userdata`
  contains `bin`, `cfg`, `recovery`, and `update_rst.txt`, and `/oem/RkLunch.sh`
  is a vendor hook sourced by `S98_lunch_init`.
- Strong inference, still unproven: an OTA preserves `/userdata` because kvmd
  credentials and Tailscale state live in the overlay there; wiping it would log
  every user out. `update_rst.txt` living on `/userdata` supports this.
- **Reboot persistence confirmed:** an `/etc/tethergate-persist-test` marker
  written at 00:34 UTC survived a power cycle and read back intact, so the
  `/userdata` overlay is restored at boot. OTA persistence is still the open
  question (R1c).

Third probe (2026-12-07):

- `/etc/kvmd/user/scripts` does not exist yet, but `S99custom` runs
  `/etc/kvmd/user/scripts/S??*` if it does.
- `updateEngine` contains code that copies a fixed whitelist to
  `/userdata/backup_config` (`/etc/shadow`, `/etc/kvmd/override.yaml`,
  `/etc/hostname`, `/root/.ssh`, `/etc/dropbear`, `/etc/glinet`,
  `/etc/kvmd/user`, `localtime`) and a separate wipe branch
  (`rm -rf /userdata/overlay/*`). No restore code appears in its strings, and the
  observed flash preserved the overlay without using either path.
- A user-initiated OTA that formats the overlay (`-n`, `--nosaveoverlay`) would
  still lose `/opt`, `/usr/bin`, and `/etc/tethergate-agent`; `/userdata/tethergate`
  survives, and `/etc/kvmd/user` would need the unverified restore.
- `--misc=wipe_userdata` formats the data partition and removes everything; treat
  it as a factory reset. `-n` formats the overlay, `--nosaveoverlay` skips saving
  it, and `-k`/`--keep_config` keeps config.
- OTA targets are recovery, rootfs, oem, misc, and userdata; images are staged at
  `/userdata/update.img`; the firmware verification key is
  `/etc/firmware/key/public.raw`.
- `/oem/RkLunch.sh` is the media pipeline startup, not a generic boot hook.
- Recommended RM1 layout: `/userdata/tethergate/{bin,etc,log,run.sh}`, autostart via
  `/etc/kvmd/user/scripts/S99tethergate` -> `/userdata/tethergate/run.sh`. The
  script must daemonize because `rcS` waits for `S99` scripts to exit, and it
  should supervise and retry until the network is up.

Fourth probe (2026-12-07):

- `/userdata/backup_config` does not exist, and `last_log` contains only
  `LOG_DEBUG :name = backup`; there is no evidence the whitelist backup or a
  restore has run on this unit. Treat automatic post-OTA autostart as
  **unverified**.
- `/userdata` is **ext2** (`rw,relatime`), not ext4, and holds the overlay upper
  directory. It is exec-capable (`noexec` absent) but unjournaled: use atomic
  writes plus fsync, keep logs off it (tmpfs or syslog), and accept corruption
  risk on power loss.
- `overlay:/overlay` uses `lowerdir=/`, `upperdir=/userdata/overlay/upper`;
  `/userdata/media` is exfat and must stay outside file-transfer roots.
- Consequence: the supported RM1 promise is "binary, config, and overlay hook
  survive an image update that does not format the overlay"; ship `doctor`/`install`
  re-run over SSH for updates that do.

Fifth probe (2026-12-07):

- `last_log` is a **recovery flash** (`Command: "recovery"
  "--update_package=/userdata/update.img"`), not a user OTA. Its manifest lists
  parameter, uboot, boot, rootfs, oem, userdata, misc, and a zero-sized
  `backup` (`RESERVED`).
- The updater wrote only parameter, uboot, boot, rootfs, and oem; it logged
  `ingore misc.` and never wrote `/dev/block/by-name/userdata`. `rk ota success.`
  follows the oem write, so `Image/userdata.img` was skipped and `/userdata`
  (including the overlay upper directory) survived intact.
- No `backup_config` was created and no restore ran in this path.
- Conclusion: a recovery-style full-image update preserves `/userdata` and the
  overlay, so both `/userdata/tethergate` and an `/etc/kvmd/user/scripts` hook
  survive it. An update that formats the overlay, or `--misc=wipe_userdata`,
  still removes them; keep `doctor`/reinstall as the fallback.

Implementation progress (2026-12-07):

- `templates/install.sh` detects systemd vs BusyBox and installs the Python agent on
  the RM1 layout (`/userdata/tethergate`, `/etc/kvmd/user/scripts/S99tethergate`,
  POSIX supervisor, `/run` PID fallback). `TETHER_INSTALL_DRY_RUN=1` prints the plan.
- `tethergate/policy.py` now denies `sysupgrade`, `mtd`, `firstboot`, `jffs2reset`,
  `fw_setenv`, `flash_erase`, `flash_eraseall`, `ubiformat`, `nandwrite`, `opkg`, and
  `uci`, protects `/userdata`, and blocks `/dev/mtd` redirects.
- Tests: 161 policy tests, BusyBox installer markers, full Python suite green.
- Live RM1 install, reboot autostart, and file transfer remain to be verified
  (R1d, R33).

### Live RM1 verification (2026-12-07)

- Installed `0.6.1` on a GL.iNet RM1 (`armv7l`, Buildroot 2018.02-rc3, BusyBox) from
  the served `/install/<token>` one-liner. The node came online with facts (4 CPU,
  1 GB RAM, kernel 4.19.111) under `/userdata/tethergate` and the
  `/etc/kvmd/user/scripts/S99tethergate` hook.
- Rebooted the device: SSH returned after 65 s and the supervisor restarted the
  agent as PID 1's child. The release, config, cert, and hook survived.
- File transfer through the MCP bridge: `remote_put_file` and `remote_get_file`
  reported size 21 and the same SHA-256; `remote_node_exec rm -f` cleaned up with
  exit 0.
- Fixed two BusyBox defects found here: multicall binaries lost their invoked name
  (`argv[0]`), and `run.sh stop` used `ps w`, which hides agents on this BusyBox.
- Upgraded `0.6.1 -> 0.6.2` with
  `curl .../install/<token> | TETHER_INSTALL_UPGRADE=1 bash`; afterwards
  `tethergate node update rm1` reported `Updated rm1 to 0.6.2` and left one agent.
- Not covered: the 72 h soak (R34), factory reset, and a major OTA that reformats
  the overlay.

### BusyBox hardening (2026-12-07)

- `_is_systemd()` centralizes platform detection; update install and rollback skip
  systemd wiring on BusyBox.
- Agent-initiated uninstall on BusyBox kills the agent and supervisor, removes the
  kvmd hook, then removes the release directory. Covered by
  `test_busybox_uninstall_removes_hook_and_home`.
- README documents the `bash` requirement for the installer.

### Rust preflight (2026-12-07)

- R2: `rust/fixtures/protocol.jsonl` holds 17 canonical messages; proto tests decode
  every fixture and enforce the 2 MiB / 256-message limits.
- R3: `rust/Cargo.toml` workspace (`proto`, `policy`, `tripwire`, `agent`), edition
  2021, MSRV 1.85, MIT; `cargo test` green (policy 3, proto 4, tripwire 1).
- R4: `docs/adr/0001-rust-agent.md` records the static musl decision, platform
  profiles, and the parity gate.
- R5: key storage is node-generated, `0600`/`0700`, under the platform state dir, and
  excluded from OpenWrt sysupgrade backups.

### Phase R1 — Core runtime

| ID | Status | Task |
| --- | --- | --- |
| R6 | ✅ | Cargo workspace with `proto`, `policy`, `tripwire`, `agent` crates; `#![forbid(unsafe_code)]` |
| R7 | ✅ | Length-prefixed JSON line codec with strict schema and size cap; fuzz the decoder |
| R8 | ✅ | mTLS client, CSR enrollment, renewal, pinned bootstrap, and retry-until-clock-is-sane |
| R9 | ✅ | Config compatible with existing `agent.json`; atomic write, `0600`, refuses a different server |
| R10 | ✅ | Exec engine: argv without a shell, env scrub, timeout, process-group kill, output caps, rlimits |
| R11 | ✅ | File get/put: allowlist, `O_NOFOLLOW`, SHA-256, 512 KiB cap, atomic rename, mode handling |
| R12 | ✅ | Facts and heartbeat: OS, kernel, arch, CPU, memory, disk, uptime on BusyBox userland |
| R13 | ⬜ | Update handshake and rollback hooks delegated to the detected supervisor |

Core runtime evidence (2026-12-07):

- `rust/agent` implements the NDJSON client over rustls mTLS, reconnect/backoff,
  `hello`/`heartbeat`/`result` handling, exec with policy + tripwire + trusted
  executable + detached process group + 1 MiB output caps, file get/put with
  allowlist, `O_NOFOLLOW`, SHA-256, 512 KiB cap and atomic rename, and facts
  including the `armv7l` mapping.
- `rust/agent/src/renewal.rs` implements the 30-day renewal window, 6 h checks,
  30 s request timeout, P-256 CSR generation, SPKI pin comparison, and atomic
  cert/key install with `.prev` restore; `cargo test -p tethergate-agent` is
  20 passed.
- Live on rm1: armv7 musl binary replaced the Python agent, `uname -m` returned
  `armv7l` through MCP, file put/get round-tripped with matching SHA-256, and
  `sysupgrade -n` was denied by the Rust policy floor.
- `rust/packaging/run-rust.sh` supervises the Rust binary on BusyBox and matches
  the agent by `/proc/<pid>/exe`, so restarting from a shell whose command text
  mentions the agent cannot kill that shell.
- `cargo test --workspace`: agent 20, policy 4, proto 4, tripwire 3, parity 1.

### Phase R2 — Policy parity (release gate)

| ID | Status | Task |
| --- | --- | --- |
| R14 | ✅ | Port deny/allow tables from `tethergate/policy.py` |
| R15 | ✅ | Port command handlers: package, service, docker, system, network, user, file |
| R16 | ✅ | Port `tethergate/tripwire.py` patterns and shell-segment parsing |
| R17 | ✅ | Build a shared JSONL conformance corpus; harness runs Python and Rust and diffs every decision |
| R18 | ✅ | Property/fuzz tests: no panic, deterministic output, stable reason strings |
| R19 | ✅ | OpenWrt profile denies: `sysupgrade`, `mtd`, `firstboot`, `jffs2reset`, `fw_setenv`, `opkg`, `uci` writes, `/dev/mtd` redirects |
| R20 | ✅ | Buildroot-KVM profile: narrower allowlist and kvmd coexistence rules |

Parity evidence (2026-12-07):

- `rust/policy` and `rust/tripwire` are full ports of the Python tables, command
  handlers, and tripwire patterns.
- `scripts/gen_policy_corpus.py` emits 265 cases (98 allowed, 61 tripped) to
  `rust/fixtures/policy.jsonl`; `rust/tripwire/tests/parity.rs` replays them
  against the Rust engine with 0 divergences.
- `cargo test` green: policy 4, tripwire 3, parity 1, proto 4, agent 0;
  `pytest tests/test_policy.py tests/test_tripwire.py` 197 passed.
- Known gaps: glob paths use the static-prefix rule instead of `glob.glob`;
  leading `//` normalizes stricter than Python; `fnmatch` approximates full
  Unicode; tripwire `read_files` is not exercised by the corpus.

### Phase R3 — Lifecycle

| ID | Status | Task |
| --- | --- | --- |
| R21 | ✅ | Installer detects systemd vs BusyBox (`/etc/init.d/rcS` + `/etc/kvmd`), writes a POSIX `run.sh` supervisor, and supports `TETHER_INSTALL_DRY_RUN`; procd and none remain future |
| R22 | ✅ | Installer handles systemd and BusyBox layouts, shared enrollment, and idempotent re-run via `service_installed`/`service_active` |
| R23 | ✅ | `uninstall`: stop, disable, remove service, optional key retention |
| R24 | ✅ | Signed self-update, re-exec, rollback |
| R25 | ✅ | Logging to stderr/syslog/file with rotation; no journald assumption |
| R26 | ✅ | `doctor`: report platform, init, persistence, clock, DNS, and server reachability |

Per-architecture Rust update delivery (2026-12-07):

- Rust agents send `"runtime": "rust"` in `hello`; the server records it on the
  connection and keeps sending the Python bundle to Python agents.
- `tethergate/agent_artifacts.py` maps `x86_64/amd64`, `aarch64/arm64`, and
  `armv7l/armv7/armv6l` to the release suffixes, enforces a 32 MiB cap, and
  emits `update_begin` + 512 KiB `update_chunk` + `update_end` messages that stay
  below the 2 MiB line limit. `TETHER_AGENT_ARTIFACTS` selects the artifact
  directory; a missing file or unknown architecture fails before anything is sent.
- `UpdateReceiver` in `rust/agent/src/update.rs` rejects out-of-order chunks,
  size overflow, short transfers, and checksum mismatches, removes partial files,
  then installs the verified binary atomically with `.prev` retained.
- Tests: `tests/test_agent_artifacts.py` covers arch mapping, missing artifacts,
  chunk reassembly, wire size, and server dispatch; three new Rust receiver tests
  cover install, ordering/short transfers, and tamper rejection.

### aptai2 validation (2026-12-07)

- Installed the x86_64 Rust agent 0.6.4 on aptai2 (Ubuntu 26.04.1 LTS, systemd)
  with `rust/packaging/install-systemd.sh`, reusing the existing
  `/etc/tethergate-agent` identity (`dc2927de-1696-457b-b51f-cb44117c3568`).
  The deploy key was added to `root@aptai2` and SSH works with
  `~/.ssh/id_ed25519`.
- `status` reports `platform: debian`, `supervisor: systemd`, and `doctor`
  passes root, config, binary, supervisor, clock, server, cert, key, and CA.
- `update_public_key: update.pub` is pinned and `/etc/tethergate-agent/update.pub`
  holds the server signing key, so updates must be signed.
- Foreground test connected to server 0.6.4; the service is active on 0.6.4.
- Through the MCP bridge: `remote_node_exec uname -m` -> `x86_64`; a 20-byte
  file put/get round trip matched SHA-256
  `2dead94e75ab46298895c2334967051a24e0466eb84044eb43bb11b08faa4764`, and
  `rm -f` cleaned it up.
- `tethergate node update aptai2` -> `Updated aptai2 to 0.6.4.` (signed chunked
  delivery through systemd), and after `systemctl reboot` the service came back
  active on 0.6.4 and the node reconnected online.
- Soak for R34 is running on both rm1 (from 2026-12-07T02:11Z) and aptai2
  (from 2026-12-07T02:27Z); R34 stays open until 72 h elapse.
- R32 still needs Flint 3 hardware; R31 release assets are published as v0.6.4.

### QEMU smoke (2026-12-07)

- `packaging/qemu-smoke.sh` runs the x86_64 binary natively and the aarch64 and
  armv7 binaries under `qemu-user`, checking `version` and that `sysupgrade -n`
  is denied while `uname -m` is allowed. All three pass. Full OpenWrt/Buildroot
  rootfs boot rigs were not built; the real Buildroot RM1 covers lifecycle
  behavior, and the OpenWrt profile is covered by unit and parity tests.

### Signed artifacts and SBOM (2026-12-07)

- `packaging/build-release.sh` signs each binary with Ed25519 when
  `TETHER_ARTIFACT_SIGNING_KEY` is set, writes `<artifact>.sig` (base64), and
  generates `sbom-<version>.cdx.json` from `cargo metadata`.
- The server forwards the signature in `update_begin`. The agent verifies it with
  `ring` when `update_public_key` is pinned in `agent.json`; it rejects unsigned
  updates, invalid signatures, short transfers, and checksum mismatches before
  replacing anything.
- Live check on rm1: a signed update installed; a tampered signature produced
  `update signature does not match`; removing the signature produced `update is
  not signed but this node pins a signing key`. The agent kept running in both
  rejection cases.
- Unit coverage: Rust `verifies_and_rejects_update_signatures`, Python
  signature detection/forwarding tests, and the existing chunk validation tests.

Lifecycle and packaging evidence (2026-12-07):

- `rust/agent/src/update.rs` verifies the bundle SHA-256, extracts the
  `tethergate-agent` member, stages and atomically replaces the binary, keeps
  `tethergate-agent.prev`, and rolls back on request; `update_result` is sent
  before the agent exits so the supervisor restarts it.
- `uninstall` schedules a detached script that kills the agent and supervisor,
  removes the kvmd hook on BusyBox or the systemd unit on Debian, and deletes the
  agent home. Node identity under `/etc/tethergate-agent` is retained unless the
  installer is invoked with its purge path.
- `status` and `doctor` report config, node identity, supervisor, platform,
  persistence, clock, server reachability, binary, certificate, key, and CA.
  `TETHER_PLATFORM` overrides detection; `unknown` refuses exec and `openwrt` /
  `buildroot-kvm` protect `uci`, `opkg`, and kvmd.
- `proto/tests/robustness.rs` feeds 20,000 deterministic random lines and 2,000
  arbitrary chunk streams through the codec; all tests pass.
- `rust/packaging/build-release.sh` builds stripped musl binaries for x86_64,
  aarch64, and armv7, signs each binary with Ed25519, emits a CycloneDX SBOM, and
  writes `SHA256SUMS-<version>`. Release assets are published (R31).

### Phase R4 — Packaging and supply chain

| ID | Status | Task |
| --- | --- | --- |
| R27 | ✅ | Reproducible static builds, stripped, with per-arch checksums |
| R28 | ✅ | Signature and manifest; refuse unsigned installs and updates |
| R29 | ✅ | SBOM (`cargo-cyclonedx`) and license audit |
| R30 | ⬜ | QEMU rigs for OpenWrt aarch64 and Buildroot aarch64; boot + enroll smoke tests |
| R31 | ✅ | Release assets and per-platform install docs (no GitHub Actions without explicit approval) |

Release assets (2026-12-07):

- GitHub release `v0.6.4` publishes the x86_64, aarch64, and armv7 static
  binaries, a base64 Ed25519 `.sig` for each, `SHA256SUMS-0.6.4`,
  `sbom-0.6.4.cdx.json`, and `update-signing.pub`.
  https://github.com/peva3/tethergate/releases/tag/v0.6.4
- Downloaded artifacts were re-verified from the release: SHA-256 matched
  `SHA256SUMS-0.6.4` for armv7 and the SBOM, and the armv7 signature verified
  with the published key.
- `build-release.sh` now scopes the checksum file to the current version (plus
  the SBOM) so older artifacts in `dist/` cannot leak into a release manifest.
- `rust/README.md` documents the release contents and the `sha256sum` /
  `openssl pkeyutl` verification commands.

### Phase R5 — Hardware validation

| ID | Status | Task |
| --- | --- | --- |
| R32 | ⬜ | Flint 3: procd integration, `sysupgrade` persistence, reboot and firmware-upgrade tests |
| R33 | ✅ | RM1 experimental armv7 install using the `/userdata` + `/etc/kvmd/user/scripts` layout, supervisor loop, reboot and server update verified 2026-12-07 |
| R34 | ⬜ | Soak: 72 h, restarts, network loss, clock jump, certificate renewal (rm1 started 2026-12-07T02:11Z; aptai2 pending) |
| R35 | ✅ | Parity sign-off: switch the Debian default only after corpus and soak pass |

### Exit criteria

- Rust and Python agents return identical decisions for every conformance case.
- `unknown` platform refuses exec and says how to set a profile.
- Flint 3 survives reboot and a firmware upgrade with a documented reinstall step.
- No install path assumes systemd, Python, a package manager, or an `openssl` CLI.
- Signed, reproducible artifacts with an SBOM; unsigned binaries are refused.

## Hardening Sweep — 2026-12-07

Five independent read-only sweeps (security/server, security/Rust, logic/concurrency,
bugs/regressions, typos/docs) reviewed the 0.6.4 tree. Confirmed findings were fixed
and covered by tests.

### Security and correctness

- **Dispatch race**: a process-wide dispatch lock now serializes grant, status, and
  freeze revalidation with the send, and freeze/revoke/retire/delete take the same
  lock, so a mutation that returns cannot be overtaken by an already-authorized send.
  File transfer uses the same recheck with the per-node file permission.
- **Audit integrity**: schema-version downgrade is refused once `audit_hardened` is
  set, backfill only signs rows with an empty HMAC and refuses a tampered state HMAC,
  long session ids are normalized consistently into the column and the HMAC, `ts` is
  monotonic, and the prune cutoff is read under the write lock.
- **Tripwire/policy bypasses**: quoted redirects (`> "/etc/passwd"`, `&>`), transparent
  wrappers (`setarch`, `linux64`, `time`, `unbuffer`, `dbus-run-session`, `linux32`),
  interpreter in-place edits (`perl -pi`, `gawk -i inplace`), and router flash commands
  are all denied; Rust tripwire now reads script files and resolves symlinked ancestors.
- **File transfer scope**: writes are limited to `/tmp`, `/var/tmp`, `/home`, and
  `/srv`, shell startup files are refused, and `/etc/kvmd`, `/etc/ld.so.conf*`,
  `/etc/dropbear`, `/etc/pam.d`, `/etc/security`, and backup account stores are denied
  on both Python and Rust agents.
- **Admin surface**: a non-loopback web bind on plain HTTP now refuses to start unless
  `TETHER_WEB_ALLOW_INSECURE=1` is set (the container sets it explicitly), an
  unauthenticated control socket must be `0600` in a private directory, and the Rust
  agent refuses legacy unsigned `update_agent` messages, applies `setrlimit`, stages
  updates in a private `0700` directory with `O_NOFOLLOW`, validates certificate/key
  pairs at startup, and runs systemd uninstall in a transient unit.
- **Idempotency**: a timed-out dispatch stores an indeterminate result instead of
  abandoning the key, and replay re-reads the node before honoring a stored result.
- **Shutdown**: request handlers are drained before the store closes; if handlers
  remain, the store stays open instead of closing under them.

### Operations and UI

- Restore runs through `docker compose run`, so it targets the real project volume.
- The plugin runner allows 150 s for `node update|rollback|uninstall` instead of 20 s.
- Audit export sorts across pages; label selectors are trimmed in CLI, plugin, and store.
- Zero-byte uploads are accepted by MCP and the web API.
- Editing a grant in the web UI preserves an existing operator label.
- The web UI guards double submits, hides Revoke under default-all, ignores row keydowns
  that target a button, manages modal focus and Escape, disables "Run now" when
  auto-update is off, and announces alerts.
- The installer resolves `python3` with `command -v` instead of assuming `/usr/bin/python3`.

### Documentation

- Corrected the SECURITY version table, the backup-is-not-encrypted statement, the
  installer pin location, removed plugin shell-guard claims, the ADR BusyBox version,
  `kubectl` / `bash -c 'docker ps'` examples, the protected-tree list, audit-failure
  wording, `/artifacts` volume, SESSION-GATING grants table, and stale TODO scope.
- Freeze wording now says it blocks new commands and that in-flight commands finish.

### Release verification — 0.6.5

- Docker `tethergate:0.6.5` healthy; `/healthz` reports 0.6.5, `frozen: false`,
  8 active / 8 online; the live audit chain verified 813+ entries after migration.
- `rust/packaging/build-release.sh` produced signed 0.6.5 binaries for x86_64,
  aarch64, and armv7 plus `SHA256SUMS-0.6.5` and `sbom-0.6.5.cdx.json`; every
  checksum and Ed25519 signature verified.
- `tethergate node update` delivered the signed chunked update live: rm1 and aptai2
  both moved to 0.6.5 with a single supervised process each.
- Exec and file transfer re-verified on the hardened dispatch path (`uname -m` on
  rm1; put/get/delete of `/tmp/tg-065.txt` on aptai2).
- npm `opencode-tethergate@0.6.5` published and reported as `latest`; a clean
  install in an empty project resolved 0.6.5.
- GitHub release v0.6.5 published with 9 assets (three binaries, three signatures,
  checksums, SBOM, and the update public key).
- Gates: 365 Python tests, 62 Node tests, `cargo test --workspace`, clippy with
  `-D warnings`, `cargo fmt --check`, ruff, compileall, shell and JS syntax, and
  `git diff --check` clean.

## Rust by default — 0.7.0

### Installer

- `TETHER_INSTALL_RUNTIME` selects the runtime; it defaults to `rust` when the
  server serves artifacts and to `python` otherwise, so a server without
  `TETHER_AGENT_ARTIFACTS` keeps working.
- The installer maps `uname -m` to `x86_64`/`aarch64`/`armv7`, downloads the
  matching binary over pinned HTTPS with a SHA-256 digest check, keeps
  `tethergate-agent.prev` for rollback, and writes either a systemd unit
  (`ExecStart=.../bin/tethergate-agent run --config ...`) or the BusyBox
  supervisor loop.
- `TETHER_UPDATE_PUBLIC_KEY` serves `/download/<token>/update.pub`; the installer
  pins it in `agent.json`, so a converted node requires signed updates from its
  first restart. `build-release.sh` now publishes the matching public key and
  includes it in `SHA256SUMS-<version>`.
- Idempotent re-runs are runtime-aware: an existing Rust install restarts, and a
  Python install is converted in place when `TETHER_INSTALL_UPGRADE=1` is set,
  reusing the enrolled identity and certificates.

### Evidence (2026-12-07)

- Server 0.7.0 built and healthy; artifacts synced to `/artifacts`.
- rm1 re-installed through the served installer with
  `TETHER_INSTALL_UPGRADE=1`: logged `downloading Rust agent 0.7.0 (armv7)`,
  kept its existing enrollment, wrote `tethergate-agent.prev`, pinned
  `update.pub`, and restarted under the supervisor with one agent process.
- aptai2 moved to 0.7.0 through `tethergate node update` (signed chunked update).
- Both nodes report `0.7.0`, online, and `remote_node_exec uname -m` succeeds
  (`armv7l`, `x86_64`).
- A six-use fleet token was created for the remaining Python nodes and its
  one-line installer command written to `/root/tethergate-migrate.sh` (0600).
  Those hosts reject the deploy key, so the command must be run on each host.

### Gates

- 368 Python tests, 62 Node tests, ruff, compileall, `bash -n` (installer,
  scripts, packaging), `node --check`, and `git diff --check` clean.

### Agent-driven runtime migration (0.7.1)

- Python agents accept `update_begin` / `update_chunk` / `update_end` and install a
  static binary to `bin/tethergate-agent`, keeping `.prev` and rewriting the
  supervisor, so a node moves to Rust through Tethergate with no SSH.
- `tethergate node update <node> --runtime rust` performs the switch; a downgrade
  to Python is refused and still needs the installer.
- Debian/Proxmox detection no longer fails closed just because `/etc/init.d/rcS`
  exists, and `/etc/debian_version` is now a fallback when `/etc/os-release` is
  unreadable. pvemedia (Proxmox, Debian 12) was the case that exposed it.

### Evidence (2026-12-07)

- All eight nodes are on the Rust agent: `bin/tethergate-agent` is present on
  apt-iot, apt-nas, brac-backup, patflix-new, pve-wv-camper, pvemedia, plus the
  earlier rm1 and aptai2 conversions; the fleet reports 0.7.1 with 8/8 online.
- `pvemedia` initially refused exec with "platform is not recognised"; after the
  detection fix it reports `x86_64` through `remote_node_exec`.
- The deploy SSH key was removed from `rm1` and `aptai2` (`authorized_keys` now
  empty) and the local key pair deleted, so node management no longer depends on
  SSH. The six other hosts never accepted the key.

## OpenCode GUI Panel — 0.8.0 (2026-12-12)

The plugin now ships a desktop panel, not just tools and the `/tethergate` command.

| ID | Status | Task |
| --- | --- | --- |
| G1 | ✅ | Export `./gui-experimental` as a single prebuilt CommonJS bundle built with `@opencode/plugin/gui/vite` (Solid JSX, app-provided modules external) |
| G2 | ✅ | Register a read-only side panel showing grant scope, expiry, node online state, agent version, labels, file-transfer badges, and freeze state |
| G3 | ✅ | Carry `agent_version` and `labels` through the snapshot RPC instead of dropping them in the service layer |
| G4 | ✅ | Unit-test the pure formatting helpers and assert the bundle registers the panel with app modules stubbed |
| G5 | ✅ | Document the panel in README and `docs/OPENCODE.md`, including the Desktop-only and experimental caveats |

### Evidence

- `opencode-plugin/gui/index.jsx` defines `Plugin.define({ setup })` with a `Panel`
  (`region: "side"`, pinned tab) that reads `snapshot` and `freeze({state:"status"})`
  through `ctx.client.rpc(Tethergate)` and refreshes on demand.
- `opencode-plugin/gui/format.js` holds the testable logic; `gui/format.test.js`
  covers sorting, grant and file labels, node metadata, status colours, expiry and
  freeze wording, and RPC error unwrapping. `gui/bundle.test.js` builds/loads the
  bundle with stubbed host modules and asserts the registered panel shape.
- Gates: **72 Node tests**, full Python suite, ruff, compileall, shell/JS syntax,
  and `git diff --check` clean.
- Published `opencode-tethergate@0.8.0` (now `latest`); a clean install resolves
  0.8.0 and includes `dist/gui-experimental.cjs` (13,654 bytes).
- No server change: the panel reuses the existing RPC methods, so the server stays
  on 0.7.1 and no rebuild or node update was required.
