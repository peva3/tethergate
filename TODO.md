# TODO.md — remote-mcp

> Lightweight, security-first remote command access for OpenCode.
> Every ✅ item is implemented, tested, and pushed.

## Legend
- ✅ Complete
- 🔄 In Progress
- ⬜ Not Started

## Scope

`remote-mcp` exists to give an OpenCode session authenticated root command execution on
enrolled LAN/Tailscale devices, without SSH setup or inbound ports on the nodes. The MCP
server is local; each node runs a systemd agent and dials the server over mutual TLS.

Non-goals: Docker image management, container updates, backup/restore, S3 storage, or
generic infrastructure orchestration. Those features were removed to keep the surface
small and aligned with remote command access.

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
| C10 | ✅ | OpenCode plugin: TUI `/remote-mcp` dialog menu + server-side web slash command; 4 Node service tests |
| C11 | 🔄 | Push session-gating/UI commit; live TUI dialog interaction needs a human terminal |

## UI notes

- The daemon gate is complete and does not depend on the plugin. A missing menu cannot
  grant access; a caller without a grant is denied.
- TUI: `/remote-mcp` uses `ctx.ui.router.current()`, `ctx.ui.dialog.select/confirm`,
  and `ctx.keymap.layer`, mirroring DCP's V2 TUI pattern. No footer pill yet.
- Web/Desktop: the server plugin registers `/remote-mcp` as a server command, so it
  works without browser GUI plugin loading. Browser GUI panels are still experimental
  upstream (OpenCode 2.4.x); do not depend on them.
- The plugin service is unit-tested with a fake CLI runner; live dialog rendering is not
  exercised by this headless harness.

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
- **No remote administration:** enrolling/revoking nodes is local-only (Unix socket / CLI).
  MCP tools cannot create, revoke, or re-key nodes.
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
