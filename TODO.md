# TODO.md — remote-mcp

> Lightweight, security-first remote node control for OpenCode.
> Every ✅ item is implemented, tested, and pushed.

## Legend
- ✅ Complete
- 🔄 In Progress
- ⬜ Not Started

## Current Sprint

| # | Status | Description |
|---|--------|-------------|
| 1 | ✅ | Scaffold private repo, project metadata, TODO, architecture notes |
| 2 | ✅ | Security primitives: private-bind enforcement, TLS CA/certs, at-rest crypto, token hashing |
| 3 | ✅ | Immutable command hard-floor policy (no shell, no interpreters, disk/system protection) |
| 4 | ✅ | Encrypted SQLite state: nodes, single-use enrollment tokens, hash-chained audit log |
| 5 | ✅ | Server daemon: pinned HTTPS installer/enrollment, mTLS agent control channel, Unix control socket |
| 6 | ✅ | MCP stdio bridge: `remote_list_nodes`, `remote_node_exec`, `remote_policy_check`, `remote_audit_tail` |
| 7 | ✅ | Node agent + one-command curl installer + systemd unit + automatic enrollment |
| 8 | ✅ | Tests: unit, policy bypass cases, TLS rejection, token replay/expiry, end-to-end agent exec (95 tests) |
| 9 | ✅ | Docker image + compose (host network, private bind only, non-root, read-only rootfs) |
| 10 | ✅ | Documentation: quick start, OpenCode config, Tailscale/LAN security model, command policy |
| 11 | ✅ | Deploy agent to real SSH node, verify systemd + mTLS + policy enforcement + uninstall |
| 12 | ✅ | Final hardening review, lint/type checks, full test run, push |

## Completed Sprints

| Sprint | Status | Deliverable |
|--------|--------|-------------|
| 1 | ✅ | Private GitHub repo `peva3/remote-mcp`, project metadata, TODO |
| 2 | ✅ | Private-bind validation, EC P-256 CA, encrypted CA key, SPKI pin, token hashing |
| 3 | ✅ | Command hard floor + trusted-executable enforcement, shell-free execution |
| 4 | ✅ | SQLite WAL state, single-use tokens, encrypted hash-chained audit |
| 5 | ✅ | HTTPS bootstrap/enroll, mTLS agent listener, local Unix control socket |
| 6 | ✅ | MCP stdio bridge with four tools; admin tools deliberately absent |
| 7 | ✅ | Stdlib agent, systemd unit, pinned one-liner installer, automatic enrollment |
| 8 | ✅ | 95 passing tests including live TLS, real agent, MCP bridge, replay/revocation |
| 9 | ✅ | Multi-stage-free Docker image, non-root UID 10001, read-only rootfs, host-network Compose |
| 10 | ✅ | README, architecture, OpenCode, command-policy, Tailscale, security docs |
| 11 | ✅ | Real node-a deployment over Tailscale: one-liner, systemd, mTLS, 13 MCP checks, revoke, uninstall |
| 12 | ✅ | AKI/SKI strict-X.509 fix, trusted system-helper trees, pending-request race fix, full test/build |

## Notes

- **Threat model:** OpenCode models are untrusted tool callers. The MCP server is a local
  privilege boundary; node agents are the authoritative policy enforcement point.
- **No remote administration:** enrolling/revoking nodes is local-only (Unix socket / CLI).
  MCP tools cannot create, revoke, or re-key nodes.
- **Transport:** HTTPS with SPKI pinning for bootstrap; mutual TLS for persistent agent
  channels; private-address bind validation; wildcard/public binds are refused.
- **At rest:** CA private key is encrypted with a master key; audit command/result payloads
  are encrypted; enrollment tokens are stored as SHA-256 hashes only.
- **Execution:** commands are parsed and executed without a shell. Shells and language
  interpreters are denied so the hard floor cannot be trivially bypassed. This is an
  accident/rogue-agent barrier, not an OS sandbox.
- **Test node:** `node-a` from `the test credentials file` (Ubuntu 26.04, systemd, Tailscale,
  passwordless sudo). The real-node test installed from a host-network Docker server on
  `server` over Tailscale, verified systemd/mTLS/MCP/policy/revocation, then uninstalled
  the agent and removed `/opt`, `/etc`, and the unit. Node is clean (`inactive`, `not-found`).
- **Real-node findings fixed:** OpenSSL 3.5 requires Authority Key Identifier on the
  CA/leaf chain (added AKI/SKI); Ubuntu 26 routes coreutils through
  `/usr/lib/cargo/bin/coreutils` (trusted system helper trees now allowed, still
  root-owned/non-writable); a stale connection closing could fail a new connection's
  pending request (now only the current connection clears pending work).
