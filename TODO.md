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
| 1 | 🔄 | Scaffold private repo, project metadata, TODO, architecture notes |
| 2 | ⬜ | Security primitives: private-bind enforcement, TLS CA/certs, at-rest crypto, token hashing |
| 3 | ⬜ | Immutable command hard-floor policy (no shell, no interpreters, disk/system protection) |
| 4 | ⬜ | Encrypted SQLite state: nodes, single-use enrollment tokens, hash-chained audit log |
| 5 | ⬜ | Server daemon: pinned HTTPS installer/enrollment, mTLS agent control channel, Unix control socket |
| 6 | ⬜ | MCP stdio bridge: `remote_list_nodes`, `remote_node_exec`, `remote_policy_check`, `remote_audit_tail` |
| 7 | ⬜ | Node agent + one-command curl installer + systemd unit + automatic enrollment |
| 8 | ⬜ | Tests: unit, policy bypass cases, TLS rejection, token replay/expiry, end-to-end agent exec |
| 9 | ⬜ | Docker image + compose (host network, private bind only, non-root, read-only rootfs) |
| 10 | ⬜ | Documentation: quick start, OpenCode config, Tailscale/LAN security model, command policy |
| 11 | ⬜ | Deploy agent to real SSH node, verify systemd + mTLS + policy enforcement + uninstall |
| 12 | ⬜ | Final hardening review, lint/type checks, full test run, push |

## Completed Sprints

| Sprint | Status | Deliverable |
|--------|--------|-------------|
| — | — | — |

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
  passwordless sudo). Agent must be uninstalled after the test unless explicitly kept.
