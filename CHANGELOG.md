# Changelog

All notable changes to Tethergate are documented here. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and releases use
[Semantic Versioning](https://semver.org/spec/v2.0.0.html).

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
