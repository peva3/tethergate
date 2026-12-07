# ADR 0001: Static Rust node agent

- Status: accepted
- Date: 2026-12-07
- Supersedes: none

## Context

The Python agent works on Debian-family hosts and, since 0.6.1, on the GL.iNet
RM1 through a BusyBox supervisor. It still assumes a Python 3.10 runtime and, for
updates and service management, either systemd or a vendor-specific hook. Router
firmware such as OpenWrt may ship neither Python nor bash, and firmware updates
can replace both the rootfs and the overlay.

The node client is security-sensitive: it executes root commands, reads and
writes files, holds a client key, and updates itself. A rewrite must preserve the
existing wire protocol and the immutable command floor, not reimplement a weaker
version of them.

## Decision

Build a second agent in Rust, in this repository, as a Cargo workspace:

- `proto` — newline-delimited JSON codec and message shapes, byte-compatible with
  `tethergate/protocol.py` (2 MiB line cap, compact UTF-8, object-only).
- `policy` — the immutable command floor: deny tables, protected trees, trusted
  executable rules, and argument-aware handlers.
- `tripwire` — read-only detection of credential and exfiltration patterns.
- `agent` — mTLS transport, enrollment, exec, file transfer, facts, updates,
  install/uninstall, and a `doctor` command.

Targets are static musl: `aarch64-unknown-linux-musl`,
`armv7-unknown-linux-musleabihf`, and `x86_64-unknown-linux-musl`. The binary has
no Python, OpenSSL CLI, bash, systemd, or package-manager dependency. Platform
profiles are explicit: `debian`, `openwrt`, `buildroot-kvm`, and `unknown`.
`unknown` refuses exec until an operator selects a profile.

Installation is always explicit (`install`, `uninstall`, `status`, `doctor`);
`run --foreground` is for tests. No silent persistence.

Parity is gated by a shared JSONL corpus of commands and expected decisions,
executed against both the Python and Rust implementations. The Rust agent is not
offered as a replacement until the corpus agrees and both implementations pass
the same crates' tests.

## Key storage

Keys are generated on the node and never leave it except as a CSR and the issued
certificate. The client key is written `0600`, the config `0600`, and the
containing directory `0700`.

- Debian/systemd: `/etc/tethergate-agent/`.
- OpenWrt: `/etc/tethergate-agent/`, explicitly excluded from `sysupgrade`
  backups (`/etc/sysupgrade.conf` or `-x` handling) so a backup archive cannot
  carry the node identity off the device.
- Buildroot/RM1: `/userdata/tethergate/etc/`, on the durable data partition.

The CA certificate is public and may be `0644`. Update bundles are verified
against a SHA-256 and a detached signature before extraction; a bundle that fails
either check is refused and the current release stays in place.

## Consequences

- One artifact per architecture can run on servers, routers, and appliances.
- The policy and tripwire engines must be ported and kept in lockstep with the
  Python implementation until the Python agent is retired.
- Static musl builds need a cross toolchain and a reproducible build recipe.
- The installer and update supervisor remain platform-specific; only the agent
  binary is portable.
- Until parity is proven, Python remains the default on Debian and the Rust agent
  is validated on rm1 and aptai2 first.
