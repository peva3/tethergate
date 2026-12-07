# Rust node agent

The Rust agent is the static replacement for the Python node agent. It speaks the
same protocol, reads the same `agent.json`, and enforces the same command floor.
It is built as a single musl binary with no runtime dependency on Python,
OpenSSL, or a package manager.

## Layout

| Path | Purpose |
| --- | --- |
| `proto/` | NDJSON framing, size caps, and fixture tests |
| `policy/` | Command safety floor and shell-word evaluation |
| `tripwire/` | Read/command tripwire patterns |
| `agent/` | Runtime: TLS, exec, files, facts, renewal, update, CLI |
| `fixtures/` | Protocol and policy conformance corpora |
| `packaging/` | systemd unit, BusyBox supervisor, build and install scripts |

## Build

```bash
cargo build -p tethergate-agent --release --target armv7-unknown-linux-musleabihf
./packaging/build-release.sh     # all targets + SHA256SUMS
```

Cross compilers live at `/opt/musl-cross` (armv7) and `/opt/musl-cross-aarch64`.
The release profile is size-optimized (`opt-level = "z"`, LTO, stripped).

## Deploy

systemd hosts keep the existing enrollment and only swap the runtime:

```bash
./packaging/install-systemd.sh ./target/x86_64-unknown-linux-musl/release/tethergate-agent
```

BusyBox hosts (GL.iNet RM1) use `/userdata/tethergate/bin/tethergate-agent` with
`packaging/run-rust.sh` as the supervisor. The RM1 hook is
`/etc/kvmd/user/scripts/S99tethergate`.

## CLI

```bash
tethergate-agent run --config /etc/tethergate-agent/agent.json [--verbose]
tethergate-agent status [--config PATH]
tethergate-agent doctor [--config PATH]
tethergate-agent policy-check 'rm -rf /'
tethergate-agent version
```

## Platform profiles

`debian`, `openwrt`, `buildroot-kvm`, and `unknown`. Detection is automatic
(`/etc/init.d/rcS`, `/etc/kvmd`, `/etc/os-release`); `TETHER_PLATFORM` overrides
it for tests. `unknown` refuses to execute commands. Router profiles protect
`uci`/`opkg` changes and the kvmd management plane.

## Self-update

The agent accepts a gzip tarball containing a `tethergate-agent` binary, verifies
the bundle SHA-256, stages the binary, keeps the previous one as
`tethergate-agent.prev`, and exits so the supervisor restarts it. Rollback
restores `.prev`.

`tethergate node update <node>` now delivers Rust binaries. The server reads
`TETHER_AGENT_ARTIFACTS` (default: unset) and expects
`tethergate-agent-<version>-<arch>` files produced by
`packaging/build-release.sh`, where `<arch>` is `x86_64`, `aarch64`, or `armv7`.
It sends `update_begin`, 512 KiB `update_chunk` messages, and `update_end`; the
Rust agent checks the declared size and SHA-256, then installs atomically.

### Signing and SBOM

`build-release.sh` signs every artifact when `TETHER_ARTIFACT_SIGNING_KEY` points
at an Ed25519 private key (PEM):

```
openssl genpkey -algorithm ED25519 -out update-signing.pem
openssl pkey -in update-signing.pem -pubout -out update-signing.pub
TETHER_ARTIFACT_SIGNING_KEY=update-signing.pem packaging/build-release.sh
```

It writes `<artifact>.sig` (base64) next to each binary and
`sbom-<version>.cdx.json` (CycloneDX) for the dependency graph. Copy
`update-signing.pub` to the node, for example
`/userdata/tethergate/etc/update.pub`, and add `"update_public_key":
"update.pub"` to `agent.json`. The agent then rejects unsigned updates and
signatures that do not match the artifact. A node without
`update_public_key` still verifies SHA-256, so pin the key before trusting
remote updates for integrity beyond transport.

Rust nodes identify themselves with `"runtime": "rust"` in `hello`, so the server
keeps sending the Python bundle to Python nodes. The first move from a Python
agent to Rust still uses the installer; later updates use the control channel.
Set `TETHER_AGENT_ARTIFACTS` in the container to a directory holding the release
binaries. The compose file mounts the `tethergate-artifacts` volume at `/artifacts`;
populate it with `packaging/sync-artifacts.sh` (a host bind mount can appear empty
when the daemon cannot see the workspace path).

## Tests

```bash
cargo test --workspace
```

`proto` runs a deterministic 20,000-input robustness pass over the codec;
`tripwire/tests/parity.rs` replays the 265-case Python policy corpus.

## Verifying a release

Each GitHub release ships the three static binaries, a base64 Ed25519 `.sig` for
each, `SHA256SUMS-<version>`, `sbom-<version>.cdx.json`, and the
`update-signing.pub` used for signing.

```bash
sha256sum -c SHA256SUMS-0.6.4
base64 -d tethergate-agent-0.6.4-armv7.sig > agent.sig
openssl pkeyutl -verify -pubin -inkey update-signing.pub -rawin \
  -in tethergate-agent-0.6.4-armv7 -sigfile agent.sig
```

A node with `update_public_key` pinned performs the same check before it
installs a server-delivered update.

## Status

Validated on rm1 (armv7l, Buildroot, BusyBox supervisor) and aptai2 (x86_64,
Ubuntu 26.04, systemd) for enrollment, exec, file transfer, signed updates, and
reboot. Policy parity, QEMU smoke, and the soak remain tracked in `TODO.md`
(R32-R34).
