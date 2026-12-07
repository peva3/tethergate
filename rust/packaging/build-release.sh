#!/usr/bin/env bash
# Build static musl agent binaries for every supported target and write checksums.
set -euo pipefail

HERE=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)
ROOT=$(cd "$HERE/.." && pwd)
DIST=${DIST:-$ROOT/dist}
VERSION=$(sed -n 's/^version = "\(.*\)"/\1/p' "$ROOT/Cargo.toml" | head -1)
CARGO=${CARGO:-$HOME/.cargo/bin/cargo}

mkdir -p "$DIST"

build() {
  local target=$1
  shift
  echo "[build] $target"
  env "$@" "$CARGO" build -p tethergate-agent --release --target "$target"
  local source="$ROOT/target/$target/release/tethergate-agent"
  local output="$DIST/tethergate-agent-$VERSION-${target%%-*}"
  install -m 0755 "$source" "$output"
  echo "        $output ($(wc -c < "$output") bytes)"
}

build x86_64-unknown-linux-musl
build aarch64-unknown-linux-musl \
  CC_aarch64_unknown_linux_musl=/opt/musl-cross-aarch64/bin/aarch64-linux-musl-gcc \
  CARGO_TARGET_AARCH64_UNKNOWN_LINUX_MUSL_LINKER=/opt/musl-cross-aarch64/bin/aarch64-linux-musl-gcc \
  AR_aarch64_unknown_linux_musl=/opt/musl-cross-aarch64/bin/aarch64-linux-musl-ar
build armv7-unknown-linux-musleabihf \
  CC_armv7_unknown_linux_musleabihf=/opt/musl-cross/bin/armv7l-linux-musleabihf-gcc \
  CARGO_TARGET_ARMV7_UNKNOWN_LINUX_MUSLEABIHF_LINKER=/opt/musl-cross/bin/armv7l-linux-musleabihf-gcc \
  AR_armv7_unknown_linux_musleabihf=/opt/musl-cross/bin/armv7l-linux-musleabihf-ar

(cd "$DIST" && sha256sum tethergate-agent-* > "SHA256SUMS-$VERSION")
echo "[done] $DIST/SHA256SUMS-$VERSION"
