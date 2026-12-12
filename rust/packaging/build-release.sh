#!/usr/bin/env bash
# Build static musl agent binaries for every supported target and write checksums.
set -euo pipefail

HERE=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)
ROOT=$(cd "$HERE/.." && pwd)
DIST=${DIST:-$ROOT/dist}
VERSION=$(sed -n 's/^version = "\(.*\)"/\1/p' "$ROOT/Cargo.toml" | head -1)
CARGO=${CARGO:-$HOME/.cargo/bin/cargo}
cd "$ROOT"

mkdir -p "$DIST"

build() {
  local target=$1
  shift
  echo "[build] $target"
  env "$@" "$CARGO" build -p tethergate-agent --release --target "$target"
  local suffix=""
  if [[ "$target" == *windows* ]]; then
    suffix=".exe"
  fi
  local source="$ROOT/target/$target/release/tethergate-agent$suffix"
  local output="$DIST/tethergate-agent-$VERSION-${target%%-*}$suffix"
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
# Windows builds use the GNU ABI so mingw-w64 can cross-compile them from
# Linux. `+crt-static` links the C runtime into the executable, which keeps the
# "single executable, no dependencies" promise (no libgcc/msvcrt DLL imports).
build x86_64-pc-windows-gnu RUSTFLAGS="-C target-feature=+crt-static"

SIGN_KEY=${TETHER_ARTIFACT_SIGNING_KEY:-}
if [ -n "$SIGN_KEY" ]; then
  if [ ! -s "$SIGN_KEY" ]; then
    echo "[error] TETHER_ARTIFACT_SIGNING_KEY does not exist: $SIGN_KEY" >&2
    exit 1
  fi
  for artifact in "$DIST"/tethergate-agent-"$VERSION"-*; do
    case "$artifact" in *.sig) continue ;; esac
    openssl pkeyutl -sign -rawin -inkey "$SIGN_KEY" -in "$artifact" -out "$artifact.sig.bin"
    base64 -w0 "$artifact.sig.bin" > "$artifact.sig"
    rm -f "$artifact.sig.bin"
    echo "[sign] $(basename "$artifact")"
  done
  # Publish the matching public key so installers and the server can pin update
  # signatures. Use an explicit public key file when one exists, otherwise
  # derive it from the signing key.
  if [ -s "${SIGN_KEY%.pem}.pub" ]; then
    install -m 0644 "${SIGN_KEY%.pem}.pub" "$DIST/update-signing.pub"
  else
    openssl pkey -in "$SIGN_KEY" -pubout -out "$DIST/update-signing.pub" 2>/dev/null \
      || echo "[warn] could not derive the update public key" >&2
  fi
  [ -s "$DIST/update-signing.pub" ] && echo "[sign] published $DIST/update-signing.pub"
fi

python3 "$ROOT/../scripts/gen_sbom.py" \
  --manifest "$ROOT/Cargo.toml" \
  --cargo "$CARGO" \
  --output "$DIST/sbom-$VERSION.cdx.json"

(cd "$DIST" && sha256sum tethergate-agent-"$VERSION"-* "sbom-$VERSION.cdx.json" > "SHA256SUMS-$VERSION")
echo "[done] $DIST/SHA256SUMS-$VERSION"
