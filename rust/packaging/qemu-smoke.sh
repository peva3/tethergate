#!/usr/bin/env bash
# Execute each cross-built agent under qemu-user and check policy output.
set -euo pipefail
HERE=$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)
DIST=${DIST:-$HERE/dist}
VERSION=$(sed -n 's/^version = "\(.*\)"/\1/p' "$HERE/Cargo.toml" | head -1)
fail=0

check() {
  local label=$1 runner=$2 binary=$3
  local output
  run() { if [ -n "$runner" ]; then "$runner" "$@"; else "$@"; fi }
  output=$(run "$binary" version)
  if [ "$output" != "tethergate-agent $VERSION" ]; then
    echo "[fail] $label version: $output" >&2
    fail=1
  fi
  run "$binary" policy-check "sysupgrade -n" | grep -q '"allowed":false' || {
    echo "[fail] $label did not deny sysupgrade" >&2
    fail=1
  }
  run "$binary" policy-check "uname -m" | grep -q '"allowed":true' || {
    echo "[fail] $label did not allow uname" >&2
    fail=1
  }
  echo "[ok] $label"
}

check x86_64 "" "$DIST/tethergate-agent-$VERSION-x86_64"
check aarch64 qemu-aarch64 "$DIST/tethergate-agent-$VERSION-aarch64"
check armv7 qemu-arm "$DIST/tethergate-agent-$VERSION-armv7"
exit "$fail"
