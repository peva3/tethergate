#!/usr/bin/env bash
# Copy built Rust agent artifacts into the running server's artifacts volume.
set -euo pipefail
here=$(cd "$(dirname "$0")/.." && pwd)
container=${TETHER_CONTAINER:-tethergate}

if [ ! -d "$here/dist" ]; then
  echo "[error] $here/dist does not exist; run build-release.sh first" >&2
  exit 1
fi
if ! docker inspect "$container" >/dev/null 2>&1; then
  echo "[error] container '$container' is not running" >&2
  exit 1
fi
docker cp "$here/dist/." "$container":/artifacts/
docker exec "$container" sh -c 'ls -1 /artifacts | sed "s/^/  /"'
echo "[done] artifacts synced to $container:/artifacts"
