#!/usr/bin/env bash
# Restore a Tethergate backup. The daemon must be stopped first.
set -euo pipefail

if [ "$#" -ne 1 ]; then
  printf 'usage: %s BACKUP.tar.gz\n' "$0" >&2
  exit 2
fi
archive="$(realpath "$1")"
[ -f "$archive" ] || {
  printf 'backup not found: %s\n' "$archive" >&2
  exit 1
}

docker compose stop tethergate
docker run --rm \
  -v tethergate-data:/data \
  -v "$archive:/backup.tar.gz:ro" \
  --entrypoint tethergate tethergate:0.6.3 \
  backup restore /backup.tar.gz --force
docker compose up -d tethergate
printf 'restored %s; verify /healthz and node list before reconnecting agents\n' "$archive"
