#!/usr/bin/env bash
# Create a consistent Tethergate state backup and copy it out of the container.
set -euo pipefail
umask 077

out_dir="${1:-./backups}"
mkdir -p "$out_dir"
chmod 700 "$out_dir"
stamp="$(date -u +%Y%m%dT%H%M%SZ)"
name="tethergate-backup-$stamp.tar.gz"

docker compose exec -T tethergate tethergate backup create "/data/$name"
docker cp "tethergate:/data/$name" "$out_dir/$name"
docker compose exec -T tethergate rm -f "/data/$name"
chmod 600 "$out_dir/$name"
printf 'backup: %s\n' "$out_dir/$name"
