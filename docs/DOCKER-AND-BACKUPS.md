# Docker maintenance and encrypted backups

This is the workflow the OpenCode session can perform on an enrolled node:

1. `remote_containers_list` — see every container, image, state, ports, mounts, and
   Compose project/service.
2. `remote_containers_update` — plan with `dry_run: true`, then apply with
   `dry_run: false`.
3. `remote_backup_plan` — see named volumes and sizes, bind mounts, Compose files, and
   the configured size cap.
4. `remote_backup_create` — create an encrypted tar.gz on the node and upload it to
   the configured S3-compatible destination.
5. `remote_backup_list` / `remote_backup_restore` — inspect and stage a restored copy.

## Safety boundary for Docker

There is still **no generic `docker` command** in `remote_node_exec`. The agent exposes
fixed operations only:

- Read: `docker ps -aq` + `docker inspect` for the inventory.
- Update: `docker compose ... pull` followed by
  `docker compose ... up -d --no-build` for a Compose project.
- Backup: reads Docker volume mountpoints and Compose files.

Compose projects are only updated when:

- the project/service names match a strict character set,
- the working directory and every config file are inside a **protected** system tree
  (`/root`, `/opt`, `/srv`, `/home`, `/etc`, `/var/lib`, ...), which the command
  policy already makes read-only to `remote_node_exec`,
- the directory/files are not group/world writable,
- the config files do not escape the project directory.

The agent runs these fixed argv vectors itself; the model cannot pass `--privileged`,
`-v /:/host`, `--pid host`, `--cap-add`, arbitrary Compose files, or arbitrary Docker
subcommands. Non-Compose containers are reported but **not** updated automatically.

Updates can still break a service: a new image may change behavior, require a
migration, or fail to start. Always run the dry-run plan, take a backup first, and
check the returned `pull_output`/`up_output` for failures. The tool does not roll back.

## Backup contents

`remote_backup_plan` returns:

- `containers`: sanitized inventory (no container environment variables)
- `volumes`: Docker named volumes with size estimates and using containers
- `bind_mounts`: host paths mounted into containers, with size estimates
- `compose_projects`: valid project directories and config files
- `compose_errors`: projects that cannot be safely updated (reported, not fatal)
- `max_bytes`: configured cap

`remote_backup_create` includes:

- `manifest.json` — format version, backup id, volume/bind/Compose mapping
- `containers.json` — inventory metadata
- `compose/<project>/<hash>-<file>` — Compose config files
- `volumes/<name>/...` — selected named-volume data
- `bind/<hash>/...` — explicitly selected bind-mount data

Named volumes are selected by name. Bind mounts must be exact source paths returned by
the plan; arbitrary filesystem paths are rejected. Omitting `volumes` selects **all**
named volumes, so prefer an explicit list after reviewing sizes.

Large model caches and media directories are usually bind mounts (for example
`/mnt/nvme/models`). They are listed but not selected unless requested. They are often
reproducible and should not be copied into every backup.

## Consistency and strategy

A useful default workflow for each node:

1. **Plan first.** Run `remote_backup_plan`; identify databases, uploads, and model
   caches. Select only data that is expensive to recreate.
2. **Back up before updating.** `remote_backup_create` for the selected volumes and
   Compose configs.
3. **Update.** Dry-run, then apply `remote_containers_update`; inspect the output.
4. **Verify.** Check container health and logs; use `remote_containers_list`.
5. **Retain off-site.** Keep at least one immutable/versioned copy of the S3 bucket
   (versioning, object lock, or lifecycle rules) outside the node.

Volume tarballs are filesystem-level and **crash-consistent**, not application
consistent. For databases, prefer a native logical dump (`pg_dump`, `mysqldump`,
SQLite backup) inside the container or stop the container for the archive. The tool
does not coordinate database quiescing. For production data, add a pre-backup hook or
dump step that writes to a volume/bind path included in the archive.

## Encryption format

The node creates `backup.tar.gz`, then:

```text
magic = "RMCPBACKUP1\n"
iv    = 16 random bytes (server-generated per backup)
ciphertext = AES-256-CTR(enc_key, iv, tar.gz)
hmac  = HMAC-SHA256(mac_key, magic || iv || ciphertext)
object = magic || iv || ciphertext || hmac
```

`enc_key` and `mac_key` are derived on the server from the master key:

```text
HKDF-SHA256(master_key, info="remote-mcp/backup/v1/<backup_id>") -> 64 bytes
```

The keys are sent to the node only inside the mutual-TLS agent message and are never
written to the audit log, S3 URL, or object. The server can re-derive them for restore.
The archive is encrypted **before** upload; the object store only sees ciphertext. TLS
also protects the upload in transit.

## S3-compatible destination

Set these in `.env` (or the server environment):

```dotenv
REMOTE_MCP_BACKUP_S3_ENDPOINT=https://s3.us-east-1.amazonaws.com
REMOTE_MCP_BACKUP_S3_BUCKET=my-remote-mcp-backups
REMOTE_MCP_BACKUP_S3_REGION=us-east-1
REMOTE_MCP_BACKUP_S3_ACCESS_KEY=...
REMOTE_MCP_BACKUP_S3_SECRET_KEY=...
REMOTE_MCP_BACKUP_S3_PREFIX=remote-mcp-backups
REMOTE_MCP_BACKUP_S3_PATH_STYLE=1
REMOTE_MCP_BACKUP_MAX_BYTES=21474836480
```

Works with AWS S3, MinIO, Cloudflare R2, Backblaze B2 S3, and similar. The server uses
path-style addressing by default, which is what MinIO expects. `HTTPS` is required;
`REMOTE_MCP_BACKUP_ALLOW_INSECURE=1` exists only for local tests and is not for
production.

The server generates short-lived presigned PUT/GET URLs. **S3 credentials never leave
the server.** The node only receives a URL for one object, valid for six hours by
default. Configure bucket lifecycle/versioning/object-lock separately; this tool does
not delete old objects.

## Restore

`remote_backup_restore`:

1. Presigns a GET for the recorded object.
2. Has the node download it over HTTPS.
3. Verifies the HMAC and decrypts with the server-derived keys.
4. Extracts it to `/var/lib/remote-mcp/restores/remote-mcp-restore-<backup_id>`.
5. Returns the manifest and path.

The restore root is outside the agent's private `/tmp`, so the operator can inspect it.
It deliberately does **not** overwrite live volumes. Restore procedure:

```text
remote_backup_restore(node="node2", backup_id="...")
# inspect /var/lib/remote-mcp/restores/remote-mcp-restore-<id> on the node
# stop the affected Compose project
# copy the desired volume data back to the volume mountpoint, or restore Compose files
# start the project and verify health
```

For a Docker volume, you can copy from the host mountpoint or use a temporary
container with the volume mounted. Do not restore over a live database without
stopping it. Test a restore before relying on a backup.

## Limits

- Compose-managed containers only for updates; plain `docker run` containers are not
  recreated.
- No image rollback or health-based rollback.
- No database quiescing; use native dumps for consistency.
- Named-volume tar is not a filesystem snapshot.
- Default max selected data is 20 GiB; set `REMOTE_MCP_BACKUP_MAX_BYTES` higher only
  after checking free space and upload time.
- No automatic schedule/retention. OpenCode can be asked to run a workflow, or an
  operator can add a systemd timer that calls the CLI/control socket later.
- Docker daemon access is root-equivalent. A compromised node or root account can
  ignore all of this; the controls reduce model-driven mistakes, not host compromise.
