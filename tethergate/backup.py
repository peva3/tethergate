"""Encrypted-state backup and restore helpers.

A backup contains the SQLite state, the encrypted CA/TLS material, and the
local master key when the daemon is using one. It is therefore as sensitive as
the running server: always keep the archive mode 0600 and store it offline.
"""

from __future__ import annotations

import json
import os
import shutil
import sqlite3
import tarfile
import tempfile
import time
from pathlib import Path
from typing import Any

from . import __version__

_MANIFEST = "tethergate-backup.json"
_ALLOWED_ROOTS = {"ca", "tls", "secrets", "state.db", _MANIFEST}


class BackupError(RuntimeError):
    pass


def _sqlite_snapshot(source: Path, target: Path) -> None:
    if not source.is_file():
        return
    source_db = sqlite3.connect(f"file:{source}?mode=ro", uri=True)
    target_db = sqlite3.connect(str(target))
    try:
        source_db.backup(target_db)
    finally:
        target_db.close()
        source_db.close()


def create_backup(data_dir: Path, output: Path) -> dict[str, Any]:
    data_dir = data_dir.resolve()
    if not data_dir.is_dir():
        raise BackupError(f"data directory does not exist: {data_dir}")
    output = output.resolve()
    output.parent.mkdir(parents=True, exist_ok=True)
    created = int(time.time())
    included: list[str] = []
    with tempfile.TemporaryDirectory(prefix="tethergate-backup-") as temp:
        stage = Path(temp)
        snapshot = stage / "state.db"
        _sqlite_snapshot(data_dir / "state.db", snapshot)
        if snapshot.is_file():
            included.append("state.db")
        for name in ("ca", "tls", "secrets"):
            source = data_dir / name
            if source.is_dir():
                shutil.copytree(source, stage / name)
                included.append(name)
        manifest = {
            "format": 1,
            "created_at": created,
            "version": __version__,
            "included": included,
            "notes": (
                "Contains encrypted CA/TLS state. If secrets/master.key is "
                "present, the archive also contains the key needed to decrypt it."
            ),
        }
        (stage / _MANIFEST).write_text(
            json.dumps(manifest, indent=2) + "\n", encoding="utf-8"
        )
        temporary = output.with_name(output.name + ".tmp")
        with tarfile.open(temporary, "w:gz") as archive:
            for child in sorted(stage.iterdir()):
                archive.add(child, arcname=child.name, recursive=True)
        os.chmod(temporary, 0o600)
        os.replace(temporary, output)
    return {**manifest, "path": str(output), "size": output.stat().st_size}


def inspect_backup(archive_path: Path) -> dict[str, Any]:
    try:
        with tarfile.open(archive_path, "r:gz") as archive:
            member = archive.getmember(_MANIFEST)
            handle = archive.extractfile(member)
            if handle is None:
                raise BackupError("backup manifest is unreadable")
            data = json.loads(handle.read().decode("utf-8"))
    except (OSError, KeyError, tarfile.TarError, UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise BackupError(f"not a tethergate backup: {exc}") from exc
    if not isinstance(data, dict) or data.get("format") != 1:
        raise BackupError("unsupported backup format")
    return data


def _validate_staged_restore(stage: Path) -> None:
    state = stage / "state.db"
    if not state.is_file():
        raise BackupError("backup does not contain state.db")
    try:
        with state.open("rb") as handle:
            if handle.read(16) != b"SQLite format 3\x00":
                raise BackupError("state.db is not a SQLite database")
        db = sqlite3.connect(f"file:{state}?mode=ro", uri=True)
        try:
            tables = {
                row[0]
                for row in db.execute(
                    "SELECT name FROM sqlite_master WHERE type='table'"
                )
            }
        finally:
            db.close()
    except sqlite3.DatabaseError as exc:
        raise BackupError(f"state.db cannot be read: {exc}") from exc
    missing = {"nodes", "audit", "meta"} - tables
    if missing:
        raise BackupError(
            f"state.db is missing required tables: {', '.join(sorted(missing))}"
        )
    ca_dir = stage / "ca"
    if not (ca_dir / "ca.crt").is_file() or not (ca_dir / "ca.key").is_file():
        raise BackupError("backup does not contain a complete CA")


def restore_backup(
    archive_path: Path,
    data_dir: Path,
    *,
    force: bool = False,
) -> dict[str, Any]:
    manifest = inspect_backup(archive_path)
    data_dir = data_dir.resolve()
    if data_dir.exists() and any(data_dir.iterdir()) and not force:
        raise BackupError(
            f"{data_dir} is not empty; stop the daemon and pass force to replace it"
        )
    with tempfile.TemporaryDirectory(prefix="tethergate-restore-") as temp:
        stage = Path(temp)
        try:
            with tarfile.open(archive_path, "r:gz") as archive:
                for member in archive.getmembers():
                    name = Path(member.name)
                    if (
                        name.is_absolute()
                        or ".." in name.parts
                        or (name.parts and name.parts[0] not in _ALLOWED_ROOTS)
                    ):
                        raise BackupError(f"unsafe backup member: {member.name}")
                    if member.issym() or member.islnk():
                        raise BackupError(f"backup contains a link: {member.name}")
                archive.extractall(stage, filter="data")
        except (OSError, tarfile.TarError) as exc:
            raise BackupError(f"cannot extract backup: {exc}") from exc
        _validate_staged_restore(stage)
        data_dir.mkdir(parents=True, exist_ok=True)
        if force:
            for child in list(data_dir.iterdir()):
                if child.is_dir() and not child.is_symlink():
                    shutil.rmtree(child)
                else:
                    child.unlink()
        for child in stage.iterdir():
            target = data_dir / child.name
            if target.exists():
                raise BackupError(f"refusing to overwrite {target}")
            if child.is_dir():
                shutil.copytree(child, target)
            else:
                shutil.copy2(child, target)
    return {"restored": True, "data_dir": str(data_dir), "manifest": manifest}
