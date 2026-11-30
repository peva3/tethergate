import json
import sqlite3

import pytest

from tethergate.backup import (
    BackupError,
    create_backup,
    inspect_backup,
    restore_backup,
)


def _state_data(path):
    path.mkdir()
    db = sqlite3.connect(str(path / "state.db"))
    db.execute("CREATE TABLE nodes(id TEXT)")
    db.execute("CREATE TABLE audit(id INTEGER)")
    db.execute("CREATE TABLE meta(key TEXT, value TEXT)")
    db.execute("INSERT INTO meta VALUES('kept', 'yes')")
    db.commit()
    db.close()
    (path / "ca").mkdir()
    (path / "ca" / "ca.crt").write_text("certificate")
    (path / "ca" / "ca.key").write_text("key")
    (path / "secrets").mkdir()
    (path / "secrets" / "master.key").write_bytes(b"k" * 32)


def test_backup_create_inspect_restore(tmp_path):
    data = tmp_path / "data"
    _state_data(data)

    archive = tmp_path / "backup.tar.gz"
    info = create_backup(data, archive)
    assert info["included"] == ["state.db", "ca", "secrets"]
    assert archive.stat().st_mode & 0o777 == 0o600
    inspected = inspect_backup(archive)
    assert inspected["format"] == 1

    target = tmp_path / "restored"
    restore_backup(archive, target)
    restored = sqlite3.connect(str(target / "state.db"))
    try:
        assert restored.execute("SELECT value FROM meta").fetchone()[0] == "yes"
    finally:
        restored.close()
    assert (target / "ca" / "ca.crt").read_text() == "certificate"
    assert (target / "secrets" / "master.key").read_bytes() == b"k" * 32


def test_restore_refuses_nonempty_target_without_force(tmp_path):
    data = tmp_path / "data"
    _state_data(data)
    archive = tmp_path / "backup.tar.gz"
    create_backup(data, archive)
    target = tmp_path / "target"
    target.mkdir()
    (target / "existing").write_text("x")
    with pytest.raises(BackupError, match="not empty"):
        restore_backup(archive, target)
    restore_backup(archive, target, force=True)
    assert not (target / "existing").exists()


def test_invalid_restore_does_not_delete_existing_data(tmp_path):
    import tarfile

    archive = tmp_path / "bad-state.tar.gz"
    stage = tmp_path / "stage"
    stage.mkdir()
    manifest = stage / "tethergate-backup.json"
    manifest.write_text(json.dumps({"format": 1}))
    (stage / "state.db").write_bytes(b"not a database")
    ca = stage / "ca"
    ca.mkdir()
    (ca / "ca.crt").write_text("certificate")
    (ca / "ca.key").write_text("key")
    with tarfile.open(archive, "w:gz") as handle:
        for child in sorted(stage.iterdir()):
            handle.add(child, arcname=child.name)
    target = tmp_path / "target"
    target.mkdir()
    marker = target / "existing"
    marker.write_text("keep")
    with pytest.raises(BackupError, match="SQLite"):
        restore_backup(archive, target, force=True)
    assert marker.read_text() == "keep"


def test_backup_rejects_unsafe_archive(tmp_path):
    archive = tmp_path / "bad.tar.gz"
    import tarfile

    with tarfile.open(archive, "w:gz") as handle:
        manifest = tmp_path / "tethergate-backup.json"
        manifest.write_text(json.dumps({"format": 1}))
        handle.add(manifest, arcname="tethergate-backup.json")
        evil = tmp_path / "evil"
        evil.write_text("x")
        handle.add(evil, arcname="../evil")
    with pytest.raises(BackupError, match="unsafe"):
        restore_backup(archive, tmp_path / "target")
