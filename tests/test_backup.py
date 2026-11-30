import json
import sqlite3

import pytest

from tethergate.backup import (
    BackupError,
    create_backup,
    inspect_backup,
    restore_backup,
)


def test_backup_create_inspect_restore(tmp_path):
    data = tmp_path / "data"
    data.mkdir()
    db = sqlite3.connect(str(data / "state.db"))
    db.execute("CREATE TABLE sample(value TEXT)")
    db.execute("INSERT INTO sample VALUES('kept')")
    db.commit()
    db.close()
    (data / "ca").mkdir()
    (data / "ca" / "ca.crt").write_text("certificate")
    (data / "secrets").mkdir()
    (data / "secrets" / "master.key").write_bytes(b"k" * 32)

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
        assert restored.execute("SELECT value FROM sample").fetchone()[0] == "kept"
    finally:
        restored.close()
    assert (target / "ca" / "ca.crt").read_text() == "certificate"
    assert (target / "secrets" / "master.key").read_bytes() == b"k" * 32


def test_restore_refuses_nonempty_target_without_force(tmp_path):
    data = tmp_path / "data"
    data.mkdir()
    (data / "ca").mkdir()
    (data / "ca" / "ca.crt").write_text("certificate")
    archive = tmp_path / "backup.tar.gz"
    create_backup(data, archive)
    target = tmp_path / "target"
    target.mkdir()
    (target / "existing").write_text("x")
    with pytest.raises(BackupError, match="not empty"):
        restore_backup(archive, target)
    restore_backup(archive, target, force=True)
    assert not (target / "existing").exists()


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
