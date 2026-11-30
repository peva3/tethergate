import http.server
import io
import json
import os
import tarfile
import threading
from pathlib import Path

import pytest

from remote_mcp.backup import (
    MAGIC,
    BackupError,
    _create_archive,
    _upload,
    decrypt_file,
    encrypt_file,
    restore_backup,
)


def _plan(tmp_path: Path) -> dict:
    volume = tmp_path / "volume-data"
    volume.mkdir()
    (volume / "data.txt").write_text("volume-data\n")
    bind = tmp_path / "bind-data"
    bind.mkdir()
    (bind / "bind.txt").write_text("bind-data\n")
    compose = tmp_path / "docker-compose.yml"
    compose.write_text("services: {}\n")
    return {
        "volumes": [
            {
                "name": "testvol",
                "driver": "local",
                "mountpoint": str(volume),
                "size_bytes": 100,
            }
        ],
        "bind_mounts": [
            {
                "source": str(bind),
                "size_bytes": 50,
                "kind": "dir",
                "containers": ["test"],
                "destinations": ["/data"],
            }
        ],
        "compose_projects": [
            {
                "project": "testproj",
                "working_dir": str(tmp_path),
                "config_files": [str(compose)],
                "services": ["test"],
                "containers": ["test"],
            }
        ],
        "containers": [{"name": "test", "image": "busybox"}],
        "max_bytes": 10 * 1024 * 1024,
    }


def test_archive_layout_and_manifest(tmp_path):
    tar_path, manifest = _create_archive(
        _plan(tmp_path),
        "backup1",
        ["testvol"],
        [str(tmp_path / "bind-data")],
        True,
    )
    assert tar_path.is_file()
    assert manifest["format"] == "remote-mcp-backup-v1"
    with tarfile.open(tar_path) as archive:
        names = archive.getnames()
    assert "manifest.json" in names
    assert "containers.json" in names
    assert any(name.startswith("volumes/testvol/") for name in names)
    assert any(name.startswith("bind/") for name in names)
    assert any(name.startswith("compose/testproj/") for name in names)


def test_encrypt_decrypt_round_trip_and_tamper(tmp_path):
    source = tmp_path / "plain.tar.gz"
    source.write_bytes(os.urandom(1024 * 1024 + 123))
    encrypted = tmp_path / "backup.enc"
    decrypted = tmp_path / "plain.out"
    enc_key = "11" * 32
    mac_key = "22" * 32
    iv = "33" * 16
    size, digest = encrypt_file(
        source, encrypted, enc_key_hex=enc_key, mac_key_hex=mac_key, iv_hex=iv
    )
    assert size == len(MAGIC) + 16 + source.stat().st_size + 32
    assert len(digest) == 64
    assert encrypted.read_bytes().startswith(MAGIC)
    decrypt_file(encrypted, decrypted, enc_key_hex=enc_key, mac_key_hex=mac_key)
    assert decrypted.read_bytes() == source.read_bytes()

    tampered = bytearray(encrypted.read_bytes())
    tampered[-40] ^= 1
    bad = tmp_path / "tampered.enc"
    bad.write_bytes(tampered)
    with pytest.raises(BackupError):
        decrypt_file(
            bad, tmp_path / "bad.out", enc_key_hex=enc_key, mac_key_hex=mac_key
        )


def test_upload_http_mock(tmp_path):
    received = {}

    class Handler(http.server.BaseHTTPRequestHandler):
        def do_PUT(self):
            length = int(self.headers.get("Content-Length", "0"))
            received["body"] = self.rfile.read(length)
            self.send_response(200)
            self.send_header("Content-Length", "0")
            self.end_headers()

        def log_message(self, *args):
            pass

    server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        payload = tmp_path / "payload.bin"
        payload.write_bytes(b"encrypted-backup")
        _upload(
            payload,
            f"http://127.0.0.1:{server.server_address[1]}/upload",
            allow_http=True,
        )
        assert received["body"] == b"encrypted-backup"
        with pytest.raises(BackupError):
            _upload(payload, "http://127.0.0.1:1/upload", allow_http=False)
    finally:
        server.shutdown()
        server.server_close()


def test_restore_backup_from_http(tmp_path):
    backup_id = "abcdef0123456789abcdef0123456789"
    plain = tmp_path / "backup.tar.gz"
    with tarfile.open(plain, "w:gz") as archive:
        manifest = json.dumps(
            {"format": "remote-mcp-backup-v1", "volumes": [{"name": "testvol"}]}
        ).encode()
        info = tarfile.TarInfo("manifest.json")
        info.size = len(manifest)
        archive.addfile(info, io.BytesIO(manifest))
        payload = b"restored"
        info = tarfile.TarInfo("volumes/testvol/hello.txt")
        info.size = len(payload)
        archive.addfile(info, io.BytesIO(payload))
    enc_key = "44" * 32
    mac_key = "55" * 32
    iv = "66" * 16
    encrypted_path = tmp_path / "backup.enc"
    encrypt_file(
        plain,
        encrypted_path,
        enc_key_hex=enc_key,
        mac_key_hex=mac_key,
        iv_hex=iv,
    )
    body = encrypted_path.read_bytes()

    class Handler(http.server.BaseHTTPRequestHandler):
        def do_GET(self):
            self.send_response(200)
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def log_message(self, *args):
            pass

    server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    destination = (
        Path("/var/lib/remote-mcp/restores") / f"remote-mcp-restore-{backup_id}"
    )
    try:
        result = restore_backup(
            backup_id=backup_id,
            download_url=f"http://127.0.0.1:{server.server_address[1]}/backup",
            enc_key_hex=enc_key,
            mac_key_hex=mac_key,
            allow_http=True,
        )
        assert result["manifest"]["format"] == "remote-mcp-backup-v1"
        assert (
            Path(result["path"]) / "volumes/testvol/hello.txt"
        ).read_bytes() == b"restored"
    finally:
        server.shutdown()
        server.server_close()
        import shutil

        shutil.rmtree(destination, ignore_errors=True)
