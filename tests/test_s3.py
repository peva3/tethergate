import datetime as dt

import pytest

from remote_mcp.s3 import BackupS3Config, S3ConfigError


def _config(**overrides):
    values = {
        "endpoint": "https://s3.us-east-1.amazonaws.com",
        "bucket": "examplebucket",
        "region": "us-east-1",
        "access_key": "AKIAIOSFODNN7EXAMPLE",
        "secret_key": "wJalrXUtnFEMI/K7MDENG+bPxRfiCYEXAMPLEKEY",
    }
    values.update(overrides)
    return BackupS3Config(**values)


def test_presigned_put_matches_aws_sigv4_vector():
    config = _config()
    now = dt.datetime(2026, 1, 1, tzinfo=dt.timezone.utc)
    key = "remote-mcp-backups/node1/20260101T000000Z-abc.tar.gz.enc"
    expected = (
        "https://s3.us-east-1.amazonaws.com/examplebucket/"
        "remote-mcp-backups/node1/20260101T000000Z-abc.tar.gz.enc"
        "?X-Amz-Algorithm=AWS4-HMAC-SHA256"
        "&X-Amz-Credential=AKIAIOSFODNN7EXAMPLE%2F20260101%2Fus-east-1"
        "%2Fs3%2Faws4_request"
        "&X-Amz-Date=20260101T000000Z"
        "&X-Amz-Expires=21600"
        "&X-Amz-SignedHeaders=host"
        "&X-Amz-Signature=d1e3735f3f69254ea25647cbd51219e8f2873fb097ab75dbdabf6e01d1322b64"
    )
    assert config.presign_put(key, now) == expected


def test_get_signature_differs_from_put():
    config = _config()
    now = dt.datetime(2026, 1, 1, tzinfo=dt.timezone.utc)
    key = "object.tar.gz.enc"
    assert config.presign_put(key, now) != config.presign_get(key, now)


def test_object_key_is_timestamped():
    config = _config(prefix="backups")
    now = dt.datetime(2026, 1, 2, 3, 4, 5, tzinfo=dt.timezone.utc)
    assert (
        config.object_key("node-one", "abc123", now)
        == "backups/node-one/20260102T030405Z-abc123.tar.gz.enc"
    )


def test_from_env_requires_all_credentials(monkeypatch):
    monkeypatch.setenv("REMOTE_MCP_BACKUP_S3_ENDPOINT", "https://s3.example.com")
    monkeypatch.delenv("REMOTE_MCP_BACKUP_S3_BUCKET", raising=False)
    monkeypatch.delenv("REMOTE_MCP_BACKUP_S3_ACCESS_KEY", raising=False)
    monkeypatch.delenv("REMOTE_MCP_BACKUP_S3_SECRET_KEY", raising=False)
    with pytest.raises(S3ConfigError):
        BackupS3Config.from_env()


def test_from_env_rejects_plain_http_by_default(monkeypatch):
    monkeypatch.setenv("REMOTE_MCP_BACKUP_S3_ENDPOINT", "http://127.0.0.1:9000")
    monkeypatch.setenv("REMOTE_MCP_BACKUP_S3_BUCKET", "backups")
    monkeypatch.setenv("REMOTE_MCP_BACKUP_S3_ACCESS_KEY", "key")
    monkeypatch.setenv("REMOTE_MCP_BACKUP_S3_SECRET_KEY", "secret")
    monkeypatch.delenv("REMOTE_MCP_BACKUP_ALLOW_INSECURE", raising=False)
    with pytest.raises(S3ConfigError):
        BackupS3Config.from_env()


def test_from_env_accepts_https(monkeypatch):
    for name, value in {
        "REMOTE_MCP_BACKUP_S3_ENDPOINT": "https://minio.example:9000",
        "REMOTE_MCP_BACKUP_S3_BUCKET": "backups",
        "REMOTE_MCP_BACKUP_S3_ACCESS_KEY": "key",
        "REMOTE_MCP_BACKUP_S3_SECRET_KEY": "secret",
        "REMOTE_MCP_BACKUP_S3_REGION": "us-east-1",
    }.items():
        monkeypatch.setenv(name, value)
    config = BackupS3Config.from_env()
    assert config is not None
    assert config.scheme == "https"
    assert config.bucket == "backups"
