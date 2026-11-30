import time

import pytest

from remote_mcp.crypto import load_master_key
from remote_mcp.store import Store, StoreError


@pytest.fixture
def store(tmp_path):
    master = load_master_key(tmp_path)
    instance = Store(tmp_path / "state.db", master)
    yield instance
    instance.close()


def test_token_is_single_use_and_stored_hashed(store):
    info = store.add_enrollment_token("node-one", 900)
    token = info["token"]
    assert store.peek_enrollment_token(token)["name"] == "node-one"
    node = store.consume_enrollment_token(
        token,
        "11111111-1111-4111-8111-111111111111",
        "host",
        "f" * 64,
        "serial",
        "0.1.0",
    )
    assert node["name"] == "node-one"
    assert store.peek_enrollment_token(token) is None
    with pytest.raises(StoreError):
        store.consume_enrollment_token(
            token,
            "22222222-2222-4222-8222-222222222222",
            "host2",
            "e" * 64,
            "serial2",
            "0.1.0",
        )


def test_token_expiry(store, monkeypatch):
    info = store.add_enrollment_token("node-two", 60)
    real_time = time.time
    monkeypatch.setattr("remote_mcp.store.time.time", lambda: real_time() + 120)
    assert store.peek_enrollment_token(info["token"]) is None
    with pytest.raises(StoreError):
        store.consume_enrollment_token(
            info["token"],
            "33333333-3333-4333-8333-333333333333",
            "host",
            "d" * 64,
            "serial",
            "0.1.0",
        )


def test_backup_metadata_is_recorded_and_encrypted(store):
    node_info = store.add_enrollment_token("backup-node", 900)
    node = store.consume_enrollment_token(
        node_info["token"],
        "55555555-5555-4555-8555-555555555555",
        "host",
        "b" * 64,
        "serial",
        "0.1.0",
    )
    store.record_backup(
        backup_id="abc123",
        node_id=node["id"],
        object_key="prefix/node/file.tar.gz.enc",
        size_bytes=1234,
        sha256="c" * 64,
        metadata={"volumes": ["secret-volume-name"]},
    )
    rows = store.list_backups()
    assert rows[0]["node_name"] == "backup-node"
    assert rows[0]["metadata"]["volumes"] == ["secret-volume-name"]
    raw = store._db.execute("SELECT metadata FROM backups").fetchone()["metadata"]
    assert "secret-volume-name" not in raw
    assert store.get_backup("abc123")["size_bytes"] == 1234


def test_node_auth_and_revoke(store):
    info = store.add_enrollment_token("node-three", 900)
    node = store.consume_enrollment_token(
        info["token"],
        "44444444-4444-4444-8444-444444444444",
        "host",
        "a" * 64,
        "serial",
        "0.1.0",
    )
    assert store.authenticate_node("a" * 64)["id"] == node["id"]
    store.revoke_node(node["id"])
    assert store.authenticate_node("a" * 64) is None
    assert store.get_node(node["id"])["status"] == "revoked"


def test_audit_payload_is_encrypted_and_chain_detects_tampering(store):
    store.append_audit(
        actor="mcp",
        node_id="node",
        action="exec",
        outcome="ok",
        payload={"command": "secret-command", "stdout": "secret-output"},
    )
    store.append_audit(
        actor="mcp",
        node_id="node",
        action="exec",
        outcome="ok",
        payload={"command": "second", "stdout": "second-output"},
    )
    assert store.verify_audit_chain()["valid"] is True
    tail = store.audit_tail(2)
    assert tail[0]["payload"]["command"] == "secret-command"
    raw = store._db.execute("SELECT payload FROM audit ORDER BY id LIMIT 1").fetchone()
    assert "secret-command" not in raw["payload"]
    store._db.execute("UPDATE audit SET payload='tampered' WHERE id=1")
    assert store.verify_audit_chain()["valid"] is False


def test_duplicate_node_name_is_rejected(store):
    info = store.add_enrollment_token("same-name", 900)
    store.consume_enrollment_token(
        info["token"],
        "55555555-5555-4555-8555-555555555555",
        "host",
        "c" * 64,
        "serial",
        "0.1.0",
    )
    with pytest.raises(StoreError):
        store.add_enrollment_token("same-name", 900)
