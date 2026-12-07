import sqlite3
import time

import pytest

from tethergate.crypto import load_master_key
from tethergate.store import Store, StoreError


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
    monkeypatch.setattr("tethergate.store.time.time", lambda: real_time() + 120)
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
    store.grant_session("ses_revoke-test", node_ids=[node["id"]])
    assert store.session_can_access("ses_revoke-test", node["id"]) is True
    store.revoke_node(node["id"])
    assert store.authenticate_node("a" * 64) is None
    assert store.get_node(node["id"])["status"] == "revoked"
    assert store.session_can_access("ses_revoke-test", node["id"]) is False


def test_fleet_token_allows_multiple_nodes_until_limit(store):
    fleet = store.add_fleet_token("tailnet", ttl_seconds=900, max_uses=2)
    token = fleet["token"]
    assert store.peek_fleet_token(token)["label"] == "tailnet"
    first = store.consume_fleet_token(
        token,
        "fleet-one",
        "aaaaaaaa-1111-4111-8111-aaaaaaaaaaaa",
        "host-one",
        "1" * 64,
        "serial-one",
        "0.3.0",
    )
    second = store.consume_fleet_token(
        token,
        "fleet-two",
        "bbbbbbbb-2222-4222-8222-bbbbbbbbbbbb",
        "host-two",
        "2" * 64,
        "serial-two",
        "0.3.0",
    )
    assert first["name"] == "fleet-one"
    assert second["name"] == "fleet-two"
    assert store.peek_fleet_token(token) is None
    with pytest.raises(StoreError):
        store.consume_fleet_token(
            token,
            "fleet-three",
            "cccccccc-3333-4333-8333-cccccccccccc",
            "host-three",
            "3" * 64,
            "serial-three",
            "0.3.0",
        )
    listed = store.list_fleet_tokens()
    assert listed[0]["uses"] == 2
    assert listed[0]["valid"] is False


def test_touch_node_records_the_agent_bundle(store):
    info = store.add_enrollment_token("node-bundle", 900)
    node = store.consume_enrollment_token(
        info["token"],
        "55555555-5555-4555-8555-555555555555",
        "host",
        "b" * 64,
        "serial",
        "0.1.0",
    )
    store.touch_node(node["id"], "host", "0.2.0", "c" * 64)
    refreshed = store.get_node(node["id"])
    assert refreshed["agent_version"] == "0.2.0"
    assert refreshed["agent_bundle"] == "c" * 64


def test_fleet_token_revoke_and_expiry(store, monkeypatch):
    fleet = store.add_fleet_token("short-lived", ttl_seconds=60, max_uses=5)
    assert store.revoke_fleet_token(fleet["id"]) is not None
    assert store.peek_fleet_token(fleet["token"]) is None

    live = store.add_fleet_token("expiring", ttl_seconds=60, max_uses=5)
    real_time = time.time
    monkeypatch.setattr("tethergate.store.time.time", lambda: real_time() + 120)
    assert store.peek_fleet_token(live["token"]) is None


def test_delete_fleet_token_removes_it_from_the_list(store):
    fleet = store.add_fleet_token("delete-me", ttl_seconds=900, max_uses=5)
    deleted = store.delete_fleet_token(fleet["id"])
    assert deleted is not None
    assert deleted["id"] == fleet["id"]
    assert all(token["id"] != fleet["id"] for token in store.list_fleet_tokens())
    assert store.delete_fleet_token(fleet["id"]) is None


def test_quarantine_blocks_auth_until_operator_reactivates(store):
    info = store.add_enrollment_token("trip-node", 900)
    node = store.consume_enrollment_token(
        info["token"],
        "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa",
        "host",
        "9" * 64,
        "serial",
        "0.3.0",
    )
    assert store.authenticate_node("9" * 64) is not None
    quarantined = store.quarantine_node(node["id"], "shell payload")
    assert quarantined["status"] == "quarantined"
    assert quarantined["quarantine_reason"] == "shell payload"
    assert store.authenticate_node("9" * 64) is None
    assert store.node_count()["quarantined"] == 1
    reactivated = store.reactivate_node(node["id"])
    assert reactivated["status"] == "active"
    assert store.authenticate_node("9" * 64) is not None
    assert store.reactivate_node(node["id"]) is None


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


def test_revoked_node_name_cannot_be_reused(store):
    first = store.add_enrollment_token("re-enroll", 900)
    old = store.consume_enrollment_token(
        first["token"],
        "88888888-8888-4888-8888-888888888888",
        "host",
        "1" * 64,
        "serial",
        "0.1.0",
    )
    store.revoke_node(old["id"])
    with pytest.raises(StoreError, match="already exists"):
        store.add_enrollment_token("re-enroll", 900)
    second = store.add_enrollment_token("different-name", 900)
    with pytest.raises(StoreError, match="already exists"):
        store.consume_enrollment_token(
            second["token"],
            old["id"],
            "host2",
            "2" * 64,
            "serial2",
            "0.3.0",
        )
    assert store.authenticate_node("1" * 64) is None
    assert store.get_node(old["id"])["status"] == "revoked"


def _node(store, name, node_id):
    info = store.add_enrollment_token(name, 900)
    return store.consume_enrollment_token(
        info["token"], node_id, "host", ("f" * 63) + node_id[-1], "serial", "0.1.0"
    )


def test_session_default_deny_and_explicit_grants(store):
    node = _node(store, "grant-node", "66666666-6666-4666-8666-666666666666")
    assert store.get_default_access() == "deny"
    assert store.get_session_grant("ses_unknown") is None
    assert store.session_can_access("ses_unknown", node["id"]) is False

    grant = store.grant_session("ses_test-grant", node_ids=["grant-node"])
    assert grant["all_nodes"] is False
    assert grant["node_ids"] == [node["id"]]
    assert store.session_can_access("ses_test-grant", node["id"]) is True
    assert store.session_can_access("ses_test-grant", "other") is False

    all_grant = store.grant_session("ses_test-all", all_nodes=True)
    assert all_grant["all_nodes"] is True
    assert store.session_can_access("ses_test-all", node["id"]) is True

    assert store.revoke_session("ses_test-grant") is True
    assert store.get_session_grant("ses_test-grant") is None
    assert store.revoke_session("ses_test-grant") is False

    store.set_default_access("all")
    assert store.get_session_grant("ses_any1")["source"] == "default"
    assert store.session_can_access("ses_any1", "anything") is True
    store.set_default_access("deny")
    assert store.get_session_grant("ses_any1") is None


def test_session_grant_expiry_and_invalid_inputs(store):
    _node(store, "expiry-node", "77777777-7777-4777-8777-777777777777")
    with pytest.raises(StoreError):
        store.grant_session("not-a-session", all_nodes=True)
    with pytest.raises(StoreError):
        store.grant_session("ses_test-expiry", all_nodes=False, node_ids=[])
    with pytest.raises(StoreError):
        store.grant_session("ses_test-expiry", node_ids=["missing-node"])
    with pytest.raises(StoreError):
        store.set_default_access("sometimes")

    real_time = time.time
    store.grant_session("ses_test-expiry", all_nodes=True, ttl_seconds=60)
    monkeypatch = pytest.MonkeyPatch()
    try:
        monkeypatch.setattr("tethergate.store.time.time", lambda: real_time() + 120)
        assert store.get_session_grant("ses_test-expiry") is None
    finally:
        monkeypatch.undo()


def test_certificate_renewal_activates_only_after_the_node_proves_it(store):
    node = _node(store, "renew-node", "99999999-9999-4999-8999-999999999999")
    assert node["status"] == "active"
    store.set_cert_expiry(node["id"], 1234567890)
    assert store.get_node(node["id"])["cert_expires_at"] == 1234567890
    store.record_cert_renewal(node["id"], "a" * 64, "newserial", 1987654321)

    # A lost renewal response must not lock the node out: the old certificate
    # stays active until the replacement is actually presented.
    old = store.authenticate_node(node["cert_fingerprint"])
    assert old is not None
    assert store.get_node(node["id"])["cert_fingerprint"] == node["cert_fingerprint"]
    assert store.get_node(node["id"])["cert_expires_at"] == 1234567890

    renewed = store.authenticate_node("a" * 64)
    assert renewed is not None
    assert renewed["cert_expires_at"] == 1987654321
    assert store.get_node(node["id"])["cert_fingerprint"] == "a" * 64
    assert store.get_node(node["id"])["pending_cert_fingerprint"] is None
    assert store.authenticate_node(node["cert_fingerprint"]) is None


def test_retire_node_frees_the_name_for_a_replacement(store):
    node = _node(store, "replace-me", "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa")
    with pytest.raises(StoreError, match="revoke or quarantine"):
        store.retire_node(node["id"])
    store.revoke_node(node["id"])
    retired = store.retire_node(node["id"])
    assert retired["status"] == "retired"
    assert retired["name"].startswith("replace-me.retired-")
    token = store.add_enrollment_token("replace-me", 900)
    replacement = store.consume_enrollment_token(
        token["token"],
        "bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb",
        "host2",
        "b" * 64,
        "serial2",
        "0.3.0",
    )
    assert replacement["name"] == "replace-me"
    assert store.get_node(node["id"])["status"] == "retired"


def test_delete_node_removes_the_record_and_grants(store):
    node = _node(store, "delete-me", "cccccccc-cccc-4ccc-8ccc-cccccccccccc")
    store.grant_session("ses_delete", node_ids=[node["id"]])
    deleted = store.delete_node(node["id"])
    assert deleted is not None
    assert deleted["id"] == node["id"]
    assert store.get_node(node["id"]) is None
    assert all(item["id"] != node["id"] for item in store.list_nodes())
    assert store.get_session_grant("ses_delete")["node_ids"] == []
    assert store.delete_node(node["id"]) is None


def test_audit_retention_preserves_a_verifiable_anchor(store):
    for index in range(6):
        store.append_audit(
            actor="test",
            node_id=None,
            action=f"entry-{index}",
            outcome="ok",
            payload={"index": index},
        )
    real_time = time.time
    monkeypatch = pytest.MonkeyPatch()
    try:
        monkeypatch.setattr("tethergate.store.time.time", lambda: real_time() + 100000)
        pruned = store.prune_audit(86400, keep=2)
    finally:
        monkeypatch.undo()
    assert pruned == 4
    result = store.verify_audit_chain()
    assert result["valid"] is True
    assert result["entries"] == 2
    assert result["pruned"] == 4
    assert len(store.audit_tail(10)) == 2


def test_audit_metadata_rewrite_is_detected(store):
    ids = [
        store.append_audit(
            actor="test",
            node_id=None,
            action=f"entry-{index}",
            outcome="ok",
            payload={},
        )
        for index in range(3)
    ]
    with store._lock:
        rows = store._db.execute("SELECT * FROM audit ORDER BY id ASC").fetchall()
        prev = "GENESIS"
        for row in rows:
            action = "forged" if row["id"] == ids[0] else row["action"]
            digest = Store._hash_entry(
                prev,
                row["ts"],
                row["actor"],
                row["node_id"],
                action,
                row["outcome"],
                row["payload"],
            )
            store._db.execute(
                "UPDATE audit SET action=?,prev_hash=?,entry_hash=? WHERE id=?",
                (action, prev, digest, row["id"]),
            )
            prev = digest
        store._db.execute(
            "UPDATE meta SET value=? WHERE key='audit_head'", (prev,)
        )
    result = store.verify_audit_chain()
    assert result["valid"] is False


def test_audit_truncation_after_anchor_is_detected(store):
    for index in range(4):
        store.append_audit(
            actor="test",
            node_id=None,
            action=f"entry-{index}",
            outcome="ok",
            payload={},
        )
    real_time = time.time
    monkeypatch = pytest.MonkeyPatch()
    try:
        monkeypatch.setattr("tethergate.store.time.time", lambda: real_time() + 100000)
        assert store.prune_audit(86400, keep=2) == 2
    finally:
        monkeypatch.undo()
    assert store.verify_audit_chain()["valid"] is True
    with store._lock:
        rows = store._db.execute(
            "SELECT id,entry_hash FROM audit ORDER BY id ASC"
        ).fetchall()
        store._db.execute("DELETE FROM audit WHERE id=?", (rows[-1]["id"],))
        store._db.execute(
            "UPDATE meta SET value=? WHERE key='audit_head'", (rows[0]["entry_hash"],)
        )
        store._db.execute("UPDATE meta SET value='1' WHERE key='audit_count'")
    result = store.verify_audit_chain()
    assert result["valid"] is False


def test_schema_v4_audit_rows_are_upgraded_with_hmacs(tmp_path):
    master = load_master_key(tmp_path)
    path = tmp_path / "state.db"
    first = Store(path, master)
    first.append_audit(
        actor="test",
        node_id=None,
        action="before-upgrade",
        outcome="ok",
        payload={"migrated": True},
    )
    first.close()
    with sqlite3.connect(path) as db:
        db.execute("ALTER TABLE audit DROP COLUMN entry_hmac")
        db.execute("DELETE FROM meta WHERE key='audit_state_hmac'")
        db.execute("DELETE FROM meta WHERE key='audit_hardened'")
        db.execute("UPDATE meta SET value='4' WHERE key='schema_version'")
        db.commit()
    upgraded = Store(path, master)
    try:
        result = upgraded.verify_audit_chain()
        assert result["valid"] is True
        assert result["entries"] == 1
        with upgraded._lock:
            row = upgraded._db.execute(
                "SELECT entry_hmac FROM audit ORDER BY id LIMIT 1"
            ).fetchone()
        assert row["entry_hmac"]
    finally:
        upgraded.close()


def test_schema_downgrade_is_refused_after_hardening(tmp_path):
    master = load_master_key(tmp_path)
    path = tmp_path / "state.db"
    first = Store(path, master)
    first.append_audit(
        actor="test",
        node_id=None,
        action="sealed",
        outcome="ok",
        payload={},
    )
    first.close()
    with sqlite3.connect(path) as db:
        db.execute("UPDATE meta SET value='6' WHERE key='schema_version'")
        db.commit()
    with pytest.raises(StoreError, match="downgraded"):
        Store(path, master)


def test_backfill_refuses_a_tampered_audit_state(store):
    for index in range(3):
        store.append_audit(
            actor="test",
            node_id=None,
            action=f"entry-{index}",
            outcome="ok",
            payload={},
        )
    with store._lock:
        store._db.execute(
            "UPDATE meta SET value=? WHERE key='audit_state_hmac'", ("0" * 64,)
        )
        store._db.commit()
    with pytest.raises(StoreError, match="audit state failed verification"):
        store._backfill_audit_hmac()


def test_backfill_only_signs_rows_without_an_hmac(store):
    for index in range(2):
        store.append_audit(
            actor="test",
            node_id=None,
            action=f"entry-{index}",
            outcome="ok",
            payload={},
        )
    forger = "f" * 64
    with store._lock:
        store._db.execute("UPDATE audit SET entry_hmac=? WHERE id=2", (forger,))
        store._db.commit()
    store._backfill_audit_hmac()
    with store._lock:
        rows = store._db.execute(
            "SELECT entry_hmac FROM audit ORDER BY id"
        ).fetchall()
    assert rows[1]["entry_hmac"] == forger
    assert store.verify_audit_chain()["valid"] is False


def test_audit_retention_tamper_is_detected(store):
    for index in range(4):
        store.append_audit(
            actor="test",
            node_id=None,
            action=f"entry-{index}",
            outcome="ok",
            payload={},
        )
    real_time = time.time
    monkeypatch = pytest.MonkeyPatch()
    try:
        monkeypatch.setattr("tethergate.store.time.time", lambda: real_time() + 100000)
        store.prune_audit(86400, keep=2)
    finally:
        monkeypatch.undo()
    assert store.verify_audit_chain()["valid"] is True
    with store._lock:
        store._db.execute(
            "UPDATE meta SET value='tampered' WHERE key='audit_anchor_hmac'"
        )
    assert store.verify_audit_chain()["valid"] is False


def test_rename_rejects_another_node_id(store):
    first = _node(store, "first-name", "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa")
    second = _node(store, "second-name", "bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb")
    with pytest.raises(StoreError, match="already in use"):
        store.rename_node(first["id"], second["id"])
    assert store.get_node(first["id"])["name"] == "first-name"


def test_node_labels_groups_and_facts(store):
    first = _node(store, "label-one", "77777777-7777-4777-8777-777777777777")
    second = _node(store, "label-two", "88888888-8888-4888-8888-888888888888")
    store.set_node_labels(first["id"], {"Role": "web", "site": "lab"})
    store.set_node_labels(second["id"], {"role": "db", "site": "lab"})
    store.touch_node(
        first["id"],
        "host-one",
        "0.5.0",
        "",
        facts={"os": "Ubuntu", "kernel": "6.1", "cpu_count": 8, "ignored": "x"},
    )
    loaded = store.get_node("label-one")
    assert loaded["labels"] == {"role": "web", "site": "lab"}
    assert loaded["facts"] == {"os": "Ubuntu", "kernel": "6.1", "cpu_count": 8}
    assert [node["name"] for node in store.select_nodes({"role": "web"})] == [
        "label-one"
    ]
    grant = store.grant_session("ses_label-grant", labels={"site": "lab"})
    assert set(grant["node_ids"]) == {first["id"], second["id"]}


def test_idempotency_replays_and_rejects_conflicting_use(store):
    node = _node(store, "idem-node", "99999999-9999-4999-8999-999999999999")
    reservation = store.begin_idempotent(
        "req-1",
        session_id="ses_idem",
        node_id=node["id"],
        command_hash="a" * 64,
    )
    assert reservation["state"] == "new"
    with pytest.raises(StoreError, match="in progress"):
        store.begin_idempotent(
            "req-1",
            session_id="ses_idem",
            node_id=node["id"],
            command_hash="a" * 64,
        )
    store.finish_idempotent("req-1", {"node": node["name"], "exit_code": 0})
    replay = store.begin_idempotent(
        "req-1",
        session_id="ses_idem",
        node_id=node["id"],
        command_hash="a" * 64,
    )
    assert replay == {
        "state": "replay",
        "result": {"node": node["name"], "exit_code": 0},
    }
    with pytest.raises(StoreError, match="another request"):
        store.begin_idempotent(
            "req-1",
            session_id="ses_idem",
            node_id=node["id"],
            command_hash="b" * 64,
        )


def test_global_freeze_and_audit_search_filters(store):
    node = _node(store, "audit-node", "aaaaaaaa-1111-4aaa-8aaa-aaaaaaaaaaaa")
    assert store.get_freeze()["frozen"] is False
    state = store.set_freeze(True, "maintenance", actor="tester")
    assert state["frozen"] is True
    assert store.get_freeze()["reason"] == "maintenance"
    store.append_audit(
        actor="mcp",
        node_id=node["id"],
        action="exec",
        outcome="ok",
        payload={"session_id": "ses_audit", "command": "uptime"},
    )
    store.append_audit(
        actor="mcp",
        node_id=node["id"],
        action="exec",
        outcome="denied",
        payload={"session_id": "ses_other", "command": "reboot"},
    )
    ok = store.search_audit(
        node_id=node["id"], outcome="ok", session_id="ses_audit"
    )
    assert len(ok) == 1
    assert ok[0]["session_id"] == "ses_audit"
    assert ok[0]["payload"]["command"] == "uptime"
    assert store.search_audit(node_ids=[], limit=10) == []


def test_audit_session_id_is_authenticated(store):
    store.append_audit(
        actor="mcp",
        node_id=None,
        action="exec",
        outcome="ok",
        payload={"session_id": "ses_original", "command": "id"},
    )
    assert store.verify_audit_chain()["valid"] is True
    with store._lock:
        store._db.execute(
            "UPDATE audit SET session_id='ses_tampered' ORDER BY id LIMIT 1"
        )
    assert store.verify_audit_chain()["valid"] is False


def test_expired_idempotency_key_re_executes(store):
    node = _node(store, "idem-expire", "88888888-8888-4888-8888-888888888888")
    store.begin_idempotent(
        "req-expire",
        session_id="ses_idem",
        node_id=node["id"],
        command_hash="a" * 64,
    )
    with store._lock:
        store._db.execute(
            "UPDATE idempotency SET expires_at=0 WHERE request_id='req-expire'"
        )
    reservation = store.begin_idempotent(
        "req-expire",
        session_id="ses_idem",
        node_id=node["id"],
        command_hash="a" * 64,
    )
    assert reservation["state"] == "new"


def test_file_transfer_is_opt_in_per_node(store):
    node = _node(store, "file-node", "88888888-8888-4888-8888-888888888881")
    other = _node(store, "file-other", "88888888-8888-4888-8888-888888888882")

    grant = store.grant_session("ses_file", node_ids=["file-node", "file-other"])
    assert grant["file_node_ids"] == []
    assert store.session_can_file("ses_file", node["id"]) is False

    with pytest.raises(StoreError, match="must also be granted"):
        store.grant_session(
            "ses_file",
            node_ids=["file-node"],
            file_node_ids=["file-other"],
        )

    grant = store.grant_session(
        "ses_file",
        node_ids=["file-node", "file-other"],
        file_node_ids=["file-node"],
    )
    assert grant["file_node_ids"] == [node["id"]]
    assert store.session_can_file("ses_file", node["id"]) is True
    assert store.session_can_file("ses_file", other["id"]) is False

    # Re-granting without a file list preserves the earlier selection.
    grant = store.grant_session("ses_file", node_ids=["file-node", "file-other"])
    assert grant["file_node_ids"] == [node["id"]]

    # Shrinking access filters the preserved selection instead of failing.
    grant = store.grant_session("ses_file", node_ids=["file-other"])
    assert grant["file_node_ids"] == []

    # An explicit empty list clears file transfer.
    store.grant_session(
        "ses_file", node_ids=["file-node"], file_node_ids=["file-node"]
    )
    grant = store.grant_session("ses_file", node_ids=["file-node"], file_node_ids=[])
    assert grant["file_node_ids"] == []

    # An all-nodes grant does not enable files implicitly.
    all_grant = store.grant_session("ses_file_all", all_nodes=True)
    assert all_grant["file_node_ids"] == []
    assert store.session_can_file("ses_file_all", node["id"]) is False
    all_grant = store.grant_session(
        "ses_file_all", all_nodes=True, file_node_ids=["file-other"]
    )
    assert all_grant["file_node_ids"] == [other["id"]]

    # Revoking a node clears it from access and file permissions.
    store.grant_session(
        "ses_file",
        node_ids=["file-node"],
        file_node_ids=["file-node"],
    )
    store.revoke_node("file-node")
    grant = store.get_session_grant("ses_file")
    assert node["id"] not in grant["node_ids"]
    assert node["id"] not in grant["file_node_ids"]


def test_schema_v7_grants_gain_fail_closed_file_permissions(tmp_path):
    master = load_master_key(tmp_path)
    path = tmp_path / "state.db"
    first = Store(path, master)
    node = _node(first, "v7-node", "99999999-9999-4999-8999-999999999991")
    first.grant_session("ses_v7-session", node_ids=["v7-node"])
    first.close()

    with sqlite3.connect(path) as db:
        db.execute("ALTER TABLE session_grants DROP COLUMN file_node_ids")
        db.execute("UPDATE meta SET value='7' WHERE key='schema_version'")
        db.commit()

    upgraded = Store(path, master)
    try:
        assert upgraded.get_session_grant("ses_v7-session")["file_node_ids"] == []
        assert upgraded.session_can_file("ses_v7-session", node["id"]) is False
        grant = upgraded.grant_session(
            "ses_v7-session", node_ids=["v7-node"], file_node_ids=["v7-node"]
        )
        assert grant["file_node_ids"] == [node["id"]]
    finally:
        upgraded.close()


def test_audit_long_session_id_is_truncated_consistently(store):
    long_session = "ses_" + "a" * 200
    store.append_audit(
        actor="mcp",
        node_id=None,
        action="exec",
        outcome="denied",
        payload={"session_id": long_session, "command": "id"},
    )
    assert store.verify_audit_chain()["valid"] is True
    with store._lock:
        row = store._db.execute(
            "SELECT session_id FROM audit ORDER BY id DESC LIMIT 1"
        ).fetchone()
    assert row["session_id"] == long_session[:160]


def test_audit_timestamps_are_monotonic(store):
    for _ in range(3):
        store.append_audit(
            actor="operator:local",
            node_id=None,
            action="freeze",
            outcome="ok",
            payload={"reason": "clock"},
        )
    with store._lock:
        rows = store._db.execute(
            "SELECT ts FROM audit ORDER BY id DESC LIMIT 3"
        ).fetchall()
    stamps = [int(row["ts"]) for row in rows]
    assert stamps == sorted(stamps, reverse=True)
    assert len(set(stamps)) == 3


def test_grant_session_drops_inactive_node_ids(store, monkeypatch):
    node = _node(store, "gone-node", "99999999-9999-4999-8999-999999999999")
    with store._lock:
        store._db.execute("DELETE FROM nodes WHERE id=?", (node["id"],))
    original = store.get_node
    monkeypatch.setattr(
        store,
        "get_node",
        lambda identifier: node if identifier == node["id"] else original(identifier),
    )
    grant = store.grant_session("ses_inactive", node_ids=[node["id"]])
    assert grant["node_ids"] == []


def test_label_selectors_are_trimmed(store):
    node = _node(store, "trim-node", "66666666-6666-4666-8666-666666666666")
    store.set_node_labels(node["id"], {"role": "web"})
    assert [item["name"] for item in store.select_nodes({" role ": " web "})] == [
        "trim-node"
    ]
