"""Encrypted, hash-chained persistent state.

Node metadata and certificate fingerprints are not secrets. The CA key and the
command/result payloads in the audit log are encrypted with keys derived from the
master key. Enrollment tokens are stored as SHA-256 hashes only.
"""

from __future__ import annotations

import hashlib
import json
import sqlite3
import threading
import time
from pathlib import Path
from typing import Any

from .crypto import (
    CryptoError,
    derive_fernet,
    encrypt_text,
    decrypt_text,
    new_enrollment_token,
    token_hash,
    validate_node_name,
)

SCHEMA_VERSION = 1
GENESIS_HASH = "GENESIS"


class StoreError(RuntimeError):
    pass


class Store:
    def __init__(self, path: Path, master_key: bytes) -> None:
        self.path = path
        path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
        try:
            path.parent.chmod(0o700)
        except OSError:
            pass
        self._lock = threading.RLock()
        self._db = sqlite3.connect(
            str(path), check_same_thread=False, isolation_level=None
        )
        self._db.row_factory = sqlite3.Row
        self._db.execute("PRAGMA journal_mode=WAL")
        self._db.execute("PRAGMA synchronous=FULL")
        self._db.execute("PRAGMA foreign_keys=ON")
        self._fernet = derive_fernet(master_key, "remote-mcp/audit/v1")
        self._backup_fernet = derive_fernet(master_key, "remote-mcp/backup/meta/v1")
        self._init_schema()
        try:
            path.chmod(0o600)
        except OSError:
            pass

    def close(self) -> None:
        with self._lock:
            self._db.close()

    def _init_schema(self) -> None:
        with self._lock:
            self._db.executescript(
                """
                CREATE TABLE IF NOT EXISTS meta (
                    key TEXT PRIMARY KEY,
                    value TEXT NOT NULL
                );
                CREATE TABLE IF NOT EXISTS nodes (
                    id TEXT PRIMARY KEY,
                    name TEXT NOT NULL UNIQUE,
                    cert_fingerprint TEXT NOT NULL,
                    cert_serial TEXT NOT NULL,
                    hostname TEXT,
                    agent_version TEXT,
                    status TEXT NOT NULL DEFAULT 'active',
                    enrolled_at INTEGER NOT NULL,
                    last_seen INTEGER
                );
                CREATE TABLE IF NOT EXISTS enrollment_tokens (
                    token_hash TEXT PRIMARY KEY,
                    name TEXT NOT NULL,
                    created_at INTEGER NOT NULL,
                    expires_at INTEGER NOT NULL,
                    used_at INTEGER,
                    used_node_id TEXT
                );
                CREATE TABLE IF NOT EXISTS audit (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    ts INTEGER NOT NULL,
                    actor TEXT NOT NULL,
                    node_id TEXT,
                    action TEXT NOT NULL,
                    outcome TEXT NOT NULL,
                    payload TEXT NOT NULL,
                    prev_hash TEXT NOT NULL,
                    entry_hash TEXT NOT NULL
                );
                CREATE TABLE IF NOT EXISTS backups (
                    id TEXT PRIMARY KEY,
                    node_id TEXT NOT NULL,
                    object_key TEXT NOT NULL,
                    created_at INTEGER NOT NULL,
                    size_bytes INTEGER NOT NULL,
                    sha256 TEXT NOT NULL,
                    status TEXT NOT NULL,
                    metadata TEXT NOT NULL
                );
                CREATE INDEX IF NOT EXISTS idx_backups_created ON backups(created_at);
                CREATE INDEX IF NOT EXISTS idx_audit_ts ON audit(ts);
                CREATE INDEX IF NOT EXISTS idx_nodes_status ON nodes(status);
                """
            )
            row = self._db.execute(
                "SELECT value FROM meta WHERE key='schema_version'"
            ).fetchone()
            if row is None:
                self._db.execute(
                    "INSERT INTO meta(key, value) VALUES('schema_version', ?)",
                    (str(SCHEMA_VERSION),),
                )
            elif int(row["value"]) != SCHEMA_VERSION:
                raise StoreError(
                    f"unsupported database schema {row['value']} (expected {SCHEMA_VERSION})"
                )

    # ---------------------------------------------------------------- tokens

    def add_enrollment_token(self, name: str, ttl_seconds: int = 900) -> dict[str, Any]:
        name = validate_node_name(name)
        ttl_seconds = max(60, min(int(ttl_seconds), 86400))
        now = int(time.time())
        if self.get_node(name) is not None:
            raise StoreError(f"a node named {name!r} is already enrolled")
        token = new_enrollment_token()
        with self._lock:
            self._db.execute("BEGIN IMMEDIATE")
            try:
                self._db.execute(
                    "UPDATE enrollment_tokens SET expires_at=? "
                    "WHERE name=? AND used_at IS NULL AND expires_at>?",
                    (now, name, now),
                )
                self._db.execute(
                    "INSERT INTO enrollment_tokens"
                    "(token_hash, name, created_at, expires_at) VALUES(?,?,?,?)",
                    (token_hash(token), name, now, now + ttl_seconds),
                )
                self._db.execute("COMMIT")
            except Exception:
                self._db.execute("ROLLBACK")
                raise
        return {"token": token, "name": name, "expires_at": now + ttl_seconds}

    def consume_enrollment_token(
        self,
        token: str,
        node_id: str,
        hostname: str,
        cert_fingerprint: str,
        cert_serial: str,
        agent_version: str,
    ) -> dict[str, Any]:
        now = int(time.time())
        digest = token_hash(token)
        with self._lock:
            self._db.execute("BEGIN IMMEDIATE")
            try:
                row = self._db.execute(
                    "SELECT * FROM enrollment_tokens WHERE token_hash=?",
                    (digest,),
                ).fetchone()
                if row is None:
                    raise StoreError("enrollment token is invalid")
                if row["used_at"] is not None:
                    raise StoreError("enrollment token has already been used")
                if int(row["expires_at"]) < now:
                    raise StoreError("enrollment token has expired")
                existing = self._db.execute(
                    "SELECT id FROM nodes WHERE name=? OR id=?",
                    (row["name"], node_id),
                ).fetchone()
                if existing is not None:
                    raise StoreError("node name or id is already enrolled")
                self._db.execute(
                    "INSERT INTO nodes"
                    "(id,name,cert_fingerprint,cert_serial,hostname,agent_version,"
                    "status,enrolled_at,last_seen) VALUES(?,?,?,?,?,?, 'active',?,?)",
                    (
                        node_id,
                        row["name"],
                        cert_fingerprint,
                        cert_serial,
                        hostname[:255],
                        agent_version[:64],
                        now,
                        now,
                    ),
                )
                self._db.execute(
                    "UPDATE enrollment_tokens SET used_at=?, used_node_id=? "
                    "WHERE token_hash=?",
                    (now, node_id, digest),
                )
                self._db.execute("COMMIT")
            except Exception:
                self._db.execute("ROLLBACK")
                raise
        return {
            "id": node_id,
            "name": row["name"],
            "cert_fingerprint": cert_fingerprint,
            "status": "active",
            "enrolled_at": now,
        }

    def peek_enrollment_token(self, token: str) -> dict[str, Any] | None:
        now = int(time.time())
        with self._lock:
            row = self._db.execute(
                "SELECT name, created_at, expires_at FROM enrollment_tokens "
                "WHERE token_hash=? AND used_at IS NULL AND expires_at>=?",
                (token_hash(token), now),
            ).fetchone()
        return dict(row) if row else None

    def token_is_valid(self, token: str) -> bool:
        return self.peek_enrollment_token(token) is not None

    def purge_expired_tokens(self) -> int:
        now = int(time.time())
        with self._lock:
            cursor = self._db.execute(
                "DELETE FROM enrollment_tokens WHERE expires_at<? AND used_at IS NULL",
                (now - 86400,),
            )
        return cursor.rowcount

    # ----------------------------------------------------------------- nodes

    def authenticate_node(self, cert_fingerprint: str) -> dict[str, Any] | None:
        now = int(time.time())
        with self._lock:
            row = self._db.execute(
                "SELECT * FROM nodes WHERE cert_fingerprint=? AND status='active'",
                (cert_fingerprint.lower(),),
            ).fetchone()
            if row is None:
                return None
            self._db.execute(
                "UPDATE nodes SET last_seen=? WHERE id=?", (now, row["id"])
            )
        return dict(row)

    def touch_node(self, node_id: str, hostname: str, agent_version: str) -> None:
        now = int(time.time())
        with self._lock:
            self._db.execute(
                "UPDATE nodes SET last_seen=?, hostname=?, agent_version=? "
                "WHERE id=? AND status='active'",
                (now, hostname[:255], agent_version[:64], node_id),
            )

    def get_node(self, identifier: str) -> dict[str, Any] | None:
        with self._lock:
            row = self._db.execute(
                "SELECT * FROM nodes WHERE id=? OR name=?", (identifier, identifier)
            ).fetchone()
        return dict(row) if row else None

    def list_nodes(self) -> list[dict[str, Any]]:
        with self._lock:
            rows = self._db.execute(
                "SELECT * FROM nodes ORDER BY name COLLATE NOCASE"
            ).fetchall()
        return [dict(row) for row in rows]

    def revoke_node(self, identifier: str) -> dict[str, Any] | None:
        node = self.get_node(identifier)
        if node is None:
            return None
        now = int(time.time())
        with self._lock:
            self._db.execute(
                "UPDATE nodes SET status='revoked', last_seen=? WHERE id=?",
                (now, node["id"]),
            )
            self._db.execute(
                "UPDATE enrollment_tokens SET expires_at=? "
                "WHERE name=? AND used_at IS NULL",
                (now, node["name"]),
            )
        node["status"] = "revoked"
        return node

    def node_count(self) -> dict[str, int]:
        with self._lock:
            rows = self._db.execute(
                "SELECT status, COUNT(*) AS n FROM nodes GROUP BY status"
            ).fetchall()
        counts = {"active": 0, "revoked": 0}
        for row in rows:
            counts[row["status"]] = int(row["n"])
        return counts

    # ----------------------------------------------------------------- audit

    def append_audit(
        self,
        *,
        actor: str,
        node_id: str | None,
        action: str,
        outcome: str,
        payload: dict[str, Any],
    ) -> int:
        body = json.dumps(payload, sort_keys=True, separators=(",", ":"), default=str)
        encrypted = encrypt_text(self._fernet, body)
        now = int(time.time())
        with self._lock:
            self._db.execute("BEGIN IMMEDIATE")
            try:
                last = self._db.execute(
                    "SELECT entry_hash FROM audit ORDER BY id DESC LIMIT 1"
                ).fetchone()
                prev = last["entry_hash"] if last else GENESIS_HASH
                entry_hash = self._hash_entry(
                    prev, now, actor, node_id, action, outcome, encrypted
                )
                cursor = self._db.execute(
                    "INSERT INTO audit"
                    "(ts,actor,node_id,action,outcome,payload,prev_hash,entry_hash)"
                    " VALUES(?,?,?,?,?,?,?,?)",
                    (
                        now,
                        actor,
                        node_id,
                        action,
                        outcome,
                        encrypted,
                        prev,
                        entry_hash,
                    ),
                )
                self._db.execute("COMMIT")
            except Exception:
                self._db.execute("ROLLBACK")
                raise
        return int(cursor.lastrowid)

    @staticmethod
    def _hash_entry(
        prev: str,
        ts: int,
        actor: str,
        node_id: str | None,
        action: str,
        outcome: str,
        encrypted: str,
    ) -> str:
        canonical = "\n".join(
            [prev, str(ts), actor, node_id or "", action, outcome, encrypted]
        )
        return hashlib.sha256(canonical.encode("utf-8")).hexdigest()

    def audit_tail(self, limit: int = 20) -> list[dict[str, Any]]:
        limit = max(1, min(int(limit), 200))
        with self._lock:
            rows = self._db.execute(
                "SELECT * FROM audit ORDER BY id DESC LIMIT ?", (limit,)
            ).fetchall()
        entries: list[dict[str, Any]] = []
        for row in reversed(rows):
            try:
                payload = json.loads(decrypt_text(self._fernet, row["payload"]))
            except (CryptoError, json.JSONDecodeError):
                payload = {
                    "error": "payload unavailable (wrong master key or corruption)"
                }
            entries.append(
                {
                    "id": row["id"],
                    "ts": row["ts"],
                    "actor": row["actor"],
                    "node_id": row["node_id"],
                    "action": row["action"],
                    "outcome": row["outcome"],
                    "payload": payload,
                    "prev_hash": row["prev_hash"],
                    "entry_hash": row["entry_hash"],
                }
            )
        return entries

    def verify_audit_chain(self) -> dict[str, Any]:
        with self._lock:
            rows = self._db.execute("SELECT * FROM audit ORDER BY id ASC").fetchall()
        prev = GENESIS_HASH
        for row in rows:
            expected = self._hash_entry(
                prev,
                row["ts"],
                row["actor"],
                row["node_id"],
                row["action"],
                row["outcome"],
                row["payload"],
            )
            if row["prev_hash"] != prev or row["entry_hash"] != expected:
                return {"valid": False, "entries": len(rows), "bad_id": row["id"]}
            prev = row["entry_hash"]
        return {"valid": True, "entries": len(rows), "bad_id": None}

    def audit_count(self) -> int:
        with self._lock:
            row = self._db.execute("SELECT COUNT(*) AS n FROM audit").fetchone()
        return int(row["n"])

    # --------------------------------------------------------------- backups

    def record_backup(
        self,
        *,
        backup_id: str,
        node_id: str,
        object_key: str,
        size_bytes: int,
        sha256: str,
        metadata: dict[str, Any],
        status: str = "uploaded",
    ) -> dict[str, Any]:
        body = json.dumps(metadata, sort_keys=True, separators=(",", ":"), default=str)
        encrypted = encrypt_text(self._backup_fernet, body)
        now = int(time.time())
        with self._lock:
            self._db.execute(
                "INSERT INTO backups"
                "(id,node_id,object_key,created_at,size_bytes,sha256,status,metadata)"
                " VALUES(?,?,?,?,?,?,?,?)",
                (
                    backup_id,
                    node_id,
                    object_key,
                    now,
                    int(size_bytes),
                    sha256,
                    status,
                    encrypted,
                ),
            )
        return {
            "id": backup_id,
            "node_id": node_id,
            "object_key": object_key,
            "created_at": now,
            "size_bytes": int(size_bytes),
            "sha256": sha256,
            "status": status,
        }

    def _backup_row(self, row: sqlite3.Row) -> dict[str, Any]:
        try:
            metadata = json.loads(decrypt_text(self._backup_fernet, row["metadata"]))
        except (CryptoError, json.JSONDecodeError):
            metadata = {"error": "backup metadata unavailable"}
        return {
            "id": row["id"],
            "node_id": row["node_id"],
            "node_name": row["node_name"] if "node_name" in row.keys() else "",
            "object_key": row["object_key"],
            "created_at": row["created_at"],
            "size_bytes": row["size_bytes"],
            "sha256": row["sha256"],
            "status": row["status"],
            "metadata": metadata,
        }

    def list_backups(self, limit: int = 50) -> list[dict[str, Any]]:
        limit = max(1, min(int(limit), 200))
        with self._lock:
            rows = self._db.execute(
                "SELECT b.*, n.name AS node_name FROM backups b "
                "LEFT JOIN nodes n ON n.id=b.node_id "
                "ORDER BY b.created_at DESC LIMIT ?",
                (limit,),
            ).fetchall()
        return [self._backup_row(row) for row in rows]

    def get_backup(self, backup_id: str) -> dict[str, Any] | None:
        with self._lock:
            row = self._db.execute(
                "SELECT b.*, n.name AS node_name FROM backups b "
                "LEFT JOIN nodes n ON n.id=b.node_id WHERE b.id=?",
                (backup_id,),
            ).fetchone()
        return self._backup_row(row) if row else None
