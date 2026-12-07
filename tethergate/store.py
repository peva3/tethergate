"""Encrypted, hash-chained persistent state.

Node metadata and certificate fingerprints are not secrets. The CA key and the
command/result payloads in the audit log are encrypted with keys derived from the
master key. Enrollment tokens are stored as SHA-256 hashes only.
"""

from __future__ import annotations

import hashlib
import hmac
import json
import re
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

SCHEMA_VERSION = 8
GENESIS_HASH = "GENESIS"
DEFAULT_ACCESS_KEY = "session_default_access"
# Kept for reading audit entries written before the Tethergate rename.
LEGACY_AUDIT_INFO = "remote-mcp/audit/v1"
_SESSION_ID_RE = re.compile(r"^ses_[A-Za-z0-9_-]{4,128}$")


class StoreError(RuntimeError):
    pass


def _clean_text(value: str, limit: int) -> str:
    """Strip terminal controls from node-supplied display fields."""
    cleaned = "".join(
        char for char in str(value) if char.isprintable() and char not in "\r\n\t"
    )
    return cleaned[:limit]




FACT_KEYS = (
    "os",
    "kernel",
    "arch",
    "uptime_seconds",
    "cpu_count",
    "memory_total_bytes",
    "disk_total_bytes",
    "disk_free_bytes",
)


def _clean_facts(facts: dict[str, Any]) -> dict[str, Any]:
    clean: dict[str, Any] = {}
    for key in FACT_KEYS:
        if key not in facts:
            continue
        value = facts[key]
        if key in ("uptime_seconds", "cpu_count", "memory_total_bytes",
                   "disk_total_bytes", "disk_free_bytes"):
            try:
                clean[key] = max(0, int(value))
            except (TypeError, ValueError):
                continue
        else:
            text = _clean_text(value, 120)
            if text:
                clean[key] = text
    return clean


def _decode_node(row: sqlite3.Row) -> dict[str, Any]:
    node = dict(row)
    for key in ("labels", "facts"):
        try:
            value = json.loads(node.get(key) or "{}")
        except (TypeError, json.JSONDecodeError):
            value = {}
        node[key] = value if isinstance(value, dict) else {}
    return node


MAX_AUDIT_FIELD = 8192


def _trim_audit(value: Any) -> Any:
    if isinstance(value, str):
        return value[:MAX_AUDIT_FIELD]
    if isinstance(value, dict):
        return {str(key): _trim_audit(item) for key, item in value.items()}
    if isinstance(value, list):
        return [_trim_audit(item) for item in value]
    return value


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
        self._fernet = derive_fernet(master_key, "tethergate/audit/v1")
        self._legacy_fernet = derive_fernet(master_key, LEGACY_AUDIT_INFO)
        self._anchor_key = master_key
        self._init_schema()
        try:
            path.chmod(0o600)
        except OSError:
            pass

    def close(self) -> None:
        with self._lock:
            self._db.close()

    # ----------------------------------------------------------- auto update

    def get_auto_update_state(self) -> dict[str, Any]:
        with self._lock:
            row = self._db.execute(
                "SELECT value FROM meta WHERE key='auto_update_state'"
            ).fetchone()
        if row is None:
            return {}
        try:
            value = json.loads(row["value"])
        except (TypeError, ValueError, json.JSONDecodeError):
            return {}
        return value if isinstance(value, dict) else {}

    def set_auto_update_state(self, state: dict[str, Any]) -> None:
        encoded = json.dumps(state, sort_keys=True, separators=(",", ":"))
        with self._lock:
            self._db.execute(
                "INSERT INTO meta(key, value) VALUES('auto_update_state', ?) "
                "ON CONFLICT(key) DO UPDATE SET value=excluded.value",
                (encoded,),
            )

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
                    agent_bundle TEXT,
                    status TEXT NOT NULL DEFAULT 'active',
                    enrolled_at INTEGER NOT NULL,
                    last_seen INTEGER,
                    cert_expires_at INTEGER NOT NULL DEFAULT 0,
                    prev_cert_fingerprint TEXT,
                    prev_cert_serial TEXT,
                    pending_cert_fingerprint TEXT,
                    pending_cert_serial TEXT,
                    pending_cert_expires_at INTEGER,
                    retired_at INTEGER,
                    labels TEXT NOT NULL DEFAULT '{}',
                    facts TEXT NOT NULL DEFAULT '{}'
                );
                CREATE TABLE IF NOT EXISTS enrollment_tokens (
                    token_hash TEXT PRIMARY KEY,
                    name TEXT NOT NULL,
                    created_at INTEGER NOT NULL,
                    expires_at INTEGER NOT NULL,
                    used_at INTEGER,
                    used_node_id TEXT
                );
                CREATE TABLE IF NOT EXISTS fleet_tokens (
                    id TEXT PRIMARY KEY,
                    token_hash TEXT NOT NULL UNIQUE,
                    label TEXT,
                    created_at INTEGER NOT NULL,
                    expires_at INTEGER NOT NULL,
                    max_uses INTEGER NOT NULL,
                    uses INTEGER NOT NULL DEFAULT 0,
                    revoked_at INTEGER
                );
                CREATE TABLE IF NOT EXISTS audit (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    ts INTEGER NOT NULL,
                    actor TEXT NOT NULL,
                    node_id TEXT,
                    session_id TEXT,
                    action TEXT NOT NULL,
                    outcome TEXT NOT NULL,
                    payload TEXT NOT NULL,
                    prev_hash TEXT NOT NULL,
                    entry_hash TEXT NOT NULL,
                    entry_hmac TEXT NOT NULL DEFAULT ''
                );
                CREATE TABLE IF NOT EXISTS session_grants (
                    session_id TEXT PRIMARY KEY,
                    all_nodes INTEGER NOT NULL DEFAULT 0,
                    node_ids TEXT NOT NULL DEFAULT '[]',
                    file_node_ids TEXT NOT NULL DEFAULT '[]',
                    label TEXT,
                    created_at INTEGER NOT NULL,
                    updated_at INTEGER NOT NULL,
                    expires_at INTEGER
                );
                CREATE TABLE IF NOT EXISTS idempotency (
                    request_id TEXT PRIMARY KEY,
                    session_id TEXT NOT NULL,
                    node_id TEXT NOT NULL,
                    command_hash TEXT NOT NULL,
                    state TEXT NOT NULL,
                    result TEXT,
                    created_at INTEGER NOT NULL,
                    expires_at INTEGER NOT NULL
                );
                CREATE INDEX IF NOT EXISTS idx_audit_ts ON audit(ts);
                CREATE INDEX IF NOT EXISTS idx_audit_node ON audit(node_id);
                CREATE INDEX IF NOT EXISTS idx_nodes_status ON nodes(status);
                CREATE INDEX IF NOT EXISTS idx_idempotency_expiry ON idempotency(expires_at);
                """
            )
            columns = {
                row["name"]
                for row in self._db.execute("PRAGMA table_info(nodes)").fetchall()
            }
            if "quarantine_reason" not in columns:
                self._db.execute("ALTER TABLE nodes ADD COLUMN quarantine_reason TEXT")
            if "quarantined_at" not in columns:
                self._db.execute("ALTER TABLE nodes ADD COLUMN quarantined_at INTEGER")
            if "cert_expires_at" not in columns:
                self._db.execute(
                    "ALTER TABLE nodes ADD COLUMN cert_expires_at INTEGER NOT NULL DEFAULT 0"
                )
            if "prev_cert_fingerprint" not in columns:
                self._db.execute(
                    "ALTER TABLE nodes ADD COLUMN prev_cert_fingerprint TEXT"
                )
            if "prev_cert_serial" not in columns:
                self._db.execute("ALTER TABLE nodes ADD COLUMN prev_cert_serial TEXT")
            if "pending_cert_fingerprint" not in columns:
                self._db.execute(
                    "ALTER TABLE nodes ADD COLUMN pending_cert_fingerprint TEXT"
                )
            if "pending_cert_serial" not in columns:
                self._db.execute(
                    "ALTER TABLE nodes ADD COLUMN pending_cert_serial TEXT"
                )
            if "pending_cert_expires_at" not in columns:
                self._db.execute(
                    "ALTER TABLE nodes ADD COLUMN pending_cert_expires_at INTEGER"
                )
            if "retired_at" not in columns:
                self._db.execute("ALTER TABLE nodes ADD COLUMN retired_at INTEGER")
            if "agent_bundle" not in columns:
                self._db.execute("ALTER TABLE nodes ADD COLUMN agent_bundle TEXT")
            if "labels" not in columns:
                self._db.execute(
                    "ALTER TABLE nodes ADD COLUMN labels TEXT NOT NULL DEFAULT '{}'"
                )
            if "facts" not in columns:
                self._db.execute(
                    "ALTER TABLE nodes ADD COLUMN facts TEXT NOT NULL DEFAULT '{}'"
                )
            audit_columns = {
                row["name"]
                for row in self._db.execute("PRAGMA table_info(audit)").fetchall()
            }
            audit_added = "entry_hmac" not in audit_columns
            if audit_added:
                self._db.execute(
                    "ALTER TABLE audit ADD COLUMN entry_hmac TEXT NOT NULL DEFAULT ''"
                )
            if "session_id" not in audit_columns:
                self._db.execute("ALTER TABLE audit ADD COLUMN session_id TEXT")
            self._db.execute(
                "CREATE INDEX IF NOT EXISTS idx_audit_session ON audit(session_id)"
            )
            grant_columns = {
                row["name"]
                for row in self._db.execute(
                    "PRAGMA table_info(session_grants)"
                ).fetchall()
            }
            if "file_node_ids" not in grant_columns:
                self._db.execute(
                    "ALTER TABLE session_grants "
                    "ADD COLUMN file_node_ids TEXT NOT NULL DEFAULT '[]'"
                )
            row = self._db.execute(
                "SELECT value FROM meta WHERE key='schema_version'"
            ).fetchone()
            previous_version = int(row["value"]) if row is not None else None
            hardened = self._db.execute(
                "SELECT value FROM meta WHERE key='audit_hardened'"
            ).fetchone()
            if (
                hardened is not None
                and previous_version is not None
                and previous_version < SCHEMA_VERSION
            ):
                raise StoreError(
                    "database schema was downgraded; refusing to open a "
                    "hardened audit store"
                )
            if (
                hardened is None
                and previous_version is not None
                and previous_version == SCHEMA_VERSION
                and self._db.execute(
                    "SELECT 1 FROM meta WHERE key='audit_state_hmac'"
                ).fetchone()
                is not None
            ):
                # Databases sealed before the flag existed are hardened too.
                self._db.execute(
                    "INSERT INTO meta(key,value) VALUES('audit_hardened','1') "
                    "ON CONFLICT(key) DO UPDATE SET value=excluded.value"
                )
            if audit_added or (
                previous_version is not None and previous_version < 7
            ):
                self._backfill_audit_hmac()
            if row is None:
                self._db.execute(
                    "INSERT INTO meta(key, value) VALUES('schema_version', ?)",
                    (str(SCHEMA_VERSION),),
                )
            elif int(row["value"]) < SCHEMA_VERSION:
                self._db.execute(
                    "UPDATE meta SET value=? WHERE key='schema_version'",
                    (str(SCHEMA_VERSION),),
                )
                self._db.execute(
                    "INSERT INTO meta(key,value) VALUES('audit_hardened','1') "
                    "ON CONFLICT(key) DO UPDATE SET value=excluded.value"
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
        existing = self.get_node(name)
        if existing is not None:
            raise StoreError(
                f"node name {name!r} already exists ({existing['status']}); "
                "use a new name"
            )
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
        cert_expires_at: int = 0,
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
                    "SELECT id, status FROM nodes WHERE name=? OR id=?",
                    (row["name"], node_id),
                ).fetchone()
                if existing is not None:
                    raise StoreError(
                        "node name or id already exists; use a new name"
                    )
                self._db.execute(
                    "INSERT INTO nodes"
                    "(id,name,cert_fingerprint,cert_serial,hostname,agent_version,"
                    "status,enrolled_at,last_seen,cert_expires_at) "
                    "VALUES(?,?,?,?,?,?, 'active',?,?,?)",
                    (
                        node_id,
                        row["name"],
                        cert_fingerprint,
                        cert_serial,
                        _clean_text(hostname, 255),
                        _clean_text(agent_version, 64),
                        now,
                        now,
                        int(cert_expires_at),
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

    # ------------------------------------------------------------ fleet tokens

    def add_fleet_token(
        self,
        label: str = "",
        ttl_seconds: int = 3600,
        max_uses: int = 50,
    ) -> dict[str, Any]:
        label = (label or "").strip()[:64]
        ttl_seconds = max(60, min(int(ttl_seconds), 86400))
        max_uses = max(1, min(int(max_uses), 1000))
        now = int(time.time())
        token = new_enrollment_token()
        token_id = f"flt_{new_enrollment_token()[:16]}"
        with self._lock:
            self._db.execute(
                "INSERT INTO fleet_tokens"
                "(id,token_hash,label,created_at,expires_at,max_uses,uses)"
                " VALUES(?,?,?,?,?,?,0)",
                (
                    token_id,
                    token_hash(token),
                    label,
                    now,
                    now + ttl_seconds,
                    max_uses,
                ),
            )
        return {
            "id": token_id,
            "token": token,
            "label": label,
            "created_at": now,
            "expires_at": now + ttl_seconds,
            "max_uses": max_uses,
            "uses": 0,
        }

    def peek_fleet_token(self, token: str) -> dict[str, Any] | None:
        now = int(time.time())
        with self._lock:
            row = self._db.execute(
                "SELECT * FROM fleet_tokens WHERE token_hash=? "
                "AND revoked_at IS NULL AND expires_at>=? AND uses<max_uses",
                (token_hash(token), now),
            ).fetchone()
        return dict(row) if row else None

    def consume_fleet_token(
        self,
        token: str,
        name: str,
        node_id: str,
        hostname: str,
        cert_fingerprint: str,
        cert_serial: str,
        agent_version: str,
        cert_expires_at: int = 0,
    ) -> dict[str, Any]:
        now = int(time.time())
        digest = token_hash(token)
        with self._lock:
            self._db.execute("BEGIN IMMEDIATE")
            try:
                row = self._db.execute(
                    "SELECT * FROM fleet_tokens WHERE token_hash=?",
                    (digest,),
                ).fetchone()
                if row is None or row["revoked_at"] is not None:
                    raise StoreError("fleet token is invalid or revoked")
                if int(row["expires_at"]) < now:
                    raise StoreError("fleet token has expired")
                if int(row["uses"]) >= int(row["max_uses"]):
                    raise StoreError("fleet token has reached its use limit")
                existing = self._db.execute(
                    "SELECT id FROM nodes WHERE name=? OR id=?", (name, node_id)
                ).fetchone()
                if existing is not None:
                    raise StoreError("node name or id is already enrolled")
                self._db.execute(
                    "INSERT INTO nodes"
                    "(id,name,cert_fingerprint,cert_serial,hostname,agent_version,"
                    "status,enrolled_at,last_seen,cert_expires_at) "
                    "VALUES(?,?,?,?,?,?, 'active',?,?,?)",
                    (
                        node_id,
                        name,
                        cert_fingerprint,
                        cert_serial,
                        _clean_text(hostname, 255),
                        _clean_text(agent_version, 64),
                        now,
                        now,
                        int(cert_expires_at),
                    ),
                )
                self._db.execute(
                    "UPDATE fleet_tokens SET uses=uses+1 WHERE id=?",
                    (row["id"],),
                )
                self._db.execute("COMMIT")
            except Exception:
                self._db.execute("ROLLBACK")
                raise
        return {
            "id": node_id,
            "name": name,
            "cert_fingerprint": cert_fingerprint,
            "status": "active",
            "enrolled_at": now,
        }

    def list_fleet_tokens(self) -> list[dict[str, Any]]:
        now = int(time.time())
        with self._lock:
            rows = self._db.execute(
                "SELECT id,label,created_at,expires_at,max_uses,uses,revoked_at "
                "FROM fleet_tokens ORDER BY created_at DESC"
            ).fetchall()
        result = []
        for row in rows:
            item = dict(row)
            item["valid"] = (
                item["revoked_at"] is None
                and int(item["expires_at"]) >= now
                and int(item["uses"]) < int(item["max_uses"])
            )
            result.append(item)
        return result

    def revoke_fleet_token(self, token_id: str) -> dict[str, Any] | None:
        now = int(time.time())
        with self._lock:
            row = self._db.execute(
                "SELECT * FROM fleet_tokens WHERE id=?", (token_id,)
            ).fetchone()
            if row is None:
                return None
            self._db.execute(
                "UPDATE fleet_tokens SET revoked_at=? WHERE id=?", (now, token_id)
            )
        item = dict(row)
        item["revoked_at"] = now
        return item

    def delete_fleet_token(self, token_id: str) -> dict[str, Any] | None:
        with self._lock:
            row = self._db.execute(
                "SELECT * FROM fleet_tokens WHERE id=?", (token_id,)
            ).fetchone()
            if row is None:
                return None
            self._db.execute("DELETE FROM fleet_tokens WHERE id=?", (token_id,))
        return dict(row)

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
        fingerprint = cert_fingerprint.lower()
        with self._lock:
            row = self._db.execute(
                "SELECT * FROM nodes WHERE status='active' AND "
                "(cert_fingerprint=? OR pending_cert_fingerprint=?)",
                (fingerprint, fingerprint),
            ).fetchone()
            if row is None:
                return None
            node = dict(row)
            if node["cert_fingerprint"] == fingerprint:
                self._db.execute(
                    "UPDATE nodes SET last_seen=? WHERE id=?", (now, node["id"])
                )
                return node
            self._db.execute(
                "UPDATE nodes SET cert_fingerprint=?, cert_serial=?, "
                "cert_expires_at=?, pending_cert_fingerprint=NULL, "
                "pending_cert_serial=NULL, pending_cert_expires_at=NULL, "
                "last_seen=? WHERE id=?",
                (
                    fingerprint,
                    node["pending_cert_serial"] or "",
                    int(node["pending_cert_expires_at"] or 0),
                    now,
                    node["id"],
                ),
            )
            node["cert_fingerprint"] = fingerprint
            node["cert_serial"] = node["pending_cert_serial"] or ""
            node["cert_expires_at"] = int(node["pending_cert_expires_at"] or 0)
            node["pending_cert_fingerprint"] = None
            node["pending_cert_serial"] = None
            node["pending_cert_expires_at"] = None
        return node

    def record_cert_renewal(
        self,
        node_id: str,
        new_fingerprint: str,
        new_serial: str,
        expires_at: int,
    ) -> None:
        """Stage a renewed certificate until the node proves it can use it.

        The active certificate stays valid until a connection presents the new
        fingerprint. This avoids locking a node out when the renewal response
        is lost after the server has already signed the replacement.
        """
        with self._lock:
            self._db.execute(
                "UPDATE nodes SET pending_cert_fingerprint=?, "
                "pending_cert_serial=?, pending_cert_expires_at=? WHERE id=?",
                (
                    new_fingerprint.lower(),
                    new_serial,
                    int(expires_at),
                    node_id,
                ),
            )

    def set_cert_expiry(self, node_id: str, expires_at: int) -> None:
        with self._lock:
            self._db.execute(
                "UPDATE nodes SET cert_expires_at=? WHERE id=?",
                (int(expires_at), node_id),
            )

    def count_expiring_certs(self, within_days: int = 30) -> int:
        cutoff = int(time.time()) + max(1, int(within_days)) * 86400
        with self._lock:
            row = self._db.execute(
                "SELECT COUNT(*) AS n FROM nodes WHERE status='active' "
                "AND cert_expires_at>0 AND cert_expires_at<=?",
                (cutoff,),
            ).fetchone()
        return int(row["n"])

    def touch_node(
        self,
        node_id: str,
        hostname: str,
        agent_version: str,
        agent_bundle: str = "",
        facts: dict[str, Any] | None = None,
    ) -> None:
        now = int(time.time())
        facts_json = json.dumps(_clean_facts(facts), sort_keys=True) if facts else None
        with self._lock:
            if facts_json is None:
                self._db.execute(
                    "UPDATE nodes SET last_seen=?, hostname=?, agent_version=?, "
                    "agent_bundle=? WHERE id=? AND status='active'",
                    (
                        now,
                        _clean_text(hostname, 255),
                        _clean_text(agent_version, 64),
                        _clean_text(agent_bundle, 64),
                        node_id,
                    ),
                )
            else:
                self._db.execute(
                    "UPDATE nodes SET last_seen=?, hostname=?, agent_version=?, "
                    "agent_bundle=?, facts=? WHERE id=? AND status='active'",
                    (
                        now,
                        _clean_text(hostname, 255),
                        _clean_text(agent_version, 64),
                        _clean_text(agent_bundle, 64),
                        facts_json,
                        node_id,
                    ),
                )

    def set_node_labels(
        self, identifier: str, labels: dict[str, str]
    ) -> dict[str, Any] | None:
        node = self.get_node(identifier)
        if node is None:
            return None
        clean: dict[str, str] = {}
        for key, value in labels.items():
            key = str(key).strip().lower()
            value = str(value).strip()
            if not key or len(key) > 40 or not key.replace("-", "").replace("_", "").isalnum():
                raise StoreError("label keys must be 1-40 alphanumeric, '-' or '_'")
            if len(value) > 80 or any(not ch.isprintable() for ch in value):
                raise StoreError("label values must be printable and at most 80 chars")
            clean[key] = value
        encoded = json.dumps(clean, sort_keys=True)
        with self._lock:
            self._db.execute(
                "UPDATE nodes SET labels=? WHERE id=?", (encoded, node["id"])
            )
        return self.get_node(node["id"])

    def get_node(self, identifier: str) -> dict[str, Any] | None:
        with self._lock:
            row = self._db.execute(
                "SELECT * FROM nodes WHERE name=?", (identifier,)
            ).fetchone()
            if row is None:
                row = self._db.execute(
                    "SELECT * FROM nodes WHERE id=?", (identifier,)
                ).fetchone()
        return _decode_node(row) if row else None

    def list_nodes(self) -> list[dict[str, Any]]:
        with self._lock:
            rows = self._db.execute(
                "SELECT * FROM nodes ORDER BY name COLLATE NOCASE"
            ).fetchall()
        return [_decode_node(row) for row in rows]

    def select_nodes(self, labels: dict[str, str]) -> list[dict[str, Any]]:
        wanted = {
            str(k).strip().lower(): str(v).strip()
            for k, v in labels.items()
            if str(k).strip()
        }
        if not wanted:
            raise StoreError("at least one label selector is required")
        result: list[dict[str, Any]] = []
        for node in self.list_nodes():
            if node["status"] != "active":
                continue
            values = node.get("labels") or {}
            if all(values.get(key) == value for key, value in wanted.items()):
                result.append(node)
        return result

    def revoke_node(self, identifier: str) -> dict[str, Any] | None:
        node = self.get_node(identifier)
        if node is None:
            return None
        now = int(time.time())
        with self._lock:
            self._db.execute("BEGIN IMMEDIATE")
            try:
                changed = self._db.execute(
                    "UPDATE nodes SET status='revoked', last_seen=?, "
                    "pending_cert_fingerprint=NULL, pending_cert_serial=NULL, "
                    "pending_cert_expires_at=NULL "
                    "WHERE id=? AND status != 'revoked'",
                    (now, node["id"]),
                ).rowcount
                if not changed:
                    self._db.execute("ROLLBACK")
                    return None
                self._db.execute(
                    "UPDATE enrollment_tokens SET expires_at=? "
                    "WHERE name=? AND used_at IS NULL",
                    (now, node["name"]),
                )
                self._remove_node_from_grants_locked(node["id"])
                self._db.execute("COMMIT")
            except Exception:
                self._db.execute("ROLLBACK")
                raise
        node["status"] = "revoked"
        return node

    def delete_node(self, identifier: str) -> dict[str, Any] | None:
        node = self.get_node(identifier)
        if node is None:
            return None
        now = int(time.time())
        with self._lock:
            self._db.execute("BEGIN IMMEDIATE")
            try:
                changed = self._db.execute(
                    "DELETE FROM nodes WHERE id=?", (node["id"],)
                ).rowcount
                if not changed:
                    self._db.execute("ROLLBACK")
                    return None
                self._db.execute(
                    "UPDATE enrollment_tokens SET expires_at=? "
                    "WHERE name=? AND used_at IS NULL",
                    (now, node["name"]),
                )
                self._remove_node_from_grants_locked(node["id"])
                self._db.execute("COMMIT")
            except Exception:
                self._db.execute("ROLLBACK")
                raise
        return node

    def _remove_node_from_grants_locked(self, node_id: str) -> None:
        rows = self._db.execute(
            "SELECT session_id, node_ids, file_node_ids FROM session_grants"
        ).fetchall()
        for row in rows:
            try:
                ids = json.loads(row["node_ids"])
            except (TypeError, ValueError):
                ids = []
            try:
                file_ids = json.loads(row["file_node_ids"])
            except (TypeError, ValueError):
                file_ids = []
            if node_id not in ids and node_id not in file_ids:
                continue
            remaining = [item for item in ids if item != node_id]
            remaining_files = [item for item in file_ids if item != node_id]
            self._db.execute(
                "UPDATE session_grants SET node_ids=?, file_node_ids=?, updated_at=? "
                "WHERE session_id=?",
                (
                    json.dumps(remaining),
                    json.dumps(remaining_files),
                    int(time.time()),
                    row["session_id"],
                ),
            )

    def node_count(self) -> dict[str, int]:
        with self._lock:
            rows = self._db.execute(
                "SELECT status, COUNT(*) AS n FROM nodes GROUP BY status"
            ).fetchall()
        counts = {"active": 0, "revoked": 0, "quarantined": 0, "retired": 0}
        for row in rows:
            counts[row["status"]] = int(row["n"])
        return counts

    def rename_node(self, identifier: str, new_name: str) -> dict[str, Any] | None:
        node = self.get_node(identifier)
        if node is None:
            return None
        new_name = validate_node_name(new_name)
        with self._lock:
            existing = self._db.execute(
                "SELECT id FROM nodes WHERE (name=? OR id=?) AND id!=?",
                (new_name, new_name, node["id"]),
            ).fetchone()
            if existing is not None:
                raise StoreError(f"node name {new_name!r} is already in use")
            self._db.execute(
                "UPDATE nodes SET name=? WHERE id=?", (new_name, node["id"])
            )
        node["name"] = new_name
        return node

    def retire_node(self, identifier: str) -> dict[str, Any] | None:
        """Retire a non-active node and free its original name for reuse.

        The row and its audit history remain; the name is suffixed so an
        explicit retire/replace flow can reuse the hostname without
        resurrecting the old identity.
        """
        node = self.get_node(identifier)
        if node is None:
            return None
        if node["status"] not in ("revoked", "quarantined"):
            raise StoreError("revoke or quarantine the node before retiring it")
        now = int(time.time())
        retired_name = f"{node['name']}.retired-{node['id'][:8]}"
        with self._lock:
            self._db.execute("BEGIN IMMEDIATE")
            try:
                changed = self._db.execute(
                    "UPDATE nodes SET status='retired', retired_at=?, name=? "
                    "WHERE id=? AND status IN ('revoked','quarantined')",
                    (now, retired_name, node["id"]),
                ).rowcount
                if not changed:
                    self._db.execute("ROLLBACK")
                    return None
                self._db.execute(
                    "UPDATE enrollment_tokens SET expires_at=? "
                    "WHERE name=? AND used_at IS NULL",
                    (now, node["name"]),
                )
                self._remove_node_from_grants_locked(node["id"])
                self._db.execute("COMMIT")
            except Exception:
                self._db.execute("ROLLBACK")
                raise
        node["status"] = "retired"
        node["retired_at"] = now
        node["name"] = retired_name
        return node

    def quarantine_node(self, identifier: str, reason: str) -> dict[str, Any] | None:
        node = self.get_node(identifier)
        if node is None:
            return None
        now = int(time.time())
        with self._lock:
            self._db.execute("BEGIN IMMEDIATE")
            try:
                self._db.execute(
                    "UPDATE nodes SET status='quarantined', quarantine_reason=?, "
                    "quarantined_at=?, last_seen=?, pending_cert_fingerprint=NULL, "
                    "pending_cert_serial=NULL, pending_cert_expires_at=NULL "
                    "WHERE id=?",
                    (_clean_text(reason, 1000), now, now, node["id"]),
                )
                self._db.execute(
                    "UPDATE enrollment_tokens SET expires_at=? "
                    "WHERE name=? AND used_at IS NULL",
                    (now, node["name"]),
                )
                self._db.execute("COMMIT")
            except Exception:
                self._db.execute("ROLLBACK")
                raise
        node["status"] = "quarantined"
        node["quarantine_reason"] = _clean_text(reason, 1000)
        node["quarantined_at"] = now
        return node

    def reactivate_node(self, identifier: str) -> dict[str, Any] | None:
        node = self.get_node(identifier)
        if node is None or node["status"] != "quarantined":
            return None
        now = int(time.time())
        with self._lock:
            changed = self._db.execute(
                "UPDATE nodes SET status='active', quarantine_reason=NULL, "
                "quarantined_at=NULL, last_seen=? "
                "WHERE id=? AND status='quarantined'",
                (now, node["id"]),
            ).rowcount
            if not changed:
                return None
        node["status"] = "active"
        node["quarantine_reason"] = None
        node["quarantined_at"] = None
        return node

    # ------------------------------------------------------- session gating

    @staticmethod
    def _validate_session_id(session_id: str) -> str:
        value = (session_id or "").strip()
        if not _SESSION_ID_RE.match(value):
            raise StoreError(
                "invalid OpenCode session id (expected the ses_... value)"
            )
        return value

    def get_default_access(self) -> str:
        with self._lock:
            row = self._db.execute(
                "SELECT value FROM meta WHERE key=?", (DEFAULT_ACCESS_KEY,)
            ).fetchone()
        value = row["value"] if row else "deny"
        return value if value in ("deny", "all") else "deny"

    def set_default_access(self, mode: str) -> str:
        if mode not in ("deny", "all"):
            raise StoreError("default access must be 'deny' or 'all'")
        with self._lock:
            self._db.execute(
                "INSERT INTO meta(key,value) VALUES(?,?) "
                "ON CONFLICT(key) DO UPDATE SET value=excluded.value",
                (DEFAULT_ACCESS_KEY, mode),
            )
        return mode

    def grant_session(
        self,
        session_id: str,
        *,
        all_nodes: bool = False,
        node_ids: list[str] | None = None,
        labels: dict[str, str] | None = None,
        file_node_ids: list[str] | None = None,
        ttl_seconds: int = 0,
        label: str | None = None,
    ) -> dict[str, Any]:
        session_id = self._validate_session_id(session_id)
        if all_nodes and (node_ids or labels):
            raise StoreError("choose either all nodes or a node subset, not both")
        if labels:
            matches = self.select_nodes(labels)
            node_ids = list(node_ids or []) + [node["name"] for node in matches]
        if not all_nodes and not node_ids:
            raise StoreError("grant requires --all, --label, or at least one --node")
        ttl_seconds = int(ttl_seconds)
        if ttl_seconds < 0:
            raise StoreError("ttl must be zero or positive")
        if ttl_seconds > 0:
            ttl_seconds = max(60, min(ttl_seconds, 30 * 86400))
        resolved: list[str] = []
        for identifier in node_ids or []:
            node = self.get_node(identifier)
            if node is None:
                raise StoreError(f"node {identifier!r} not found")
            if node["status"] != "active":
                raise StoreError(f"node {node['name']} is revoked")
            if node["id"] not in resolved:
                resolved.append(node["id"])
        resolved_files: list[str] = []
        for identifier in file_node_ids or []:
            node = self.get_node(identifier)
            if node is None:
                raise StoreError(f"node {identifier!r} not found")
            if node["status"] != "active":
                raise StoreError(f"node {node['name']} is revoked")
            if node["id"] not in resolved_files:
                resolved_files.append(node["id"])
        now = int(time.time())
        expires_at = now + ttl_seconds if ttl_seconds else None
        with self._lock:
            existing = self._db.execute(
                "SELECT file_node_ids FROM session_grants WHERE session_id=?",
                (session_id,),
            ).fetchone()
            if file_node_ids is None:
                try:
                    previous = (
                        json.loads(existing["file_node_ids"]) if existing else []
                    )
                except (TypeError, json.JSONDecodeError):
                    previous = []
                resolved_files = [str(value) for value in previous]
                if not all_nodes:
                    resolved_files = [
                        value for value in resolved_files if value in resolved
                    ]
            elif not all_nodes:
                stray = [value for value in resolved_files if value not in resolved]
                if stray:
                    raise StoreError(
                        "file transfer nodes must also be granted to the session"
                    )
            active_ids = {
                row["id"]
                for row in self._db.execute(
                    "SELECT id FROM nodes WHERE status='active'"
                ).fetchall()
            }
            resolved = [
                value for value in dict.fromkeys(resolved) if value in active_ids
            ]
            resolved_files = [
                value for value in dict.fromkeys(resolved_files)
                if value in active_ids
            ]
            self._db.execute(
                "INSERT INTO session_grants"
                "(session_id,all_nodes,node_ids,file_node_ids,label,created_at,"
                "updated_at,expires_at) VALUES(?,?,?,?,?,?,?,?) "
                "ON CONFLICT(session_id) DO UPDATE SET "
                "all_nodes=excluded.all_nodes, node_ids=excluded.node_ids, "
                "file_node_ids=excluded.file_node_ids, label=excluded.label, "
                "label=CASE WHEN excluded.label IS NULL OR excluded.label=''"
                " THEN session_grants.label ELSE excluded.label END, "
                "updated_at=excluded.updated_at, expires_at=excluded.expires_at",
                (
                    session_id,
                    1 if all_nodes else 0,
                    json.dumps(sorted(resolved)),
                    json.dumps(sorted(resolved_files)),
                    (label or "")[:120] or None,
                    now,
                    now,
                    expires_at,
                ),
            )
        grant = self.get_session_grant(session_id)
        if grant is None:
            raise StoreError("session grant could not be read back")
        return grant

    def revoke_session(self, session_id: str) -> bool:
        session_id = self._validate_session_id(session_id)
        with self._lock:
            cursor = self._db.execute(
                "DELETE FROM session_grants WHERE session_id=?", (session_id,)
            )
        return cursor.rowcount > 0

    def get_session_grant(self, session_id: str) -> dict[str, Any] | None:
        session_id = self._validate_session_id(session_id)
        if self.get_default_access() == "all":
            with self._lock:
                row = self._db.execute(
                    "SELECT file_node_ids FROM session_grants WHERE session_id=?",
                    (session_id,),
                ).fetchone()
            explicit_files = json.loads(row["file_node_ids"] or "[]") if row else []
            return {
                "session_id": session_id,
                "all_nodes": True,
                "node_ids": [],
                "file_node_ids": explicit_files,
                "label": "default: all sessions",
                "source": "default",
                "expires_at": None,
            }
        now = int(time.time())
        with self._lock:
            row = self._db.execute(
                "SELECT * FROM session_grants WHERE session_id=?", (session_id,)
            ).fetchone()
            if row is None:
                return None
            if row["expires_at"] is not None and int(row["expires_at"]) <= now:
                self._db.execute(
                    "DELETE FROM session_grants WHERE session_id=?", (session_id,)
                )
                return None
        try:
            node_ids = json.loads(row["node_ids"])
        except (TypeError, json.JSONDecodeError):
            node_ids = []
        try:
            file_node_ids = json.loads(row["file_node_ids"])
        except (TypeError, json.JSONDecodeError):
            file_node_ids = []
        return {
            "session_id": session_id,
            "all_nodes": bool(row["all_nodes"]),
            "node_ids": [str(value) for value in node_ids],
            "file_node_ids": [str(value) for value in file_node_ids],
            "label": row["label"],
            "source": "grant",
            "expires_at": row["expires_at"],
            "created_at": row["created_at"],
            "updated_at": row["updated_at"],
        }

    def list_session_grants(self) -> list[dict[str, Any]]:
        now = int(time.time())
        with self._lock:
            rows = self._db.execute(
                "SELECT * FROM session_grants "
                "WHERE expires_at IS NULL OR expires_at>? "
                "ORDER BY updated_at DESC",
                (now,),
            ).fetchall()
        result: list[dict[str, Any]] = []
        for row in rows:
            try:
                node_ids = json.loads(row["node_ids"])
            except (TypeError, json.JSONDecodeError):
                node_ids = []
            try:
                file_node_ids = json.loads(row["file_node_ids"])
            except (TypeError, json.JSONDecodeError):
                file_node_ids = []
            result.append(
                {
                    "session_id": row["session_id"],
                    "all_nodes": bool(row["all_nodes"]),
                    "node_ids": [str(value) for value in node_ids],
                    "file_node_ids": [str(value) for value in file_node_ids],
                    "label": row["label"],
                    "created_at": row["created_at"],
                    "updated_at": row["updated_at"],
                    "expires_at": row["expires_at"],
                }
            )
        return result

    def session_can_access(self, session_id: str, node_id: str) -> bool:
        grant = self.get_session_grant(session_id)
        if grant is None:
            return False
        return bool(grant["all_nodes"] or node_id in grant["node_ids"])

    def session_can_file(self, session_id: str, node_id: str) -> bool:
        """File transfer is opt-in per node, even for an all-nodes grant."""
        grant = self.get_session_grant(session_id)
        if grant is None:
            return False
        return node_id in set(grant.get("file_node_ids") or [])

    def session_count(self) -> int:
        now = int(time.time())
        with self._lock:
            row = self._db.execute(
                "SELECT COUNT(*) AS n FROM session_grants "
                "WHERE expires_at IS NULL OR expires_at>?",
                (now,),
            ).fetchone()
        return int(row["n"])

    # -------------------------------------------------------------- controls

    def get_freeze(self) -> dict[str, Any]:
        with self._lock:
            row = self._db.execute(
                "SELECT value FROM meta WHERE key='global_freeze'"
            ).fetchone()
        if row is None:
            return {"frozen": False}
        try:
            value = json.loads(row["value"])
        except (TypeError, json.JSONDecodeError):
            return {"frozen": True, "reason": "freeze state is unreadable"}
        return value if isinstance(value, dict) else {"frozen": True}

    def set_freeze(self, frozen: bool, reason: str = "", actor: str = "") -> dict[str, Any]:
        state = {
            "frozen": bool(frozen),
            "reason": _clean_text(reason, 300),
            "actor": _clean_text(actor, 120),
            "at": int(time.time()),
        }
        with self._lock:
            self._db.execute(
                "INSERT INTO meta(key,value) VALUES('global_freeze',?) "
                "ON CONFLICT(key) DO UPDATE SET value=excluded.value",
                (json.dumps(state, sort_keys=True),),
            )
        return state

    def begin_idempotent(
        self,
        request_id: str,
        *,
        session_id: str,
        node_id: str,
        command_hash: str,
        ttl_seconds: int = 3600,
    ) -> dict[str, Any]:
        if not request_id or len(request_id) > 128:
            raise StoreError("idempotency key must be 1-128 characters")
        now = int(time.time())
        expires_at = now + max(60, min(int(ttl_seconds), 7 * 86400))
        with self._lock:
            row = self._db.execute(
                "SELECT * FROM idempotency WHERE request_id=?", (request_id,)
            ).fetchone()
            if row is not None and int(row["expires_at"]) <= now:
                self._db.execute(
                    "DELETE FROM idempotency WHERE request_id=?", (request_id,)
                )
                row = None
            if row is not None:
                if (
                    row["session_id"] != session_id
                    or row["node_id"] != node_id
                    or row["command_hash"] != command_hash
                ):
                    raise StoreError("idempotency key was already used for another request")
                if row["state"] == "done" and row["result"]:
                    return {
                        "state": "replay",
                        "result": json.loads(decrypt_text(self._fernet, row["result"])),
                    }
                raise StoreError("request is already in progress")
            self._db.execute(
                "INSERT INTO idempotency(request_id,session_id,node_id,command_hash,"
                "state,result,created_at,expires_at) VALUES(?,?,?,?,?,NULL,?,?)",
                (request_id, session_id, node_id, command_hash, "running", now, expires_at),
            )
            self._db.execute("DELETE FROM idempotency WHERE expires_at<=?", (now,))
        return {"state": "new"}

    def finish_idempotent(self, request_id: str, result: dict[str, Any]) -> None:
        encoded = encrypt_text(self._fernet, json.dumps(result, sort_keys=True))
        expires_at = int(time.time()) + 3600
        with self._lock:
            self._db.execute(
                "UPDATE idempotency SET state='done', result=?, expires_at=? "
                "WHERE request_id=?",
                (encoded, expires_at, request_id),
            )

    def abandon_idempotent(self, request_id: str) -> None:
        with self._lock:
            self._db.execute(
                "DELETE FROM idempotency WHERE request_id=? AND state='running'",
                (request_id,),
            )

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
        body = json.dumps(
            _trim_audit(payload), sort_keys=True, separators=(",", ":"), default=str
        )
        encrypted = encrypt_text(self._fernet, body)
        session_id = payload.get("session_id")
        normalized_session = str(session_id)[:160] if session_id else None
        with self._lock:
            self._db.execute("BEGIN IMMEDIATE")
            try:
                meta = self._audit_meta()
                self._check_audit_state(meta)
                last = self._db.execute(
                    "SELECT entry_hash,ts FROM audit ORDER BY id DESC LIMIT 1"
                ).fetchone()
                prev = last["entry_hash"] if last else GENESIS_HASH
                now = int(time.time())
                if last is not None:
                    now = max(now, int(last["ts"]) + 1)
                entry_hash = self._hash_entry(
                    prev, now, actor, node_id, action, outcome, encrypted
                )
                cursor = self._db.execute(
                    "INSERT INTO audit"
                    "(ts,actor,node_id,session_id,action,outcome,payload,prev_hash,"
                    "entry_hash,entry_hmac) VALUES(?,?,?,?,?,?,?,?,?,?)",
                    (
                        now,
                        actor,
                        node_id,
                        normalized_session,
                        action,
                        outcome,
                        encrypted,
                        prev,
                        entry_hash,
                        self._audit_entry_hmac(entry_hash, normalized_session or ""),
                    ),
                )
                count = self._db.execute(
                    "SELECT COUNT(*) AS n FROM audit"
                ).fetchone()["n"]
                meta["audit_head"] = entry_hash
                meta["audit_count"] = str(count)
                state_hmac = self._audit_state_hmac(meta)
                self._db.executemany(
                    "INSERT INTO meta(key,value) VALUES(?,?) "
                    "ON CONFLICT(key) DO UPDATE SET value=excluded.value",
                    (
                        ("audit_head", entry_hash),
                        ("audit_count", str(count)),
                        ("audit_state_hmac", state_hmac),
                        ("audit_hardened", "1"),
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

    def _audit_entry_hmac(self, entry_hash: str, session_id: str = "") -> str:
        body = f"tethergate/audit-entry/v1|{entry_hash}|{session_id}"
        return hmac.new(
            self._anchor_key, body.encode("utf-8"), hashlib.sha256
        ).hexdigest()

    def _audit_state_hmac(self, meta: dict[str, str]) -> str:
        body = "|".join(
            [
                "tethergate/audit-state/v1",
                meta.get("audit_head", ""),
                meta.get("audit_count", "0"),
                meta.get("audit_anchor_id", ""),
                meta.get("audit_anchor_hash", ""),
                meta.get("audit_pruned_count", "0"),
                meta.get("audit_anchor_hmac", ""),
            ]
        )
        return hmac.new(
            self._anchor_key, body.encode("utf-8"), hashlib.sha256
        ).hexdigest()

    def _audit_meta(self) -> dict[str, str]:
        keys = (
            "audit_head",
            "audit_count",
            "audit_anchor_id",
            "audit_anchor_hash",
            "audit_pruned_count",
            "audit_anchor_hmac",
            "audit_state_hmac",
        )
        placeholders = ",".join("?" for _ in keys)
        rows = self._db.execute(
            f"SELECT key,value FROM meta WHERE key IN ({placeholders})", keys
        ).fetchall()
        return {row["key"]: row["value"] for row in rows}

    def _check_audit_state(self, meta: dict[str, str]) -> bool:
        state_hmac = meta.get("audit_state_hmac")
        if not state_hmac:
            return False
        if not hmac.compare_digest(state_hmac, self._audit_state_hmac(meta)):
            raise StoreError("audit state failed verification")
        return True

    def _backfill_audit_hmac(self) -> None:
        meta = self._audit_meta()
        if meta.get("audit_state_hmac"):
            # A present anchor must verify before any migration touches rows;
            # otherwise a rewritten chain could be re-signed with the real key.
            self._check_audit_state(meta)
        rows = self._db.execute(
            "SELECT id,entry_hash,session_id FROM audit "
            "WHERE entry_hmac='' ORDER BY id"
        ).fetchall()
        if rows:
            self._db.executemany(
                "UPDATE audit SET entry_hmac=? WHERE id=?",
                [
                    (
                        self._audit_entry_hmac(
                            row["entry_hash"], row["session_id"] or ""
                        ),
                        row["id"],
                    )
                    for row in rows
                ],
            )
        if rows and meta.get("audit_head") and not meta.get("audit_state_hmac"):
            # Legacy databases predate the anchor; seal the state once. After
            # this, deleting the anchor is detectable and rollback is refused.
            self._db.execute(
                "INSERT INTO meta(key,value) VALUES('audit_state_hmac',?) "
                "ON CONFLICT(key) DO UPDATE SET value=excluded.value",
                (self._audit_state_hmac(meta),),
            )

    def audit_tail(
        self, limit: int = 20, node_ids: list[str] | None = None
    ) -> list[dict[str, Any]]:
        return self.search_audit(limit=limit, node_ids=node_ids)

    def search_audit(
        self,
        *,
        limit: int = 50,
        offset: int = 0,
        node_ids: list[str] | None = None,
        node_id: str | None = None,
        session_id: str | None = None,
        actor: str | None = None,
        action: str | None = None,
        outcome: str | None = None,
        since: int | None = None,
        until: int | None = None,
        newest_first: bool = True,
    ) -> list[dict[str, Any]]:
        limit = max(1, min(int(limit), 5000))
        offset = max(0, int(offset))
        clauses: list[str] = []
        params: list[Any] = []
        if node_ids is not None:
            if not node_ids:
                return []
            clauses.append(f"node_id IN ({','.join('?' for _ in node_ids)})")
            params.extend(node_ids)
        if node_id:
            clauses.append("node_id=?")
            params.append(node_id)
        if session_id:
            clauses.append("session_id=?")
            params.append(session_id)
        if actor:
            clauses.append("actor=?")
            params.append(actor)
        if action:
            clauses.append("action=?")
            params.append(action)
        if outcome:
            clauses.append("outcome=?")
            params.append(outcome)
        if since is not None:
            clauses.append("ts>=?")
            params.append(int(since))
        if until is not None:
            clauses.append("ts<=?")
            params.append(int(until))
        where = f"WHERE {' AND '.join(clauses)} " if clauses else ""
        order = "DESC" if newest_first else "ASC"
        with self._lock:
            rows = self._db.execute(
                f"SELECT * FROM audit {where}ORDER BY id {order} LIMIT ? OFFSET ?",
                (*params, limit, offset),
            ).fetchall()
        if newest_first:
            rows = list(reversed(rows))
        return [self._decode_audit_row(row) for row in rows]

    def _decode_audit_row(self, row: sqlite3.Row) -> dict[str, Any]:
        try:
            payload = json.loads(decrypt_text(self._fernet, row["payload"]))
        except CryptoError:
            try:
                payload = json.loads(
                    decrypt_text(self._legacy_fernet, row["payload"])
                )
            except (CryptoError, json.JSONDecodeError):
                payload = {
                    "error": "payload unavailable (wrong master key or corruption)"
                }
        except json.JSONDecodeError:
            payload = {
                "error": "payload unavailable (wrong master key or corruption)"
            }
        return {
            "id": row["id"],
            "ts": row["ts"],
            "actor": row["actor"],
            "node_id": row["node_id"],
            "session_id": row["session_id"],
            "action": row["action"],
            "outcome": row["outcome"],
            "payload": payload,
            "prev_hash": row["prev_hash"],
            "entry_hash": row["entry_hash"],
        }

    def verify_audit_chain(self) -> dict[str, Any]:
        with self._lock:
            rows = self._db.execute("SELECT * FROM audit ORDER BY id ASC").fetchall()
            anchors = self._audit_meta()
        if anchors.get("audit_state_hmac"):
            try:
                self._check_audit_state(anchors)
            except StoreError:
                return {
                    "valid": False,
                    "entries": len(rows),
                    "bad_id": None,
                    "anchored": False,
                }
        elif rows or anchors.get("audit_head"):
            return {
                "valid": False,
                "entries": len(rows),
                "bad_id": None,
                "anchored": False,
            }
        anchor_hash = anchors.get("audit_anchor_hash")
        if anchor_hash:
            try:
                anchor_id = int(anchors.get("audit_anchor_id", "0"))
                pruned = int(anchors.get("audit_pruned_count", "0"))
            except ValueError:
                return {"valid": False, "entries": len(rows), "bad_id": None}
            expected_hmac = self._audit_anchor_hmac(anchor_id, anchor_hash, pruned)
            if not hmac.compare_digest(
                expected_hmac, anchors.get("audit_anchor_hmac", "")
            ):
                return {
                    "valid": False,
                    "entries": len(rows),
                    "bad_id": None,
                    "anchored": False,
                }
            prev = anchor_hash
        else:
            prev = GENESIS_HASH
        for row in rows:
            if row["entry_hmac"] != self._audit_entry_hmac(
                row["entry_hash"], row["session_id"] or ""
            ):
                return {"valid": False, "entries": len(rows), "bad_id": row["id"]}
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
        expected_head = anchors.get("audit_head")
        if expected_head is not None:
            expected_count = int(anchors.get("audit_count", "0"))
            if len(rows) != expected_count or prev != expected_head:
                return {
                    "valid": False,
                    "entries": len(rows),
                    "bad_id": rows[-1]["id"] if rows else None,
                    "anchored": False,
                }
        return {
            "valid": True,
            "entries": len(rows),
            "bad_id": None,
            "pruned": int(anchors.get("audit_pruned_count", "0")),
            "anchor_id": int(anchors.get("audit_anchor_id", "0")),
        }

    def _audit_anchor_hmac(self, anchor_id: int, anchor_hash: str, pruned: int) -> str:
        body = f"tethergate/audit-anchor/v1|{anchor_id}|{anchor_hash}|{pruned}"
        return hmac.new(
            self._anchor_key, body.encode("utf-8"), hashlib.sha256
        ).hexdigest()

    def prune_audit(
        self,
        older_than_seconds: int,
        keep: int = 1000,
    ) -> int:
        """Drop old audit rows while preserving a verifiable retention anchor.

        The newest ``keep`` rows are never removed. The hash of the last
        removed row, its id, and the total pruned count are recorded with an
        HMAC derived from the master key, so deleting or editing the anchor is
        detectable just like editing a retained row.
        """
        if older_than_seconds <= 0:
            return 0
        keep = max(1, min(int(keep), 100000))
        with self._lock:
            self._db.execute("BEGIN IMMEDIATE")
            try:
                cutoff = int(time.time()) - int(older_than_seconds)
                meta = self._audit_meta()
                self._check_audit_state(meta)
                latest = self._db.execute(
                    "SELECT id FROM audit ORDER BY id DESC LIMIT 1"
                ).fetchone()
                if latest is None:
                    self._db.execute("COMMIT")
                    return 0
                max_id = int(latest["id"]) - keep
                if max_id <= 0:
                    self._db.execute("COMMIT")
                    return 0
                rows = self._db.execute(
                    "SELECT id,entry_hash FROM audit "
                    "WHERE id<=? AND ts<? ORDER BY id ASC",
                    (max_id, cutoff),
                ).fetchall()
                if not rows:
                    self._db.execute("COMMIT")
                    return 0
                last = rows[-1]
                self._db.execute("DELETE FROM audit WHERE id<=?", (last["id"],))
                pruned_row = self._db.execute(
                    "SELECT value FROM meta WHERE key='audit_pruned_count'"
                ).fetchone()
                total = int(pruned_row["value"]) if pruned_row else 0
                pruned = total + len(rows)
                anchor_hmac = self._audit_anchor_hmac(
                    int(last["id"]), last["entry_hash"], pruned
                )
                remaining = self._db.execute(
                    "SELECT COUNT(*) AS n FROM audit"
                ).fetchone()["n"]
                head = self._db.execute(
                    "SELECT entry_hash FROM audit ORDER BY id DESC LIMIT 1"
                ).fetchone()
                new_head = head["entry_hash"] if head else last["entry_hash"]
                next_meta = dict(meta)
                next_meta.update(
                    {
                        "audit_anchor_hash": last["entry_hash"],
                        "audit_anchor_id": str(last["id"]),
                        "audit_pruned_count": str(pruned),
                        "audit_anchor_hmac": anchor_hmac,
                        "audit_count": str(remaining),
                        "audit_head": new_head,
                    }
                )
                state_hmac = self._audit_state_hmac(next_meta)
                self._db.executemany(
                    "INSERT INTO meta(key,value) VALUES(?,?) "
                    "ON CONFLICT(key) DO UPDATE SET value=excluded.value",
                    (
                        ("audit_anchor_hash", last["entry_hash"]),
                        ("audit_anchor_id", str(last["id"])),
                        ("audit_pruned_count", str(pruned)),
                        ("audit_anchor_hmac", anchor_hmac),
                        ("audit_count", str(remaining)),
                        ("audit_head", new_head),
                        ("audit_state_hmac", state_hmac),
                        ("audit_hardened", "1"),
                    ),
                )
                self._db.execute("COMMIT")
                return len(rows)
            except Exception:
                self._db.execute("ROLLBACK")
                raise

    def audit_count(self) -> int:
        with self._lock:
            row = self._db.execute("SELECT COUNT(*) AS n FROM audit").fetchone()
        return int(row["n"])
