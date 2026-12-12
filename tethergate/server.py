"""tethergate daemon.

Three listeners, all bound to one explicitly configured private address:

* HTTPS (default 8787) — health, token-gated installer/bundle downloads, and
  one-shot CSR enrollment. The server certificate is pinned by the installer.
* mTLS (default 8788) — persistent node-agent channels. Client certificates are
  checked against the local CA and the active-node table on every connection.
* Unix socket — local-only operator/MCP control. There is deliberately no remote
  admin API, so a rogue model cannot enroll, revoke, or re-key nodes.
"""

from __future__ import annotations

import base64
import concurrent.futures
import functools
import hashlib
import hmac
import http.server
import ipaddress
import json
import logging
import os
import queue
import re
import shlex
import socket
import socketserver
import ssl
import stat
import struct
import threading
import time
import uuid
from dataclasses import dataclass
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit

from cryptography import x509

from . import PROTOCOL_VERSION, __version__
from .audit_sink import AuditSink
from .auto_update import AutoUpdateManager
from .bundle import build_agent_bundle, bundle_sha256
from .crypto import (
    CLIENT_RENEWAL_DAYS,
    CryptoError,
    ca_fingerprint,
    client_certificate_expiry,
    ensure_server_cert,
    load_master_key,
    load_or_create_ca,
    make_server_context,
    renew_client_cert,
    sign_client_csr,
    spki_pin,
    valid_token_format,
)
from .netutil import (
    AddressPolicyError,
    host_port,
    validate_bind,
    validate_port,
    validate_public_host,
)
from .metrics import Metrics
from .policy import evaluate
from .tripwire import detect_tripwire
from .protocol import (
    ConnectionClosed,
    LineBuffer,
    ProtocolError,
    recv_message,
    send_message,
)
from .store import Store, StoreError
from .web import WebUiError, WebUiServer

LOG = logging.getLogger("tethergate.server")


def _ps_quote(value: str) -> str:
    """Single-quote a value for a PowerShell string literal."""

    return "'" + str(value).replace("'", "''") + "'"


def _serialized(method):
    """Run an access-control mutation under the dispatch lock."""

    @functools.wraps(method)
    def wrapper(self, *args, **kwargs):
        with self._dispatch_lock:
            return method(self, *args, **kwargs)

    return wrapper
MAX_ENROLL_BODY = 32 * 1024
MAX_CONTROL_LINE = 1024 * 1024
AUDIT_OUTPUT_LIMIT = 8192
SESSION_ACCESS_DENIED = (
    "this OpenCode session has no tethergate grant; run /tethergate, or "
    "`tethergate session grant <ses_...> --all` on the host"
)


class ServerError(RuntimeError):
    pass


def _optional_path(name: str) -> Path | None:
    """Read an optional filesystem setting and fail early when it is missing."""
    raw = os.environ.get(name, "").strip()
    if not raw:
        return None
    path = Path(raw).expanduser()
    if not path.exists():
        raise ServerError(f"{name} does not exist: {path}")
    return path


@dataclass(frozen=True)
class ServerConfig:
    data_dir: Path
    bind: str
    http_port: int
    control_port: int
    socket_path: Path
    mcp_socket_path: Path
    public_host: str
    sans: tuple[str, ...]
    control_capability: str | None = None
    audit_retention_days: int = 0
    web_bind: str = "127.0.0.1"
    web_allow_insecure: bool = False
    web_port: int = 0
    web_token: str | None = None
    auto_update: bool = True
    auto_update_delay_seconds: int = 6 * 3600
    auto_update_stagger_seconds: int = 60
    opencode_url: str = "http://127.0.0.1:4096"
    opencode_username: str = "opencode"
    opencode_password: str | None = None
    audit_sink_url: str | None = None
    audit_sink_token: str | None = None
    metrics_token: str | None = None
    agent_artifacts: Path | None = None
    update_public_key: Path | None = None

    @classmethod
    def from_env(cls) -> "ServerConfig":
        data_dir = Path(os.environ.get("TETHER_DATA", "/data")).expanduser()
        try:
            bind = validate_bind(os.environ.get("TETHER_BIND", "127.0.0.1"))
            http_port = validate_port(
                int(os.environ.get("TETHER_PORT", "8787")), allow_zero=True
            )
            control_port = validate_port(
                int(os.environ.get("TETHER_CONTROL_PORT", "8788")),
                allow_zero=True,
            )
            public_host = validate_public_host(
                os.environ.get("TETHER_PUBLIC_HOST", "").strip() or bind
            )
        except (AddressPolicyError, ValueError) as exc:
            raise ServerError(str(exc)) from exc
        if http_port and control_port and http_port == control_port:
            raise ServerError("HTTPS and control ports must differ")
        socket_path = Path(
            os.environ.get("TETHER_SOCKET", str(data_dir / "control.sock"))
        ).expanduser()
        mcp_socket_path = Path(
            os.environ.get("TETHER_MCP_SOCKET", str(data_dir / "mcp.sock"))
        ).expanduser()
        if mcp_socket_path == socket_path:
            raise ServerError("admin and MCP control sockets must differ")
        sans: list[str] = [bind, public_host]
        if public_host in ("127.0.0.1", "::1", "localhost"):
            sans.extend(["localhost", "127.0.0.1", "::1"])
        for extra in os.environ.get("TETHER_SANS", "").split(","):
            extra = extra.strip()
            if not extra:
                continue
            try:
                validate_public_host(extra)
            except AddressPolicyError as exc:
                raise ServerError(f"TETHER_SANS entry {extra!r} is not private: {exc}") from exc
            sans.append(extra)
        deduped = tuple(dict.fromkeys(sans))
        try:
            retention = int(os.environ.get("TETHER_AUDIT_RETENTION_DAYS", "0"))
        except ValueError as exc:
            raise ServerError("TETHER_AUDIT_RETENTION_DAYS must be an integer") from exc
        try:
            web_port = validate_port(
                int(os.environ.get("TETHER_WEB_PORT", "0")), allow_zero=True
            )
            web_bind = validate_bind(
                os.environ.get("TETHER_WEB_BIND", "127.0.0.1")
            )
        except (AddressPolicyError, ValueError) as exc:
            raise ServerError(str(exc)) from exc
        web_token = os.environ.get("TETHER_WEB_TOKEN", "").strip() or None
        web_allow_insecure = os.environ.get("TETHER_WEB_ALLOW_INSECURE", "").strip().lower() in (
            "1",
            "true",
            "yes",
            "on",
        )
        if web_port and web_port in (http_port, control_port):
            raise ServerError("web UI port must differ from HTTPS and control ports")
        if web_port and not web_token:
            raise ServerError(
                "TETHER_WEB_TOKEN is required when the web UI is enabled"
            )
        if web_port and not web_allow_insecure and not ipaddress.ip_address(web_bind).is_loopback:
            raise ServerError(
                "the web UI sends its bearer token unencrypted over plain HTTP; "
                "bind it to 127.0.0.1 behind a TLS reverse proxy, or set "
                "TETHER_WEB_ALLOW_INSECURE=1 to accept the risk on a trusted network"
            )
        audit_sink_url = os.environ.get("TETHER_AUDIT_SINK_URL", "").strip() or None
        if audit_sink_url:
            sink_parts = urlsplit(audit_sink_url)
            if sink_parts.scheme not in ("http", "https") or not sink_parts.hostname:
                raise ServerError("TETHER_AUDIT_SINK_URL must be an http(s) URL")
            if sink_parts.username or sink_parts.password:
                raise ServerError(
                    "TETHER_AUDIT_SINK_URL must not contain credentials; use TETHER_AUDIT_SINK_TOKEN"
                )
            if sink_parts.scheme != "https" and sink_parts.hostname not in (
                "127.0.0.1",
                "::1",
                "localhost",
            ):
                raise ServerError(
                    "TETHER_AUDIT_SINK_URL must use https unless it is loopback"
                )
        auto_raw = os.environ.get("TETHER_AUTO_UPDATE", "on").strip().lower()
        if auto_raw in ("1", "true", "yes", "on"):
            auto_update = True
        elif auto_raw in ("0", "false", "no", "off"):
            auto_update = False
        else:
            raise ServerError("TETHER_AUTO_UPDATE must be on or off")
        try:
            auto_delay = int(
                os.environ.get("TETHER_AUTO_UPDATE_DELAY_SECONDS", str(6 * 3600))
            )
            auto_stagger = int(
                os.environ.get("TETHER_AUTO_UPDATE_STAGGER_SECONDS", "60")
            )
        except ValueError as exc:
            raise ServerError(
                "TETHER_AUTO_UPDATE_DELAY_SECONDS and "
                "TETHER_AUTO_UPDATE_STAGGER_SECONDS must be integers"
            ) from exc
        return cls(
            data_dir=data_dir,
            bind=bind,
            http_port=http_port,
            control_port=control_port,
            socket_path=socket_path,
            mcp_socket_path=mcp_socket_path,
            public_host=public_host,
            sans=deduped,
            control_capability=(
                os.environ.get("TETHER_CONTROL_CAPABILITY", "").strip() or None
            ),
            audit_retention_days=max(0, min(retention, 3650)),
            web_bind=web_bind,
            web_allow_insecure=web_allow_insecure,
            web_port=web_port,
            web_token=web_token,
            auto_update=auto_update,
            auto_update_delay_seconds=max(0, min(auto_delay, 30 * 86400)),
            auto_update_stagger_seconds=max(0, min(auto_stagger, 3600)),
            opencode_url=(
                os.environ.get("TETHER_OPENCODE_URL", "http://127.0.0.1:4096").strip()
                or "http://127.0.0.1:4096"
            ),
            opencode_username=(
                os.environ.get("TETHER_OPENCODE_USERNAME", "opencode").strip()
                or "opencode"
            ),
            opencode_password=(
                os.environ.get("TETHER_OPENCODE_PASSWORD", "").strip() or None
            ),
            audit_sink_url=(
                os.environ.get("TETHER_AUDIT_SINK_URL", "").strip() or None
            ),
            audit_sink_token=(
                os.environ.get("TETHER_AUDIT_SINK_TOKEN", "").strip() or None
            ),
            metrics_token=(
                os.environ.get("TETHER_METRICS_TOKEN", "").strip() or None
            ),
            agent_artifacts=_optional_path("TETHER_AGENT_ARTIFACTS"),
            update_public_key=_optional_path("TETHER_UPDATE_PUBLIC_KEY"),
        )


class NodeConnection:
    def __init__(
        self,
        node: dict[str, Any],
        sock: socket.socket,
        address: tuple[str, int],
    ) -> None:
        self.node = node
        self.sock = sock
        self.address = address
        self.connected_at = time.time()
        self.last_seen = self.connected_at
        self.last_db_touch = self.connected_at
        self.closed = threading.Event()
        self.send_lock = threading.Lock()
        self.exec_lock = threading.Lock()
        self.runtime = "python"

    def send(self, message: dict[str, Any]) -> None:
        if self.closed.is_set():
            raise ConnectionClosed("node connection is closed")
        with self.send_lock:
            send_message(self.sock, message)

    def close(self) -> None:
        if self.closed.is_set():
            return
        self.closed.set()
        try:
            self.sock.shutdown(socket.SHUT_RDWR)
        except OSError:
            pass
        try:
            self.sock.close()
        except OSError:
            pass




def _as_bool(value: Any, field: str) -> bool:
    """Accept only real JSON booleans, never truthy strings/numbers."""
    if isinstance(value, bool):
        return value
    if value is None:
        return False
    raise ValueError(f"{field} must be a boolean")


class _ThreadingHTTPServer(socketserver.ThreadingMixIn, http.server.HTTPServer):
    daemon_threads = True
    allow_reuse_address = True
    request_queue_size = 64

    def __init__(self, address, handler, app: "TethergateServer", context) -> None:
        self.app = app
        self.tls_context = context
        self._slots = threading.BoundedSemaphore(128)
        super().__init__(address, handler)

    def process_request(self, request, client_address) -> None:
        if not self._slots.acquire(blocking=False):
            LOG.warning("connection limit reached; refusing %s", client_address[0])
            try:
                request.close()
            except OSError:
                pass
            return
        self.app._request_started()
        try:
            super().process_request(request, client_address)
        except Exception:
            self._slots.release()
            self.app._request_finished()
            raise

    def process_request_thread(self, request, client_address) -> None:
        try:
            super().process_request_thread(request, client_address)
        finally:
            self._slots.release()
            self.app._request_finished()

    def finish_request(self, request, client_address) -> None:
        wrapped = None
        try:
            request.settimeout(10)
            wrapped = self.tls_context.wrap_socket(
                request, server_side=True, do_handshake_on_connect=False
            )
            wrapped.do_handshake()
            wrapped.settimeout(30)
            super().finish_request(wrapped, client_address)
        except (ssl.SSLError, OSError, TimeoutError) as exc:
            LOG.debug("HTTPS handshake failed from %s: %s", client_address[0], exc)
            try:
                (wrapped or request).close()
            except OSError:
                pass

    def handle_error(self, request, client_address) -> None:
        LOG.warning("HTTPS connection error from %s", client_address[0])


class _ThreadingTCPServer(socketserver.ThreadingMixIn, socketserver.TCPServer):
    daemon_threads = True
    allow_reuse_address = True
    request_queue_size = 64

    def __init__(self, address, handler, app: "TethergateServer", context) -> None:
        self.app = app
        self.tls_context = context
        self._slots = threading.BoundedSemaphore(128)
        super().__init__(address, handler)

    def process_request(self, request, client_address) -> None:
        if not self._slots.acquire(blocking=False):
            LOG.warning("connection limit reached; refusing %s", client_address[0])
            try:
                request.close()
            except OSError:
                pass
            return
        self.app._request_started()
        try:
            super().process_request(request, client_address)
        except Exception:
            self._slots.release()
            self.app._request_finished()
            raise

    def process_request_thread(self, request, client_address) -> None:
        try:
            super().process_request_thread(request, client_address)
        finally:
            self._slots.release()
            self.app._request_finished()

    def finish_request(self, request, client_address) -> None:
        wrapped = None
        try:
            request.settimeout(10)
            wrapped = self.tls_context.wrap_socket(
                request, server_side=True, do_handshake_on_connect=False
            )
            wrapped.do_handshake()
            wrapped.settimeout(30)
            super().finish_request(wrapped, client_address)
        except (ssl.SSLError, OSError, TimeoutError) as exc:
            LOG.debug("agent handshake failed from %s: %s", client_address[0], exc)
            try:
                (wrapped or request).close()
            except OSError:
                pass

    def handle_error(self, request, client_address) -> None:
        LOG.warning("agent connection error from %s", client_address[0])


class _ThreadingUnixServer(socketserver.ThreadingMixIn, socketserver.UnixStreamServer):
    daemon_threads = True
    request_queue_size = 32

    def __init__(self, address, handler, app: "TethergateServer", role: str) -> None:
        self.app = app
        self.role = role
        self._slots = threading.BoundedSemaphore(32)
        super().__init__(address, handler)

    def process_request(self, request, client_address) -> None:
        if not self._slots.acquire(blocking=False):
            try:
                request.close()
            except OSError:
                pass
            return
        self.app._request_started()
        try:
            super().process_request(request, client_address)
        except Exception:
            self._slots.release()
            self.app._request_finished()
            raise

    def process_request_thread(self, request, client_address) -> None:
        try:
            super().process_request_thread(request, client_address)
        finally:
            self._slots.release()
            self.app._request_finished()

    def handle_error(self, request, client_address) -> None:
        LOG.debug("control socket connection error")


_TOKEN_PATH_RE = re.compile(
    r"/(?:install|download|enroll)/[A-Za-z0-9_-]{8,}|"
    r"/fleet/(?:install|enroll)/[A-Za-z0-9_-]{8,}",
    re.IGNORECASE,
)


def _redact_text(value: str) -> str:
    def replace(match: re.Match[str]) -> str:
        return "/".join(match.group(0).split("/")[:-1]) + "/<redacted>"

    return _TOKEN_PATH_RE.sub(replace, value)


def _redact_path(path: str) -> str:
    if "://" in path:
        path = urlsplit(path).path
    path = re.sub(r"/+", "/", path)
    parts = path.split("/")
    if len(parts) >= 3 and parts[1].lower() in {"install", "download", "enroll"}:
        return f"/{parts[1]}/<redacted>"
    if len(parts) >= 4 and parts[1].lower() == "fleet":
        return f"/fleet/{parts[2]}/<redacted>"
    return _redact_text(path)


class _HttpHandler(http.server.BaseHTTPRequestHandler):
    server_version = "tethergate"
    sys_version = ""
    protocol_version = "HTTP/1.1"

    @property
    def app(self) -> "TethergateServer":
        return self.server.app  # type: ignore[attr-defined]

    def log_message(self, fmt: str, *args) -> None:
        LOG.info("http %s %s", self.address_string(), _redact_text(fmt % args))

    def send_error(self, code, message=None, explain=None) -> None:
        if message:
            message = _redact_text(str(message))
        super().send_error(code, message, explain)

    def log_request(self, code="-", size="-") -> None:
        LOG.info(
            "http %s %s %s",
            self.address_string(),
            _redact_path(self.path),
            code,
        )

    def _send(
        self,
        status: int,
        body: bytes,
        content_type: str = "text/plain; charset=utf-8",
        extra: dict[str, str] | None = None,
    ) -> None:
        self.send_response(status)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("Referrer-Policy", "no-referrer")
        self.send_header("Content-Security-Policy", "default-src 'none'")
        self.send_header("Connection", "close")
        for key, value in (extra or {}).items():
            self.send_header(key, value)
        self.end_headers()
        if body:
            self.wfile.write(body)
        self.close_connection = True

    def _json(self, status: int, payload: dict[str, Any]) -> None:
        body = json.dumps(payload, sort_keys=True).encode("utf-8")
        self._send(status, body, "application/json; charset=utf-8")

    def do_GET(self) -> None:  # noqa: N802 - BaseHTTPRequestHandler API
        path = urlsplit(self.path).path
        if path in ("/healthz", "/health"):
            self._json(200, self.app.health())
            return
        if path == "/metrics":
            expected = self.app.config.metrics_token
            if expected is None:
                self._send(404, b"not found\n")
                return
            header = self.headers.get("Authorization", "")
            supplied = header[7:].strip() if header.startswith("Bearer ") else ""
            if not hmac.compare_digest(supplied, expected):
                self._send(401, b"unauthorized\n")
                return
            self.app.health()
            self._send(
                200,
                self.app.metrics.render().encode("utf-8"),
                "text/plain; version=0.0.4; charset=utf-8",
            )
            return
        parts = [part for part in path.split("/") if part]
        if len(parts) == 2 and parts[0] == "install":
            raw = parts[1]
            windows = raw.endswith(".ps1")
            token = raw[: -len(".ps1")] if windows else raw
            script = self.app.installer_script(
                token, os_name="windows" if windows else "linux"
            )
            if script is None:
                self._send(404, b"not found\n")
                return
            content_type = (
                "text/plain; charset=utf-8"
                if windows
                else "text/x-shellscript; charset=utf-8"
            )
            self._send(200, script.encode("utf-8"), content_type)
            return
        if len(parts) == 3 and parts[0] == "fleet" and parts[1] == "install":
            raw = parts[2]
            windows = raw.endswith(".ps1")
            token = raw[: -len(".ps1")] if windows else raw
            script = self.app.installer_script(
                token, fleet=True, os_name="windows" if windows else "linux"
            )
            if script is None:
                self._send(404, b"not found\n")
                return
            content_type = (
                "text/plain; charset=utf-8"
                if windows
                else "text/x-shellscript; charset=utf-8"
            )
            self._send(200, script.encode("utf-8"), content_type)
            return
        if len(parts) == 3 and parts[0] == "download":
            token, name = parts[1], parts[2]
            data = self.app.download(token, name)
            if data is None:
                self._send(404, b"not found\n")
                return
            content_type = (
                "application/gzip"
                if name == "agent.tar.gz"
                else "application/x-pem-file"
            )
            self._send(200, data, content_type)
            return
        self._send(404, b"not found\n")

    def do_POST(self) -> None:  # noqa: N802 - BaseHTTPRequestHandler API
        path = urlsplit(self.path).path
        parts = [part for part in path.split("/") if part]
        regular = len(parts) == 2 and parts[0] == "enroll"
        fleet = len(parts) == 3 and parts[0] == "fleet" and parts[1] == "enroll"
        if not regular and not fleet:
            self._send(404, b"not found\n")
            return
        try:
            length = int(self.headers.get("Content-Length", "0"))
        except ValueError:
            self._send(400, b"bad request\n")
            return
        if length <= 0 or length > MAX_ENROLL_BODY:
            self._send(413, b"request too large\n")
            return
        body = self.rfile.read(length)
        try:
            payload = json.loads(body.decode("utf-8"))
            if not isinstance(payload, dict):
                raise ValueError("payload must be an object")
            token = parts[2] if fleet else parts[1]
            result = (
                self.app.enroll_fleet(token, payload)
                if fleet
                else self.app.enroll(token, payload)
            )
        except (ValueError, UnicodeDecodeError, json.JSONDecodeError, CryptoError):
            self._send(400, b"bad request\n")
            return
        except StoreError as exc:
            LOG.info("enrollment rejected: %s", exc)
            self._send(403, b"enrollment rejected\n")
            return
        except Exception:
            LOG.exception("enrollment failed")
            self._send(500, b"enrollment failed\n")
            return
        self._json(200, result)


class _AgentHandler(socketserver.BaseRequestHandler):
    def handle(self) -> None:
        app: TethergateServer = self.server.app  # type: ignore[attr-defined]
        sock: ssl.SSLSocket = self.request  # type: ignore[assignment]
        connection: NodeConnection | None = None
        node: dict[str, Any] | None = None
        try:
            der = sock.getpeercert(binary_form=True)
            if not der:
                LOG.warning("agent connection without a client certificate")
                return
            fingerprint = hashlib.sha256(der).hexdigest()
            LOG.debug("agent certificate fingerprint %s", fingerprint[:16])
            node = app.store.authenticate_node(fingerprint)
            if node is None:
                app.audit(
                    actor="agent",
                    node_id=None,
                    action="connect",
                    outcome="rejected",
                    payload={"cert_fingerprint": fingerprint},
                )
                try:
                    send_message(
                        sock,
                        {"type": "error", "error": "certificate is not active"},
                    )
                except OSError:
                    pass
                return

            buffer = LineBuffer()
            sock.settimeout(20)
            LOG.debug("waiting for hello from node %s", node["name"])
            first = sock.recv(65536)
            LOG.debug("agent first bytes: %r", first[:200])
            if not first:
                raise ConnectionClosed("agent closed before hello")
            buffer.feed(first)
            hello = buffer.pop()
            if hello is None:
                hello = recv_message(sock, buffer, 20)
            LOG.debug("received hello from node %s", node["name"])
            if hello.get("type") != "hello":
                raise ProtocolError("first message must be hello")
            if hello.get("node_id") != node["id"]:
                raise ProtocolError("node id does not match certificate")
            if int(hello.get("protocol_version", 0)) != PROTOCOL_VERSION:
                raise ProtocolError("protocol version mismatch")
            hostname = str(hello.get("hostname", ""))[:255]
            agent_version = str(hello.get("agent_version", ""))[:64]
            agent_bundle = str(hello.get("agent_bundle", ""))[:64]
            runtime = "rust" if hello.get("runtime") == "rust" else "python"
            hello_facts = hello.get("facts")
            facts = hello_facts if isinstance(hello_facts, dict) else None

            fresh = app.store.get_node(node["id"])
            if fresh is None or fresh.get("status") != "active":
                try:
                    send_message(
                        sock,
                        {"type": "error", "error": "certificate is not active"},
                    )
                except OSError:
                    pass
                return
            node = fresh

            peer_cert = x509.load_der_x509_certificate(der)
            peer_expiry = int(peer_cert.not_valid_after_utc.timestamp())
            if int(node.get("cert_expires_at") or 0) != peer_expiry:
                app.store.set_cert_expiry(node["id"], peer_expiry)
            renewed_certificate: str | None = None
            if (
                not hello.get("csr_renewal")
                and peer_expiry - int(time.time()) <= CLIENT_RENEWAL_DAYS * 86400
            ):
                try:
                    (
                        renewed_certificate,
                        new_fingerprint,
                        new_serial,
                        new_expiry,
                    ) = renew_client_cert(
                        app.ca_cert,
                        app.ca_key,
                        peer_cert.public_key(),
                        node["id"],
                        node["name"],
                    )
                    app.store.record_cert_renewal(
                        node["id"], new_fingerprint, new_serial, new_expiry
                    )
                    app.metrics.inc(
                        "tethergate_cert_renewals_total",
                        labels={"node": node["name"]},
                    )
                    app.audit(
                        actor=f"node:{node['name']}",
                        node_id=node["id"],
                        action="cert_renew",
                        outcome="ok",
                        payload={
                            "old_expires_at": peer_expiry,
                            "new_expires_at": new_expiry,
                            "new_serial": new_serial,
                        },
                    )
                except (CryptoError, ValueError):
                    LOG.exception("certificate renewal failed for %s", node["name"])
                    renewed_certificate = None

            connection = NodeConnection(node, sock, self.client_address)  # type: ignore[arg-type]
            connection.runtime = runtime
            app.register_node(connection)
            connection.send(
                {
                    "type": "hello_ack",
                    "node_id": node["id"],
                    "node_name": node["name"],
                    "server_version": __version__,
                    "protocol_version": PROTOCOL_VERSION,
                    "server_time": int(time.time()),
                    **(
                        {"renewed_certificate": renewed_certificate}
                        if renewed_certificate
                        else {}
                    ),
                }
            )
            app.store.touch_node(
                node["id"], hostname, agent_version, agent_bundle, facts=facts
            )
            app.audit(
                actor=f"node:{node['name']}",
                node_id=node["id"],
                action="connect",
                outcome="ok",
                payload={
                    "hostname": hostname,
                    "agent_version": agent_version,
                    "agent_bundle": agent_bundle,
                },
            )
            LOG.info("node %s connected from %s", node["name"], self.client_address[0])

            sock.settimeout(75)
            while not app.stopping.is_set() and not connection.closed.is_set():
                try:
                    message = recv_message(sock, buffer, 75)
                except TimeoutError:
                    LOG.info("node %s heartbeat timeout", node["name"])
                    break
                kind = message.get("type")
                connection.last_seen = time.time()
                if kind == "heartbeat":
                    beat_facts = message.get("facts")
                    if time.time() - connection.last_db_touch > 60:
                        app.store.touch_node(
                            node["id"],
                            hostname,
                            agent_version,
                            agent_bundle,
                            facts=beat_facts if isinstance(beat_facts, dict) else None,
                        )
                        connection.last_db_touch = time.time()
                    continue
                if kind == "result":
                    app.handle_agent_result(node["id"], message)
                    continue
                if kind == "update_result":
                    app.handle_agent_result(node["id"], message)
                    continue
                if kind == "uninstall_result":
                    app.handle_agent_result(node["id"], message)
                    continue
                if kind == "renew_cert":
                    app.renew_node_certificate(connection, message)
                    continue
                if kind == "pong":
                    continue
                LOG.debug("unknown message from node %s: %s", node["name"], kind)
        except (
            ConnectionClosed,
            ProtocolError,
            TimeoutError,
            OSError,
            ssl.SSLError,
        ) as exc:
            LOG.info("node connection ended: %s", exc)
        except Exception:
            LOG.exception("unexpected agent handler failure")
        finally:
            if connection is not None:
                app.unregister_node(connection)
            try:
                sock.close()
            except OSError:
                pass


class _ControlHandler(socketserver.BaseRequestHandler):
    def handle(self) -> None:
        app: TethergateServer = self.server.app  # type: ignore[attr-defined]
        role = str(getattr(self.server, "role", "admin"))
        sock: socket.socket = self.request  # type: ignore[assignment]
        try:
            raw_creds = sock.getsockopt(
                socket.SOL_SOCKET, socket.SO_PEERCRED, struct.calcsize("3i")
            )
            _pid, uid, _gid = struct.unpack("3i", raw_creds)
            if uid != os.geteuid():
                LOG.warning("control socket rejected uid %s", uid)
                return
        except OSError:
            LOG.warning("cannot verify control socket peer credentials")
            return
        try:
            sock.settimeout(3700)
            handle = sock.makefile("rwb")
            while not app.stopping.is_set():
                raw = handle.readline(MAX_CONTROL_LINE + 1)
                if not raw:
                    break
                if len(raw) > MAX_CONTROL_LINE:
                    break
                try:
                    message = json.loads(raw.decode("utf-8"))
                    if not isinstance(message, dict):
                        raise ValueError("control message must be an object")
                    response = app.handle_control(message, role=role)
                except (ValueError, UnicodeDecodeError, json.JSONDecodeError) as exc:
                    response = {"ok": False, "error": f"bad request: {exc}"}
                except Exception as exc:  # noqa: BLE001 - local API boundary
                    LOG.exception("control request failed")
                    response = {"ok": False, "error": str(exc)}
                handle.write((json.dumps(response, default=str) + "\n").encode("utf-8"))
                handle.flush()
        except (OSError, TimeoutError):
            return
        finally:
            try:
                sock.close()
            except OSError:
                pass


class TethergateServer:
    def __init__(self, config: ServerConfig) -> None:
        self.config = config
        self._denied_audit: dict[tuple[str, str], float] = {}
        self.data_dir = config.data_dir
        self.data_dir.mkdir(parents=True, exist_ok=True, mode=0o700)
        try:
            self.data_dir.chmod(0o700)
        except OSError:
            pass
        master_env = os.environ.get("TETHER_MASTER_KEY") or os.environ.get(
            "REMOTE_MCP_MASTER_KEY"  # compatibility with pre-rename deployments
        )
        local_key = self.data_dir / "secrets" / "master.key"
        if (
            not master_env
            and not local_key.exists()
            and os.environ.get("TETHER_ALLOW_LOCAL_KEY") != "1"
        ):
            raise CryptoError(
                "TETHER_MASTER_KEY is required for a new install; existing local "
                "keys keep working. Set TETHER_ALLOW_LOCAL_KEY=1 only for a "
                "single-host development install"
            )
        if not master_env and local_key.exists():
            LOG.warning(
                "using the local master key in %s; back it up and consider "
                "TETHER_MASTER_KEY for production",
                local_key,
            )
        self.master_key = load_master_key(self.data_dir, master_env)
        self.ca_cert, self.ca_key = load_or_create_ca(self.data_dir, self.master_key)
        self.ca_path = self.data_dir / "ca" / "ca.crt"
        self.cert_path, self.key_path, _ = ensure_server_cert(
            self.data_dir,
            self.ca_cert,
            self.ca_key,
            self.master_key,
            list(config.sans),
            "tethergate server",
        )
        self.server_cert = x509.load_pem_x509_certificate(self.cert_path.read_bytes())
        self.http_context = make_server_context(
            self.cert_path, self.key_path, self.master_key
        )
        self.control_context = make_server_context(
            self.cert_path,
            self.key_path,
            self.master_key,
            self.ca_path,
            require_client_cert=True,
        )
        self.store = Store(self.data_dir / "state.db", self.master_key)
        self.store.purge_expired_tokens()
        self.bundle = build_agent_bundle()
        self.bundle_sha = bundle_sha256(self.bundle)
        self.ca_bytes = self.ca_path.read_bytes()
        self.ca_sha = hashlib.sha256(self.ca_bytes).hexdigest()
        self.pin = spki_pin(self.server_cert)
        self.auto_update = AutoUpdateManager(
            self,
            enabled=config.auto_update,
            delay_seconds=config.auto_update_delay_seconds,
            stagger_seconds=config.auto_update_stagger_seconds,
        )

        self.metrics = Metrics()
        self.audit_sink = (
            AuditSink(config.audit_sink_url, config.audit_sink_token)
            if config.audit_sink_url
            else None
        )
        self.stopping = threading.Event()
        self._started = threading.Event()
        self._nodes: dict[str, NodeConnection] = {}
        self._nodes_lock = threading.Lock()
        self._pending: dict[str, dict[str, Any]] = {}
        self._pending_lock = threading.Lock()
        self._dispatch_lock = threading.Lock()
        self._request_condition = threading.Condition()
        self._active_requests = 0
        self.started_at = time.time()

        self.http_server: _ThreadingHTTPServer | None = None
        self.control_server: _ThreadingTCPServer | None = None
        self.unix_server: _ThreadingUnixServer | None = None
        self.mcp_server: _ThreadingUnixServer | None = None
        self.web_server: WebUiServer | None = None
        self._threads: list[threading.Thread] = []
        self._started_servers: list[tuple[Any, threading.Thread]] = []
        self._audit_thread: threading.Thread | None = None
        self.http_port = config.http_port
        self.control_port = config.control_port
        self.web_port = config.web_port

    # --------------------------------------------------------------- startup

    def _check_control_socket_permissions(self) -> None:
        """Refuse an unauthenticated admin socket that other users can reach.

        When TETHER_CONTROL_CAPABILITY is set the socket is authenticated by
        the shared secret. Without it, filesystem permissions are the only
        boundary, so the socket must not be group- or world-accessible and
        must live in a directory that is not group- or world-writable.
        """
        if self.config.control_capability:
            return
        for path in (self.config.socket_path, self.config.mcp_socket_path):
            try:
                mode = os.stat(path).st_mode
                parent = os.stat(path.parent).st_mode
            except OSError as exc:
                raise ServerError(f"cannot inspect control socket {path}: {exc}") from exc
            if mode & 0o077:
                raise ServerError(
                    f"control socket {path} is accessible to other users; "
                    "set TETHER_CONTROL_CAPABILITY or restrict its permissions"
                )
            if parent & 0o022:
                raise ServerError(
                    f"control socket directory {path.parent} is group/world writable; "
                    "set TETHER_CONTROL_CAPABILITY or tighten its permissions"
                )

    def _prepare_unix_socket(self, path: Path) -> None:
        try:
            path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
            path.parent.chmod(0o700)
        except OSError as exc:
            raise ServerError(
                f"cannot prepare control socket directory: {exc}"
            ) from exc
        if len(str(path)) > 100:
            raise ServerError(f"control socket path is too long: {path}")
        if path.exists() or path.is_symlink():
            try:
                info = path.lstat()
            except OSError as exc:
                raise ServerError(f"cannot inspect control socket: {exc}") from exc
            if not stat.S_ISSOCK(info.st_mode):
                raise ServerError(f"refusing to replace non-socket path {path}")
            probe = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
            probe.settimeout(0.3)
            try:
                probe.connect(str(path))
            except OSError:
                path.unlink(missing_ok=True)
            else:
                raise ServerError(f"another tethergate daemon owns {path}")
            finally:
                probe.close()

    def start(self) -> None:
        if self._started.is_set():
            return
        if ":" in self.config.bind:
            _ThreadingHTTPServer.address_family = socket.AF_INET6
            _ThreadingTCPServer.address_family = socket.AF_INET6
        try:
            self.http_server = _ThreadingHTTPServer(
                (self.config.bind, self.config.http_port),
                _HttpHandler,
                self,
                self.http_context,
            )
            self.http_port = int(self.http_server.server_address[1])

            self.control_server = _ThreadingTCPServer(
                (self.config.bind, self.config.control_port),
                _AgentHandler,
                self,
                self.control_context,
            )
            self.control_port = int(self.control_server.server_address[1])

            self._prepare_unix_socket(self.config.socket_path)
            self._prepare_unix_socket(self.config.mcp_socket_path)
            self.unix_server = _ThreadingUnixServer(
                str(self.config.socket_path), _ControlHandler, self, "admin"
            )
            self.mcp_server = _ThreadingUnixServer(
                str(self.config.mcp_socket_path), _ControlHandler, self, "mcp"
            )
            try:
                os.chmod(self.config.socket_path, 0o600)
                os.chmod(self.config.mcp_socket_path, 0o600)
            except OSError:
                pass
            self._check_control_socket_permissions()

            for server, name in (
                (self.http_server, "https"),
                (self.control_server, "agent"),
                (self.unix_server, "control"),
                (self.mcp_server, "mcp"),
            ):
                thread = threading.Thread(
                    target=server.serve_forever,
                    name=f"tethergate-{name}",
                    daemon=True,
                )
                thread.start()
                self._threads.append(thread)
                self._started_servers.append((server, thread))
            if self.config.web_port:
                if self.config.web_allow_insecure and not ipaddress.ip_address(
                    self.config.web_bind
                ).is_loopback:
                    LOG.warning(
                        "web UI is serving plain HTTP on %s with TETHER_WEB_ALLOW_INSECURE set; "
                        "its bearer token can be read by anyone on the path",
                        self.config.web_bind,
                    )
                try:
                    self.web_server = WebUiServer(
                        self.config.web_bind,
                        self.config.web_port,
                        self.config.web_token,
                        self.config.socket_path,
                        self.config.control_capability,
                        opencode_url=self.config.opencode_url,
                        opencode_username=self.config.opencode_username,
                        opencode_password=self.config.opencode_password,
                    )
                except (WebUiError, OSError) as exc:
                    raise ServerError(f"cannot start web UI: {exc}") from exc
                self.web_server.start()
                self.web_port = self.web_server.port
            self._started.set()
            self.auto_update.start()
            if self.audit_sink is not None:
                self.audit_sink.start()
            if self.config.audit_retention_days:
                self._audit_thread = threading.Thread(
                    target=self._audit_retention_loop,
                    name="tethergate-audit-retention",
                    daemon=True,
                )
                self._audit_thread.start()
            LOG.info(
                "tethergate %s listening on %s (https=%s control=%s web=%s) socket=%s",
                __version__,
                self.config.bind,
                self.http_port,
                self.control_port,
                self.web_port or "off",
                self.config.socket_path,
            )
        except Exception:
            self.stop()
            raise

    def _request_started(self) -> None:
        with self._request_condition:
            self._active_requests += 1

    def _request_finished(self) -> None:
        with self._request_condition:
            self._active_requests -= 1
            if self._active_requests <= 0:
                self._request_condition.notify_all()

    def _drain_requests(self, timeout: float = 5.0) -> int:
        deadline = time.monotonic() + timeout
        with self._request_condition:
            while self._active_requests > 0:
                remaining = deadline - time.monotonic()
                if remaining <= 0:
                    break
                self._request_condition.wait(remaining)
            return self._active_requests

    def stop(self) -> None:
        self.stopping.set()
        try:
            self.auto_update.stop()
        except Exception:  # noqa: BLE001 - shutdown is best-effort
            pass
        if self.audit_sink is not None:
            self.audit_sink.stop()
        if self.web_server is not None:
            self.web_server.stop()
            self.web_server = None
        for connection in self.online_nodes().values():
            connection.close()
        for server, thread in self._started_servers:
            try:
                if thread.is_alive():
                    # socketserver.shutdown() waits forever for a serve loop
                    # that may not have entered serve_forever yet. Use its
                    # documented request/event pair with a bounded wait.
                    shutdown_event = getattr(server, "_BaseServer__is_shut_down", None)
                    if shutdown_event is not None:
                        server._BaseServer__shutdown_request = True
                        shutdown_event.wait(timeout=3)
            except Exception:  # noqa: BLE001 - shutdown is best-effort
                pass
            try:
                server.server_close()
            except Exception:  # noqa: BLE001
                pass
        for server in (
            self.http_server,
            self.control_server,
            self.unix_server,
            self.mcp_server,
        ):
            if server is None:
                continue
            try:
                server.server_close()
            except Exception:  # noqa: BLE001 - close is best-effort
                pass
        self._started_servers.clear()
        for thread in self._threads:
            thread.join(timeout=2)
        for socket_path in (self.config.socket_path, self.config.mcp_socket_path):
            try:
                socket_path.unlink(missing_ok=True)
            except OSError:
                pass
        remaining = self._drain_requests()
        if remaining:
            LOG.warning(
                "shutdown left %s request handler(s) running; leaving the store open",
                remaining,
            )
        else:
            try:
                self.store.close()
            except Exception:  # noqa: BLE001 - close is best-effort
                pass
        self._started.clear()

    def _audit_retention_loop(self) -> None:
        days = max(1, int(self.config.audit_retention_days))
        while not self.stopping.is_set():
            try:
                pruned = self.store.prune_audit(days * 86400, keep=1000)
                if pruned:
                    LOG.info("pruned %s old audit entries (retention %s days)", pruned, days)
            except Exception:  # noqa: BLE001 - retention is best-effort but logged
                LOG.exception("audit retention failed")
            self.stopping.wait(6 * 3600)

    def serve_forever(self) -> None:
        import signal

        self.start()
        stop_event = threading.Event()

        def _handle_signal(_signum, _frame) -> None:
            stop_event.set()

        for sig in (signal.SIGTERM, signal.SIGINT):
            try:
                signal.signal(sig, _handle_signal)
            except ValueError:
                pass
        try:
            while not stop_event.wait(0.5):
                pass
        finally:
            self.stop()

    # ---------------------------------------------------------- node registry

    def register_node(self, connection: NodeConnection) -> None:
        node_id = connection.node["id"]
        with self._nodes_lock:
            previous = self._nodes.get(node_id)
            self._nodes[node_id] = connection
        self.metrics.inc(
            "tethergate_connections_total", labels={"event": "connected"}
        )
        if previous is not None and previous is not connection:
            LOG.info("replacing stale connection for node %s", connection.node["name"])
            previous.close()

    def unregister_node(self, connection: NodeConnection) -> None:
        node_id = connection.node["id"]
        was_current = False
        with self._nodes_lock:
            if self._nodes.get(node_id) is connection:
                del self._nodes[node_id]
                was_current = True
        if was_current:
            self._fail_pending_for_node(node_id, "node disconnected")
            self.metrics.inc(
                "tethergate_connections_total", labels={"event": "disconnected"}
            )
        connection.close()

    def _fail_pending_for_node(self, node_id: str, reason: str) -> None:
        with self._pending_lock:
            pending = [
                (request_id, value)
                for request_id, value in self._pending.items()
                if value["node_id"] == node_id
            ]
            for request_id, _value in pending:
                self._pending.pop(request_id, None)
        for _request_id, value in pending:
            try:
                value["queue"].put_nowait({"__error": reason})
            except queue.Full:
                pass

    def online_nodes(self) -> dict[str, NodeConnection]:
        with self._nodes_lock:
            return dict(self._nodes)

    def _connection_for(self, node: dict[str, Any]) -> NodeConnection | None:
        with self._nodes_lock:
            connection = self._nodes.get(node["id"])
        if connection is None or connection.closed.is_set():
            return None
        return connection

    def _dispatch_block(
        self,
        node: dict[str, Any],
        actor: str,
        session_id: str | None,
        *,
        file_transfer: bool = False,
    ) -> tuple[str, str] | None:
        """Re-check access and state immediately before sending to a node.

        Callers hold ``_dispatch_lock`` so a freeze or revoke that returns
        first cannot be overtaken by a command already past its early checks.
        """
        current = self.store.get_node(node["id"])
        if current is None:
            return ("node no longer exists", "node-missing")
        if actor == "mcp":
            grant = self._require_session_grant(session_id, "remote access")
            if not grant["all_nodes"] and current["id"] not in grant["node_ids"]:
                return ("session access was revoked", "session-access")
            if file_transfer and not self.store.session_can_file(
                session_id or "", current["id"]
            ):
                return (
                    f"file transfer is not enabled for node {current['name']}; "
                    "enable it on the Sessions page",
                    "file-access",
                )
        if current["status"] == "quarantined":
            return (
                f"node {current['name']} is quarantined by a safety tripwire",
                "node-quarantined",
            )
        if current["status"] != "active":
            return (f"node {current['name']} is revoked", "node-revoked")
        freeze = self.store.get_freeze()
        if freeze.get("frozen"):
            reason = freeze.get("reason") or "remote execution is frozen by the operator"
            return (reason, "global-freeze")
        return None

    # -------------------------------------------------------------- audit/API

    def audit(
        self,
        *,
        actor: str,
        node_id: str | None,
        action: str,
        outcome: str,
        payload: dict[str, Any],
    ) -> bool:
        try:
            entry_id = self.store.append_audit(
                actor=actor,
                node_id=node_id,
                action=action,
                outcome=outcome,
                payload=payload,
            )
            if self.audit_sink is not None:
                self.audit_sink.enqueue(
                    {
                        "id": entry_id,
                        "ts": int(time.time()),
                        "actor": actor,
                        "node_id": node_id,
                        "action": action,
                        "outcome": outcome,
                        "payload": payload,
                        "version": __version__,
                    }
                )
            return True
        except Exception as exc:
            LOG.exception("failed to append audit entry")
            raise StoreError("audit log unavailable; refusing the action") from exc

    def health(self) -> dict[str, Any]:
        counts = self.store.node_count()
        self.metrics.gauge("tethergate_nodes_active", counts.get("active", 0))
        self.metrics.gauge("tethergate_nodes_online", len(self.online_nodes()))
        self.metrics.gauge(
            "tethergate_certs_expiring_30d", self.store.count_expiring_certs(30)
        )
        self.metrics.gauge(
            "tethergate_frozen", 1 if self.store.get_freeze().get("frozen") else 0
        )
        return {
            "ok": True,
            "service": "tethergate",
            "version": __version__,
            "protocol_version": PROTOCOL_VERSION,
            "nodes_active": counts.get("active", 0),
            "nodes_online": len(self.online_nodes()),
            "certs_expiring_30d": self.store.count_expiring_certs(30),
            "audit_retention_days": self.config.audit_retention_days,
            "frozen": bool(self.store.get_freeze().get("frozen")),
            "uptime_seconds": int(time.time() - self.started_at),
        }

    def _audit_session_denied(
        self, session_id: str | None, action: str, reason: str
    ) -> None:
        now = time.monotonic()
        key = (session_id or "", action)
        last = self._denied_audit.get(key, 0.0)
        if now - last < 30.0:
            return
        self._denied_audit[key] = now
        self.audit(
            actor="mcp",
            node_id=None,
            action="session_denied",
            outcome="denied",
            payload={
                "session_id": session_id,
                "requested": action,
                "reason": reason,
            },
        )

    def _require_session_grant(
        self, session_id: str | None, action: str
    ) -> dict[str, Any]:
        if not session_id:
            reason = (
                "OpenCode did not include a session id; refusing a gated "
                "tethergate call"
            )
            self._audit_session_denied(None, action, reason)
            raise StoreError(reason)
        try:
            grant = self.store.get_session_grant(session_id)
        except StoreError as exc:
            self._audit_session_denied(session_id, action, str(exc))
            raise
        if grant is None:
            self._audit_session_denied(session_id, action, SESSION_ACCESS_DENIED)
            raise StoreError(SESSION_ACCESS_DENIED)
        return grant

    def status(self) -> dict[str, Any]:
        counts = self.store.node_count()
        online = self.online_nodes()
        return {
            "version": __version__,
            "protocol_version": PROTOCOL_VERSION,
            "bind": self.config.bind,
            "public_host": self.config.public_host,
            "https_port": self.http_port,
            "control_port": self.control_port,
            "socket": str(self.config.socket_path),
            "mcp_socket": str(self.config.mcp_socket_path),
            "ca_fingerprint": ca_fingerprint(self.ca_cert),
            "spki_pin": self.pin,
            "nodes_active": counts.get("active", 0),
            "nodes_revoked": counts.get("revoked", 0),
            "nodes_quarantined": counts.get("quarantined", 0),
            "nodes_retired": counts.get("retired", 0),
            "nodes_online": len(online),
            "session_default_access": self.store.get_default_access(),
            "session_grants": self.store.session_count(),
            "audit_entries": self.store.audit_count(),
            "audit_retention_days": self.config.audit_retention_days,
            "frozen": bool(self.store.get_freeze().get("frozen")),
            "uptime_seconds": int(time.time() - self.started_at),
            "auto_update": self.auto_update.status(),
            "audit_sink": (
                self.audit_sink.status()
                if self.audit_sink is not None
                else {"enabled": False}
            ),
            "metrics": self.metrics.snapshot(),
        }

    def add_node(self, name: str, ttl_seconds: int = 900) -> dict[str, Any]:
        self.audit(
            actor="operator:local",
            node_id=None,
            action="enroll_token",
            outcome="requested",
            payload={"name": name, "ttl_seconds": ttl_seconds},
        )
        token_info = self.store.add_enrollment_token(name, ttl_seconds)
        command = self.install_command(token_info["token"])
        self.audit(
            actor="operator:local",
            node_id=None,
            action="enroll_token",
            outcome="created",
            payload={
                "name": token_info["name"],
                "expires_at": token_info["expires_at"],
            },
        )
        return {
            **token_info,
            "command": command,
            "windows_command": self.windows_install_command(token_info["token"]),
            "https_url": f"https://{host_port(self.config.public_host, self.http_port)}",
        }

    def add_fleet(
        self,
        label: str = "",
        ttl_seconds: int = 3600,
        max_uses: int = 50,
    ) -> dict[str, Any]:
        self.audit(
            actor="operator:local",
            node_id=None,
            action="fleet_token",
            outcome="requested",
            payload={"label": label, "ttl_seconds": ttl_seconds, "max_uses": max_uses},
        )
        info = self.store.add_fleet_token(label, ttl_seconds, max_uses)
        command = self.fleet_install_command(info["token"])
        self.audit(
            actor="operator:local",
            node_id=None,
            action="fleet_token",
            outcome="created",
            payload={
                "fleet_id": info["id"],
                "label": info["label"],
                "expires_at": info["expires_at"],
                "max_uses": info["max_uses"],
            },
        )
        return {**info, "command": command, "windows_command": self.windows_install_command(info["token"])}

    def revoke_fleet(self, fleet_id: str) -> dict[str, Any]:
        self.audit(
            actor="operator:local",
            node_id=None,
            action="fleet_token",
            outcome="requested",
            payload={"fleet_id": fleet_id, "operation": "revoke"},
        )
        info = self.store.revoke_fleet_token(fleet_id)
        if info is None:
            raise StoreError(f"fleet token {fleet_id!r} not found")
        self.audit(
            actor="operator:local",
            node_id=None,
            action="fleet_token",
            outcome="revoked",
            payload={"fleet_id": fleet_id},
        )
        return {
            "id": info["id"],
            "label": info.get("label"),
            "revoked_at": info.get("revoked_at"),
            "uses": info.get("uses"),
            "max_uses": info.get("max_uses"),
        }

    def delete_fleet(self, fleet_id: str) -> dict[str, Any]:
        planned = next(
            (
                token
                for token in self.store.list_fleet_tokens()
                if token["id"] == fleet_id
            ),
            None,
        )
        if planned is None:
            raise StoreError(f"fleet token {fleet_id!r} not found")
        self.audit(
            actor="operator:local",
            node_id=None,
            action="fleet_token",
            outcome="requested",
            payload={"fleet_id": fleet_id, "operation": "delete"},
        )
        info = self.store.delete_fleet_token(fleet_id)
        if info is None:
            raise StoreError(f"fleet token {fleet_id!r} not found")
        self.audit(
            actor="operator:local",
            node_id=None,
            action="fleet_token",
            outcome="deleted",
            payload={"fleet_id": fleet_id, "label": info.get("label")},
        )
        return {
            "id": info["id"],
            "label": info.get("label"),
            "deleted": True,
        }

    def install_command(self, token: str) -> str:
        url = (
            f"https://{host_port(self.config.public_host, self.http_port)}"
            f"/install/{token}"
        )
        return (
            "curl -fsSL -k --proto '=https' --tlsv1.2 "
            f"--pinnedpubkey {shlex.quote(self.pin)} {shlex.quote(url)} | sudo bash"
        )

    def windows_install_command(self, token: str) -> str:
        url = (
            f"https://{host_port(self.config.public_host, self.http_port)}"
            f"/install/{token}.ps1"
        )
        return (
            "curl.exe -fsSL -k --proto \"=https\" --tlsv1.2 "
            f"--pinnedpubkey \"{self.pin}\" \"{url}\" "
            "-o \"$env:TEMP\\tethergate-install.ps1\"; "
            "powershell -NoProfile -ExecutionPolicy Bypass "
            "-File \"$env:TEMP\\tethergate-install.ps1\""
        )

    def fleet_install_command(self, token: str) -> str:
        url = (
            f"https://{host_port(self.config.public_host, self.http_port)}"
            f"/fleet/install/{token}"
        )
        return (
            "curl -fsSL -k --proto '=https' --tlsv1.2 "
            f"--pinnedpubkey {shlex.quote(self.pin)} {shlex.quote(url)} | sudo bash"
        )

    def revoke_node(self, identifier: str) -> dict[str, Any]:
        planned = self.store.get_node(identifier)
        if planned is None:
            raise StoreError(f"node {identifier!r} not found")
        self.audit(
            actor="operator:local",
            node_id=planned["id"],
            action="revoke",
            outcome="requested",
            payload={"name": planned["name"]},
        )
        node = self.store.revoke_node(identifier)
        if node is None:
            raise StoreError(f"node {identifier!r} not found")
        connection = self.online_nodes().get(node["id"])
        if connection is not None:
            connection.close()
        self.audit(
            actor="operator:local",
            node_id=node["id"],
            action="revoke",
            outcome="ok",
            payload={"name": node["name"]},
        )
        return node

    def reactivate_node(self, identifier: str) -> dict[str, Any]:
        planned = self.store.get_node(identifier)
        if planned is None or planned["status"] != "quarantined":
            raise StoreError(f"node {identifier!r} is not quarantined")
        self.audit(
            actor="operator:local",
            node_id=planned["id"],
            action="node_reactivate",
            outcome="requested",
            payload={"name": planned["name"]},
        )
        node = self.store.reactivate_node(identifier)
        if node is None:
            raise StoreError(f"node {identifier!r} is not quarantined")
        self.audit(
            actor="operator:local",
            node_id=node["id"],
            action="node_reactivate",
            outcome="ok",
            payload={"name": node["name"]},
        )
        return node

    def rename_node(self, identifier: str, new_name: str) -> dict[str, Any]:
        planned = self.store.get_node(identifier)
        if planned is None:
            raise StoreError(f"node {identifier!r} not found")
        self.audit(
            actor="operator:local",
            node_id=planned["id"],
            action="node_rename",
            outcome="requested",
            payload={"from": planned["name"], "to": new_name},
        )
        node = self.store.rename_node(identifier, new_name)
        if node is None:
            raise StoreError(f"node {identifier!r} not found")
        self.audit(
            actor="operator:local",
            node_id=node["id"],
            action="node_rename",
            outcome="ok",
            payload={"from": planned["name"], "to": node["name"]},
        )
        return node

    @_serialized
    def retire_node(self, identifier: str) -> dict[str, Any]:
        planned = self.store.get_node(identifier)
        if planned is None:
            raise StoreError(f"node {identifier!r} not found")
        self.audit(
            actor="operator:local",
            node_id=planned["id"],
            action="node_retire",
            outcome="requested",
            payload={"name": planned["name"], "status": planned["status"]},
        )
        node = self.store.retire_node(identifier)
        if node is None:
            raise StoreError(f"node {identifier!r} cannot be retired")
        connection = self.online_nodes().get(node["id"])
        if connection is not None:
            connection.close()
        self.audit(
            actor="operator:local",
            node_id=node["id"],
            action="node_retire",
            outcome="ok",
            payload={"name": node["name"], "original_name": planned["name"]},
        )
        return node

    @_serialized
    def delete_node(self, identifier: str) -> dict[str, Any]:
        planned = self.store.get_node(identifier)
        if planned is None:
            raise StoreError(f"node {identifier!r} not found")
        self.audit(
            actor="operator:local",
            node_id=planned["id"],
            action="node_delete",
            outcome="requested",
            payload={"name": planned["name"], "status": planned["status"]},
        )
        connection = self.online_nodes().get(planned["id"])
        if connection is not None:
            connection.close()
        node = self.store.delete_node(identifier)
        if node is None:
            raise StoreError(f"node {identifier!r} not found")
        self.audit(
            actor="operator:local",
            node_id=node["id"],
            action="node_delete",
            outcome="ok",
            payload={"name": node["name"]},
        )
        return {**node, "deleted": True}

    def renew_node_certificate(
        self, connection: NodeConnection, message: dict[str, Any]
    ) -> None:
        request_id = str(message.get("request_id", ""))
        if not request_id:
            return
        csr_pem = message.get("csr")
        node = connection.node
        old_expiry = int(node.get("cert_expires_at") or 0)
        try:
            if not isinstance(csr_pem, str) or len(csr_pem) > 16_384:
                raise CryptoError("invalid CSR payload")
            certificate, fingerprint, serial = sign_client_csr(
                self.ca_cert,
                self.ca_key,
                csr_pem,
                node["id"],
                node["name"],
            )
            expiry = client_certificate_expiry(certificate)
            self.store.record_cert_renewal(
                node["id"], fingerprint, serial, expiry
            )
            self.audit(
                actor=f"node:{node['name']}",
                node_id=node["id"],
                action="cert_renew",
                outcome="ok",
                payload={
                    "old_expires_at": old_expiry,
                    "new_expires_at": expiry,
                    "new_serial": serial,
                    "key_rotated": True,
                    "activated": False,
                },
            )
            connection.send(
                {
                    "type": "renew_cert_result",
                    "request_id": request_id,
                    "ok": True,
                    "certificate": certificate,
                    "expires_at": expiry,
                }
            )
        except (CryptoError, ValueError) as exc:
            LOG.warning("certificate renewal failed for %s: %s", node["name"], exc)
            self.audit(
                actor=f"node:{node['name']}",
                node_id=node["id"],
                action="cert_renew",
                outcome="failed",
                payload={"error": str(exc), "key_rotated": False},
            )
            try:
                connection.send(
                    {
                        "type": "renew_cert_result",
                        "request_id": request_id,
                        "ok": False,
                        "error": str(exc),
                    }
                )
            except (OSError, ConnectionClosed):
                pass

    def _send_rust_update(
        self, connection: NodeConnection, request_id: str, node: dict[str, Any]
    ) -> None:
        from .agent_artifacts import (
            ArtifactError,
            artifact_for,
            iter_update_messages,
            signature_for,
        )

        directory = self.config.agent_artifacts
        if directory is None:
            raise ServerError(
                "TETHER_AGENT_ARTIFACTS is not set; Rust nodes cannot be updated"
            )
        facts = node.get("facts") or {}
        arch = str(facts.get("arch", "")) if isinstance(facts, dict) else ""
        os_name = str(facts.get("os", "")) if isinstance(facts, dict) else ""
        try:
            path = artifact_for(directory, __version__, arch, os_name)
            signature = signature_for(path)
            for message in iter_update_messages(
                request_id, __version__, path, signature=signature
            ):
                connection.send(message)
        except ArtifactError as exc:
            raise ServerError(str(exc)) from exc

    def update_agent(
        self, identifier: str, *, rollback: bool = False, runtime: str | None = None
    ) -> dict[str, Any]:
        node = self.store.get_node(identifier)
        if node is None:
            raise StoreError(f"node {identifier!r} not found")
        if node["status"] != "active":
            raise StoreError(f"node {node['name']} is {node['status']}")
        connection = self._connection_for(node)
        if connection is None:
            raise StoreError(f"node {node['name']} is offline")
        action = "agent_rollback" if rollback else "agent_update"
        self.audit(
            actor="operator:local",
            node_id=node["id"],
            action=action,
            outcome="requested",
            payload={"version": __version__, "rollback": rollback, "runtime": runtime or ""},
        )
        if runtime == "python" and connection.runtime == "rust":
            raise StoreError(
                "downgrading a Rust node to the Python agent requires the installer"
            )
        if not connection.exec_lock.acquire(blocking=False):
            raise StoreError(f"node {node['name']} is busy with another command")
        request_id = str(uuid.uuid4())
        result_queue: queue.Queue = queue.Queue(maxsize=1)
        with self._pending_lock:
            self._pending[request_id] = {
                "queue": result_queue,
                "node_id": node["id"],
                "created_at": time.time(),
            }
        try:
            if rollback:
                connection.send(
                    {"type": "rollback_agent", "request_id": request_id}
                )
            elif connection.runtime == "rust" or runtime == "rust":
                self._send_rust_update(connection, request_id, node)
            else:
                if len(self.bundle) > 1_400_000:
                    raise ServerError("agent bundle is too large to push")
                connection.send(
                    {
                        "type": "update_agent",
                        "request_id": request_id,
                        "version": __version__,
                        "sha256": self.bundle_sha,
                        "bundle": base64.b64encode(self.bundle).decode("ascii"),
                    }
                )
            try:
                result = result_queue.get(timeout=90)
            except queue.Empty:
                self.audit(
                    actor="operator:local",
                    node_id=node["id"],
                    action=action,
                    outcome="timeout",
                    payload={"version": __version__, "rollback": rollback},
                )
                return {
                    "node": node["name"],
                    "ok": False,
                    "error": "timed out waiting for the agent update",
                }
            ok = bool(result.get("update_ok"))
            version = str(result.get("version", ""))
            error = str(result.get("error", ""))
            self.audit(
                actor="operator:local",
                node_id=node["id"],
                action=action,
                outcome="ok" if ok else "error",
                payload={
                    "version": version,
                    "rollback": rollback,
                    "error": error,
                },
            )
            self.metrics.inc(
                "tethergate_agent_updates_total",
                labels={
                    "node": node["name"],
                    "outcome": "ok" if ok else "error",
                    "rollback": str(bool(rollback)).lower(),
                },
            )
            if rollback and ok:
                try:
                    self.auto_update.pause(
                        f"manual rollback on {node['name']}"
                    )
                except Exception:  # noqa: BLE001 - the rollback already succeeded
                    LOG.exception("could not pause automatic updates after rollback")
            return {
                "node": node["name"],
                "ok": ok,
                "version": version,
                "rollback": rollback,
                "error": error,
            }
        finally:
            with self._pending_lock:
                self._pending.pop(request_id, None)
            connection.exec_lock.release()

    def uninstall_agent(self, identifier: str) -> dict[str, Any]:
        node = self.store.get_node(identifier)
        if node is None:
            raise StoreError(f"node {identifier!r} not found")
        if node["status"] != "active":
            raise StoreError(f"node {node['name']} is {node['status']}")
        connection = self._connection_for(node)
        if connection is None:
            raise StoreError(f"node {node['name']} is offline")
        self.audit(
            actor="operator:local",
            node_id=node["id"],
            action="agent_uninstall",
            outcome="requested",
            payload={"name": node["name"]},
        )
        if not connection.exec_lock.acquire(blocking=False):
            raise StoreError(f"node {node['name']} is busy with another command")
        request_id = str(uuid.uuid4())
        result_queue: queue.Queue = queue.Queue(maxsize=1)
        with self._pending_lock:
            self._pending[request_id] = {
                "queue": result_queue,
                "node_id": node["id"],
                "created_at": time.time(),
            }
        try:
            connection.send({"type": "uninstall", "request_id": request_id})
            try:
                result = result_queue.get(timeout=30)
            except queue.Empty:
                result = {"uninstall_ok": False, "error": "timed out"}
            ok = bool(result.get("uninstall_ok"))
            error = str(result.get("error", ""))
            self.audit(
                actor="operator:local",
                node_id=node["id"],
                action="agent_uninstall",
                outcome="ok" if ok else "error",
                payload={"name": node["name"], "error": error},
            )
            return {
                "node": node["name"],
                "ok": ok,
                "error": error,
            }
        finally:
            with self._pending_lock:
                self._pending.pop(request_id, None)
            connection.exec_lock.release()

    def list_nodes(
        self, session_id: str | None = None, *, gated: bool = False
    ) -> list[dict[str, Any]]:
        allowed_node_ids: set[str] | None = None
        if gated:
            grant = self._require_session_grant(session_id, "nodes.list")
            if not grant["all_nodes"]:
                allowed_node_ids = set(grant["node_ids"])
        online = self.online_nodes()
        result: list[dict[str, Any]] = []
        for node in self.store.list_nodes():
            if allowed_node_ids is not None and node["id"] not in allowed_node_ids:
                continue
            connection = online.get(node["id"])
            result.append(
                {
                    "id": node["id"],
                    "name": node["name"],
                    "status": node["status"],
                    "online": bool(
                        connection is not None and not connection.closed.is_set()
                    ),
                    "hostname": node.get("hostname") or "",
                    "agent_version": node.get("agent_version") or "",
                    "agent_bundle": node.get("agent_bundle") or "",
                    "labels": node.get("labels") or {},
                    "facts": node.get("facts") or {},
                    "quarantine_reason": node.get("quarantine_reason") or "",
                    "quarantined_at": node.get("quarantined_at"),
                    "enrolled_at": node.get("enrolled_at"),
                    "last_seen": node.get("last_seen"),
                    "cert_expires_at": node.get("cert_expires_at") or 0,
                    "cert_days_left": (
                        max(
                            0,
                            int(
                                (
                                    int(node.get("cert_expires_at") or 0)
                                    - int(time.time())
                                )
                                / 86400
                            ),
                        )
                        if node.get("cert_expires_at")
                        else None
                    ),
                    "retired_at": node.get("retired_at"),
                    "connected_at": int(connection.connected_at)
                    if connection is not None
                    else None,
                    "connected_ip": (
                        connection.address[0]
                        if connection is not None
                        and not connection.closed.is_set()
                        else None
                    ),
                }
            )
        return result

    def set_node_labels(
        self, identifier: str, labels: dict[str, str]
    ) -> dict[str, Any]:
        node = self.store.set_node_labels(identifier, labels)
        if node is None:
            raise StoreError(f"node {identifier!r} not found")
        self.audit(
            actor="operator:local",
            node_id=node["id"],
            action="node_labels",
            outcome="ok",
            payload={"node": node["name"], "labels": node["labels"]},
        )
        return node

    @_serialized
    def set_freeze_control(self, frozen: bool, reason: str = "") -> dict[str, Any]:
        action = "freeze" if frozen else "unfreeze"
        self.audit(
            actor="operator:local",
            node_id=None,
            action=action,
            outcome="requested",
            payload={"reason": reason},
        )
        state = self.store.set_freeze(frozen, reason, actor="operator:local")
        self.audit(
            actor="operator:local",
            node_id=None,
            action=action,
            outcome="ok",
            payload={"reason": state.get("reason", "")},
        )
        self.metrics.inc(
            "tethergate_freeze_changes_total",
            labels={"state": "frozen" if frozen else "open"},
        )
        return state

    def _action_node(
        self, identifier: str, actor: str, session_id: str | None
    ) -> dict[str, Any]:
        if actor not in ("mcp", "cli", "operator:local"):
            raise StoreError("unknown control actor")
        grant = None
        if actor == "mcp":
            grant = self._require_session_grant(session_id, "remote access")
        node = self.store.get_node(identifier)
        if actor == "mcp" and grant is not None:
            if not grant["all_nodes"] and (
                node is None or node["id"] not in grant["node_ids"]
            ):
                raise StoreError(
                    f"this OpenCode session is not granted access to node {identifier!r}"
                )
        if node is None:
            raise StoreError(f"node {identifier!r} not found")
        if node["status"] == "quarantined":
            raise StoreError(f"node {node['name']} is quarantined")
        if node["status"] != "active":
            raise StoreError(f"node {node['name']} is revoked")
        freeze = self.store.get_freeze()
        if freeze.get("frozen"):
            raise StoreError(
                freeze.get("reason") or "remote execution is frozen by the operator"
            )
        if self._connection_for(node) is None:
            raise StoreError(f"node {node['name']} is offline")
        return node

    def execute_bulk(
        self,
        *,
        nodes: list[str] | None = None,
        labels: dict[str, str] | None = None,
        command: str,
        timeout_seconds: int = 30,
        actor: str = "mcp",
        session_id: str | None = None,
    ) -> dict[str, Any]:
        if labels and nodes:
            raise StoreError("choose explicit nodes or labels, not both")
        if labels:
            selected = self.store.select_nodes(labels)
            identifiers = [node["name"] for node in selected]
        else:
            identifiers = list(dict.fromkeys(nodes or []))
        if not identifiers:
            raise StoreError("bulk exec requires at least one node or a label selector")
        if actor == "mcp":
            grant = self._require_session_grant(session_id, "bulk exec")
            if not grant["all_nodes"]:
                allowed = set(grant["node_ids"])
                identifiers = [
                    name
                    for name in identifiers
                    if (node := self.store.get_node(name)) is not None
                    and node["id"] in allowed
                ]
            if not identifiers:
                raise StoreError("no selected nodes are granted to this session")
        if len(identifiers) > 20:
            raise StoreError("bulk exec is limited to 20 nodes")
        by_node: dict[str, dict[str, Any]] = {}

        def _run(identifier: str) -> dict[str, Any]:
            try:
                return self.execute_node(
                    identifier,
                    command,
                    timeout_seconds,
                    actor=actor,
                    session_id=session_id,
                )
            except StoreError as exc:
                return {"allowed": False, "node": identifier, "error": str(exc)}

        with concurrent.futures.ThreadPoolExecutor(
            max_workers=min(20, len(identifiers))
        ) as pool:
            futures = {
                pool.submit(_run, identifier): identifier for identifier in identifiers
            }
            for future in concurrent.futures.as_completed(
                futures, timeout=max(30, min(timeout_seconds, 300) + 30)
            ):
                name = futures[future]
                try:
                    by_node[name] = future.result()
                except Exception as exc:  # noqa: BLE001 - report per-node failure
                    by_node[name] = {
                        "allowed": False,
                        "node": name,
                        "error": str(exc),
                    }
        results = [
            by_node.get(
                identifier,
                {
                    "allowed": False,
                    "node": identifier,
                    "error": "bulk result was not available",
                },
            )
            for identifier in identifiers
        ]
        self.metrics.inc(
            "tethergate_bulk_total", labels={"nodes": str(len(identifiers))}
        )
        return {"command": command, "count": len(results), "results": results}

    def _file_request(
        self,
        node: dict[str, Any],
        message: dict[str, Any],
        *,
        action: str,
        actor: str,
        session_id: str | None,
        timeout_seconds: int = 60,
    ) -> dict[str, Any]:
        connection = self._connection_for(node)
        if connection is None:
            raise StoreError(f"node {node['name']} is offline")
        request_id = str(uuid.uuid4())
        result_queue: queue.Queue = queue.Queue(maxsize=1)
        with self._dispatch_lock:
            blocked = self._dispatch_block(
                node, actor, session_id, file_transfer=True
            )
            if blocked is not None:
                reason, rule = blocked
                self.audit(
                    actor=actor,
                    node_id=node["id"],
                    action=action,
                    outcome="denied",
                    payload={
                        "session_id": session_id,
                        "reason": reason,
                        "rule": rule,
                    },
                )
                raise StoreError(reason)
            if not connection.exec_lock.acquire(blocking=False):
                raise StoreError(f"node {node['name']} is busy")
            try:
                with self._pending_lock:
                    self._pending[request_id] = {
                        "queue": result_queue,
                        "node_id": node["id"],
                        "created_at": time.time(),
                    }
                self.audit(
                    actor=actor,
                    node_id=node["id"],
                    action=action,
                    outcome="started",
                    payload={
                        "session_id": session_id,
                        "request_id": request_id,
                        "path": message.get("path"),
                    },
                )
                connection.send({**message, "request_id": request_id})
            except BaseException:
                with self._pending_lock:
                    self._pending.pop(request_id, None)
                connection.exec_lock.release()
                raise
        try:
            try:
                result = result_queue.get(timeout=timeout_seconds)
            except queue.Empty:
                self.audit(
                    actor=actor,
                    node_id=node["id"],
                    action=action,
                    outcome="error",
                    payload={
                        "session_id": session_id,
                        "request_id": request_id,
                        "path": message.get("path"),
                        "error": "timeout",
                    },
                )
                raise StoreError("timed out waiting for the node file result")
            if "__error" in result:
                result = {"ok": False, "error": str(result["__error"])}
            outcome = "ok" if result.get("ok") else "error"
            self.audit(
                actor=actor,
                node_id=node["id"],
                action=action,
                outcome=outcome,
                payload={
                    "session_id": session_id,
                    "request_id": request_id,
                    "path": message.get("path"),
                    "mode": message.get("mode"),
                    "sha256": result.get("sha256"),
                    "size": result.get("size"),
                    "error": result.get("error"),
                },
            )
            self.metrics.inc(
                "tethergate_file_total", labels={"action": action, "outcome": outcome}
            )
            return {**result, "node": node["name"]}
        finally:
            with self._pending_lock:
                self._pending.pop(request_id, None)
            connection.exec_lock.release()

    def _transfer_node(
        self,
        identifier: str,
        actor: str,
        session_id: str | None,
        action: str,
    ) -> dict[str, Any]:
        try:
            node = self._action_node(identifier, actor, session_id)
        except StoreError as exc:
            if "frozen" not in str(exc).lower():
                raise
            node = self.store.get_node(identifier)
            self.audit(
                actor=actor,
                node_id=node["id"] if node else None,
                action=action,
                outcome="denied",
                payload={
                    "session_id": session_id,
                    "reason": str(exc),
                    "rule": "global-freeze",
                },
            )
            raise
        if actor == "mcp" and not self.store.session_can_file(
            session_id or "", node["id"]
        ):
            reason = (
                f"file transfer is not enabled for node {node['name']}; "
                "enable it on the Sessions page"
            )
            self.audit(
                actor=actor,
                node_id=node["id"],
                action=action,
                outcome="denied",
                payload={
                    "session_id": session_id,
                    "reason": reason,
                    "rule": "file-access",
                },
            )
            raise StoreError(reason)
        return node

    def get_file(
        self,
        identifier: str,
        path: str,
        *,
        actor: str = "mcp",
        session_id: str | None = None,
    ) -> dict[str, Any]:
        node = self._transfer_node(identifier, actor, session_id, "file_get")
        return self._file_request(
            node,
            {"type": "file_get", "path": path},
            action="file_get",
            actor=actor,
            session_id=session_id,
        )

    def put_file(
        self,
        identifier: str,
        path: str,
        content_b64: str,
        sha256: str,
        mode: int = 0o600,
        *,
        actor: str = "mcp",
        session_id: str | None = None,
    ) -> dict[str, Any]:
        node = self._transfer_node(identifier, actor, session_id, "file_put")
        return self._file_request(
            node,
            {
                "type": "file_put",
                "path": path,
                "content": content_b64,
                "sha256": sha256,
                "mode": int(mode),
            },
            action="file_put",
            actor=actor,
            session_id=session_id,
        )

    def search_audit_control(
        self,
        *,
        limit: int = 100,
        offset: int = 0,
        node: str | None = None,
        node_ids: list[str] | None = None,
        session_id: str | None = None,
        actor: str | None = None,
        action: str | None = None,
        outcome: str | None = None,
        since: int | None = None,
        until: int | None = None,
    ) -> dict[str, Any]:
        node_id = None
        if node:
            found = self.store.get_node(node)
            node_id = found["id"] if found else node
            if node_ids is not None and node_id not in node_ids:
                return {"entries": [], "count": 0, "offset": offset}
        entries = self.store.search_audit(
            limit=limit,
            offset=offset,
            node_ids=node_ids,
            node_id=node_id,
            session_id=session_id,
            actor=actor,
            action=action,
            outcome=outcome,
            since=since,
            until=until,
        )
        return {"entries": entries, "count": len(entries), "offset": offset}

    def policy_check(self, command: str) -> dict[str, Any]:
        decision = evaluate(command, resolve_paths=False, enforce_exec=False)
        return {
            **decision.as_dict(),
            "note": (
                "server precheck; the node agent re-evaluates with symlink, glob, "
                "and trusted-executable enforcement"
            ),
        }

    def _tripwire_quarantine(
        self,
        node: dict[str, Any],
        reason: str,
        actor: str,
        command: str,
        session_id: str | None,
    ) -> dict[str, Any]:
        self.store.quarantine_node(node["id"], reason)
        connection = self.online_nodes().get(node["id"])
        if connection is not None:
            connection.close()
        self.audit(
            actor=actor,
            node_id=node["id"],
            action="tripwire",
            outcome="quarantined",
            payload={
                "command": command,
                "session_id": session_id,
                "reason": reason,
            },
        )
        return {
            "allowed": False,
            "node": node["name"],
            "exit_code": None,
            "stdout": "",
            "stderr": "",
            "duration_ms": 0,
            "timed_out": False,
            "truncated": False,
            "tripwire": True,
            "error": "command blocked by the node safety tripwire; node quarantined",
        }

    def execute_node(
        self,
        identifier: str,
        command: str,
        timeout_seconds: int = 30,
        actor: str = "mcp",
        session_id: str | None = None,
    ) -> dict[str, Any]:
        grant = None
        if actor == "mcp":
            grant = self._require_session_grant(session_id, "exec")
        node = self.store.get_node(identifier)
        if actor == "mcp" and grant is not None:
            # Do not reveal whether a node exists outside the session grant.
            if not grant["all_nodes"] and (
                node is None or node["id"] not in grant["node_ids"]
            ):
                reason = (
                    f"this OpenCode session is not granted access to node "
                    f"{identifier!r}"
                )
                self._audit_session_denied(session_id, "exec", reason)
                return {
                    "allowed": False,
                    "node": identifier,
                    "reason": reason,
                    "rule": "session-access",
                }
        if node is None:
            raise StoreError(f"node {identifier!r} not found")
        if node["status"] == "quarantined":
            raise StoreError(
                f"node {node['name']} is quarantined by a safety tripwire; "
                "ask the operator to re-enable it"
            )
        if node["status"] != "active":
            raise StoreError(f"node {node['name']} is revoked")
        freeze = self.store.get_freeze()
        if freeze.get("frozen"):
            reason = freeze.get("reason") or "remote execution is frozen by the operator"
            self.audit(
                actor=actor,
                node_id=node["id"],
                action="exec",
                outcome="denied",
                payload={
                    "command": command,
                    "session_id": session_id,
                    "reason": reason,
                    "rule": "global-freeze",
                },
            )
            self.metrics.inc("tethergate_denials_total", labels={"reason": "freeze"})
            return {
                "allowed": False,
                "node": node["name"],
                "reason": reason,
                "rule": "global-freeze",
            }
        connection = self._connection_for(node)
        if connection is None:
            raise StoreError(f"node {node['name']} is offline")
        timeout_seconds = max(1, min(int(timeout_seconds), 300))
        tripwire = detect_tripwire(command, resolve_paths=False)
        if tripwire:
            # The server precheck is advisory: it may not see node-only
            # binaries or files. Deny here; only the node agent can quarantine
            # after its authoritative scan.
            self.audit(
                actor=actor,
                node_id=node["id"],
                action="exec",
                outcome="denied",
                payload={
                    "command": command,
                    "session_id": session_id,
                    "reason": tripwire,
                    "rule": "tripwire",
                },
            )
            self.metrics.inc("tethergate_tripwire_total", labels={"source": "server"})
            self.metrics.inc("tethergate_denials_total", labels={"reason": "tripwire"})
            return {
                "allowed": False,
                "node": node["name"],
                "reason": f"blocked by the safety tripwire: {tripwire}",
                "rule": "tripwire",
            }
        decision = evaluate(command, resolve_paths=False, enforce_exec=False)
        if not decision.allowed:
            self.audit(
                actor=actor,
                node_id=node["id"],
                action="exec",
                outcome="denied",
                payload={
                    "command": command,
                    "session_id": session_id,
                    "reason": decision.reason,
                    "rule": decision.rule,
                },
            )
            self.metrics.inc("tethergate_denials_total", labels={"reason": decision.rule})
            return {
                "allowed": False,
                "node": node["name"],
                "reason": decision.reason,
                "rule": decision.rule,
            }
        request_id = str(uuid.uuid4())
        result_queue: queue.Queue = queue.Queue(maxsize=1)
        with self._dispatch_lock:
            blocked = self._dispatch_block(node, actor, session_id)
            if blocked is not None:
                reason, rule = blocked
                self.audit(
                    actor=actor,
                    node_id=node["id"],
                    action="exec",
                    outcome="denied",
                    payload={
                        "command": command,
                        "session_id": session_id,
                        "reason": reason,
                        "rule": rule,
                    },
                )
                self.metrics.inc(
                    "tethergate_denials_total", labels={"reason": "dispatch"}
                )
                return {
                    "allowed": False,
                    "node": node["name"],
                    "reason": reason,
                    "rule": rule,
                }
            if not connection.exec_lock.acquire(blocking=False):
                raise StoreError(f"node {node['name']} is busy with another command")
            try:
                self.audit(
                    actor=actor,
                    node_id=node["id"],
                    action="exec",
                    outcome="started",
                    payload={
                        "command": command,
                        "session_id": session_id,
                        "request_id": request_id,
                        "timeout": timeout_seconds,
                    },
                )
                with self._pending_lock:
                    self._pending[request_id] = {
                        "queue": result_queue,
                        "node_id": node["id"],
                        "created_at": time.time(),
                    }
                connection.send(
                    {
                        "type": "exec",
                        "request_id": request_id,
                        "command": command,
                        "timeout": timeout_seconds,
                    }
                )
            except BaseException:
                with self._pending_lock:
                    self._pending.pop(request_id, None)
                connection.exec_lock.release()
                raise
        try:
            try:
                result = result_queue.get(timeout=timeout_seconds + 10)
            except queue.Empty:
                with self._pending_lock:
                    self._pending.pop(request_id, None)
                self.audit(
                    actor=actor,
                    node_id=node["id"],
                    action="exec",
                    outcome="timeout",
                    payload={
                        "command": command,
                        "session_id": session_id,
                        "timeout": timeout_seconds,
                    },
                )
                return {
                    "allowed": True,
                    "node": node["name"],
                    "error": (
                        f"timed out waiting for node result after "
                        f"{timeout_seconds + 10}s"
                    ),
                    "timed_out": True,
                    "exit_code": None,
                    "indeterminate": True,
                }
            if result.get("tripwire"):
                return self._tripwire_quarantine(
                    node,
                    str(result.get("reason", "tripwire")),
                    actor,
                    command,
                    session_id,
                )
            if "__error" in result:
                self.audit(
                    actor=actor,
                    node_id=node["id"],
                    action="exec",
                    outcome="error",
                    payload={
                        "command": command,
                        "session_id": session_id,
                        "error": result["__error"],
                    },
                )
                return {
                    "allowed": False,
                    "node": node["name"],
                    "error": result["__error"],
                }
            stdout = str(result.get("stdout", ""))
            stderr = str(result.get("stderr", ""))
            outcome = (
                "denied"
                if result.get("allowed") is False
                else ("ok" if result.get("exit_code") == 0 else "error")
            )
            self.audit(
                actor=actor,
                node_id=node["id"],
                action="exec",
                outcome=outcome,
                payload={
                    "command": command,
                    "session_id": session_id,
                    "request_id": request_id,
                    "allowed": result.get("allowed"),
                    "exit_code": result.get("exit_code"),
                    "timed_out": result.get("timed_out", False),
                    "duration_ms": result.get("duration_ms"),
                    "stdout": stdout[:AUDIT_OUTPUT_LIMIT],
                    "stderr": stderr[:AUDIT_OUTPUT_LIMIT],
                    "truncated": result.get("truncated", False),
                },
            )
            self.metrics.inc(
                "tethergate_exec_total",
                labels={"node": node["name"], "outcome": outcome},
            )
            try:
                self.metrics.observe(
                    "tethergate_exec_duration_seconds",
                    max(0.0, float(result.get("duration_ms") or 0) / 1000.0),
                    labels={"node": node["name"]},
                )
            except (TypeError, ValueError):
                pass
            return {**result, "node": node["name"]}
        except Exception as exc:
            with self._pending_lock:
                self._pending.pop(request_id, None)
            self.audit(
                actor=actor,
                node_id=node["id"],
                action="exec",
                outcome="error",
                payload={
                    "command": command,
                    "session_id": session_id,
                    "error": str(exc),
                },
            )
            if isinstance(exc, (ConnectionClosed, OSError)):
                connection.close()
            return {
                "allowed": False,
                "node": node["name"],
                "error": f"failed to dispatch command: {exc}",
            }
        finally:
            connection.exec_lock.release()

    def handle_agent_result(self, node_id: str, message: dict[str, Any]) -> None:
        request_id = str(message.get("request_id", ""))
        if not request_id:
            return
        with self._pending_lock:
            pending = self._pending.pop(request_id, None)
        if pending is None or pending["node_id"] != node_id:
            LOG.debug("ignoring result for unknown request %s", request_id)
            self.audit(
                actor="node",
                node_id=node_id,
                action="exec_late",
                outcome="late_result",
                payload={
                    "request_id": request_id,
                    "allowed": message.get("allowed"),
                    "exit_code": message.get("exit_code"),
                    "timed_out": message.get("timed_out", False),
                    "stdout": str(message.get("stdout", ""))[:AUDIT_OUTPUT_LIMIT],
                    "stderr": str(message.get("stderr", ""))[:AUDIT_OUTPUT_LIMIT],
                },
            )
            return
        try:
            pending["queue"].put_nowait(message)
        except queue.Full:
            LOG.warning("result queue full for request %s", request_id)

    # --------------------------------------------------------------- bootstrap

    def installer_script(
        self, token: str, fleet: bool = False, os_name: str = "linux"
    ) -> str | None:
        if not valid_token_format(token):
            return None
        token_info = (
            self.store.peek_fleet_token(token)
            if fleet
            else self.store.peek_enrollment_token(token)
        )
        if token_info is None:
            return None
        enroll_path = f"/fleet/enroll/{token}" if fleet else f"/enroll/{token}"
        if os_name == "windows":
            if self.config.agent_artifacts is None:
                raise ServerError(
                    "Windows installers require TETHER_AGENT_ARTIFACTS with a "
                    "cross-compiled .exe"
                )
            template_path = (
                Path(__file__).resolve().parent / "templates" / "install.ps1"
            )
            template = template_path.read_text(encoding="utf-8")
            replacements = {
                "@@BASE_URL@@": _ps_quote(
                    f"https://{host_port(self.config.public_host, self.http_port)}"
                ),
                "@@SERVER_HOST@@": _ps_quote(self.config.public_host),
                "@@CONTROL_PORT@@": str(self.control_port),
                "@@TOKEN@@": _ps_quote(token),
                "@@PIN@@": _ps_quote(self.pin),
                "@@CA_SHA@@": _ps_quote(self.ca_sha),
                "@@NODE_NAME@@": _ps_quote("" if fleet else token_info["name"]),
                "@@ENROLL_PATH@@": _ps_quote(enroll_path),
                "@@AGENT_VERSION@@": _ps_quote(__version__),
            }
        else:
            template_path = Path(__file__).resolve().parent / "templates" / "install.sh"
            template = template_path.read_text(encoding="utf-8")
            replacements = {
                "@@BASE_URL@@": shlex.quote(
                    f"https://{host_port(self.config.public_host, self.http_port)}"
                ),
                "@@SERVER_HOST@@": shlex.quote(self.config.public_host),
                "@@CONTROL_PORT@@": str(self.control_port),
                "@@TOKEN@@": shlex.quote(token),
                "@@PIN@@": shlex.quote(self.pin),
                "@@BUNDLE_SHA@@": shlex.quote(self.bundle_sha),
                "@@CA_SHA@@": shlex.quote(self.ca_sha),
                "@@NODE_NAME@@": shlex.quote("" if fleet else token_info["name"]),
                "@@ENROLL_PATH@@": shlex.quote(enroll_path),
                "@@AGENT_VERSION@@": shlex.quote(__version__),
                "@@AGENT_RUNTIME@@": shlex.quote(
                    "rust" if self.config.agent_artifacts is not None else "python"
                ),
            }
        for key, value in replacements.items():
            template = template.replace(key, value)
        if "@@" in template:
            raise ServerError("installer template has unresolved placeholders")
        return template

    def download(self, token: str, name: str) -> bytes | None:
        if not valid_token_format(token):
            return None
        if (
            self.store.peek_enrollment_token(token) is None
            and self.store.peek_fleet_token(token) is None
        ):
            return None
        if name == "agent.tar.gz":
            return self.bundle
        if name == "ca.crt":
            return self.ca_bytes
        if name == "update.pub":
            path = self.config.update_public_key
            if path is None or not path.is_file():
                return None
            return path.read_bytes()
        if name.startswith("agent-"):
            from .agent_artifacts import ArtifactError, artifact_for

            directory = self.config.agent_artifacts
            if directory is None:
                return None
            want_sha = name.endswith(".sha256")
            stem = name[len("agent-") : -len(".sha256")] if want_sha else name[6:]
            os_name = "windows" if stem.endswith(".exe") else "linux"
            arch = stem[: -len(".exe")] if os_name == "windows" else stem
            try:
                path = artifact_for(directory, __version__, arch, os_name)
            except ArtifactError:
                return None
            data = path.read_bytes()
            if want_sha:
                return (hashlib.sha256(data).hexdigest() + "\n").encode("ascii")
            return data
        return None

    def enroll(self, token: str, payload: dict[str, Any]) -> dict[str, Any]:
        if not valid_token_format(token):
            raise StoreError("enrollment token is invalid")
        token_info = self.store.peek_enrollment_token(token)
        if token_info is None:
            raise StoreError("enrollment token is invalid or expired")
        node_id = str(payload.get("node_id", ""))
        csr_pem = str(payload.get("csr_pem", ""))
        hostname = str(payload.get("hostname", ""))[:255]
        agent_version = str(payload.get("agent_version", ""))[:64]
        certificate, fingerprint, serial = sign_client_csr(
            self.ca_cert,
            self.ca_key,
            csr_pem,
            node_id,
            token_info["name"],
        )
        node = self.store.consume_enrollment_token(
            token,
            node_id,
            hostname,
            fingerprint,
            serial,
            agent_version,
            client_certificate_expiry(certificate),
        )
        self.audit(
            actor="operator:local",
            node_id=node_id,
            action="enroll",
            outcome="ok",
            payload={
                "name": node["name"],
                "hostname": hostname,
                "agent_version": agent_version,
                "cert_fingerprint": fingerprint,
            },
        )
        return {
            "ok": True,
            "node_id": node_id,
            "node_name": node["name"],
            "certificate": certificate,
            "server_version": __version__,
        }

    def _fleet_name(self, hostname: str, node_id: str, attempt: int) -> str:
        base = re.sub(r"[^A-Za-z0-9._-]+", "-", hostname).strip(".-_") or "node"
        base = base[:48]
        candidate = (
            base
            if attempt == 0
            else f"{base[:40]}-{node_id[:8]}"
        )
        counter = 0
        while self.store.get_node(candidate) is not None:
            counter += 1
            candidate = f"{base[:40]}-{node_id[:4]}-{counter}"
        return candidate

    def enroll_fleet(self, token: str, payload: dict[str, Any]) -> dict[str, Any]:
        if not valid_token_format(token):
            raise StoreError("fleet token is invalid")
        token_info = self.store.peek_fleet_token(token)
        if token_info is None:
            raise StoreError("fleet token is invalid, expired, or exhausted")
        node_id = str(payload.get("node_id", ""))
        csr_pem = str(payload.get("csr_pem", ""))
        hostname = str(payload.get("hostname", ""))[:255] or "node"
        agent_version = str(payload.get("agent_version", ""))[:64]
        last_error: StoreError | None = None
        for attempt in range(8):
            name = self._fleet_name(hostname, node_id, attempt)
            certificate, fingerprint, serial = sign_client_csr(
                self.ca_cert,
                self.ca_key,
                csr_pem,
                node_id,
                name,
            )
            try:
                node = self.store.consume_fleet_token(
                    token,
                    name,
                    node_id,
                    hostname,
                    fingerprint,
                    serial,
                    agent_version,
                    client_certificate_expiry(certificate),
                )
                break
            except StoreError as exc:
                last_error = exc
                if "already enrolled" not in str(exc):
                    raise
        else:
            raise StoreError(
                f"could not allocate a unique fleet node name: {last_error}"
            )
        self.audit(
            actor=f"fleet:{token_info.get('label') or token_info['id']}",
            node_id=node_id,
            action="enroll",
            outcome="ok",
            payload={
                "name": node["name"],
                "hostname": hostname,
                "agent_version": agent_version,
                "fleet_id": token_info["id"],
                "fleet_label": token_info.get("label"),
                "cert_fingerprint": fingerprint,
            },
        )
        return {
            "ok": True,
            "node_id": node_id,
            "node_name": node["name"],
            "certificate": certificate,
            "server_version": __version__,
        }

    # ----------------------------------------------------------- local control

    def list_session_grants(self) -> list[dict[str, Any]]:
        result: list[dict[str, Any]] = []
        for grant in self.store.list_session_grants():
            names: list[str] = []
            for node_id in grant["node_ids"]:
                node = self.store.get_node(node_id)
                names.append(node["name"] if node else node_id)
            file_names: list[str] = []
            for node_id in grant["file_node_ids"]:
                node = self.store.get_node(node_id)
                file_names.append(node["name"] if node else node_id)
            result.append(
                {**grant, "node_names": names, "file_node_names": file_names}
            )
        return result

    def grant_session_control(
        self,
        session_id: str,
        *,
        all_nodes: bool = False,
        nodes: list[str] | None = None,
        labels: dict[str, str] | None = None,
        file_nodes: list[str] | None = None,
        ttl_seconds: int = 0,
        label: str | None = None,
    ) -> dict[str, Any]:
        self.audit(
            actor="operator:local",
            node_id=None,
            action="session_grant",
            outcome="requested",
            payload={
                "session_id": session_id,
                "all_nodes": all_nodes,
                "nodes": list(nodes or []),
                "labels": dict(labels or {}),
                "file_nodes": list(file_nodes or []),
                "ttl_seconds": ttl_seconds,
            },
        )
        grant = self.store.grant_session(
            session_id,
            all_nodes=all_nodes,
            node_ids=nodes,
            labels=labels,
            file_node_ids=file_nodes,
            ttl_seconds=ttl_seconds,
            label=label,
        )
        names: list[str] = []
        for node_id in grant["node_ids"]:
            node = self.store.get_node(node_id)
            names.append(node["name"] if node else node_id)
        file_names: list[str] = []
        for node_id in grant["file_node_ids"]:
            node = self.store.get_node(node_id)
            file_names.append(node["name"] if node else node_id)
        self.audit(
            actor="operator:local",
            node_id=None,
            action="session_grant",
            outcome="ok",
            payload={
                "session_id": session_id,
                "all_nodes": grant["all_nodes"],
                "nodes": names,
                "files": file_names,
                "expires_at": grant["expires_at"],
            },
        )
        return {**grant, "node_names": names, "file_node_names": file_names}

    @_serialized
    def revoke_session_control(self, session_id: str) -> dict[str, Any]:
        if self.store.get_default_access() == "all":
            raise StoreError(
                "default-all is active; set the default to deny before revoking a session"
            )
        self.audit(
            actor="operator:local",
            node_id=None,
            action="session_revoke",
            outcome="requested",
            payload={"session_id": session_id},
        )
        revoked = self.store.revoke_session(session_id)
        self.audit(
            actor="operator:local",
            node_id=None,
            action="session_revoke",
            outcome="ok" if revoked else "not_found",
            payload={"session_id": session_id},
        )
        return {"session_id": session_id, "revoked": revoked}

    def set_default_access_control(self, mode: str, confirm: bool) -> dict[str, Any]:
        if mode == "all" and not confirm:
            raise StoreError("changing the default to all requires explicit confirmation")
        self.audit(
            actor="operator:local",
            node_id=None,
            action="session_default_change",
            outcome="requested",
            payload={"mode": mode, "confirmed": bool(confirm)},
        )
        value = self.store.set_default_access(mode)
        self.audit(
            actor="operator:local",
            node_id=None,
            action="session_default_change",
            outcome="ok",
            payload={"mode": value, "confirmed": bool(confirm)},
        )
        return {"default": value}

    def audit_tail_control(
        self,
        limit: int,
        *,
        session_id: str | None = None,
        gated: bool = False,
    ) -> list[dict[str, Any]]:
        node_ids: list[str] | None = None
        if gated:
            grant = self._require_session_grant(session_id, "audit.tail")
            if not grant["all_nodes"]:
                node_ids = list(grant["node_ids"])
        return self.store.audit_tail(limit, node_ids)

    def _require_control_capability(self, message: dict[str, Any]) -> None:
        expected = self.config.control_capability
        if not expected:
            return
        supplied = str(message.get("capability", ""))
        if not supplied or not hmac.compare_digest(supplied, expected):
            raise StoreError(
                "control capability required; set TETHER_CONTROL_CAPABILITY "
                "in the daemon and CLI environment"
            )

    def handle_control(
        self, message: dict[str, Any], *, role: str = "admin"
    ) -> dict[str, Any]:
        command = message.get("cmd")
        if role == "mcp":
            allowed = {
                "ping",
                "nodes.list",
                "policy.check",
                "exec",
                "bulk.exec",
                "file.get",
                "file.put",
                "audit.tail",
                "audit.search",
                "audit.verify",
            }
            if command not in allowed:
                raise StoreError(
                    "this command is only available on the local admin socket"
                )
            if command in {"exec", "bulk.exec", "file.get", "file.put"} and str(
                message.get("actor", "mcp")
            ) != "mcp":
                raise StoreError("the MCP socket cannot run CLI-origin commands")
        else:
            self._require_control_capability(message)
        if command == "ping":
            return {"ok": True, "data": {"pong": True}}
        if command == "status":
            return {"ok": True, "data": self.status()}
        if command == "metrics.get":
            return {"ok": True, "data": self.metrics.render()}
        if command == "auto_update.status":
            return {"ok": True, "data": self.auto_update.status()}
        if command == "auto_update.pause":
            self._require_control_capability(message)
            reason = str(message.get("reason", "")).strip()[:200]
            return {
                "ok": True,
                "data": self.auto_update.pause(reason or "paused by operator"),
            }
        if command == "auto_update.resume":
            self._require_control_capability(message)
            return {"ok": True, "data": self.auto_update.resume()}
        if command == "auto_update.run":
            self._require_control_capability(message)
            if not _as_bool(message.get("confirm", False), "confirm"):
                raise StoreError("auto_update.run requires confirm: true")
            return {"ok": True, "data": self.auto_update.run_now()}
        if command == "nodes.list":
            return {
                "ok": True,
                "data": self.list_nodes(
                    message.get("session_id"),
                    gated=(
                        True
                        if role == "mcp"
                        else _as_bool(message.get("gated", False), "gated")
                    ),
                ),
            }
        if command == "nodes.add":
            self._require_control_capability(message)
            name = str(message.get("name", ""))
            ttl = int(message.get("ttl_seconds", 900))
            return {"ok": True, "data": self.add_node(name, ttl)}
        if command == "nodes.revoke":
            self._require_control_capability(message)
            identifier = str(message.get("node", ""))
            return {"ok": True, "data": self.revoke_node(identifier)}
        if command == "nodes.reactivate":
            self._require_control_capability(message)
            identifier = str(message.get("node", ""))
            return {"ok": True, "data": self.reactivate_node(identifier)}
        if command == "nodes.rename":
            self._require_control_capability(message)
            return {
                "ok": True,
                "data": self.rename_node(
                    str(message.get("node", "")), str(message.get("name", ""))
                ),
            }
        if command == "nodes.labels":
            self._require_control_capability(message)
            if "labels" not in message:
                raise ValueError("labels is required")
            labels = message.get("labels") or {}
            if not isinstance(labels, dict):
                raise ValueError("labels must be an object")
            return {
                "ok": True,
                "data": self.set_node_labels(
                    str(message.get("node", "")),
                    {str(key): str(value) for key, value in labels.items()},
                ),
            }
        if command == "freeze.get":
            return {"ok": True, "data": self.store.get_freeze()}
        if command == "freeze.set":
            self._require_control_capability(message)
            if "frozen" not in message:
                raise ValueError("frozen is required")
            return {
                "ok": True,
                "data": self.set_freeze_control(
                    _as_bool(message["frozen"], "frozen"),
                    str(message.get("reason", "")),
                ),
            }
        if command == "nodes.retire":
            self._require_control_capability(message)
            return {
                "ok": True,
                "data": self.retire_node(str(message.get("node", ""))),
            }
        if command == "nodes.delete":
            self._require_control_capability(message)
            return {
                "ok": True,
                "data": self.delete_node(str(message.get("node", ""))),
            }
        if command == "nodes.update":
            self._require_control_capability(message)
            runtime = str(message.get("runtime", "")).strip().lower() or None
            if runtime not in (None, "rust", "python"):
                raise StoreError("runtime must be 'rust' or 'python'")
            return {
                "ok": True,
                "data": self.update_agent(
                    str(message.get("node", "")), runtime=runtime
                ),
            }
        if command == "nodes.rollback":
            self._require_control_capability(message)
            return {
                "ok": True,
                "data": self.update_agent(
                    str(message.get("node", "")), rollback=True
                ),
            }
        if command == "nodes.uninstall":
            self._require_control_capability(message)
            return {
                "ok": True,
                "data": self.uninstall_agent(str(message.get("node", ""))),
            }
        if command == "fleet.add":
            self._require_control_capability(message)
            return {
                "ok": True,
                "data": self.add_fleet(
                    str(message.get("label", "")),
                    int(message.get("ttl_seconds", 3600)),
                    int(message.get("max_uses", 50)),
                ),
            }
        if command == "fleet.list":
            return {"ok": True, "data": self.store.list_fleet_tokens()}
        if command == "fleet.revoke":
            self._require_control_capability(message)
            return {
                "ok": True,
                "data": self.revoke_fleet(str(message.get("id", ""))),
            }
        if command == "fleet.delete":
            self._require_control_capability(message)
            return {
                "ok": True,
                "data": self.delete_fleet(str(message.get("id", ""))),
            }
        if command == "policy.check":
            return {
                "ok": True,
                "data": self.policy_check(str(message.get("command", ""))),
            }
        if command == "exec":
            actor = str(message.get("actor", "mcp"))
            if actor not in ("mcp", "cli"):
                raise ValueError("actor must be mcp or cli")
            if actor == "cli":
                self._require_control_capability(message)
            session_id = message.get("session_id")
            if session_id is not None:
                session_id = str(session_id)
            node_name = str(message.get("node", ""))
            command = str(message.get("command", ""))
            idem_key = str(message.get("request_id", "")).strip()
            if idem_key:
                node_obj = self.store.get_node(node_name)
                node_id = node_obj["id"] if node_obj else node_name
                command_hash = hashlib.sha256(
                    json.dumps(
                        {"node": node_name, "command": command},
                        sort_keys=True,
                    ).encode("utf-8")
                ).hexdigest()
                reservation = self.store.begin_idempotent(
                    idem_key,
                    session_id=session_id or "",
                    node_id=node_id,
                    command_hash=command_hash,
                )
                if reservation["state"] == "replay":
                    current = self.store.get_node(node_name)
                    if actor == "mcp":
                        grant = self._require_session_grant(session_id, "exec")
                        if current is None or (
                            not grant["all_nodes"]
                            and current["id"] not in grant["node_ids"]
                        ):
                            raise StoreError(
                                "this OpenCode session is not granted access to that node"
                            )
                    if current is None or current.get("status") != "active":
                        raise StoreError("node is no longer active")
                    freeze = self.store.get_freeze()
                    if freeze.get("frozen"):
                        raise StoreError(
                            freeze.get("reason")
                            or "remote execution is frozen by the operator"
                        )
                    self.metrics.inc("tethergate_idempotent_replays_total")
                    self.audit(
                        actor=actor,
                        node_id=node_id,
                        action="exec",
                        outcome="replayed",
                        payload={
                            "session_id": session_id,
                            "request_id": idem_key,
                            "command": command,
                        },
                    )
                    return {
                        "ok": True,
                        "data": {**reservation["result"], "replayed": True},
                        "actor": actor,
                    }
            try:
                result = self.execute_node(
                    node_name,
                    command,
                    int(message.get("timeout_seconds", 30)),
                    actor=actor,
                    session_id=session_id,
                )
            except BaseException:
                if idem_key:
                    self.store.abandon_idempotent(idem_key)
                raise
            if idem_key:
                if "exit_code" in result and result.get("allowed") is not False:
                    self.store.finish_idempotent(idem_key, result)
                else:
                    self.store.abandon_idempotent(idem_key)
            return {"ok": True, "data": result, "actor": actor}
        if command == "bulk.exec":
            actor = str(message.get("actor", "mcp"))
            if actor not in ("mcp", "cli"):
                raise ValueError("actor must be mcp or cli")
            if actor == "cli":
                self._require_control_capability(message)
            session_id = message.get("session_id")
            if session_id is not None:
                session_id = str(session_id)
            nodes = message.get("nodes") or []
            labels = message.get("labels") or None
            if not isinstance(nodes, list):
                raise ValueError("nodes must be a list")
            if labels is not None and not isinstance(labels, dict):
                raise ValueError("labels must be an object")
            return {
                "ok": True,
                "data": self.execute_bulk(
                    nodes=[str(node) for node in nodes],
                    labels={str(k): str(v) for k, v in labels.items()}
                    if labels
                    else None,
                    command=str(message.get("command", "")),
                    timeout_seconds=int(message.get("timeout_seconds", 30)),
                    actor=actor,
                    session_id=session_id,
                ),
                "actor": actor,
            }
        if command == "file.get":
            actor = str(message.get("actor", "mcp"))
            if actor == "cli":
                self._require_control_capability(message)
            return {
                "ok": True,
                "data": self.get_file(
                    str(message.get("node", "")),
                    str(message.get("path", "")),
                    actor=actor,
                    session_id=message.get("session_id"),
                ),
            }
        if command == "file.put":
            actor = str(message.get("actor", "mcp"))
            if actor == "cli":
                self._require_control_capability(message)
            return {
                "ok": True,
                "data": self.put_file(
                    str(message.get("node", "")),
                    str(message.get("path", "")),
                    str(message.get("content", "")),
                    str(message.get("sha256", "")),
                    int(message.get("mode", 0o600)),
                    actor=actor,
                    session_id=message.get("session_id"),
                ),
            }
        if command == "audit.search":
            session_id = message.get("session_id")
            allowed_node_ids = None
            if role == "mcp":
                grant = self._require_session_grant(
                    str(session_id) if session_id else None, "audit search"
                )
                if not grant["all_nodes"]:
                    allowed_node_ids = list(grant["node_ids"])
            return {
                "ok": True,
                "data": self.search_audit_control(
                    limit=int(message.get("limit", 100)),
                    offset=int(message.get("offset", 0)),
                    node=message.get("node"),
                    node_ids=allowed_node_ids,
                    session_id=(
                        str(session_id)
                        if session_id and role != "mcp"
                        else None
                    ),
                    actor=message.get("actor"),
                    action=message.get("action"),
                    outcome=message.get("outcome"),
                    since=int(message["since"]) if message.get("since") else None,
                    until=int(message["until"]) if message.get("until") else None,
                ),
            }
        if command == "audit.tail":
            session_id = message.get("session_id")
            return {
                "ok": True,
                "data": self.audit_tail_control(
                    int(message.get("limit", 20)),
                    session_id=str(session_id) if session_id is not None else None,
                    gated=(
                        True
                        if role == "mcp"
                        else _as_bool(message.get("gated", False), "gated")
                    ),
                ),
            }
        if command == "audit.verify":
            return {"ok": True, "data": self.store.verify_audit_chain()}
        if command == "sessions.list":
            return {"ok": True, "data": self.list_session_grants()}
        if command == "sessions.grant":
            self._require_control_capability(message)
            nodes = message.get("nodes") or []
            if not isinstance(nodes, list):
                raise ValueError("nodes must be a list")
            labels = message.get("labels") or None
            if labels is not None and not isinstance(labels, dict):
                raise ValueError("labels must be an object")
            return {
                "ok": True,
                "data": self.grant_session_control(
                    str(message.get("session_id", "")),
                    all_nodes=_as_bool(message.get("all_nodes", False), "all_nodes"),
                    nodes=[str(node) for node in nodes],
                    labels={str(k): str(v) for k, v in labels.items()}
                    if labels
                    else None,
                    file_nodes=(
                        [str(node) for node in message["file_nodes"]]
                        if message.get("file_nodes") is not None
                        else None
                    ),
                    ttl_seconds=int(message.get("ttl_seconds", 0)),
                    label=message.get("label"),
                ),
            }
        if command == "sessions.revoke":
            self._require_control_capability(message)
            return {
                "ok": True,
                "data": self.revoke_session_control(
                    str(message.get("session_id", ""))
                ),
            }
        if command == "access.get":
            return {
                "ok": True,
                "data": {
                    "default": self.store.get_default_access(),
                    "session_grants": self.list_session_grants(),
                },
            }
        if command == "access.set":
            self._require_control_capability(message)
            return {
                "ok": True,
                "data": self.set_default_access_control(
                    str(message.get("mode", "deny")),
                    _as_bool(message.get("confirm", False), "confirm"),
                ),
            }
        raise ValueError(f"unknown control command {command!r}")
