"""remote-mcp daemon.

Three listeners, all bound to one explicitly configured private address:

* HTTPS (default 8787) — health, token-gated installer/bundle downloads, and
  one-shot CSR enrollment. The server certificate is pinned by the installer.
* mTLS (default 8788) — persistent node-agent channels. Client certificates are
  checked against the local CA and the active-node table on every connection.
* Unix socket — local-only operator/MCP control. There is deliberately no remote
  admin API, so a rogue model cannot enroll, revoke, or re-key nodes.
"""

from __future__ import annotations

import datetime as _dt
import hashlib
import http.server
import json
import logging
import os
import queue
import secrets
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
from .bundle import build_agent_bundle, bundle_sha256
from .crypto import (
    CryptoError,
    ca_fingerprint,
    derive_backup_keys,
    ensure_server_cert,
    load_master_key,
    load_or_create_ca,
    make_server_context,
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
from .policy import evaluate
from .protocol import (
    ConnectionClosed,
    LineBuffer,
    ProtocolError,
    recv_message,
    send_message,
)
from .s3 import BackupS3Config, S3ConfigError
from .store import Store, StoreError

LOG = logging.getLogger("remote_mcp.server")
MAX_ENROLL_BODY = 32 * 1024
MAX_CONTROL_LINE = 1024 * 1024
AUDIT_OUTPUT_LIMIT = 8192


class ServerError(RuntimeError):
    pass


@dataclass(frozen=True)
class ServerConfig:
    data_dir: Path
    bind: str
    http_port: int
    control_port: int
    socket_path: Path
    public_host: str
    sans: tuple[str, ...]

    @classmethod
    def from_env(cls) -> "ServerConfig":
        data_dir = Path(os.environ.get("REMOTE_MCP_DATA", "/data")).expanduser()
        try:
            bind = validate_bind(os.environ.get("REMOTE_MCP_BIND", "127.0.0.1"))
            http_port = validate_port(
                int(os.environ.get("REMOTE_MCP_PORT", "8787")), allow_zero=True
            )
            control_port = validate_port(
                int(os.environ.get("REMOTE_MCP_CONTROL_PORT", "8788")),
                allow_zero=True,
            )
            public_host = validate_public_host(
                os.environ.get("REMOTE_MCP_PUBLIC_HOST", "").strip() or bind
            )
        except (AddressPolicyError, ValueError) as exc:
            raise ServerError(str(exc)) from exc
        if http_port and control_port and http_port == control_port:
            raise ServerError("HTTPS and control ports must differ")
        socket_path = Path(
            os.environ.get("REMOTE_MCP_SOCKET", str(data_dir / "control.sock"))
        ).expanduser()
        sans: list[str] = [bind, public_host]
        if public_host in ("127.0.0.1", "::1", "localhost"):
            sans.extend(["localhost", "127.0.0.1", "::1"])
        for extra in os.environ.get("REMOTE_MCP_SANS", "").split(","):
            extra = extra.strip()
            if extra:
                sans.append(extra)
        deduped = tuple(dict.fromkeys(sans))
        return cls(
            data_dir=data_dir,
            bind=bind,
            http_port=http_port,
            control_port=control_port,
            socket_path=socket_path,
            public_host=public_host,
            sans=deduped,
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


class _ThreadingHTTPServer(socketserver.ThreadingMixIn, http.server.HTTPServer):
    daemon_threads = True
    allow_reuse_address = True
    request_queue_size = 64

    def __init__(self, address, handler, app: "RemoteMCPServer") -> None:
        self.app = app
        super().__init__(address, handler)

    def handle_error(self, request, client_address) -> None:
        LOG.warning("HTTPS connection error from %s", client_address[0])


class _ThreadingTCPServer(socketserver.ThreadingMixIn, socketserver.TCPServer):
    daemon_threads = True
    allow_reuse_address = True
    request_queue_size = 64

    def __init__(self, address, handler, app: "RemoteMCPServer") -> None:
        self.app = app
        super().__init__(address, handler)

    def handle_error(self, request, client_address) -> None:
        LOG.warning("agent connection error from %s", client_address[0])


class _ThreadingUnixServer(socketserver.ThreadingMixIn, socketserver.UnixStreamServer):
    daemon_threads = True
    request_queue_size = 32

    def __init__(self, address, handler, app: "RemoteMCPServer") -> None:
        self.app = app
        super().__init__(address, handler)

    def handle_error(self, request, client_address) -> None:
        LOG.debug("control socket connection error")


def _redact_path(path: str) -> str:
    parts = path.split("/")
    if len(parts) >= 3 and parts[1] in {"install", "download", "enroll"}:
        return f"/{parts[1]}/<redacted>"
    return path


class _HttpHandler(http.server.BaseHTTPRequestHandler):
    server_version = "remote-mcp"
    sys_version = ""
    protocol_version = "HTTP/1.1"

    @property
    def app(self) -> "RemoteMCPServer":
        return self.server.app  # type: ignore[attr-defined]

    def log_message(self, fmt: str, *args) -> None:
        LOG.info("http %s %s", self.address_string(), fmt % args)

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
        parts = [part for part in path.split("/") if part]
        if len(parts) == 2 and parts[0] == "install":
            script = self.app.installer_script(parts[1])
            if script is None:
                self._send(404, b"not found\n")
                return
            self._send(200, script.encode("utf-8"), "text/x-shellscript; charset=utf-8")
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
        if len(parts) != 2 or parts[0] != "enroll":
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
            result = self.app.enroll(parts[1], payload)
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
        app: RemoteMCPServer = self.server.app  # type: ignore[attr-defined]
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

            connection = NodeConnection(node, sock, self.client_address)  # type: ignore[arg-type]
            app.register_node(connection)
            connection.send(
                {
                    "type": "hello_ack",
                    "node_id": node["id"],
                    "node_name": node["name"],
                    "server_version": __version__,
                    "protocol_version": PROTOCOL_VERSION,
                    "server_time": int(time.time()),
                }
            )
            app.store.touch_node(node["id"], hostname, agent_version)
            app.audit(
                actor=f"node:{node['name']}",
                node_id=node["id"],
                action="connect",
                outcome="ok",
                payload={"hostname": hostname, "agent_version": agent_version},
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
                    if time.time() - connection.last_db_touch > 60:
                        app.store.touch_node(node["id"], hostname, agent_version)
                        connection.last_db_touch = time.time()
                    continue
                if kind == "result":
                    app.handle_agent_result(node["id"], message)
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
        app: RemoteMCPServer = self.server.app  # type: ignore[attr-defined]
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
                    response = app.handle_control(message)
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


class RemoteMCPServer:
    def __init__(self, config: ServerConfig) -> None:
        self.config = config
        self.data_dir = config.data_dir
        self.data_dir.mkdir(parents=True, exist_ok=True, mode=0o700)
        try:
            self.data_dir.chmod(0o700)
        except OSError:
            pass
        self.master_key = load_master_key(
            self.data_dir, os.environ.get("REMOTE_MCP_MASTER_KEY")
        )
        self.ca_cert, self.ca_key = load_or_create_ca(self.data_dir, self.master_key)
        self.ca_path = self.data_dir / "ca" / "ca.crt"
        self.cert_path, self.key_path, _ = ensure_server_cert(
            self.data_dir,
            self.ca_cert,
            self.ca_key,
            self.master_key,
            list(config.sans),
            "remote-mcp server",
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
        self.backup_s3: BackupS3Config | None = None
        self.backup_error = ""
        try:
            self.backup_s3 = BackupS3Config.from_env()
        except S3ConfigError as exc:
            self.backup_error = str(exc)
            LOG.error("backup destination configuration is invalid: %s", exc)
        self.bundle = build_agent_bundle()
        self.bundle_sha = bundle_sha256(self.bundle)
        self.ca_bytes = self.ca_path.read_bytes()
        self.ca_sha = hashlib.sha256(self.ca_bytes).hexdigest()
        self.pin = spki_pin(self.server_cert)

        self.stopping = threading.Event()
        self._started = threading.Event()
        self._nodes: dict[str, NodeConnection] = {}
        self._nodes_lock = threading.Lock()
        self._pending: dict[str, dict[str, Any]] = {}
        self._pending_lock = threading.Lock()
        self.started_at = time.time()

        self.http_server: _ThreadingHTTPServer | None = None
        self.control_server: _ThreadingTCPServer | None = None
        self.unix_server: _ThreadingUnixServer | None = None
        self._threads: list[threading.Thread] = []
        self.http_port = config.http_port
        self.control_port = config.control_port

    # --------------------------------------------------------------- startup

    def _prepare_unix_socket(self) -> None:
        path = self.config.socket_path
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
                raise ServerError(f"another remote-mcp daemon owns {path}")
            finally:
                probe.close()

    def start(self) -> None:
        if self._started.is_set():
            return
        try:
            self.http_server = _ThreadingHTTPServer(
                (self.config.bind, self.config.http_port), _HttpHandler, self
            )
            self.http_server.socket = self.http_context.wrap_socket(
                self.http_server.socket, server_side=True
            )
            self.http_port = int(self.http_server.server_address[1])

            self.control_server = _ThreadingTCPServer(
                (self.config.bind, self.config.control_port), _AgentHandler, self
            )
            self.control_server.socket = self.control_context.wrap_socket(
                self.control_server.socket, server_side=True
            )
            self.control_port = int(self.control_server.server_address[1])

            self._prepare_unix_socket()
            self.unix_server = _ThreadingUnixServer(
                str(self.config.socket_path), _ControlHandler, self
            )
            try:
                os.chmod(self.config.socket_path, 0o600)
            except OSError:
                pass

            for server, name in (
                (self.http_server, "https"),
                (self.control_server, "agent"),
                (self.unix_server, "control"),
            ):
                thread = threading.Thread(
                    target=server.serve_forever,
                    name=f"remote-mcp-{name}",
                    daemon=True,
                )
                thread.start()
                self._threads.append(thread)
            self._started.set()
            LOG.info(
                "remote-mcp %s listening on %s (https=%s control=%s) socket=%s",
                __version__,
                self.config.bind,
                self.http_port,
                self.control_port,
                self.config.socket_path,
            )
        except Exception:
            self.stop()
            raise

    def stop(self) -> None:
        self.stopping.set()
        for connection in list(self._nodes.values()):
            connection.close()
        for server in (self.http_server, self.control_server, self.unix_server):
            if server is None:
                continue
            try:
                server.shutdown()
            except Exception:  # noqa: BLE001 - shutdown is best-effort
                pass
            try:
                server.server_close()
            except Exception:  # noqa: BLE001
                pass
        for thread in self._threads:
            thread.join(timeout=2)
        try:
            self.config.socket_path.unlink(missing_ok=True)
        except OSError:
            pass
        try:
            self.store.close()
        except Exception:  # noqa: BLE001 - close is best-effort
            pass
        self._started.clear()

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
            self.store.append_audit(
                actor=actor,
                node_id=node_id,
                action=action,
                outcome=outcome,
                payload=payload,
            )
            return True
        except Exception:
            LOG.exception("failed to append audit entry")
            return False

    def health(self) -> dict[str, Any]:
        return {
            "ok": True,
            "service": "remote-mcp",
            "version": __version__,
            "protocol_version": PROTOCOL_VERSION,
        }

    def status(self) -> dict[str, Any]:
        counts = self.store.node_count()
        online = self.online_nodes()
        backup_status: dict[str, Any] = {
            "configured": self.backup_s3 is not None,
            "error": self.backup_error,
        }
        if self.backup_s3 is not None:
            backup_status["destination"] = self.backup_s3.public_status()
        return {
            "version": __version__,
            "protocol_version": PROTOCOL_VERSION,
            "bind": self.config.bind,
            "public_host": self.config.public_host,
            "https_port": self.http_port,
            "control_port": self.control_port,
            "socket": str(self.config.socket_path),
            "ca_fingerprint": ca_fingerprint(self.ca_cert),
            "spki_pin": self.pin,
            "nodes_active": counts.get("active", 0),
            "nodes_revoked": counts.get("revoked", 0),
            "nodes_online": len(online),
            "audit_entries": self.store.audit_count(),
            "backup": backup_status,
            "uptime_seconds": int(time.time() - self.started_at),
        }

    def add_node(self, name: str, ttl_seconds: int = 900) -> dict[str, Any]:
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
            "https_url": f"https://{host_port(self.config.public_host, self.http_port)}",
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

    def revoke_node(self, identifier: str) -> dict[str, Any]:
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

    def list_nodes(self) -> list[dict[str, Any]]:
        online = self.online_nodes()
        result: list[dict[str, Any]] = []
        for node in self.store.list_nodes():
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
                    "enrolled_at": node.get("enrolled_at"),
                    "last_seen": node.get("last_seen"),
                    "connected_at": int(connection.connected_at)
                    if connection is not None
                    else None,
                }
            )
        return result

    def policy_check(self, command: str) -> dict[str, Any]:
        decision = evaluate(command, resolve_paths=False, enforce_exec=False)
        return {
            **decision.as_dict(),
            "note": (
                "server precheck; the node agent re-evaluates with symlink, glob, "
                "and trusted-executable enforcement"
            ),
        }

    def execute_node(
        self,
        identifier: str,
        command: str,
        timeout_seconds: int = 30,
        actor: str = "mcp",
    ) -> dict[str, Any]:
        node = self.store.get_node(identifier)
        if node is None:
            raise StoreError(f"node {identifier!r} not found")
        if node["status"] != "active":
            raise StoreError(f"node {node['name']} is revoked")
        connection = self._connection_for(node)
        if connection is None:
            raise StoreError(f"node {node['name']} is offline")
        timeout_seconds = max(1, min(int(timeout_seconds), 300))
        decision = evaluate(command, resolve_paths=False, enforce_exec=False)
        if not decision.allowed:
            self.audit(
                actor=actor,
                node_id=node["id"],
                action="exec",
                outcome="denied",
                payload={
                    "command": command,
                    "reason": decision.reason,
                    "rule": decision.rule,
                },
            )
            return {
                "allowed": False,
                "node": node["name"],
                "reason": decision.reason,
                "rule": decision.rule,
            }
        if not connection.exec_lock.acquire(blocking=False):
            raise StoreError(f"node {node['name']} is busy with another command")
        if not self.audit(
            actor=actor,
            node_id=node["id"],
            action="exec",
            outcome="started",
            payload={"command": command, "timeout": timeout_seconds},
        ):
            connection.exec_lock.release()
            return {
                "allowed": False,
                "node": node["name"],
                "error": "audit log unavailable; refusing to execute",
            }
        request_id = str(uuid.uuid4())
        result_queue: queue.Queue = queue.Queue(maxsize=1)
        with self._pending_lock:
            self._pending[request_id] = {
                "queue": result_queue,
                "node_id": node["id"],
                "created_at": time.time(),
            }
        try:
            connection.send(
                {
                    "type": "exec",
                    "request_id": request_id,
                    "command": command,
                    "timeout": timeout_seconds,
                }
            )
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
                    payload={"command": command, "timeout": timeout_seconds},
                )
                return {
                    "allowed": True,
                    "node": node["name"],
                    "error": (
                        f"timed out waiting for node result after "
                        f"{timeout_seconds + 10}s"
                    ),
                    "timed_out": True,
                }
            if "__error" in result:
                self.audit(
                    actor=actor,
                    node_id=node["id"],
                    action="exec",
                    outcome="error",
                    payload={"command": command, "error": result["__error"]},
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
                    "allowed": result.get("allowed"),
                    "exit_code": result.get("exit_code"),
                    "timed_out": result.get("timed_out", False),
                    "duration_ms": result.get("duration_ms"),
                    "stdout": stdout[:AUDIT_OUTPUT_LIMIT],
                    "stderr": stderr[:AUDIT_OUTPUT_LIMIT],
                    "truncated": result.get("truncated", False),
                },
            )
            return {**result, "node": node["name"]}
        except Exception as exc:
            with self._pending_lock:
                self._pending.pop(request_id, None)
            self.audit(
                actor=actor,
                node_id=node["id"],
                action="exec",
                outcome="error",
                payload={"command": command, "error": str(exc)},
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

    def _node_operation(
        self,
        identifier: str,
        operation: str,
        payload: dict[str, Any],
        *,
        timeout_seconds: int,
        action: str,
        audit_request: dict[str, Any],
        actor: str = "mcp",
    ) -> dict[str, Any]:
        node = self.store.get_node(identifier)
        if node is None:
            raise StoreError(f"node {identifier!r} not found")
        if node["status"] != "active":
            raise StoreError(f"node {node['name']} is revoked")
        connection = self._connection_for(node)
        if connection is None:
            raise StoreError(f"node {node['name']} is offline")
        timeout_seconds = max(1, min(int(timeout_seconds), 3600))
        if not connection.exec_lock.acquire(blocking=False):
            raise StoreError(f"node {node['name']} is busy with another operation")
        if not self.audit(
            actor=actor,
            node_id=node["id"],
            action=action,
            outcome="started",
            payload=audit_request,
        ):
            connection.exec_lock.release()
            return {
                "ok": False,
                "node": node["name"],
                "error": "audit log unavailable; refusing to run operation",
            }
        request_id = str(uuid.uuid4())
        result_queue: queue.Queue = queue.Queue(maxsize=1)
        with self._pending_lock:
            self._pending[request_id] = {
                "queue": result_queue,
                "node_id": node["id"],
                "created_at": time.time(),
            }
        try:
            message = {
                "type": operation,
                "request_id": request_id,
                "timeout": timeout_seconds,
                **payload,
            }
            connection.send(message)
            try:
                result = result_queue.get(timeout=timeout_seconds + 10)
            except queue.Empty:
                with self._pending_lock:
                    self._pending.pop(request_id, None)
                self.audit(
                    actor=actor,
                    node_id=node["id"],
                    action=action,
                    outcome="timeout",
                    payload={**audit_request, "timeout": timeout_seconds},
                )
                return {
                    "ok": False,
                    "node": node["name"],
                    "error": f"timed out after {timeout_seconds + 10}s",
                }
            if "__error" in result:
                self.audit(
                    actor=actor,
                    node_id=node["id"],
                    action=action,
                    outcome="error",
                    payload={**audit_request, "error": str(result["__error"])},
                )
                return {
                    "ok": False,
                    "node": node["name"],
                    "error": str(result["__error"]),
                }
            if not result.get("ok"):
                error = str(result.get("error", "operation failed"))
                self.audit(
                    actor=actor,
                    node_id=node["id"],
                    action=action,
                    outcome="error",
                    payload={**audit_request, "error": error[:2000]},
                )
                return {"ok": False, "node": node["name"], "error": error}
            data = result.get("data")
            self.audit(
                actor=actor,
                node_id=node["id"],
                action=action,
                outcome="ok",
                payload={
                    **audit_request,
                    "summary": self._operation_summary(operation, data),
                },
            )
            return {"ok": True, "node": node["name"], "data": data}
        except Exception as exc:
            with self._pending_lock:
                self._pending.pop(request_id, None)
            self.audit(
                actor=actor,
                node_id=node["id"],
                action=action,
                outcome="error",
                payload={**audit_request, "error": str(exc)},
            )
            if isinstance(exc, (ConnectionClosed, OSError)):
                connection.close()
            return {
                "ok": False,
                "node": node["name"],
                "error": f"failed to run operation: {exc}",
            }
        finally:
            connection.exec_lock.release()

    @staticmethod
    def _operation_summary(operation: str, data: Any) -> dict[str, Any]:
        if not isinstance(data, dict):
            return {}
        if operation == "containers_list":
            return {
                "containers": len(data.get("containers") or []),
                "truncated": data.get("truncated", False),
            }
        if operation == "containers_update":
            return {
                "dry_run": data.get("dry_run"),
                "projects": [
                    item.get("project") for item in data.get("projects") or []
                ],
                "updated": [
                    item.get("project")
                    for item in data.get("projects") or []
                    if item.get("updated")
                ],
                "errors": data.get("errors") or [],
                "unmanaged": len(data.get("unmanaged") or []),
            }
        if operation == "backup_plan":
            return {
                "containers": len(data.get("containers") or []),
                "volumes": len(data.get("volumes") or []),
                "bind_mounts": len(data.get("bind_mounts") or []),
                "compose_projects": len(data.get("compose_projects") or []),
                "compose_errors": data.get("compose_errors") or [],
            }
        if operation == "backup_create":
            return {
                "size_bytes": data.get("size_bytes"),
                "sha256": data.get("sha256"),
                "uploaded": data.get("uploaded"),
                "volumes": data.get("volumes"),
                "bind_mounts": data.get("bind_mounts"),
            }
        if operation == "backup_restore":
            return {
                "path": data.get("path"),
                "restored": data.get("restored"),
                "volumes": [
                    item.get("name")
                    for item in (data.get("manifest") or {}).get("volumes") or []
                ],
            }
        return {}

    def containers_list(self, identifier: str) -> dict[str, Any]:
        return self._node_operation(
            identifier,
            "containers_list",
            {},
            timeout_seconds=120,
            action="containers.list",
            audit_request={},
        )

    def containers_update(
        self,
        identifier: str,
        *,
        project: str = "",
        dry_run: bool = True,
    ) -> dict[str, Any]:
        return self._node_operation(
            identifier,
            "containers_update",
            {"project": project, "dry_run": bool(dry_run)},
            timeout_seconds=1800,
            action="containers.update",
            audit_request={"project": project, "dry_run": bool(dry_run)},
        )

    def backup_plan(self, identifier: str) -> dict[str, Any]:
        result = self._node_operation(
            identifier,
            "backup_plan",
            {},
            timeout_seconds=180,
            action="backup.plan",
            audit_request={},
        )
        if result.get("ok") and isinstance(result.get("data"), dict):
            result["data"]["max_bytes"] = (
                self.backup_s3.max_bytes if self.backup_s3 else None
            )
            result["data"]["destination_configured"] = self.backup_s3 is not None
            result["data"]["destination_error"] = self.backup_error
        return result

    def backup_create(
        self,
        identifier: str,
        *,
        volume_names: list[str] | None = None,
        bind_paths: list[str] | None = None,
        include_compose: bool = True,
    ) -> dict[str, Any]:
        if self.backup_s3 is None:
            raise StoreError(
                self.backup_error
                or "backup destination is not configured; set REMOTE_MCP_BACKUP_S3_*"
            )
        node = self.store.get_node(identifier)
        if node is None:
            raise StoreError(f"node {identifier!r} not found")
        now = _dt.datetime.now(_dt.timezone.utc)
        backup_id = uuid.uuid4().hex
        object_key = self.backup_s3.object_key(node["name"], backup_id, now)
        upload_url = self.backup_s3.presign_put(object_key, now)
        enc_key, mac_key = derive_backup_keys(self.master_key, backup_id)
        iv_hex = secrets.token_hex(16)
        request_audit = {
            "backup_id": backup_id,
            "object_key": object_key,
            "volumes": volume_names if volume_names is not None else ["*all*"],
            "bind_mounts": bind_paths or [],
            "include_compose": bool(include_compose),
        }
        result = self._node_operation(
            identifier,
            "backup_create",
            {
                "backup_id": backup_id,
                "upload_url": upload_url,
                "enc_key_hex": enc_key,
                "mac_key_hex": mac_key,
                "iv_hex": iv_hex,
                "volume_names": volume_names,
                "bind_paths": bind_paths or [],
                "include_compose": bool(include_compose),
                "max_bytes": self.backup_s3.max_bytes,
                "allow_http": self.backup_s3.scheme != "https",
            },
            timeout_seconds=3600,
            action="backup.create",
            audit_request=request_audit,
        )
        if not result.get("ok"):
            return result
        data = result.get("data") or {}
        saved = self.store.record_backup(
            backup_id=backup_id,
            node_id=node["id"],
            object_key=object_key,
            size_bytes=int(data.get("size_bytes") or 0),
            sha256=str(data.get("sha256") or ""),
            metadata={
                "backup_id": backup_id,
                "node": node["name"],
                "object_key": object_key,
                "volumes": data.get("volumes") or [],
                "bind_mounts": data.get("bind_mounts") or [],
                "compose_projects": data.get("compose_projects") or [],
                "size_bytes": data.get("size_bytes"),
                "sha256": data.get("sha256"),
            },
        )
        return {
            "ok": True,
            "node": node["name"],
            "data": {
                **data,
                "object_key": object_key,
                "backup": saved,
            },
        }

    def backup_restore(self, identifier: str, backup_id: str) -> dict[str, Any]:
        if self.backup_s3 is None:
            raise StoreError(
                self.backup_error
                or "backup destination is not configured; set REMOTE_MCP_BACKUP_S3_*"
            )
        node = self.store.get_node(identifier)
        if node is None:
            raise StoreError(f"node {identifier!r} not found")
        backup = self.store.get_backup(backup_id)
        if backup is None:
            raise StoreError(f"backup {backup_id!r} not found")
        if backup["node_id"] != node["id"]:
            raise StoreError("backup belongs to a different node")
        enc_key, mac_key = derive_backup_keys(self.master_key, backup_id)
        download_url = self.backup_s3.presign_get(backup["object_key"])
        result = self._node_operation(
            identifier,
            "backup_restore",
            {
                "backup_id": backup_id,
                "download_url": download_url,
                "enc_key_hex": enc_key,
                "mac_key_hex": mac_key,
                "allow_http": self.backup_s3.scheme != "https",
            },
            timeout_seconds=3600,
            action="backup.restore",
            audit_request={
                "backup_id": backup_id,
                "object_key": backup["object_key"],
            },
        )
        return result

    def list_backups(self, limit: int = 50) -> list[dict[str, Any]]:
        return self.store.list_backups(limit)

    def handle_agent_result(self, node_id: str, message: dict[str, Any]) -> None:
        request_id = str(message.get("request_id", ""))
        if not request_id:
            return
        with self._pending_lock:
            pending = self._pending.pop(request_id, None)
        if pending is None or pending["node_id"] != node_id:
            LOG.debug("ignoring result for unknown request %s", request_id)
            return
        try:
            pending["queue"].put_nowait(message)
        except queue.Full:
            LOG.warning("result queue full for request %s", request_id)

    # --------------------------------------------------------------- bootstrap

    def installer_script(self, token: str) -> str | None:
        if not valid_token_format(token):
            return None
        token_info = self.store.peek_enrollment_token(token)
        if token_info is None:
            return None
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
            "@@NODE_NAME@@": shlex.quote(token_info["name"]),
            "@@AGENT_VERSION@@": shlex.quote(__version__),
        }
        for key, value in replacements.items():
            template = template.replace(key, value)
        if "@@" in template:
            raise ServerError("installer template has unresolved placeholders")
        return template

    def download(self, token: str, name: str) -> bytes | None:
        if not valid_token_format(token):
            return None
        if self.store.peek_enrollment_token(token) is None:
            return None
        if name == "agent.tar.gz":
            return self.bundle
        if name == "ca.crt":
            return self.ca_bytes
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

    # ----------------------------------------------------------- local control

    def handle_control(self, message: dict[str, Any]) -> dict[str, Any]:
        command = message.get("cmd")
        if command == "ping":
            return {"ok": True, "data": {"pong": True}}
        if command == "status":
            return {"ok": True, "data": self.status()}
        if command == "nodes.list":
            return {"ok": True, "data": self.list_nodes()}
        if command == "nodes.add":
            name = str(message.get("name", ""))
            ttl = int(message.get("ttl_seconds", 900))
            return {"ok": True, "data": self.add_node(name, ttl)}
        if command == "nodes.revoke":
            identifier = str(message.get("node", ""))
            return {"ok": True, "data": self.revoke_node(identifier)}
        if command == "policy.check":
            return {
                "ok": True,
                "data": self.policy_check(str(message.get("command", ""))),
            }
        if command == "exec":
            actor = str(message.get("actor", "cli"))
            if actor not in ("mcp", "cli"):
                actor = "cli"
            result = self.execute_node(
                str(message.get("node", "")),
                str(message.get("command", "")),
                int(message.get("timeout_seconds", 30)),
                actor=actor,
            )
            return {"ok": True, "data": result, "actor": actor}
        if command == "audit.tail":
            return {
                "ok": True,
                "data": self.store.audit_tail(int(message.get("limit", 20))),
            }
        if command == "audit.verify":
            return {"ok": True, "data": self.store.verify_audit_chain()}
        if command == "containers.list":
            return {
                "ok": True,
                "data": self.containers_list(str(message.get("node", ""))),
            }
        if command == "containers.update":
            return {
                "ok": True,
                "data": self.containers_update(
                    str(message.get("node", "")),
                    project=str(message.get("project", "")),
                    dry_run=bool(message.get("dry_run", True)),
                ),
            }
        if command == "backup.plan":
            return {
                "ok": True,
                "data": self.backup_plan(str(message.get("node", ""))),
            }
        if command == "backup.create":
            volumes = message.get("volumes")
            binds = message.get("bind_mounts")
            if volumes is not None and not isinstance(volumes, list):
                raise ValueError("volumes must be a list")
            if binds is not None and not isinstance(binds, list):
                raise ValueError("bind_mounts must be a list")
            return {
                "ok": True,
                "data": self.backup_create(
                    str(message.get("node", "")),
                    volume_names=[str(item) for item in volumes]
                    if volumes is not None
                    else None,
                    bind_paths=[str(item) for item in binds] if binds else [],
                    include_compose=bool(message.get("include_compose", True)),
                ),
            }
        if command == "backup.list":
            return {
                "ok": True,
                "data": self.list_backups(int(message.get("limit", 50))),
            }
        if command == "backup.restore":
            return {
                "ok": True,
                "data": self.backup_restore(
                    str(message.get("node", "")),
                    str(message.get("backup_id", "")),
                ),
            }
        raise ValueError(f"unknown control command {command!r}")
