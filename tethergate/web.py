"""Small, dependency-free admin UI for Tethergate.

The web UI is deliberately separate from the node-facing HTTPS listener. It
speaks to the daemon over the existing admin Unix socket, so it cannot widen the
node protocol or mint access by itself. It is disabled unless ``TETHER_WEB_PORT``
is set, and a non-loopback bind requires an explicit bearer token.
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import json
import logging
import socket
import threading
import urllib.error
import urllib.request
from http import HTTPStatus
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any, Callable
from urllib.parse import parse_qs, urlencode, urlsplit

from . import __version__
from .client import ControlError, control_data
from .netutil import AddressPolicyError, validate_bind, validate_port

LOG = logging.getLogger("tethergate.web")
MAX_BODY = 1024 * 1024
ASSET_DIR = Path(__file__).with_name("webui")
ASSETS = {
    "/": ("index.html", "text/html; charset=utf-8"),
    "/index.html": ("index.html", "text/html; charset=utf-8"),
    "/app.js": ("app.js", "text/javascript; charset=utf-8"),
    "/style.css": ("style.css", "text/css; charset=utf-8"),
    "/favicon.svg": ("favicon.svg", "image/svg+xml"),
}
DESTRUCTIVE = {"node.delete", "node.uninstall", "node.retire"}


class WebUiError(RuntimeError):
    """Raised when the web UI cannot be configured."""


class WebUiServer:
    """A loopback/private HTTP UI backed by the admin control socket."""

    def __init__(
        self,
        bind: str,
        port: int,
        token: str | None,
        socket_path: Path,
        capability: str | None = None,
        control: Callable[..., Any] | None = None,
        opencode_url: str = "http://127.0.0.1:4096",
        opencode_username: str = "opencode",
        opencode_password: str | None = None,
        opencode: Callable[[int], list[dict[str, Any]]] | None = None,
    ) -> None:
        try:
            self.bind = validate_bind(bind)
            self.port = validate_port(port, allow_zero=True)
            self.opencode_url = _opencode_url(opencode_url)
        except (AddressPolicyError, ValueError) as exc:
            raise WebUiError(str(exc)) from exc
        self.token = token or None
        if self.token is None:
            raise WebUiError("a web token is required when the web UI is enabled")
        self.socket_path = Path(socket_path)
        self.capability = capability or None
        self._injected_control = control is not None
        self._control = control or self._control_socket
        self.opencode_username = opencode_username.strip()
        self.opencode_password = opencode_password or None
        self._opencode = opencode
        self.httpd = _ThreadingWebServer((self.bind, self.port), _WebHandler, self)
        self.port = int(self.httpd.server_address[1])
        self._thread: threading.Thread | None = None

    def start(self) -> None:
        if self._thread is not None:
            return
        self._thread = threading.Thread(
            target=self.httpd.serve_forever,
            name="tethergate-web",
            daemon=True,
        )
        self._thread.start()
        LOG.info("tethergate web ui listening on %s:%s", self.bind, self.port)

    def stop(self) -> None:
        thread, self._thread = self._thread, None
        try:
            self.httpd.shutdown()
        except Exception:  # noqa: BLE001 - shutdown is best-effort
            pass
        try:
            self.httpd.server_close()
        except Exception:  # noqa: BLE001 - close is best-effort
            pass
        if thread is not None:
            thread.join(timeout=3)

    def _control_socket(
        self, payload: dict[str, Any], timeout: float = 60.0
    ) -> Any:
        return control_data(
            payload,
            socket_path=str(self.socket_path),
            timeout=timeout,
        )

    def control(self, cmd: str, *, timeout: float = 60.0, **fields: Any) -> Any:
        payload: dict[str, Any] = {"cmd": cmd, **fields}
        if self.capability:
            payload["capability"] = self.capability
        if self._injected_control:
            return self._control(payload)
        return self._control(payload, timeout=timeout)

    def overview(self) -> dict[str, Any]:
        return {
            "status": self.control("status"),
            "nodes": self.control("nodes.list"),
            "fleet": self.control("fleet.list"),
            "access": self.control("access.get"),
            "sessions": self.control("sessions.list"),
            "audit": self.control("audit.tail", limit=25),
            "chain": self.control("audit.verify"),
            "auto_update": self.control("auto_update.status"),
            "freeze": self.control("freeze.get"),
        }

    def opencode_sessions(self, limit: int = 200) -> list[dict[str, Any]]:
        if self._opencode is not None:
            return self._opencode(limit)
        if not self.opencode_password:
            raise WebUiError("OpenCode password is not configured")
        query = urlencode({"limit": max(1, min(limit, 500)), "order": "desc"})
        request = urllib.request.Request(
            f"{self.opencode_url}/api/session?{query}",
            headers={"Accept": "application/json"},
        )
        credentials = base64.b64encode(
            f"{self.opencode_username}:{self.opencode_password}".encode()
        ).decode()
        request.add_header("Authorization", f"Basic {credentials}")
        try:
            with urllib.request.urlopen(request, timeout=10) as response:
                body = response.read(2 * 1024 * 1024)
        except urllib.error.HTTPError as exc:
            if exc.code in (401, 403):
                raise WebUiError("OpenCode rejected the configured credentials") from exc
            raise WebUiError(f"OpenCode session request failed ({exc.code})") from exc
        except (urllib.error.URLError, TimeoutError) as exc:
            raise WebUiError("OpenCode is not reachable") from exc
        try:
            payload = json.loads(body)
        except ValueError as exc:
            raise WebUiError("OpenCode returned an invalid response") from exc
        rows = payload.get("data") if isinstance(payload, dict) else None
        if not isinstance(rows, list):
            raise WebUiError("OpenCode returned an invalid session list")
        sessions: list[dict[str, Any]] = []
        for row in rows:
            if not isinstance(row, dict):
                continue
            session = _session_row(row)
            if session:
                sessions.append(session)
        return sessions

    def authorized(self, header: str | None) -> bool:
        if self.token is None:
            return True
        if not header or not header.startswith("Bearer "):
            return False
        supplied = header[len("Bearer ") :].strip()
        return hmac.compare_digest(supplied, self.token)


class _ThreadingWebServer(ThreadingHTTPServer):
    daemon_threads = True
    allow_reuse_address = True

    def __init__(self, address: tuple[str, int], handler: type[BaseHTTPRequestHandler], app: WebUiServer):
        self.app = app
        self.address_family = socket.AF_INET6 if ":" in address[0] else socket.AF_INET
        super().__init__(address, handler)


class _WebHandler(BaseHTTPRequestHandler):
    server_version = "tethergate-web"
    protocol_version = "HTTP/1.1"

    @property
    def app(self) -> WebUiServer:
        return self.server.app  # type: ignore[attr-defined]

    def log_message(self, fmt: str, *args: Any) -> None:
        LOG.info("web %s", fmt % args)

    def send_error(self, code: int, message: str | None = None, explain: str | None = None) -> None:
        self._send_error(code, message or "request failed")

    def _send_error(self, code: int, message: str) -> None:
        self._send(code, json.dumps({"error": message}).encode(), "application/json")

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
        self.send_header("X-Frame-Options", "DENY")
        self.send_header(
            "Content-Security-Policy",
            "default-src 'self'; script-src 'self'; style-src 'self'; "
            "img-src 'self' data:; connect-src 'self'; base-uri 'none'; "
            "form-action 'self'; frame-ancestors 'none'",
        )
        for key, value in (extra or {}).items():
            self.send_header(key, value)
        self.send_header("Connection", "close")
        self.end_headers()
        try:
            self.wfile.write(body)
        except (BrokenPipeError, ConnectionResetError):
            pass
        self.close_connection = True

    def _json(self, status: int, payload: Any) -> None:
        self._send(
            status,
            json.dumps(payload, sort_keys=True, separators=(",", ":")).encode(),
            "application/json; charset=utf-8",
        )

    def _authorized(self) -> bool:
        if self.app.authorized(self.headers.get("Authorization")):
            return True
        self._json(HTTPStatus.UNAUTHORIZED, {"error": "authentication required"})
        return False

    def _asset(self, path: str) -> None:
        name, content_type = ASSETS[path]
        try:
            body = (ASSET_DIR / name).read_bytes()
        except OSError:
            self._json(HTTPStatus.NOT_FOUND, {"error": "not found"})
            return
        self._send(HTTPStatus.OK, body, content_type)

    def do_GET(self) -> None:  # noqa: N802 - stdlib handler API
        path = urlsplit(self.path).path
        if path in ("/healthz", "/health"):
            self._json(HTTPStatus.OK, {"ok": True, "service": "tethergate-web", "version": __version__})
            return
        if path == "/api/config":
            self._json(
                HTTPStatus.OK,
                {"auth_required": self.app.token is not None, "version": __version__},
            )
            return
        if path == "/api/overview":
            if not self._authorized():
                return
            try:
                self._json(HTTPStatus.OK, self.app.overview())
            except ControlError as exc:
                self._json(HTTPStatus.BAD_GATEWAY, {"error": str(exc)})
            except Exception as exc:  # noqa: BLE001 - map daemon failures to HTTP
                LOG.warning("web overview failed: %s", exc)
                self._json(HTTPStatus.BAD_GATEWAY, {"error": "control request failed"})
            return
        if path == "/api/audit/search":
            if not self._authorized():
                return
            query = parse_qs(urlsplit(self.path).query)
            fields: dict[str, Any] = {}
            for key in ("node", "session_id", "actor", "action", "outcome"):
                if query.get(key):
                    fields[key] = query[key][0]
            for key in ("since", "until", "limit", "offset"):
                if query.get(key):
                    try:
                        fields[key] = int(query[key][0])
                    except ValueError:
                        self._json(HTTPStatus.BAD_REQUEST, {"error": f"{key} must be an integer"})
                        return
            try:
                self._json(
                    HTTPStatus.OK,
                    self.app.control("audit.search", timeout=90, **fields),
                )
            except ControlError as exc:
                self._json(HTTPStatus.BAD_GATEWAY, {"error": str(exc)})
            return
        if path == "/api/metrics":
            if not self._authorized():
                return
            try:
                text = self.app.control("metrics.get")
            except ControlError as exc:
                self._json(HTTPStatus.BAD_GATEWAY, {"error": str(exc)})
                return
            self._send(HTTPStatus.OK, str(text).encode(), "text/plain; charset=utf-8")
            return
        if path == "/api/opencode/sessions":
            if not self._authorized():
                return
            try:
                sessions = self.app.opencode_sessions()
            except WebUiError as exc:
                self._json(HTTPStatus.BAD_GATEWAY, {"error": str(exc)})
            except Exception as exc:  # noqa: BLE001 - map proxy failures to HTTP
                LOG.warning("web opencode session lookup failed: %s", exc)
                self._json(HTTPStatus.BAD_GATEWAY, {"error": "OpenCode request failed"})
            else:
                self._json(HTTPStatus.OK, {"sessions": sessions})
            return
        if path in ASSETS:
            self._asset(path)
            return
        self._json(HTTPStatus.NOT_FOUND, {"error": "not found"})

    def do_POST(self) -> None:  # noqa: N802 - stdlib handler API
        if urlsplit(self.path).path != "/api/action":
            self._json(HTTPStatus.NOT_FOUND, {"error": "not found"})
            return
        if not self._authorized():
            return
        try:
            length = int(self.headers.get("Content-Length", "0"))
        except ValueError:
            self._json(HTTPStatus.BAD_REQUEST, {"error": "invalid content length"})
            return
        if length < 0 or length > MAX_BODY:
            self._json(HTTPStatus.REQUEST_ENTITY_TOO_LARGE, {"error": "request too large"})
            return
        try:
            payload = json.loads(self.rfile.read(length) or b"{}")
        except (ValueError, json.JSONDecodeError):
            self._json(HTTPStatus.BAD_REQUEST, {"error": "invalid JSON"})
            return
        if not isinstance(payload, dict):
            self._json(HTTPStatus.BAD_REQUEST, {"error": "JSON object required"})
            return
        action = payload.get("action")
        try:
            result = self._action(action, payload)
        except (ValueError, KeyError, TypeError) as exc:
            self._json(HTTPStatus.BAD_REQUEST, {"error": str(exc) or "invalid action"})
            return
        except ControlError as exc:
            self._json(HTTPStatus.BAD_GATEWAY, {"error": str(exc)})
            return
        except Exception as exc:  # noqa: BLE001 - map daemon failures to HTTP
            LOG.warning("web action %r failed: %s", action, exc)
            self._json(HTTPStatus.BAD_GATEWAY, {"error": "control request failed"})
            return
        self._json(HTTPStatus.OK, {"ok": True, "data": result})

    def _action(self, action: Any, payload: dict[str, Any]) -> Any:
        if not isinstance(action, str):
            raise ValueError("action is required")
        if action == "node.add":
            return self.app.control("nodes.add", name=_text(payload.get("name"), "name", required=True))
        if action == "node.rename":
            return self.app.control(
                "nodes.rename",
                node=_text(payload.get("node"), "node", required=True),
                name=_text(payload.get("name"), "name", required=True),
            )
        if action in {
            "node.delete",
            "node.revoke",
            "node.reset",
            "node.retire",
            "node.update",
            "node.rollback",
            "node.uninstall",
        }:
            if action in DESTRUCTIVE and payload.get("confirm") is not True:
                raise ValueError(f"{action} requires confirm: true")
            cmd = "nodes.reactivate" if action == "node.reset" else f"nodes.{action.split('.', 1)[1]}"
            timeout = 130 if action in {
                "node.update",
                "node.rollback",
                "node.uninstall",
            } else 60
            return self.app.control(
                cmd,
                node=_text(payload.get("node"), "node", required=True),
                timeout=timeout,
            )
        if action == "fleet.add":
            fields: dict[str, Any] = {
                "label": _text(payload.get("label"), "label", required=False),
                "max_uses": _int(payload.get("max_uses"), "max_uses", default=50, low=1, high=1000),
                "ttl_seconds": _int(payload.get("ttl_seconds"), "ttl_seconds", default=3600, low=60, high=86400),
            }
            return self.app.control("fleet.add", **fields)
        if action == "fleet.revoke":
            return self.app.control("fleet.revoke", id=_text(payload.get("id"), "id", required=True))
        if action == "fleet.delete":
            if payload.get("confirm") is not True:
                raise ValueError("fleet.delete requires confirm: true")
            return self.app.control("fleet.delete", id=_text(payload.get("id"), "id", required=True))
        if action == "session.grant":
            nodes = _text_list(payload.get("nodes"))
            file_nodes = (
                _text_list(payload.get("file_nodes"))
                if "file_nodes" in payload
                else None
            )
            labels = payload.get("labels") or None
            if labels is not None and not isinstance(labels, dict):
                raise ValueError("labels must be an object")
            all_nodes = payload.get("all_nodes") is True
            if not all_nodes and not nodes and not labels:
                raise ValueError("nodes, labels, or all_nodes is required")
            return self.app.control(
                "sessions.grant",
                session_id=_text(payload.get("session_id"), "session_id", required=True),
                nodes=nodes,
                labels={str(k): str(v) for k, v in labels.items()} if labels else None,
                all_nodes=all_nodes,
                file_nodes=file_nodes,
                ttl_seconds=_int(payload.get("ttl_seconds"), "ttl_seconds", default=0, low=0, high=31536000),
                label=_text(payload.get("label"), "label", required=False),
            )
        if action == "session.revoke":
            revoked = self.app.control(
                "sessions.revoke",
                session_id=_text(payload.get("session_id"), "session_id", required=True),
            )
            if revoked.get("revoked") is not True:
                raise ValueError("no grant exists for that session")
            return revoked
        if action == "default.set":
            mode = _text(payload.get("mode"), "mode", required=True)
            if mode not in ("deny", "all"):
                raise ValueError("mode must be deny or all")
            if mode == "all" and payload.get("confirm") is not True:
                raise ValueError("default all requires confirm: true")
            return self.app.control("access.set", mode=mode, confirm=True)
        if action == "node.labels":
            labels = payload.get("labels")
            if not isinstance(labels, dict):
                raise ValueError("labels must be an object")
            return self.app.control(
                "nodes.labels",
                node=_text(payload.get("node"), "node", required=True),
                labels={str(key): str(value) for key, value in labels.items()},
            )
        if action == "freeze.set":
            frozen = payload.get("frozen")
            if not isinstance(frozen, bool):
                raise ValueError("frozen must be a boolean")
            return self.app.control(
                "freeze.set",
                frozen=frozen,
                reason=_text(payload.get("reason"), "reason", required=False),
            )
        if action == "bulk.exec":
            nodes = _text_list(payload.get("nodes"))
            labels = payload.get("labels") or None
            if labels is not None and not isinstance(labels, dict):
                raise ValueError("labels must be an object")
            if not nodes and not labels:
                raise ValueError("nodes or labels is required")
            return self.app.control(
                "bulk.exec",
                actor="cli",
                nodes=nodes,
                labels={str(k): str(v) for k, v in labels.items()} if labels else None,
                command=_text(payload.get("command"), "command", required=True),
                timeout_seconds=_int(
                    payload.get("timeout_seconds"),
                    "timeout_seconds",
                    default=30,
                    low=1,
                    high=300,
                ),
                timeout=360,
            )
        if action == "file.get":
            return self.app.control(
                "file.get",
                actor="cli",
                node=_text(payload.get("node"), "node", required=True),
                path=_text(payload.get("path"), "path", required=True),
                timeout=90,
            )
        if action == "file.put":
            raw_content = payload.get("content_base64")
            if not isinstance(raw_content, str):
                raise ValueError("content_base64 is required")
            content = raw_content.strip()
            checksum = _text(payload.get("sha256"), "sha256", required=False)
            if not checksum:
                try:
                    checksum = hashlib.sha256(base64.b64decode(content)).hexdigest()
                except (ValueError, TypeError) as exc:
                    raise ValueError("content_base64 is invalid") from exc
            return self.app.control(
                "file.put",
                actor="cli",
                node=_text(payload.get("node"), "node", required=True),
                path=_text(payload.get("path"), "path", required=True),
                content=content,
                sha256=checksum,
                mode=_int(payload.get("mode"), "mode", default=0o600, low=0o600, high=0o644),
                timeout=90,
            )
        if action == "audit.verify":
            return self.app.control("audit.verify")
        if action == "auto_update.pause":
            return self.app.control(
                "auto_update.pause",
                reason=_text(payload.get("reason"), "reason", required=False),
            )
        if action == "auto_update.resume":
            return self.app.control("auto_update.resume")
        if action == "auto_update.run":
            if payload.get("confirm") is not True:
                raise ValueError("auto_update.run requires confirm: true")
            return self.app.control("auto_update.run", confirm=True)
        raise ValueError(f"unknown action {action!r}")


def _opencode_url(value: str) -> str:
    value = value.strip().rstrip("/")
    parts = urlsplit(value)
    if parts.scheme not in ("http", "https") or not parts.hostname:
        raise ValueError("OpenCode URL must be an http(s) URL")
    if parts.username or parts.password:
        raise ValueError("OpenCode URL must not contain credentials")
    return value


def _session_row(row: dict[str, Any]) -> dict[str, Any]:
    session_id = row.get("id")
    if not isinstance(session_id, str) or not session_id:
        return {}
    location = row.get("location") if isinstance(row.get("location"), dict) else {}
    timing = row.get("time") if isinstance(row.get("time"), dict) else {}
    title = row.get("title")
    return {
        "id": session_id,
        "title": str(title)[:240] if title else "(untitled)",
        "agent": str(row.get("agent", "")),
        "parentID": str(row.get("parentID", "")) if row.get("parentID") else "",
        "directory": str(location.get("directory", "")),
        "updated": timing.get("updated") or timing.get("created"),
    }


def _text(value: Any, name: str, *, required: bool) -> str:
    if value is None:
        if required:
            raise ValueError(f"{name} is required")
        return ""
    if not isinstance(value, str):
        raise ValueError(f"{name} must be a string")
    value = value.strip()
    if required and not value:
        raise ValueError(f"{name} is required")
    return value


def _text_list(value: Any) -> list[str]:
    if value is None:
        return []
    if not isinstance(value, list) or any(not isinstance(item, str) for item in value):
        raise ValueError("nodes must be a list of strings")
    return [item.strip() for item in value if item.strip()]


def _int(value: Any, name: str, *, default: int, low: int, high: int) -> int:
    if value is None:
        return default
    if isinstance(value, bool) or not isinstance(value, int):
        raise ValueError(f"{name} must be an integer")
    if value < low or value > high:
        raise ValueError(f"{name} must be between {low} and {high}")
    return value
