"""Tests for the lightweight Tethergate web UI server."""

from __future__ import annotations

import json
import urllib.error
import urllib.request

import pytest

from tethergate import __version__
from tethergate.web import WebUiError, WebUiServer


def _response(port: int, path: str, method: str = "GET", body=None, token=None):
    headers = {}
    data = None
    if body is not None:
        data = json.dumps(body).encode("utf-8")
        headers["Content-Type"] = "application/json"
    if token is not None:
        headers["Authorization"] = f"Bearer {token}"
    request = urllib.request.Request(
        f"http://127.0.0.1:{port}{path}",
        data=data,
        headers=headers,
        method=method,
    )
    try:
        with urllib.request.urlopen(request, timeout=5) as response:
            return response.status, dict(response.headers), response.read()
    except urllib.error.HTTPError as exc:
        return exc.code, dict(exc.headers), exc.read()


def _fake_control(payload):
    command = payload["cmd"]
    return {
        "status": {
            "version": "0.3.0",
            "nodes_active": 1,
            "nodes_online": 1,
        },
        "nodes.list": [
            {
                "id": "node-1",
                "name": "node-a",
                "status": "active",
                "online": True,
                "connected_ip": "100.64.0.11",
            }
        ],
        "fleet.list": [
            {
                "id": "flt_test",
                "label": "tailnet",
                "uses": 0,
                "max_uses": 50,
                "valid": True,
            }
        ],
        "access.get": {"default": "deny", "session_grants": []},
        "sessions.list": [],
        "audit.tail": [],
        "audit.verify": {"valid": True, "entries": 0},
        "auto_update.status": {
            "enabled": True,
            "state": "waiting",
            "pending_nodes": ["node-a"],
        },
        "auto_update.pause": {"state": "paused", "paused": True},
        "auto_update.resume": {"state": "waiting", "paused": False},
        "auto_update.run": {"state": "waiting", "paused": False},
        "freeze.get": {"frozen": False},
        "freeze.set": {"frozen": bool(payload.get("frozen"))},
        "nodes.labels": {"name": "node-a", "labels": payload.get("labels", {})},
        "audit.search": {"entries": [], "count": 0, "offset": 0},
        "metrics.get": "tethergate_exec_total{node=\"node-a\"} 1\n",
        "nodes.add": {"command": "curl https://example/install/token"},
        "nodes.revoke": {"node": "node-a"},
        "nodes.reactivate": {"node": "node-a"},
        "nodes.rename": {"node": "node-c"},
        "nodes.retire": {"node": "node-a"},
        "nodes.delete": {"node": "node-a", "deleted": True},
        "nodes.update": {"output": "Updated node-a."},
        "nodes.rollback": {"output": "Rolled back node-a."},
        "nodes.uninstall": {"output": "Uninstalled node-a."},
        "fleet.add": {
            "id": "flt_test",
            "label": "tailnet",
            "command": "curl https://example/fleet/install/token",
        },
        "fleet.revoke": {"id": "flt_test"},
        "fleet.delete": {"id": "flt_test", "deleted": True},
        "sessions.grant": {"session_id": "ses_test"},
        "sessions.revoke": {"session_id": "ses_test"},
        "access.set": {"default": payload.get("mode", "deny")},
    }[command]


def _body(raw: bytes):
    return json.loads(raw.decode("utf-8"))


def test_web_server_validates_bind_and_token(tmp_path):
    with pytest.raises((WebUiError, ValueError)):
        WebUiServer("192.168.1.10", 0, None, tmp_path / "control.sock")
    with pytest.raises((WebUiError, ValueError)):
        WebUiServer("127.0.0.1", 70000, None, tmp_path / "control.sock")
    with pytest.raises(WebUiError):
        WebUiServer("127.0.0.1", 0, None, tmp_path / "control.sock")


def test_authorized_requires_bearer_token(tmp_path):
    server = WebUiServer(
        "127.0.0.1",
        0,
        "secret",
        tmp_path / "control.sock",
        control=_fake_control,
    )
    assert server.authorized("Bearer secret") is True
    assert server.authorized("Bearer wrong") is False
    assert server.authorized("secret") is False


def test_overview_calls_the_expected_control_commands(tmp_path):
    calls = []

    def control(payload):
        calls.append(payload)
        return _fake_control(payload)

    server = WebUiServer(
        "127.0.0.1", 0, "secret", tmp_path / "control.sock", control=control
    )
    result = server.overview()

    assert result["status"]["version"] == "0.3.0"
    assert result["nodes"][0]["name"] == "node-a"
    assert result["nodes"][0]["connected_ip"] == "100.64.0.11"
    assert result["fleet"][0]["id"] == "flt_test"
    assert result["access"]["default"] == "deny"
    assert result["sessions"] == []
    assert result["audit"] == []
    assert result["chain"] == {"valid": True, "entries": 0}
    assert result["auto_update"]["state"] == "waiting"
    assert result["freeze"] == {"frozen": False}
    assert [call["cmd"] for call in calls] == [
        "status",
        "nodes.list",
        "fleet.list",
        "access.get",
        "sessions.list",
        "audit.tail",
        "audit.verify",
        "auto_update.status",
        "freeze.get",
    ]
    assert calls[5]["limit"] == 25


def test_web_http_reads_and_actions(tmp_path):
    calls = []

    def control(payload):
        calls.append(payload)
        return _fake_control(payload)

    server = WebUiServer(
        "127.0.0.1", 0, "secret", tmp_path / "control.sock", control=control
    )
    server.start()
    try:
        status, _, body = _response(server.port, "/api/config")
        assert status == 200
        assert _body(body) == {"auth_required": True, "version": __version__}

        status, _, body = _response(server.port, "/api/overview", token="secret")
        assert status == 200
        overview = _body(body)
        assert overview["nodes"][0]["name"] == "node-a"
        assert overview["chain"]["valid"] is True

        for path, content_type in (
            ("/", "text/html"),
            ("/index.html", "text/html"),
            ("/app.js", "text/javascript"),
            ("/style.css", "text/css"),
            ("/favicon.svg", "image/svg+xml"),
        ):
            status, headers, _ = _response(server.port, path, token="secret")
            assert status == 200
            assert content_type in headers.get("Content-Type", "")

        status, _, _ = _response(server.port, "/missing.js", token="secret")
        assert status == 404

        status, _, body = _response(
            server.port,
            "/api/action",
            method="POST",
            token="secret",
            body={"action": "node.add", "name": "node-a"},
        )
        assert status == 200
        assert _body(body)["data"]["command"].startswith("curl ")
        assert calls[-1] == {"cmd": "nodes.add", "name": "node-a"}

        status, _, body = _response(
            server.port,
            "/api/action",
            method="POST",
            token="secret",
            body={"action": "node.uninstall", "node": "node-a"},
        )
        assert status == 400
        assert "confirm" in _body(body)["error"]

        status, _, body = _response(
            server.port,
            "/api/action",
            method="POST",
            token="secret",
            body={
                "action": "node.uninstall",
                "node": "node-a",
                "confirm": True,
            },
        )
        assert status == 200
        assert calls[-1] == {"cmd": "nodes.uninstall", "node": "node-a"}

        status, _, body = _response(
            server.port,
            "/api/action",
            method="POST",
            token="secret",
            body={"action": "node.delete", "node": "node-a"},
        )
        assert status == 400
        assert "confirm" in _body(body)["error"]

        status, _, body = _response(
            server.port,
            "/api/action",
            method="POST",
            token="secret",
            body={"action": "node.delete", "node": "node-a", "confirm": True},
        )
        assert status == 200
        assert calls[-1] == {"cmd": "nodes.delete", "node": "node-a"}

        status, _, body = _response(
            server.port,
            "/api/action",
            method="POST",
            token="secret",
            body={"action": "fleet.delete", "id": "flt_test"},
        )
        assert status == 400
        assert "confirm" in _body(body)["error"]

        status, _, body = _response(
            server.port,
            "/api/action",
            method="POST",
            token="secret",
            body={"action": "fleet.delete", "id": "flt_test", "confirm": True},
        )
        assert status == 200
        assert calls[-1] == {"cmd": "fleet.delete", "id": "flt_test"}

        status, _, body = _response(
            server.port,
            "/api/action",
            method="POST",
            token="secret",
            body={"action": "auto_update.pause", "reason": "testing"},
        )
        assert status == 200
        assert calls[-1] == {"cmd": "auto_update.pause", "reason": "testing"}

        status, _, body = _response(
            server.port,
            "/api/action",
            method="POST",
            token="secret",
            body={"action": "auto_update.resume"},
        )
        assert status == 200
        assert calls[-1] == {"cmd": "auto_update.resume"}

        status, _, body = _response(
            server.port,
            "/api/action",
            method="POST",
            token="secret",
            body={"action": "auto_update.run"},
        )
        assert status == 400
        assert "confirm" in _body(body)["error"]

        status, _, body = _response(
            server.port,
            "/api/action",
            method="POST",
            token="secret",
            body={"action": "auto_update.run", "confirm": True},
        )
        assert status == 200
        assert calls[-1] == {"cmd": "auto_update.run", "confirm": True}

        status, _, body = _response(
            server.port,
            "/api/action",
            method="POST",
            token="secret",
            body={"action": "unknown"},
        )
        assert status == 400
        assert "unknown action" in _body(body)["error"]
    finally:
        server.stop()


def test_opencode_session_proxy_requires_auth_and_returns_options(tmp_path):
    calls = []

    def opencode(limit):
        calls.append(limit)
        return [{"id": "ses_one", "title": "One"}]

    server = WebUiServer(
        "127.0.0.1",
        0,
        "secret",
        tmp_path / "control.sock",
        control=_fake_control,
        opencode=opencode,
    )
    server.start()
    try:
        status, _, body = _response(server.port, "/api/opencode/sessions")
        assert status == 401
        assert "authentication" in _body(body)["error"]

        status, _, body = _response(
            server.port, "/api/opencode/sessions", token="secret"
        )
        assert status == 200
        assert _body(body) == {"sessions": [{"id": "ses_one", "title": "One"}]}
        assert calls == [200]
    finally:
        server.stop()


def test_opencode_session_proxy_reports_missing_password(tmp_path):
    server = WebUiServer(
        "127.0.0.1",
        0,
        "secret",
        tmp_path / "control.sock",
        control=_fake_control,
        opencode_password=None,
    )
    server.start()
    try:
        status, _, body = _response(
            server.port, "/api/opencode/sessions", token="secret"
        )
        assert status == 502
        assert "password" in _body(body)["error"]
    finally:
        server.stop()


def test_web_http_auth_guard(tmp_path):
    server = WebUiServer(
        "127.0.0.1",
        0,
        "secret",
        tmp_path / "control.sock",
        control=_fake_control,
    )
    server.start()
    try:
        status, _, body = _response(server.port, "/api/config")
        assert status == 200
        assert _body(body)["auth_required"] is True

        status, _, _ = _response(server.port, "/")
        assert status == 200

        status, _, body = _response(server.port, "/api/overview")
        assert status == 401
        assert "authentication" in _body(body)["error"]

        status, _, _ = _response(
            server.port, "/api/overview", token="wrong"
        )
        assert status == 401

        status, _, body = _response(
            server.port, "/api/overview", token="secret"
        )
        assert status == 200
        assert _body(body)["status"]["version"] == "0.3.0"

        status, _, _ = _response(server.port, "/healthz")
        assert status == 200
    finally:
        server.stop()


def test_web_server_binds_ipv6_loopback_when_available(tmp_path):
    try:
        server = WebUiServer(
            "::1",
            0,
            "secret",
            tmp_path / "control.sock",
            control=_fake_control,
        )
    except OSError:
        pytest.skip("IPv6 loopback is not available")
    server.start()
    try:
        assert server.port > 0
    finally:
        server.stop()


def test_web_action_matrix_for_node_reset_retire_and_revoke(tmp_path):
    calls = []

    def control(payload):
        calls.append(payload)
        return {"ok": True}

    server = WebUiServer(
        "127.0.0.1", 0, "secret", tmp_path / "control.sock", control=control
    )
    server.start()
    try:
        status, _, body = _response(
            server.port,
            "/api/action",
            method="POST",
            token="secret",
            body={"action": "node.retire", "node": "node-a"},
        )
        assert status == 400
        assert "confirm" in _body(body)["error"]

        for action, expected in (
            ("node.retire", "nodes.retire"),
            ("node.reset", "nodes.reactivate"),
            ("node.revoke", "nodes.revoke"),
        ):
            status, _, _ = _response(
                server.port,
                "/api/action",
                method="POST",
                token="secret",
                body={"action": action, "node": "node-a", "confirm": True},
            )
            assert status == 200
            assert calls[-1] == {"cmd": expected, "node": "node-a"}
    finally:
        server.stop()


def test_web_freeze_labels_and_audit_search(tmp_path):
    calls = []

    def control(payload):
        calls.append(payload)
        return _fake_control(payload)

    server = WebUiServer(
        "127.0.0.1", 0, "secret", tmp_path / "control.sock", control=control
    )
    server.start()
    try:
        status, _, body = _response(
            server.port,
            "/api/action",
            method="POST",
            token="secret",
            body={"action": "freeze.set", "frozen": True, "reason": "maintenance"},
        )
        assert status == 200
        assert _body(body)["data"]["frozen"] is True
        assert calls[-1] == {
            "cmd": "freeze.set",
            "frozen": True,
            "reason": "maintenance",
        }
        status, _, body = _response(
            server.port,
            "/api/action",
            method="POST",
            token="secret",
            body={"action": "node.labels", "node": "node-a", "labels": {"role": "web"}},
        )
        assert status == 200
        assert _body(body)["data"]["labels"] == {"role": "web"}
        status, _, body = _response(
            server.port, "/api/audit/search?node=node-a&limit=5", token="secret"
        )
        assert status == 200
        assert _body(body)["count"] == 0
        assert calls[-1] == {"cmd": "audit.search", "node": "node-a", "limit": 5}
        status, _, _ = _response(server.port, "/api/metrics", token="secret")
        assert status == 200
    finally:
        server.stop()


def test_web_session_grant_forwards_file_nodes(tmp_path):
    calls = []

    def control(payload):
        calls.append(payload)
        return _fake_control(payload)

    server = WebUiServer(
        "127.0.0.1", 0, "secret", tmp_path / "control.sock", control=control
    )
    server.start()
    try:
        status, _, _ = _response(
            server.port,
            "/api/action",
            method="POST",
            token="secret",
            body={
                "action": "session.grant",
                "session_id": "ses_file-web",
                "nodes": ["node-a"],
                "file_nodes": ["node-a"],
                "ttl_seconds": 0,
            },
        )
        assert status == 200
        assert calls[-1]["file_nodes"] == ["node-a"]

        status, _, _ = _response(
            server.port,
            "/api/action",
            method="POST",
            token="secret",
            body={
                "action": "session.grant",
                "session_id": "ses_file-web",
                "nodes": ["node-a"],
            },
        )
        assert status == 200
        assert calls[-1]["file_nodes"] is None

        status, _, _ = _response(
            server.port,
            "/api/action",
            method="POST",
            token="secret",
            body={
                "action": "session.grant",
                "session_id": "ses_file-web",
                "nodes": ["node-a"],
                "file_nodes": [],
            },
        )
        assert status == 200
        assert calls[-1]["file_nodes"] == []
    finally:
        server.stop()


def test_web_session_revoke_requires_actual_revocation(tmp_path):
    calls = []

    def control(payload):
        calls.append(payload)
        return {"revoked": False}

    server = WebUiServer(
        "127.0.0.1", 0, "secret", tmp_path / "control.sock", control=control
    )
    server.start()
    try:
        status, _, body = _response(
            server.port,
            "/api/action",
            method="POST",
            token="secret",
            body={"action": "session.revoke", "session_id": "ses_missing"},
        )
        assert status == 400
        assert "no grant exists" in _body(body)["error"]
        assert calls == [{"cmd": "sessions.revoke", "session_id": "ses_missing"}]
    finally:
        server.stop()


def test_web_file_put_accepts_an_empty_payload(tmp_path):
    import hashlib

    calls = []

    def control(payload):
        calls.append(payload)
        return {"ok": True, "path": payload["path"], "size": 0}

    server = WebUiServer(
        "127.0.0.1", 0, "secret", tmp_path / "control.sock", control=control
    )
    server.start()
    try:
        status, _, _ = _response(
            server.port,
            "/api/action",
            method="POST",
            token="secret",
            body={
                "action": "file.put",
                "node": "node-a",
                "path": "/tmp/empty.txt",
                "content_base64": "",
            },
        )
        assert status == 200
        assert calls[-1]["content"] == ""
        assert calls[-1]["sha256"] == hashlib.sha256(b"").hexdigest()
    finally:
        server.stop()
