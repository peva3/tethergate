import json

import pytest

from tethergate import mcp


def _process(payload):
    return mcp._process(json.dumps(payload).encode())


def test_initialize_negotiates_a_supported_version():
    response = _process(
        {
            "jsonrpc": "2.0",
            "id": 1,
            "method": "initialize",
            "params": {"protocolVersion": "2099-01-01"},
        }
    )
    assert response["result"]["protocolVersion"] == mcp.PROTOCOL_VERSION
    assert response["result"]["serverInfo"]["name"] == "tethergate"


def test_batch_with_only_notifications_has_no_response():
    response = _process(
        [{"jsonrpc": "2.0", "method": "notifications/initialized"}]
    )
    assert response is None


def test_batch_reports_invalid_members():
    response = _process(
        [
            {"jsonrpc": "2.0", "id": 1, "method": "ping"},
            "not-an-object",
        ]
    )
    assert response[0]["result"] == {}
    assert response[1]["error"]["code"] == -32600


def test_oversized_timeout_is_rejected_not_crashed():
    response = _process(
        {
            "jsonrpc": "2.0",
            "id": 1,
            "method": "tools/call",
            "params": {
                "name": "remote_node_exec",
                "arguments": {
                    "node": "node",
                    "command": "true",
                    "timeout_seconds": 1e999,
                },
            },
        }
    )
    assert response["result"]["isError"] is True
    assert "integer" in response["result"]["content"][0]["text"]


def test_boolean_limit_is_rejected():
    response = _process(
        {
            "jsonrpc": "2.0",
            "id": 1,
            "method": "tools/call",
            "params": {
                "name": "remote_audit_tail",
                "arguments": {"limit": True},
            },
        }
    )
    assert response["result"]["isError"] is True


def test_shutdown_sets_exit_flag():
    mcp._SHUTDOWN = False
    response = _process(
        {"jsonrpc": "2.0", "id": 1, "method": "shutdown"}
    )
    assert response["result"] is None
    assert mcp._SHUTDOWN is True
    mcp._SHUTDOWN = False


def test_oversized_request_is_rejected(monkeypatch, capsys):
    class Input:
        def __init__(self):
            self.lines = [
                b"{" + b" " * (mcp.MAX_REQUEST_BYTES + 1),
                b"",
            ]

        def readline(self, _limit):
            return self.lines.pop(0) if self.lines else b""

    monkeypatch.setattr(mcp.sys, "stdin", type("In", (), {"buffer": Input()})())
    assert mcp.serve_stdio() == 0
    error = json.loads(capsys.readouterr().out)
    assert error["error"]["code"] == -32600


@pytest.mark.parametrize("value", [float("inf"), float("-inf")])
def test_infinite_timeout_is_rejected(value):
    response = _process(
        {
            "jsonrpc": "2.0",
            "id": 1,
            "method": "tools/call",
            "params": {
                "name": "remote_node_exec",
                "arguments": {
                    "node": "node",
                    "command": "true",
                    "timeout_seconds": value,
                },
            },
        }
    )
    assert response["result"]["isError"] is True


def test_bulk_exec_reports_error_when_every_node_is_denied(monkeypatch):
    monkeypatch.setattr(
        mcp,
        "_control",
        lambda payload, timeout: {
            "command": "id",
            "count": 1,
            "results": [{"node": "node-a", "allowed": False, "reason": "denied"}],
        },
    )
    result = mcp._call_tool(
        "remote_bulk_exec", {"nodes": ["node-a"], "command": "id"}, "ses_test"
    )
    assert result["isError"] is True


def test_file_get_failure_is_a_tool_error(monkeypatch):
    monkeypatch.setattr(
        mcp,
        "_control",
        lambda payload, timeout: {"ok": False, "error": "protected path"},
    )
    result = mcp._call_tool(
        "remote_get_file", {"node": "node-a", "path": "/etc/shadow"}, "ses_test"
    )
    assert result["isError"] is True


def test_file_tools_surface_the_per_node_permission_error(monkeypatch):
    seen = {}

    def control(payload, timeout):
        seen.update(payload)
        return {
            "ok": False,
            "error": (
                "file transfer is not enabled for node node-a; "
                "enable it on the Sessions page"
            ),
        }

    monkeypatch.setattr(mcp, "_control", control)
    for tool, arguments in (
        ("remote_get_file", {"node": "node-a", "path": "/tmp/note.txt"}),
        (
            "remote_put_file",
            {
                "node": "node-a",
                "path": "/tmp/note.txt",
                "content_base64": "aGk=",
                "sha256": "0" * 64,
                "mode": 0o600,
            },
        ),
    ):
        result = mcp._call_tool(tool, arguments, "ses_test")
        assert result["isError"] is True
        assert "not enabled" in result["content"][0]["text"]
        assert seen["actor"] == "mcp"
        assert seen["session_id"] == "ses_test"


def test_put_file_accepts_an_empty_payload(monkeypatch):
    seen = {}

    def control(payload, timeout):
        seen.update(payload)
        return {"ok": True, "size": 0, "sha256": "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"}

    monkeypatch.setattr(mcp, "_control", control)
    result = mcp._call_tool(
        "remote_put_file",
        {
            "node": "node-a",
            "path": "/tmp/empty.txt",
            "content_base64": "",
            "sha256": "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
            "mode": 0o600,
        },
        "ses_test",
    )
    assert result.get("isError") is not True
    assert seen["content"] == ""
