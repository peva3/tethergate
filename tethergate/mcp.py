"""MCP stdio bridge.

OpenCode launches this process inside the daemon container. It speaks MCP over
stdin/stdout and forwards tool calls over the MCP-only Unix socket. It exposes no
enrollment, revocation, update, or uninstall tools: those are operator-only actions.
"""

from __future__ import annotations

import json
import logging
import os
import sys
from typing import Any

from . import __version__
from .client import ControlError, control_data

LOG = logging.getLogger("tethergate.mcp")
DEFAULT_MCP_SOCKET = "/run/tethergate/mcp.sock"


def _control(payload: dict[str, Any], *, timeout: float = 15) -> Any:
    return control_data(
        payload,
        socket_path=os.environ.get("TETHER_MCP_SOCKET", DEFAULT_MCP_SOCKET),
        timeout=timeout,
    )


PROTOCOL_VERSION = "2024-11-05"
SUPPORTED_PROTOCOL_VERSIONS = {"2024-11-05", "2025-03-26", "2025-06-18"}
MAX_REQUEST_BYTES = 2 * 1024 * 1024
_SHUTDOWN = False

def _annotations(
    title: str,
    *,
    read_only: bool,
    destructive: bool,
    idempotent: bool,
    open_world: bool = False,
) -> dict[str, Any]:
    return {
        "title": title,
        "readOnlyHint": read_only,
        "destructiveHint": destructive,
        "idempotentHint": idempotent,
        "openWorldHint": open_world,
    }


TOOLS: list[dict[str, Any]] = [
    {
        "name": "remote_list_nodes",
        "annotations": _annotations(
            "List remote nodes",
            read_only=True,
            destructive=False,
            idempotent=True,
        ),
        "description": (
            "List the remote nodes granted to this OpenCode session, including "
            "online state, hostname, agent version, and last-seen time. Returns "
            "an error when the session has no grant."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {},
            "additionalProperties": False,
        },
    },
    {
        "name": "remote_node_exec",
        "annotations": _annotations(
            "Run a remote command",
            read_only=False,
            destructive=True,
            idempotent=False,
            open_world=True,
        ),
        "description": (
            "Run a command as root on one node granted to this OpenCode session. "
            "Commands are executed without a shell and are subject to an "
            "immutable safety policy; destructive disk/system operations are "
            "refused. Returns stdout, stderr, exit code, and timeout/truncation "
            "flags."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "node": {
                    "type": "string",
                    "description": "Enrolled node name or id.",
                },
                "command": {
                    "type": "string",
                    "description": "Command line to run (argv, no shell).",
                },
                "timeout_seconds": {
                    "type": "integer",
                    "minimum": 1,
                    "maximum": 300,
                    "default": 30,
                },
                "idempotency_key": {
                    "type": "string",
                    "description": (
                        "Optional caller-generated key. Repeating the same key "
                        "returns the original result instead of running again."
                    ),
                },
            },
            "required": ["node", "command"],
            "additionalProperties": False,
        },
    },
    {
        "name": "remote_bulk_exec",
        "annotations": _annotations(
            "Run a command on several nodes",
            read_only=False,
            destructive=True,
            idempotent=False,
            open_world=True,
        ),
        "description": (
            "Run one command on up to 20 granted nodes, either by explicit node "
            "names or by label selector. Each node is re-checked against the "
            "session grant, freeze state, policy, and tripwire."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "nodes": {
                    "type": "array",
                    "items": {"type": "string"},
                    "maxItems": 20,
                },
                "labels": {
                    "type": "object",
                    "additionalProperties": {"type": "string"},
                },
                "command": {"type": "string"},
                "timeout_seconds": {
                    "type": "integer",
                    "minimum": 1,
                    "maximum": 300,
                    "default": 30,
                },
            },
            "required": ["command"],
            "additionalProperties": False,
        },
    },
    {
        "name": "remote_get_file",
        "annotations": _annotations(
            "Download a remote file",
            read_only=True,
            destructive=False,
            idempotent=True,
        ),
        "description": (
            "Read a file from an allowlisted path on a granted node. Returns "
            "base64 content plus its SHA-256 checksum. Protected paths and files "
            "over the transfer limit are refused."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "node": {"type": "string"},
                "path": {"type": "string"},
            },
            "required": ["node", "path"],
            "additionalProperties": False,
        },
    },
    {
        "name": "remote_put_file",
        "annotations": _annotations(
            "Upload a remote file",
            read_only=False,
            destructive=True,
            idempotent=True,
            open_world=True,
        ),
        "description": (
            "Atomically write a base64 file to an allowlisted path on a granted "
            "node. The server verifies SHA-256 before sending and the agent "
            "verifies it again before replacing the destination."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "node": {"type": "string"},
                "path": {"type": "string"},
                "content_base64": {"type": "string"},
                "sha256": {"type": "string"},
                "mode": {
                    "type": "integer",
                    "minimum": 384,
                    "maximum": 420,
                    "default": 384,
                },
            },
            "required": ["node", "path", "content_base64", "sha256"],
            "additionalProperties": False,
        },
    },
    {
        "name": "remote_policy_check",
        "annotations": _annotations(
            "Check a command against policy",
            read_only=True,
            destructive=False,
            idempotent=True,
        ),
        "description": (
            "Check a command against the server-side hard-floor policy without "
            "executing it. The node agent re-checks with symlink expansion and "
            "trusted-executable enforcement."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {"command": {"type": "string"}},
            "required": ["command"],
            "additionalProperties": False,
        },
    },
    {
        "name": "remote_audit_tail",
        "annotations": _annotations(
            "Read recent audit entries",
            read_only=True,
            destructive=False,
            idempotent=True,
        ),
        "description": (
            "Return recent decrypted audit entries for the nodes granted to this "
            "OpenCode session, plus the hash-chain status. Requires a session grant."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "limit": {
                    "type": "integer",
                    "minimum": 1,
                    "maximum": 50,
                    "default": 10,
                }
            },
            "additionalProperties": False,
        },
    },
    {
        "name": "remote_audit_search",
        "annotations": _annotations(
            "Search audit entries",
            read_only=True,
            destructive=False,
            idempotent=True,
        ),
        "description": (
            "Search audit entries for granted nodes by node, action, outcome, "
            "actor, or time range."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "node": {"type": "string"},
                "actor": {"type": "string"},
                "action": {"type": "string"},
                "outcome": {"type": "string"},
                "since": {"type": "integer"},
                "until": {"type": "integer"},
                "limit": {
                    "type": "integer",
                    "minimum": 1,
                    "maximum": 100,
                    "default": 50,
                },
                "offset": {"type": "integer", "minimum": 0, "default": 0},
            },
            "additionalProperties": False,
        },
    },
]


def _text(value: str, *, error: bool = False) -> dict[str, Any]:
    return {
        "content": [{"type": "text", "text": value}],
        "isError": error,
    }


def _json_text(value: Any, *, error: bool = False) -> dict[str, Any]:
    return _text(json.dumps(value, indent=2, default=str), error=error)


def _tool_error(message: str) -> dict[str, Any]:
    return _text(f"ERROR: {message}", error=True)


def _call_tool(
    name: str, arguments: dict[str, Any], session_id: str | None = None
) -> dict[str, Any]:
    try:
        if name == "remote_list_nodes":
            data = _control(
                {
                    "cmd": "nodes.list",
                    "session_id": session_id,
                    "gated": True,
                },
                timeout=15,
            )
            return _json_text(data)
        if name == "remote_node_exec":
            node = arguments.get("node")
            command = arguments.get("command")
            if not isinstance(node, str) or not node:
                return _tool_error("node is required")
            if not isinstance(command, str) or not command:
                return _tool_error("command is required")
            raw_timeout = arguments.get("timeout_seconds", 30)
            if isinstance(raw_timeout, bool):
                return _tool_error("timeout_seconds must be an integer")
            try:
                timeout = int(raw_timeout)
            except (TypeError, ValueError, OverflowError):
                return _tool_error("timeout_seconds must be an integer")
            if timeout < 1 or timeout > 300:
                return _tool_error("timeout_seconds must be between 1 and 300")
            idempotency_key = arguments.get("idempotency_key", "")
            if idempotency_key is not None and not isinstance(idempotency_key, str):
                return _tool_error("idempotency_key must be a string")
            if idempotency_key and len(idempotency_key) > 128:
                return _tool_error("idempotency_key must be at most 128 characters")
            data = _control(
                {
                    "cmd": "exec",
                    "actor": "mcp",
                    "session_id": session_id,
                    "node": node,
                    "command": command,
                    "timeout_seconds": timeout,
                    "request_id": idempotency_key or "",
                },
                timeout=timeout + 20,
            )
            if not data.get("allowed", False):
                reason = data.get("reason") or data.get("error") or "denied"
                return _tool_error(str(reason))
            output = (
                f"node={data.get('node')} exit_code={data.get('exit_code')} "
                f"timed_out={str(bool(data.get('timed_out'))).lower()} "
                f"truncated={str(bool(data.get('truncated'))).lower()}\n"
                f"--- stdout ---\n{data.get('stdout', '')}\n"
                f"--- stderr ---\n{data.get('stderr', '')}"
            )
            failed = bool(data.get("timed_out")) or data.get("exit_code") != 0
            return _text(output, error=failed)
        if name == "remote_bulk_exec":
            command = arguments.get("command")
            if not isinstance(command, str) or not command:
                return _tool_error("command is required")
            nodes = arguments.get("nodes") or []
            labels = arguments.get("labels") or None
            if not isinstance(nodes, list):
                return _tool_error("nodes must be a list")
            if labels is not None and not isinstance(labels, dict):
                return _tool_error("labels must be an object")
            if not nodes and not labels:
                return _tool_error("nodes or labels are required")
            raw_timeout = arguments.get("timeout_seconds", 30)
            try:
                timeout = int(raw_timeout)
            except (TypeError, ValueError, OverflowError):
                return _tool_error("timeout_seconds must be an integer")
            if timeout < 1 or timeout > 300:
                return _tool_error("timeout_seconds must be between 1 and 300")
            data = _control(
                {
                    "cmd": "bulk.exec",
                    "actor": "mcp",
                    "session_id": session_id,
                    "nodes": [str(node) for node in nodes],
                    "labels": {str(k): str(v) for k, v in labels.items()}
                    if labels
                    else None,
                    "command": command,
                    "timeout_seconds": timeout,
                },
                timeout=min(3600, max(120, len(nodes or [None] * 20) * (timeout + 15))),
            )
            results = data.get("results", []) if isinstance(data, dict) else []
            failed = bool(results) and any(
                row.get("allowed") is False
                or row.get("error")
                or row.get("exit_code") not in (0, None)
                for row in results
            )
            return _json_text(data, error=failed)
        if name in ("remote_get_file", "remote_put_file"):
            node = arguments.get("node")
            path = arguments.get("path")
            if not isinstance(node, str) or not node:
                return _tool_error("node is required")
            if not isinstance(path, str) or not path:
                return _tool_error("path is required")
            if name == "remote_get_file":
                data = _control(
                    {
                        "cmd": "file.get",
                        "actor": "mcp",
                        "session_id": session_id,
                        "node": node,
                        "path": path,
                    },
                    timeout=90,
                )
                return _json_text(
                    data, error=isinstance(data, dict) and data.get("ok") is False
                )
            content = arguments.get("content_base64")
            checksum = arguments.get("sha256")
            if not isinstance(content, str):
                return _tool_error("content_base64 is required")
            if not isinstance(checksum, str) or len(checksum) != 64:
                return _tool_error("sha256 must be a 64-character hex digest")
            try:
                int(checksum, 16)
            except ValueError:
                return _tool_error("sha256 must be hexadecimal")
            if len(content) > 700_000:
                return _tool_error("content exceeds the 512 KiB transfer limit")
            mode = arguments.get("mode", 0o600)
            if isinstance(mode, bool):
                return _tool_error("mode must be an integer")
            try:
                mode = int(mode)
            except (TypeError, ValueError, OverflowError):
                return _tool_error("mode must be an integer")
            data = _control(
                {
                    "cmd": "file.put",
                    "actor": "mcp",
                    "session_id": session_id,
                    "node": node,
                    "path": path,
                    "content": content,
                    "sha256": checksum,
                    "mode": mode,
                },
                timeout=120,
            )
            return _json_text(
                data, error=isinstance(data, dict) and data.get("ok") is False
            )
        if name == "remote_policy_check":
            command = arguments.get("command")
            if not isinstance(command, str) or not command:
                return _tool_error("command is required")
            data = _control({"cmd": "policy.check", "command": command}, timeout=15)
            return _json_text(data)
        if name == "remote_audit_tail":
            raw_limit = arguments.get("limit", 10)
            if isinstance(raw_limit, bool):
                return _tool_error("limit must be an integer")
            try:
                limit = int(raw_limit)
            except (TypeError, ValueError, OverflowError):
                return _tool_error("limit must be an integer")
            if limit < 1 or limit > 50:
                return _tool_error("limit must be between 1 and 50")
            data = _control(
                {
                    "cmd": "audit.tail",
                    "limit": limit,
                    "session_id": session_id,
                    "gated": True,
                },
                timeout=15,
            )
            verify = _control({"cmd": "audit.verify"}, timeout=15)
            return _json_text({"entries": data, "chain": verify})
        if name == "remote_audit_search":
            raw_limit = arguments.get("limit", 50)
            try:
                limit = int(raw_limit)
            except (TypeError, ValueError, OverflowError):
                return _tool_error("limit must be an integer")
            if limit < 1 or limit > 100:
                return _tool_error("limit must be between 1 and 100")
            data = _control(
                {
                    "cmd": "audit.search",
                    "session_id": session_id,
                    "node": arguments.get("node"),
                    "actor": arguments.get("actor"),
                    "action": arguments.get("action"),
                    "outcome": arguments.get("outcome"),
                    "since": arguments.get("since"),
                    "until": arguments.get("until"),
                    "limit": limit,
                    "offset": int(arguments.get("offset", 0)),
                },
                timeout=20,
            )
            return _json_text(data)
        return _tool_error(f"unknown tool {name!r}")
    except ControlError as exc:
        return _tool_error(str(exc))
    except (ValueError, TypeError) as exc:
        return _tool_error(f"invalid arguments: {exc}")


def _handle(message: dict[str, Any]) -> dict[str, Any] | None:
    method = message.get("method")
    request_id = message.get("id")
    params = message.get("params")
    if params is None:
        params = {}
    if not isinstance(params, dict):
        return _text_error(request_id, -32602, "params must be an object")
    if method == "initialize":
        requested = params.get("protocolVersion")
        version = (
            requested
            if requested in SUPPORTED_PROTOCOL_VERSIONS
            else PROTOCOL_VERSION
        )
        return {
            "jsonrpc": "2.0",
            "id": request_id,
            "result": {
                "protocolVersion": version,
                "capabilities": {"tools": {"listChanged": False}},
                "serverInfo": {"name": "tethergate", "version": __version__},
            },
        }
    if method == "notifications/initialized":
        return None
    if method == "tools/list":
        return {"jsonrpc": "2.0", "id": request_id, "result": {"tools": TOOLS}}
    if method == "tools/call":
        name = str(params.get("name", ""))
        arguments = params.get("arguments") or {}
        if not isinstance(arguments, dict):
            return _text_error(request_id, -32602, "arguments must be an object")
        meta = params.get("_meta") or {}
        session_id = None
        if isinstance(meta, dict):
            candidate = meta.get("ai.opencode/sessionID")
            if isinstance(candidate, str) and candidate:
                session_id = candidate
        return {
            "jsonrpc": "2.0",
            "id": request_id,
            "result": _call_tool(name, arguments, session_id),
        }
    if method == "ping":
        return {"jsonrpc": "2.0", "id": request_id, "result": {}}
    if method == "shutdown":
        global _SHUTDOWN
        _SHUTDOWN = True
        return {"jsonrpc": "2.0", "id": request_id, "result": None}
    if method == "notifications/cancelled":
        return None
    if request_id is None:
        return None
    return _text_error(request_id, -32601, f"method not found: {method}")


def _text_error(request_id: Any, code: int, message: str) -> dict[str, Any]:
    return {
        "jsonrpc": "2.0",
        "id": request_id,
        "error": {"code": code, "message": message},
    }


def _process(raw: bytes) -> dict[str, Any] | list[dict[str, Any]] | None:
    try:
        payload = json.loads(raw.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError):
        return _text_error(None, -32700, "parse error")
    if isinstance(payload, list):
        if not payload:
            return _text_error(None, -32600, "invalid request")
        responses = []
        for item in payload:
            if not isinstance(item, dict):
                responses.append(_text_error(None, -32600, "invalid request"))
                continue
            response = _handle(item)
            if response is not None:
                responses.append(response)
        return responses or None
    if not isinstance(payload, dict):
        return _text_error(None, -32600, "invalid request")
    return _handle(payload)


def _write(response: dict[str, Any] | list[dict[str, Any]]) -> None:
    sys.stdout.write(json.dumps(response, separators=(",", ":")) + "\n")
    sys.stdout.flush()


def serve_stdio() -> int:
    while not _SHUTDOWN:
        line = sys.stdin.buffer.readline(MAX_REQUEST_BYTES + 1)
        if not line:
            break
        if len(line) > MAX_REQUEST_BYTES:
            while line and not line.endswith(b"\n"):
                line = sys.stdin.buffer.readline(MAX_REQUEST_BYTES + 1)
            _write(_text_error(None, -32600, "request too large"))
            continue
        if not line.strip():
            continue
        try:
            response = _process(line)
        except Exception:
            LOG.exception("MCP request failed")
            response = _text_error(None, -32603, "internal error")
        if response is not None:
            _write(response)
    return 0


def main() -> int:
    logging.basicConfig(
        level=logging.INFO,
        format="%(asctime)s %(levelname)s %(name)s: %(message)s",
        stream=sys.stderr,
    )
    try:
        return serve_stdio()
    except BrokenPipeError:
        return 0
    except Exception:
        LOG.exception("MCP bridge failed")
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
