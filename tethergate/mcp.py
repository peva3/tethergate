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

TOOLS: list[dict[str, Any]] = [
    {
        "name": "remote_list_nodes",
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
            },
            "required": ["node", "command"],
            "additionalProperties": False,
        },
    },
    {
        "name": "remote_policy_check",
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
            data = _control(
                {
                    "cmd": "exec",
                    "actor": "mcp",
                    "session_id": session_id,
                    "node": node,
                    "command": command,
                    "timeout_seconds": timeout,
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
