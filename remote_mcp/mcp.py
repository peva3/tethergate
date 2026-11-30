"""MCP stdio bridge.

OpenCode launches this process inside the daemon container. It speaks MCP over
stdin/stdout and forwards tool calls over the local Unix control socket. It
exposes no enrollment or revocation tools: those are operator-only CLI actions.
"""

from __future__ import annotations

import json
import logging
import sys
from typing import Any

from . import __version__
from .client import ControlError, control_data

LOG = logging.getLogger("remote_mcp.mcp")
PROTOCOL_VERSION = "2024-11-05"

TOOLS: list[dict[str, Any]] = [
    {
        "name": "remote_list_nodes",
        "description": (
            "List enrolled remote nodes, their online state, hostname, agent "
            "version, and last-seen time. Use this before choosing a node."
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
            "Run a command as root on one enrolled node. Commands are executed "
            "without a shell and are subject to an immutable safety policy; "
            "destructive disk/system operations are refused. Returns stdout, "
            "stderr, exit code, and timeout/truncation flags."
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
            "Return recent decrypted audit entries (commands, results, actor, "
            "outcome) and let the caller inspect the hash-chain status."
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
        "name": "remote_containers_list",
        "description": (
            "List Docker containers on an enrolled node with image, state, ports, "
            "mounts, and Compose project/service metadata. Read-only; no arbitrary "
            "docker flags are exposed."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {"node": {"type": "string"}},
            "required": ["node"],
            "additionalProperties": False,
        },
    },
    {
        "name": "remote_containers_update",
        "description": (
            "Update Compose-managed containers on a node using their existing "
            "root-owned Compose projects: pull images, then recreate with "
            "`docker compose up -d --no-build`. Defaults to a dry-run plan. "
            "Non-Compose containers are reported but not modified."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "node": {"type": "string"},
                "project": {
                    "type": "string",
                    "description": "Optional Compose project name; omit for all.",
                },
                "dry_run": {"type": "boolean", "default": True},
            },
            "required": ["node"],
            "additionalProperties": False,
        },
    },
    {
        "name": "remote_backup_plan",
        "description": (
            "Inspect containers, named Docker volumes (with sizes), bind mounts, "
            "and Compose config files to choose a backup set. Does not create data."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {"node": {"type": "string"}},
            "required": ["node"],
            "additionalProperties": False,
        },
    },
    {
        "name": "remote_backup_create",
        "description": (
            "Create an encrypted tar.gz backup on the node (named volumes, Compose "
            "files, container metadata, and explicitly selected bind mounts) and "
            "upload it to the operator-configured S3-compatible destination using "
            "a short-lived presigned URL. Omit volumes to include all named volumes."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "node": {"type": "string"},
                "volumes": {
                    "type": "array",
                    "items": {"type": "string"},
                    "description": "Named Docker volumes from remote_backup_plan.",
                },
                "bind_mounts": {
                    "type": "array",
                    "items": {"type": "string"},
                    "description": "Exact bind-mount source paths from the plan.",
                },
                "include_compose": {"type": "boolean", "default": True},
            },
            "required": ["node"],
            "additionalProperties": False,
        },
    },
    {
        "name": "remote_backup_restore",
        "description": (
            "Download, HMAC-verify, decrypt, and extract a recorded backup into "
            "`/var/tmp/remote-mcp-restore-<id>` on the node. It does not overwrite "
            "live volumes; stop the relevant containers and move data manually."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "node": {"type": "string"},
                "backup_id": {"type": "string"},
            },
            "required": ["node", "backup_id"],
            "additionalProperties": False,
        },
    },
    {
        "name": "remote_backup_list",
        "description": "List backups recorded by the server (object key, size, hash, node).",
        "inputSchema": {
            "type": "object",
            "properties": {
                "limit": {
                    "type": "integer",
                    "minimum": 1,
                    "maximum": 200,
                    "default": 50,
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


def _call_tool(name: str, arguments: dict[str, Any]) -> dict[str, Any]:
    try:
        if name == "remote_list_nodes":
            data = control_data({"cmd": "nodes.list"}, timeout=15)
            return _json_text(data)
        if name == "remote_node_exec":
            node = arguments.get("node")
            command = arguments.get("command")
            if not isinstance(node, str) or not node:
                return _tool_error("node is required")
            if not isinstance(command, str) or not command:
                return _tool_error("command is required")
            timeout = int(arguments.get("timeout_seconds", 30))
            if timeout < 1 or timeout > 300:
                return _tool_error("timeout_seconds must be between 1 and 300")
            data = control_data(
                {
                    "cmd": "exec",
                    "actor": "mcp",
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
            data = control_data({"cmd": "policy.check", "command": command}, timeout=15)
            return _json_text(data)
        if name == "remote_audit_tail":
            limit = int(arguments.get("limit", 10))
            if limit < 1 or limit > 50:
                return _tool_error("limit must be between 1 and 50")
            data = control_data({"cmd": "audit.tail", "limit": limit}, timeout=15)
            verify = control_data({"cmd": "audit.verify"}, timeout=15)
            return _json_text({"entries": data, "chain": verify})
        if name == "remote_containers_list":
            node = arguments.get("node")
            if not isinstance(node, str) or not node:
                return _tool_error("node is required")
            data = control_data({"cmd": "containers.list", "node": node}, timeout=150)
            return _json_text(data)
        if name == "remote_containers_update":
            node = arguments.get("node")
            if not isinstance(node, str) or not node:
                return _tool_error("node is required")
            project = arguments.get("project", "")
            if not isinstance(project, str):
                return _tool_error("project must be a string")
            dry_run = bool(arguments.get("dry_run", True))
            data = control_data(
                {
                    "cmd": "containers.update",
                    "node": node,
                    "project": project,
                    "dry_run": dry_run,
                },
                timeout=1830,
            )
            return _json_text(data)
        if name == "remote_backup_plan":
            node = arguments.get("node")
            if not isinstance(node, str) or not node:
                return _tool_error("node is required")
            data = control_data({"cmd": "backup.plan", "node": node}, timeout=200)
            return _json_text(data)
        if name == "remote_backup_create":
            node = arguments.get("node")
            if not isinstance(node, str) or not node:
                return _tool_error("node is required")
            volumes = arguments.get("volumes")
            bind_mounts = arguments.get("bind_mounts")
            if volumes is not None and (
                not isinstance(volumes, list)
                or any(not isinstance(item, str) for item in volumes)
            ):
                return _tool_error("volumes must be an array of strings")
            if bind_mounts is not None and (
                not isinstance(bind_mounts, list)
                or any(not isinstance(item, str) for item in bind_mounts)
            ):
                return _tool_error("bind_mounts must be an array of strings")
            data = control_data(
                {
                    "cmd": "backup.create",
                    "node": node,
                    "volumes": volumes,
                    "bind_mounts": bind_mounts,
                    "include_compose": bool(arguments.get("include_compose", True)),
                },
                timeout=3630,
            )
            return _json_text(data)
        if name == "remote_backup_restore":
            node = arguments.get("node")
            backup_id = arguments.get("backup_id")
            if not isinstance(node, str) or not node:
                return _tool_error("node is required")
            if not isinstance(backup_id, str) or not backup_id:
                return _tool_error("backup_id is required")
            data = control_data(
                {
                    "cmd": "backup.restore",
                    "node": node,
                    "backup_id": backup_id,
                },
                timeout=3630,
            )
            return _json_text(data)
        if name == "remote_backup_list":
            limit = int(arguments.get("limit", 50))
            if limit < 1 or limit > 200:
                return _tool_error("limit must be between 1 and 200")
            data = control_data({"cmd": "backup.list", "limit": limit}, timeout=20)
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
        return {
            "jsonrpc": "2.0",
            "id": request_id,
            "result": {
                "protocolVersion": params.get("protocolVersion", PROTOCOL_VERSION),
                "capabilities": {"tools": {"listChanged": False}},
                "serverInfo": {"name": "remote-mcp", "version": __version__},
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
        return {
            "jsonrpc": "2.0",
            "id": request_id,
            "result": _call_tool(name, arguments),
        }
    if method == "ping":
        return {"jsonrpc": "2.0", "id": request_id, "result": {}}
    if method == "shutdown":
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
        responses = []
        for item in payload:
            if isinstance(item, dict):
                response = _handle(item)
                if response is not None:
                    responses.append(response)
        return responses
    if not isinstance(payload, dict):
        return _text_error(None, -32600, "invalid request")
    return _handle(payload)


def serve_stdio() -> int:
    for line in sys.stdin.buffer:
        if not line.strip():
            continue
        response = _process(line)
        if response is None:
            continue
        sys.stdout.write(json.dumps(response, separators=(",", ":")) + "\n")
        sys.stdout.flush()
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
