"""Command-line interface for the server and operator."""

from __future__ import annotations

import argparse
import csv
import datetime as dt
import io
import json
import logging
import os
import sys
from pathlib import Path
from typing import Any

from . import __version__
from .backup import BackupError, create_backup, inspect_backup, restore_backup
from .client import ControlError, control_data
from .crypto import CryptoError
from .netutil import AddressPolicyError
from .policy import evaluate
from .server import ServerError
from .store import StoreError

LOG = logging.getLogger("tethergate.cli")


def _print_json(value: Any) -> None:
    print(json.dumps(value, indent=2, default=str))


def _format_time(value: Any) -> str:
    if not value:
        return "-"
    try:
        return dt.datetime.fromtimestamp(int(value), dt.timezone.utc).strftime(
            "%Y-%m-%d %H:%M:%SZ"
        )
    except (ValueError, OSError, TypeError):
        return str(value)


def _cmd_status(args: argparse.Namespace) -> int:
    data = control_data({"cmd": "status"}, socket_path=args.socket, timeout=15)
    _print_json(data)
    return 0


def _cmd_auto_status(args: argparse.Namespace) -> int:
    data = control_data(
        {"cmd": "auto_update.status"}, socket_path=args.socket, timeout=30
    )
    if getattr(args, "json", False):
        _print_json(data)
        return 0
    print(f"Enabled: {'yes' if data.get('enabled') else 'no'}")
    print(f"State: {data.get('state')}")
    if data.get("paused"):
        print(f"Paused: {data.get('paused_reason') or 'yes'}")
    print(f"Target: {data.get('version')} ({str(data.get('sha256', ''))[:12]})")
    eligible = data.get("eligible_at")
    if eligible:
        seconds = int(data.get("eligible_in_seconds") or 0)
        print(f"Eligible: {_format_time(eligible)} ({seconds}s remaining)")
    pending = data.get("pending_nodes") or []
    print(f"Pending nodes: {', '.join(pending) if pending else 'none'}")
    preflight = data.get("preflight") or {}
    print(f"Preflight: {'ok' if preflight.get('ok') else 'failed'}")
    for error in preflight.get("errors") or []:
        print(f"  - {error}")
    if data.get("canary_name"):
        print(f"Canary: {data['canary_name']}")
    if data.get("last_error"):
        print(f"Last error: {data['last_error']}")
    return 0


def _cmd_auto_pause(args: argparse.Namespace) -> int:
    data = control_data(
        {"cmd": "auto_update.pause", "reason": args.reason},
        socket_path=args.socket,
        timeout=15,
    )
    print(f"Automatic agent updates paused: {data.get('paused_reason') or 'yes'}")
    return 0


def _cmd_auto_resume(args: argparse.Namespace) -> int:
    data = control_data(
        {"cmd": "auto_update.resume"}, socket_path=args.socket, timeout=15
    )
    print(f"Automatic agent updates are {data.get('state')}.")
    return 0


def _cmd_auto_run(args: argparse.Namespace) -> int:
    if not args.yes:
        print("error: pass --yes to start the rollout immediately", file=sys.stderr)
        return 2
    data = control_data(
        {"cmd": "auto_update.run", "confirm": True},
        socket_path=args.socket,
        timeout=30,
    )
    print(f"Automatic agent update rollout is {data.get('state')}.")
    return 0


def _cmd_node_add(args: argparse.Namespace) -> int:
    data = control_data(
        {"cmd": "nodes.add", "name": args.name, "ttl_seconds": args.ttl},
        socket_path=args.socket,
        timeout=15,
    )
    if getattr(args, "json", False):
        print(json.dumps(data, indent=2, default=str))
        return 0
    print(f"Enrollment token created for {data['name']!r}.")
    print(f"Expires: {_format_time(data.get('expires_at'))}")
    print("Run this on the node:")
    print()
    print(f"  {data['command']}")
    print()
    print("The token is single-use and is not stored in plaintext on the server.")
    return 0


def _cmd_node_list(args: argparse.Namespace) -> int:
    nodes = control_data({"cmd": "nodes.list"}, socket_path=args.socket, timeout=15)
    if getattr(args, "json", False):
        print(json.dumps(nodes, indent=2, default=str))
        return 0
    if not nodes:
        print("No nodes enrolled.")
        return 0
    print(
        f"{'NAME':<20} {'ONLINE':<7} {'STATUS':<10} {'CERT':<6} {'IP':<18} "
        f"{'HOSTNAME':<24} {'AGENT':<8} LAST SEEN"
    )
    for node in nodes:
        cert = node.get("cert_days_left")
        print(
            f"{node.get('name', ''):<20} "
            f"{'yes' if node.get('online') else 'no':<7} "
            f"{node.get('status', ''):<10} "
            f"{(str(cert) + 'd') if cert is not None else '-':<6} "
            f"{(node.get('connected_ip') or '-'):<18} "
            f"{(node.get('hostname') or '-'):<24} "
            f"{(node.get('agent_version') or '-'):<8} "
            f"{_format_time(node.get('last_seen'))}"
        )
    return 0


def _cmd_node_revoke(args: argparse.Namespace) -> int:
    data = control_data(
        {"cmd": "nodes.revoke", "node": args.node},
        socket_path=args.socket,
        timeout=15,
    )
    print(f"Revoked node {data.get('name')} ({data.get('id')}).")
    return 0


def _cmd_node_reset(args: argparse.Namespace) -> int:
    data = control_data(
        {"cmd": "nodes.reactivate", "node": args.node},
        socket_path=args.socket,
        timeout=15,
    )
    print(f"Re-enabled node {data.get('name')} ({data.get('id')}).")
    return 0


def _cmd_node_rename(args: argparse.Namespace) -> int:
    data = control_data(
        {"cmd": "nodes.rename", "node": args.node, "name": args.name},
        socket_path=args.socket,
        timeout=15,
    )
    print(f"Renamed node to {data.get('name')} ({data.get('id')}).")
    return 0


def _cmd_node_retire(args: argparse.Namespace) -> int:
    data = control_data(
        {"cmd": "nodes.retire", "node": args.node},
        socket_path=args.socket,
        timeout=15,
    )
    print(
        f"Retired node {data.get('name')} ({data.get('id')}); "
        "the original name is free for a replacement."
    )
    return 0


def _cmd_node_update(args: argparse.Namespace) -> int:
    command = "nodes.rollback" if args.rollback else "nodes.update"
    payload: dict[str, Any] = {"cmd": command, "node": args.node}
    if getattr(args, "runtime", None):
        payload["runtime"] = args.runtime
    data = control_data(
        payload, socket_path=args.socket, timeout=100
    )
    if not data.get("ok"):
        print(f"update failed: {data.get('error', 'unknown error')}", file=sys.stderr)
        return 1
    print(f"{'Rolled back' if args.rollback else 'Updated'} {data.get('node')} to {data.get('version')}.")
    return 0


def _cmd_node_uninstall(args: argparse.Namespace) -> int:
    data = control_data(
        {"cmd": "nodes.uninstall", "node": args.node},
        socket_path=args.socket,
        timeout=30,
    )
    if not data.get("ok"):
        print(
            f"uninstall failed on {data.get('node')}: {data.get('error', 'unknown error')}",
            file=sys.stderr,
        )
        return 1
    print(f"Uninstalled the agent on {data.get('node')}.")
    return 0


def _cmd_node_labels(args: argparse.Namespace) -> int:
    labels: dict[str, str] = {}
    for item in args.labels:
        if "=" not in item:
            print("labels must use key=value", file=sys.stderr)
            return 2
        key, value = item.split("=", 1)
        labels[key] = value
    data = control_data(
        {"cmd": "nodes.labels", "node": args.node, "labels": labels},
        socket_path=args.socket,
        timeout=15,
    )
    print(json.dumps(data.get("labels", {}), indent=2, sort_keys=True))
    return 0


def _cmd_freeze(args: argparse.Namespace) -> int:
    if args.state == "status":
        data = control_data({"cmd": "freeze.get"}, socket_path=args.socket, timeout=15)
    else:
        data = control_data(
            {
                "cmd": "freeze.set",
                "frozen": args.state == "on",
                "reason": args.reason or "",
            },
            socket_path=args.socket,
            timeout=15,
        )
    _print_json(data)
    return 0


def _cmd_audit_search(args: argparse.Namespace) -> int:
    payload: dict[str, Any] = {
        "cmd": "audit.search",
        "limit": args.limit,
        "offset": args.offset,
    }
    for key in ("node", "session_id", "actor", "action", "outcome"):
        value = getattr(args, key, None)
        if value:
            payload[key] = value
    for key in ("since", "until"):
        value = getattr(args, key, None)
        if value is not None:
            payload[key] = value
    data = control_data(payload, socket_path=args.socket, timeout=30)
    if args.json:
        _print_json(data)
        return 0
    for entry in data.get("entries", []):
        print(
            f"{_format_time(entry.get('ts'))} id={entry.get('id')} "
            f"actor={entry.get('actor')} action={entry.get('action')} "
            f"outcome={entry.get('outcome')} node={entry.get('node_id') or '-'}"
        )
        print(json.dumps(entry.get("payload", {}), indent=2, default=str))
    return 0


def _cmd_audit_export(args: argparse.Namespace) -> int:
    base: dict[str, Any] = {"cmd": "audit.search"}
    for key in ("node", "session_id", "actor", "action", "outcome"):
        value = getattr(args, key, None)
        if value:
            base[key] = value
    for key in ("since", "until"):
        value = getattr(args, key, None)
        if value is not None:
            base[key] = value
    entries: list[dict[str, Any]] = []
    offset = int(getattr(args, "offset", 0) or 0)
    remaining = int(args.limit)
    while remaining > 0:
        batch = min(200, remaining)
        data = control_data(
            {**base, "limit": batch, "offset": offset},
            socket_path=args.socket,
            timeout=60,
        )
        page = data.get("entries", []) if isinstance(data, dict) else []
        entries.extend(page)
        offset += len(page)
        remaining -= len(page)
        if len(page) < batch:
            break
    # Pages arrive newest-first; re-sort so multi-page exports stay chronological.
    entries.sort(key=lambda entry: (int(entry.get("id") or 0), int(entry.get("ts") or 0)))
    if args.format == "json":
        sys.stdout.write(json.dumps(entries, indent=2, sort_keys=True, default=str))
        sys.stdout.write("\n")
        return 0
    output = io.StringIO()
    fields = [
        "id",
        "ts",
        "actor",
        "node_id",
        "session_id",
        "action",
        "outcome",
        "payload",
    ]
    writer = csv.DictWriter(output, fieldnames=fields)
    writer.writeheader()
    for entry in entries:
        row = {key: entry.get(key) for key in fields}
        row["payload"] = json.dumps(entry.get("payload"), sort_keys=True)
        writer.writerow(row)
    sys.stdout.write(output.getvalue())
    return 0


def _cmd_session_list(args: argparse.Namespace) -> int:
    grants = control_data({"cmd": "sessions.list"}, socket_path=args.socket, timeout=15)
    if getattr(args, "json", False):
        print(json.dumps(grants, indent=2, default=str))
        return 0
    if not grants:
        print("No explicit session grants.")
        return 0
    print(
        f"{'SESSION':<42} {'SCOPE':<24} {'FILES':<24} "
        f"{'EXPIRES':<21} UPDATED"
    )
    for grant in grants:
        scope = "all nodes" if grant.get("all_nodes") else ", ".join(
            grant.get("node_names") or []
        )
        files = ", ".join(grant.get("file_node_names") or []) or "none"
        print(
            f"{grant.get('session_id', ''):<42} {scope:<24} "
            f"{files:<24} "
            f"{_format_time(grant.get('expires_at')):<21} "
            f"{_format_time(grant.get('updated_at'))}"
        )
    return 0


def _cmd_session_grant(args: argparse.Namespace) -> int:
    selectors: dict[str, str] = {}
    for item in getattr(args, "label_selector", None) or []:
        if "=" not in item:
            print("error: --label-selector must be key=value", file=sys.stderr)
            return 2
        key, value = item.split("=", 1)
        key, value = key.strip(), value.strip()
        if not key:
            print("error: --label-selector must be key=value", file=sys.stderr)
            return 2
        selectors[key] = value
    if args.all_nodes and (args.node or selectors):
        print("error: choose --all or node/label selectors, not both", file=sys.stderr)
        return 2
    if not args.all_nodes and not args.node and not selectors:
        print(
            "error: pass --all, --node, or --label-selector",
            file=sys.stderr,
        )
        return 2
    file_nodes = getattr(args, "file_node", None) or []
    no_files = getattr(args, "no_file_transfer", False)
    if no_files and file_nodes:
        print(
            "error: choose --file-node or --no-file-transfer, not both",
            file=sys.stderr,
        )
        return 2
    message = {
        "cmd": "sessions.grant",
        "session_id": args.session,
        "all_nodes": args.all_nodes,
        "nodes": args.node or [],
        "labels": selectors or None,
        "ttl_seconds": args.ttl,
        "label": args.label,
    }
    if no_files:
        message["file_nodes"] = []
    elif file_nodes:
        message["file_nodes"] = file_nodes
    data = control_data(message, socket_path=args.socket, timeout=15)
    scope = "all nodes" if data.get("all_nodes") else ", ".join(
        data.get("node_names") or []
    )
    print(f"Granted {scope} to {data.get('session_id')}.")
    files = ", ".join(data.get("file_node_names") or []) or "none"
    print(f"File transfer: {files}")
    print(f"Expires: {_format_time(data.get('expires_at'))}")
    return 0


def _cmd_session_revoke(args: argparse.Namespace) -> int:
    data = control_data(
        {"cmd": "sessions.revoke", "session_id": args.session},
        socket_path=args.socket,
        timeout=15,
    )
    state = "revoked" if data.get("revoked") else "was not granted"
    print(f"Session {data.get('session_id')} {state}.")
    return 0


def _cmd_access_show(args: argparse.Namespace) -> int:
    data = control_data({"cmd": "access.get"}, socket_path=args.socket, timeout=15)
    if getattr(args, "json", False):
        print(json.dumps(data, indent=2, default=str))
        return 0
    print(f"Default for sessions without a grant: {data.get('default')}")
    grants = data.get("session_grants") or []
    print(f"Explicit session grants: {len(grants)}")
    for grant in grants:
        scope = "all nodes" if grant.get("all_nodes") else ", ".join(
            grant.get("node_names") or []
        )
        files = ", ".join(grant.get("file_node_names") or []) or "none"
        print(f"  {grant.get('session_id')}: {scope} (file transfer: {files})")
    return 0


def _cmd_access_default(args: argparse.Namespace) -> int:
    if args.mode == "all" and not args.yes:
        print(
            "error: refusing to allow all sessions by default without --yes",
            file=sys.stderr,
        )
        return 2
    data = control_data(
        {"cmd": "access.set", "mode": args.mode, "confirm": bool(args.yes)},
        socket_path=args.socket,
        timeout=15,
    )
    print(f"Default access for new sessions: {data.get('default')}")
    return 0


def _cmd_fleet_add(args: argparse.Namespace) -> int:
    data = control_data(
        {
            "cmd": "fleet.add",
            "label": args.label,
            "ttl_seconds": args.ttl,
            "max_uses": args.max_uses,
        },
        socket_path=args.socket,
        timeout=15,
    )
    if getattr(args, "json", False):
        print(json.dumps(data, indent=2, default=str))
        return 0
    print(f"Fleet installer created for {data.get('label') or data['id']}.")
    print(f"Expires: {_format_time(data.get('expires_at'))}")
    print(f"Use limit: {data.get('max_uses')}")
    print("Run this on each node:")
    print()
    print(f"  {data['command']}")
    return 0


def _cmd_fleet_list(args: argparse.Namespace) -> int:
    tokens = control_data({"cmd": "fleet.list"}, socket_path=args.socket, timeout=15)
    if getattr(args, "json", False):
        print(json.dumps(tokens, indent=2, default=str))
        return 0
    if not tokens:
        print("No fleet installers.")
        return 0
    print(f"{'ID':<24} {'LABEL':<20} {'USES':<8} {'VALID':<6} EXPIRES")
    for item in tokens:
        print(
            f"{item.get('id', ''):<24} "
            f"{(item.get('label') or '-'):<20} "
            f"{item.get('uses', 0)}/{item.get('max_uses', 0):<6} "
            f"{'yes' if item.get('valid') else 'no':<6} "
            f"{_format_time(item.get('expires_at'))}"
        )
    return 0


def _cmd_fleet_revoke(args: argparse.Namespace) -> int:
    data = control_data(
        {"cmd": "fleet.revoke", "id": args.id},
        socket_path=args.socket,
        timeout=15,
    )
    print(f"Revoked fleet installer {data.get('id')}.")
    return 0


def _cmd_audit_tail(args: argparse.Namespace) -> int:
    entries = control_data(
        {"cmd": "audit.tail", "limit": args.limit},
        socket_path=args.socket,
        timeout=15,
    )
    for entry in entries:
        print(
            f"{_format_time(entry.get('ts'))} id={entry.get('id')} "
            f"actor={entry.get('actor')} action={entry.get('action')} "
            f"outcome={entry.get('outcome')} node={entry.get('node_id') or '-'}"
        )
        print(json.dumps(entry.get("payload", {}), indent=2, default=str))
    return 0


def _cmd_audit_verify(args: argparse.Namespace) -> int:
    data = control_data({"cmd": "audit.verify"}, socket_path=args.socket, timeout=15)
    _print_json(data)
    return 0 if data.get("valid") else 1


def _cmd_policy_check(args: argparse.Namespace) -> int:
    decision = evaluate(args.command, resolve_paths=False, enforce_exec=False)
    _print_json(
        {
            **decision.as_dict(),
            "note": (
                "server precheck; the node agent re-evaluates with symlink, glob, "
                "and trusted-executable enforcement"
            ),
        }
    )
    return 0 if decision.allowed else 1


def _cmd_healthcheck(args: argparse.Namespace) -> int:
    data = control_data({"cmd": "status"}, socket_path=args.socket, timeout=10)
    if data.get("version"):
        print("ok")
        return 0
    print("unhealthy", file=sys.stderr)
    return 1


def _cmd_serve(args: argparse.Namespace) -> int:
    if args.data:
        os.environ["TETHER_DATA"] = args.data
    if args.bind:
        os.environ["TETHER_BIND"] = args.bind
    if args.port is not None:
        os.environ["TETHER_PORT"] = str(args.port)
    if args.control_port is not None:
        os.environ["TETHER_CONTROL_PORT"] = str(args.control_port)
    if args.public_host:
        os.environ["TETHER_PUBLIC_HOST"] = args.public_host
    if args.socket:
        os.environ["TETHER_SOCKET"] = args.socket
    if args.sans:
        os.environ["TETHER_SANS"] = ",".join(args.sans)
    from .server import TethergateServer, ServerConfig

    config = ServerConfig.from_env()
    server = TethergateServer(config)
    server.serve_forever()
    return 0


def _cmd_mcp(_args: argparse.Namespace) -> int:
    from .mcp import main as mcp_main

    return mcp_main()


def _cmd_version(_args: argparse.Namespace) -> int:
    print(__version__)
    return 0


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="tethergate",
        description="Security-first remote node control for OpenCode.",
    )
    parser.add_argument("--version", action="version", version=__version__)
    parser.add_argument("-v", "--verbose", action="store_true")
    sub = parser.add_subparsers(dest="command")

    serve = sub.add_parser("serve", help="run the server daemon")
    serve.add_argument("--data", help="data directory (default /data)")
    serve.add_argument("--bind", help="private LAN/Tailscale bind IP")
    serve.add_argument("--port", type=int, help="HTTPS install port (default 8787)")
    serve.add_argument(
        "--control-port", type=int, help="mTLS agent port (default 8788)"
    )
    serve.add_argument("--public-host", help="host/IP used in install URLs")
    serve.add_argument("--socket", help="Unix control socket path")
    serve.add_argument(
        "--san", dest="sans", action="append", help="extra certificate SAN (repeatable)"
    )
    serve.set_defaults(func=_cmd_serve)

    mcp = sub.add_parser("mcp", help="run the MCP stdio bridge")
    mcp.set_defaults(func=_cmd_mcp)

    status = sub.add_parser("status", help="show daemon status")
    status.add_argument("--socket")
    status.set_defaults(func=_cmd_status)

    auto = sub.add_parser("auto", help="manage automatic agent updates")
    auto_sub = auto.add_subparsers(dest="auto_command", required=True)
    auto_status = auto_sub.add_parser("status", help="show rollout state")
    auto_status.add_argument("--json", action="store_true")
    auto_status.add_argument("--socket")
    auto_status.set_defaults(func=_cmd_auto_status)
    auto_pause = auto_sub.add_parser("pause", help="stop future automatic updates")
    auto_pause.add_argument("--reason", default="")
    auto_pause.add_argument("--socket")
    auto_pause.set_defaults(func=_cmd_auto_pause)
    auto_resume = auto_sub.add_parser("resume", help="resume automatic updates")
    auto_resume.add_argument("--socket")
    auto_resume.set_defaults(func=_cmd_auto_resume)
    auto_run = auto_sub.add_parser(
        "run", help="ignore the delay and start the rollout now"
    )
    auto_run.add_argument("--yes", action="store_true")
    auto_run.add_argument("--socket")
    auto_run.set_defaults(func=_cmd_auto_run)

    node = sub.add_parser("node", help="manage enrolled nodes (local only)")
    node_sub = node.add_subparsers(dest="node_command", required=True)
    node_add = node_sub.add_parser("add", help="create a single-use enrollment token")
    node_add.add_argument("name")
    node_add.add_argument(
        "--ttl", type=int, default=900, help="token lifetime in seconds (default 900)"
    )
    node_add.add_argument("--json", action="store_true")
    node_add.add_argument("--socket")
    node_add.set_defaults(func=_cmd_node_add)
    node_list = node_sub.add_parser("list", help="list nodes")
    node_list.add_argument("--json", action="store_true")
    node_list.add_argument("--socket")
    node_list.set_defaults(func=_cmd_node_list)
    node_revoke = node_sub.add_parser("revoke", help="revoke a node certificate")
    node_revoke.add_argument("node")
    node_revoke.add_argument("--socket")
    node_revoke.set_defaults(func=_cmd_node_revoke)
    node_reset = node_sub.add_parser(
        "reset", help="re-enable a node quarantined by a tripwire"
    )
    node_reset.add_argument("node")
    node_reset.add_argument("--socket")
    node_reset.set_defaults(func=_cmd_node_reset)
    node_rename = node_sub.add_parser("rename", help="rename an enrolled node")
    node_rename.add_argument("node")
    node_rename.add_argument("name")
    node_rename.add_argument("--socket")
    node_rename.set_defaults(func=_cmd_node_rename)
    node_retire = node_sub.add_parser(
        "retire", help="retire a revoked node and free its name for replacement"
    )
    node_retire.add_argument("node")
    node_retire.add_argument("--socket")
    node_retire.set_defaults(func=_cmd_node_retire)
    node_update = node_sub.add_parser(
        "update", help="push and install the current agent release"
    )
    node_update.add_argument("node")
    node_update.add_argument(
        "--rollback", action="store_true", help="restore the previous release"
    )
    node_update.add_argument(
        "--runtime",
        choices=("rust", "python"),
        help="switch the node onto the static Rust agent (or back to Python)",
    )
    node_update.add_argument("--socket")
    node_update.set_defaults(func=_cmd_node_update)
    node_uninstall = node_sub.add_parser(
        "uninstall", help="remove the agent from a node"
    )
    node_uninstall.add_argument("node")
    node_uninstall.add_argument("--socket")
    node_uninstall.set_defaults(func=_cmd_node_uninstall)
    node_labels = node_sub.add_parser("labels", help="set labels on a node")
    node_labels.add_argument("node")
    node_labels.add_argument("labels", nargs="+", metavar="key=value")
    node_labels.add_argument("--socket")
    node_labels.set_defaults(func=_cmd_node_labels)

    freeze = sub.add_parser("freeze", help="stop or allow all remote execution")
    freeze.add_argument("state", choices=("on", "off", "status"))
    freeze.add_argument("--reason")
    freeze.add_argument("--socket")
    freeze.set_defaults(func=_cmd_freeze)

    session = sub.add_parser(
        "session", help="grant or revoke per-OpenCode-session node access"
    )
    session_sub = session.add_subparsers(dest="session_command", required=True)
    session_list = session_sub.add_parser("list", help="list explicit grants")
    session_list.add_argument("--json", action="store_true")
    session_list.add_argument("--socket")
    session_list.set_defaults(func=_cmd_session_list)
    session_grant = session_sub.add_parser("grant", help="grant a session access")
    session_grant.add_argument("session")
    session_grant.add_argument("--all", dest="all_nodes", action="store_true")
    session_grant.add_argument(
        "--node", action="append", help="node name or id (repeatable)"
    )
    session_grant.add_argument(
        "--label-selector",
        action="append",
        metavar="KEY=VALUE",
        help="grant every active node with this label (repeatable)",
    )
    session_grant.add_argument(
        "--file-node",
        action="append",
        help="allow file upload/download on this node (repeatable)",
    )
    session_grant.add_argument(
        "--no-file-transfer",
        action="store_true",
        help="disable file transfer on every node for this session",
    )
    session_grant.add_argument(
        "--ttl", type=int, default=0, help="expiry in seconds (default: no expiry)"
    )
    session_grant.add_argument("--label", help="operator note")
    session_grant.add_argument("--socket")
    session_grant.set_defaults(func=_cmd_session_grant)
    session_revoke = session_sub.add_parser("revoke", help="revoke a session grant")
    session_revoke.add_argument("session")
    session_revoke.add_argument("--socket")
    session_revoke.set_defaults(func=_cmd_session_revoke)

    access = sub.add_parser("access", help="inspect or change the default access")
    access_sub = access.add_subparsers(dest="access_command", required=True)
    access_show = access_sub.add_parser("show", help="show the default and grants")
    access_show.add_argument("--json", action="store_true")
    access_show.add_argument("--socket")
    access_show.set_defaults(func=_cmd_access_show)
    access_default = access_sub.add_parser(
        "default", help="set the default for sessions without a grant"
    )
    access_default.add_argument("mode", choices=["deny", "all"])
    access_default.add_argument(
        "--yes", action="store_true", help="required to opt in to all"
    )
    access_default.add_argument("--socket")
    access_default.set_defaults(func=_cmd_access_default)

    fleet = sub.add_parser("fleet", help="manage reusable fleet installers")
    fleet_sub = fleet.add_subparsers(dest="fleet_command", required=True)
    fleet_add = fleet_sub.add_parser("add", help="create a fleet one-liner")
    fleet_add.add_argument("--label", default="")
    fleet_add.add_argument("--ttl", type=int, default=3600)
    fleet_add.add_argument("--max-uses", type=int, default=50)
    fleet_add.add_argument("--json", action="store_true")
    fleet_add.add_argument("--socket")
    fleet_add.set_defaults(func=_cmd_fleet_add)
    fleet_list = fleet_sub.add_parser("list", help="list fleet installers")
    fleet_list.add_argument("--json", action="store_true")
    fleet_list.add_argument("--socket")
    fleet_list.set_defaults(func=_cmd_fleet_list)
    fleet_revoke = fleet_sub.add_parser("revoke", help="revoke a fleet installer")
    fleet_revoke.add_argument("id")
    fleet_revoke.add_argument("--socket")
    fleet_revoke.set_defaults(func=_cmd_fleet_revoke)

    audit = sub.add_parser("audit", help="inspect the encrypted audit log")
    audit_sub = audit.add_subparsers(dest="audit_command", required=True)
    audit_tail = audit_sub.add_parser("tail", help="show recent audit entries")
    audit_tail.add_argument("--limit", type=int, default=20)
    audit_tail.add_argument("--socket")
    audit_tail.set_defaults(func=_cmd_audit_tail)
    for name, func in (("search", _cmd_audit_search), ("export", _cmd_audit_export)):
        audit_parser = audit_sub.add_parser(name, help=f"{name} audit entries")
        audit_parser.add_argument("--node")
        audit_parser.add_argument("--session-id", dest="session_id")
        audit_parser.add_argument("--actor")
        audit_parser.add_argument("--action")
        audit_parser.add_argument("--outcome")
        audit_parser.add_argument("--since", type=int)
        audit_parser.add_argument("--until", type=int)
        audit_parser.add_argument("--limit", type=int, default=100)
        audit_parser.add_argument("--offset", type=int, default=0)
        if name == "search":
            audit_parser.add_argument("--json", action="store_true")
        else:
            audit_parser.add_argument("--format", choices=("json", "csv"), default="json")
        audit_parser.add_argument("--socket")
        audit_parser.set_defaults(func=func)
    audit_verify = audit_sub.add_parser("verify", help="verify the hash chain")
    audit_verify.add_argument("--socket")
    audit_verify.set_defaults(func=_cmd_audit_verify)

    policy = sub.add_parser("policy", help="check the command policy")
    policy_sub = policy.add_subparsers(dest="policy_command", required=True)
    policy_check = policy_sub.add_parser("check", help="check one command")
    policy_check.add_argument("command")
    policy_check.set_defaults(func=_cmd_policy_check)

    backup = sub.add_parser("backup", help="create or restore encrypted state backups")
    backup_sub = backup.add_subparsers(dest="backup_command", required=True)
    backup_create = backup_sub.add_parser("create", help="write a backup archive")
    backup_create.add_argument("output")
    backup_create.set_defaults(func=_cmd_backup_create)
    backup_inspect = backup_sub.add_parser("inspect", help="show backup metadata")
    backup_inspect.add_argument("archive")
    backup_inspect.set_defaults(func=_cmd_backup_inspect)
    backup_restore = backup_sub.add_parser(
        "restore", help="restore into TETHER_DATA (daemon must be stopped)"
    )
    backup_restore.add_argument("archive")
    backup_restore.add_argument("--force", action="store_true")
    backup_restore.set_defaults(func=_cmd_backup_restore)

    health = sub.add_parser("healthcheck", help="check daemon health")
    health.add_argument("--socket")
    health.set_defaults(func=_cmd_healthcheck)

    version = sub.add_parser("version", help="print the version")
    version.set_defaults(func=_cmd_version)
    return parser


def _cmd_backup_create(args: argparse.Namespace) -> int:
    data_dir = Path(os.environ.get("TETHER_DATA", "/data")).expanduser()
    info = create_backup(data_dir, Path(args.output))
    print(f"Backup written: {info['path']} ({info['size']} bytes)")
    print("Included:", ", ".join(info["included"]) or "(nothing)")
    print("Keep this archive offline and mode 0600; it can decrypt audit state.")
    return 0


def _cmd_backup_inspect(args: argparse.Namespace) -> int:
    info = inspect_backup(Path(args.archive))
    _print_json(info)
    return 0


def _cmd_backup_restore(args: argparse.Namespace) -> int:
    data_dir = Path(os.environ.get("TETHER_DATA", "/data")).expanduser()
    info = restore_backup(Path(args.archive), data_dir, force=args.force)
    print(f"Restored backup into {info['data_dir']}")
    print("Start the daemon and verify /healthz and the node list.")
    return 0


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    level_name = os.environ.get(
        "TETHER_LOG_LEVEL", "DEBUG" if args.verbose else "INFO"
    ).upper()
    level = getattr(logging, level_name, logging.INFO)
    logging.basicConfig(
        level=level,
        format="%(asctime)s %(levelname)s %(name)s: %(message)s",
        stream=sys.stderr,
    )
    if not getattr(args, "command", None):
        parser.print_help()
        return 2
    try:
        return int(args.func(args))
    except (
        ControlError,
        StoreError,
        CryptoError,
        AddressPolicyError,
        ServerError,
        BackupError,
        OSError,
    ) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 1
    except KeyboardInterrupt:
        return 130


if __name__ == "__main__":
    raise SystemExit(main())
