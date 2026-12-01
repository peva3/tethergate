"""Local Unix-socket client used by the CLI and MCP bridge."""

from __future__ import annotations

import json
import os
import socket
from pathlib import Path
from typing import Any

DEFAULT_SOCKET = "/run/tethergate/control.sock"
MAX_RESPONSE = 16 * 1024 * 1024


class ControlError(RuntimeError):
    pass


def control_request(
    payload: dict[str, Any],
    *,
    socket_path: str | Path | None = None,
    timeout: float = 30.0,
) -> dict[str, Any]:
    path = Path(socket_path or os.environ.get("TETHER_SOCKET", DEFAULT_SOCKET))
    if not path.exists():
        raise ControlError(
            f"control socket {path} not found; is the tethergate daemon running?"
        )
    capability = os.environ.get("TETHER_CONTROL_CAPABILITY", "").strip()
    if capability and "capability" not in payload:
        payload = {**payload, "capability": capability}
    message = (json.dumps(payload) + "\n").encode("utf-8")
    sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    sock.settimeout(timeout)
    try:
        sock.connect(str(path))
        sock.sendall(message)
        chunks = bytearray()
        while b"\n" not in chunks:
            chunk = sock.recv(65536)
            if not chunk:
                break
            chunks.extend(chunk)
            if len(chunks) > MAX_RESPONSE:
                raise ControlError("control response is too large")
    except OSError as exc:
        raise ControlError(f"cannot talk to tethergate daemon: {exc}") from exc
    finally:
        sock.close()
    line = bytes(chunks).split(b"\n", 1)[0]
    if not line:
        raise ControlError("empty response from tethergate daemon")
    try:
        response = json.loads(line.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise ControlError("invalid response from tethergate daemon") from exc
    if not isinstance(response, dict):
        raise ControlError("invalid response type from tethergate daemon")
    return response


def control_data(payload: dict[str, Any], **kwargs) -> Any:
    response = control_request(payload, **kwargs)
    if not response.get("ok"):
        raise ControlError(str(response.get("error", "request failed")))
    return response.get("data")
