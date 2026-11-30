"""Newline-delimited JSON framing shared by the server and node agent."""

from __future__ import annotations

import json
import socket
from typing import Any

MAX_LINE_BYTES = 2 * 1024 * 1024
MAX_MESSAGES_PER_FEED = 256
MAX_BUFFERED_BYTES = 8 * 1024 * 1024


class ProtocolError(RuntimeError):
    pass


class ConnectionClosed(ProtocolError):
    pass


def encode(message: dict[str, Any]) -> bytes:
    if not isinstance(message, dict):
        raise ProtocolError("protocol messages must be JSON objects")
    try:
        payload = json.dumps(message, separators=(",", ":"), ensure_ascii=False).encode(
            "utf-8"
        )
    except (TypeError, ValueError) as exc:
        raise ProtocolError(f"message is not JSON serializable: {exc}") from exc
    if len(payload) > MAX_LINE_BYTES:
        raise ProtocolError("outbound message too large")
    return payload + b"\n"


def decode(line: bytes) -> dict[str, Any]:
    if len(line) > MAX_LINE_BYTES:
        raise ProtocolError("inbound message too large")
    try:
        message = json.loads(line.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise ProtocolError("invalid JSON message") from exc
    if not isinstance(message, dict):
        raise ProtocolError("protocol message must be a JSON object")
    return message


class LineBuffer:
    """Incremental newline-delimited JSON decoder."""

    def __init__(self, limit: int = MAX_LINE_BYTES) -> None:
        self._buffer = bytearray()
        self._limit = limit
        self._messages: list[dict[str, Any]] = []
        self._message_bytes = 0

    def feed(self, chunk: bytes) -> None:
        if not chunk:
            raise ConnectionClosed("peer closed the connection")
        self._buffer.extend(chunk)
        if len(self._buffer) > self._limit and b"\n" not in self._buffer:
            raise ProtocolError("inbound line exceeds size limit")
        while True:
            newline = self._buffer.find(b"\n")
            if newline == -1:
                break
            raw = bytes(self._buffer[:newline])
            del self._buffer[: newline + 1]
            if not raw.strip():
                continue
            self._messages.append(decode(raw))
            self._message_bytes += len(raw)
            if (
                len(self._messages) > MAX_MESSAGES_PER_FEED
                or self._message_bytes > MAX_BUFFERED_BYTES
            ):
                self._messages = []
                self._message_bytes = 0
                raise ProtocolError("too many buffered messages")

    def pop(self) -> dict[str, Any] | None:
        if not self._messages:
            return None
        message = self._messages.pop(0)
        if not self._messages:
            self._message_bytes = 0
        return message

    def pop_all(self) -> list[dict[str, Any]]:
        messages = self._messages
        self._messages = []
        self._message_bytes = 0
        return messages


def send_message(sock: socket.socket, message: dict[str, Any]) -> None:
    sock.sendall(encode(message))


def recv_message(
    sock: socket.socket,
    buffer: LineBuffer,
    timeout: float,
) -> dict[str, Any]:
    """Read one message, preserving buffered partial data on timeout."""
    import time

    deadline = time.monotonic() + timeout
    while True:
        message = buffer.pop()
        if message is not None:
            return message
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            raise TimeoutError("timed out waiting for a protocol message")
        sock.settimeout(remaining)
        chunk = sock.recv(65536)
        if not chunk:
            raise ConnectionClosed("peer closed the connection")
        buffer.feed(chunk)
        message = buffer.pop()
        if message is not None:
            return message
