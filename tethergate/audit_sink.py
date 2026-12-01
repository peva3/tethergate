"""Best-effort append-only audit sink.

The sink is operator-configured and deliberately asynchronous: a slow or broken
collector must never block command execution or the encrypted local audit chain.
Failures are logged and counted, not written back into the audit stream.
"""

from __future__ import annotations

import json
import logging
import queue
import threading
import time
import urllib.error
import urllib.request
from typing import Any

LOG = logging.getLogger("tethergate.audit_sink")


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        raise urllib.error.HTTPError(
            req.full_url, code, "audit sink redirects are not allowed", headers, fp
        )


class AuditSink:
    def __init__(self, url: str, token: str | None = None, timeout: float = 5.0) -> None:
        self.url = url
        self.token = token or None
        self.timeout = timeout
        self._queue: queue.Queue[dict[str, Any] | None] = queue.Queue(maxsize=1000)
        self._thread: threading.Thread | None = None
        self._stop = threading.Event()
        self.delivered = 0
        self.failed = 0

    def start(self) -> None:
        if self._thread is not None:
            return
        self._thread = threading.Thread(
            target=self._run, name="tethergate-audit-sink", daemon=True
        )
        self._thread.start()

    def stop(self) -> None:
        deadline = time.monotonic() + 5
        while not self._queue.empty() and time.monotonic() < deadline:
            time.sleep(0.02)
        remaining = self._queue.qsize()
        if remaining:
            self.failed += remaining
            LOG.warning("audit sink stopped with %s undelivered entries", remaining)
            while True:
                try:
                    self._queue.get_nowait()
                except queue.Empty:
                    break
        self._stop.set()
        try:
            self._queue.put_nowait(None)
        except queue.Full:
            pass
        if self._thread is not None:
            self._thread.join(timeout=5)
            self._thread = None

    def enqueue(self, entry: dict[str, Any]) -> None:
        try:
            self._queue.put_nowait(entry)
        except queue.Full:
            self.failed += 1
            LOG.warning("audit sink queue is full; dropping one entry")

    def status(self) -> dict[str, Any]:
        return {
            "enabled": True,
            "delivered": self.delivered,
            "failed": self.failed,
            "queued": self._queue.qsize(),
        }

    def _run(self) -> None:
        while not self._stop.is_set():
            try:
                entry = self._queue.get(timeout=1)
            except queue.Empty:
                continue
            if entry is None:
                return
            for attempt in range(3):
                if self._post(entry):
                    self.delivered += 1
                    break
                time.sleep(min(2**attempt, 5))
            else:
                self.failed += 1
                LOG.warning("audit sink rejected or could not deliver an entry")

    def _post(self, entry: dict[str, Any]) -> bool:
        body = json.dumps(entry, sort_keys=True, default=str).encode("utf-8")
        request = urllib.request.Request(
            self.url,
            data=body,
            method="POST",
            headers={
                "Content-Type": "application/json",
                "User-Agent": "tethergate-audit-sink",
            },
        )
        if self.token:
            request.add_header("Authorization", f"Bearer {self.token}")
        opener = urllib.request.build_opener(_NoRedirect)
        try:
            with opener.open(request, timeout=self.timeout) as response:
                return 200 <= response.status < 300
        except (urllib.error.URLError, TimeoutError, OSError) as exc:
            LOG.debug("audit sink delivery failed: %s", exc)
            return False
