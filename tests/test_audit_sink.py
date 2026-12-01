import json
import threading
import time
from http.server import BaseHTTPRequestHandler, HTTPServer

from tethergate.audit_sink import AuditSink


class _Collector(BaseHTTPRequestHandler):
    received: list[dict] = []

    def do_POST(self):  # noqa: N802 - stdlib handler API
        length = int(self.headers.get("Content-Length", "0"))
        self.received.append(json.loads(self.rfile.read(length)))
        self.send_response(204)
        self.end_headers()

    def log_message(self, *_args):
        return


def test_audit_sink_delivers_entries():
    server = HTTPServer(("127.0.0.1", 0), _Collector)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    sink = AuditSink(f"http://127.0.0.1:{server.server_port}/events")
    sink.start()
    try:
        sink.enqueue({"id": 1, "action": "exec", "outcome": "ok"})
        deadline = time.monotonic() + 5
        while not _Collector.received and time.monotonic() < deadline:
            time.sleep(0.02)
        assert _Collector.received == [{"id": 1, "action": "exec", "outcome": "ok"}]
        assert sink.status()["delivered"] == 1
    finally:
        sink.stop()
        server.shutdown()
        server.server_close()
        thread.join(timeout=2)
        _Collector.received = []
