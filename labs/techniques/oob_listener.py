"""Loopback-only OOB listener for the technique lab.

The lab target needs a URL it can fetch when a probe asks for an out-of-band
callback.  This module binds a tiny HTTP server on 127.0.0.1, counts every
request to ``/hit`` and exposes ``/count`` for the lab driver.  Nothing is
written to disk and no request is forwarded anywhere.

This is a lab driver, not ``app/techniques``: the transport-free package test
does not apply here.  The production path uses an operator-supplied callback
URL and counter file instead (``UDJAT_OOB_CALLBACK`` /
``UDJAT_OOB_COUNT_FILE``), because a real target cannot reach loopback.
"""

from __future__ import annotations

import json
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

DEFAULT_HOST = "127.0.0.1"


class _Handler(BaseHTTPRequestHandler):
    server_version = "TechniqueOOB/1"
    sys_version = ""

    def _send(self, status: int, body: bytes) -> None:
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self) -> None:  # noqa: N802 - BaseHTTPRequestHandler contract
        path = self.path.split("?", 1)[0]
        with self.server.lock:  # type: ignore[attr-defined]
            if path == "/hit" or path.startswith("/hit/"):
                self.server.hits += 1  # type: ignore[attr-defined]
                self._send(200, b'{"ok": true}')
                return
            if path == "/count":
                self._send(200, json.dumps(
                    {"hits": self.server.hits}).encode("utf-8"))  # type: ignore[attr-defined]
                return
        self._send(404, b'{"error": "not found"}')

    def log_message(self, fmt: str, *args) -> None:
        return


class Listener(ThreadingHTTPServer):
    daemon_threads = True
    allow_reuse_address = True

    def __init__(self, address, handler) -> None:
        super().__init__(address, handler)
        self.hits = 0
        self.lock = threading.Lock()


def start(host: str = DEFAULT_HOST, port: int = 0) -> tuple[Listener, str]:
    server = Listener((host, int(port)), _Handler)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    return server, f"http://{host}:{server.server_address[1]}"


__all__ = ["Listener", "start"]
