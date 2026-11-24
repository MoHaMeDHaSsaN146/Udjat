"""TRACE: an echo is a candidate, a 405 is negative, a bare 200 is not enough."""
from __future__ import annotations

import threading
import unittest
import urllib.request
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

from app.capabilities import trace_method_probe as module
from app.capabilities.base import Context


class _Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def do_TRACE(self):
        if self.path == "/hardened":
            self.send_response(405)
            self.send_header("Content-Length", "0")
            self.end_headers()
            return
        if self.path == "/silent":
            body = b"ok"
            self.send_response(200)
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)
            return
        canary = self.headers.get("X-Udjat-Trace", "")
        body = f"TRACE {self.path} HTTP/1.1\r\nX-Udjat-Trace: {canary}\r\n".encode()
        self.send_response(200)
        self.send_header("Content-Type", "message/http")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)


class TraceMethodTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.server = ThreadingHTTPServer(("127.0.0.1", 0), _Handler)
        cls.thread = threading.Thread(target=cls.server.serve_forever, daemon=True)
        cls.thread.start()
        host, port = cls.server.server_address
        cls.base = f"http://{host}:{port}"

    @classmethod
    def tearDownClass(cls):
        cls.server.shutdown()
        cls.server.server_close()

    def context(self, path):
        return Context(self.base, profile={"routes": {"trace": path}},
                       opener=urllib.request.urlopen)

    def test_an_echoed_canary_is_a_candidate(self):
        results = module.run(self.context("/echo"))
        self.assertEqual(results[0].verdict, "candidate", results[0].evidence)
        self.assertIn("canary_echo=yes", results[0].evidence)

    def test_a_refused_trace_is_negative(self):
        results = module.run(self.context("/hardened"))
        self.assertEqual(results[0].verdict, "negative", results[0].evidence)
        self.assertIn("405", results[0].evidence)

    def test_a_2xx_without_an_echo_is_negative(self):
        results = module.run(self.context("/silent"))
        self.assertEqual(results[0].verdict, "negative", results[0].evidence)
        self.assertIn("canary_echo=no", results[0].evidence)

    def test_an_unreachable_host_is_blocked(self):
        ctx = Context("http://127.0.0.1:1", profile={"routes": {"trace": "/"}},
                      timeout=1, opener=urllib.request.urlopen)
        results = module.run(ctx)
        self.assertEqual(results[0].verdict, "blocked")


if __name__ == "__main__":
    unittest.main()
