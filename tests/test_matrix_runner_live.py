"""Live integration test for the matrix runner.

The module itself has no transport; this test supplies one over loopback and
proves the whole path: a real HTTP server, a real cookie per identity, the
Track A fingerprint, and a pass/fail/invalid verdict.

Only 127.0.0.1 is contacted.  No external target, no project database.
"""

from __future__ import annotations

import threading
import time
import unittest
import urllib.error
import urllib.request
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

from app.differential import Response
from app.identity import Endpoint, Identity, MatrixPlan, ObjectRef, Ownership
from app.matrix_runner import MatrixRunner


class _State:
    leak = False
    anonymous_login = False


class _Handler(BaseHTTPRequestHandler):
    def do_GET(self):  # noqa: N802 - http.server contract
        if self.path == "/login":
            self._send(200, "<html><title>Sign in</title><form>"
                            "<input type=password name=password></form></html>")
            return
        if self.path != "/invoices/1001":
            self._send(404, "not found")
            return
        cookie = self.headers.get("Cookie", "")
        if "sid=alice" in cookie:
            self._send(200, "<html><h1>Invoice 1001</h1>"
                            "<p>owner alice</p></html>")
            return
        if "sid=bob" in cookie and _State.leak:
            self._send(200, "<html><h1>Invoice 1001</h1>"
                            "<p>owner alice</p></html>")
            return
        if "sid=bob" in cookie:
            self._send(403, "Forbidden")
            return
        if _State.anonymous_login:
            self._send(200, "<html><title>Sign in</title><form>"
                            "<input type=password name=password></form></html>")
            return
        self._send(401, "Unauthorized")

    def _send(self, status: int, body: str) -> None:
        payload = body.encode()
        self.send_response(status)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        self.send_header("Content-Length", str(len(payload)))
        self.end_headers()
        self.wfile.write(payload)

    def log_message(self, *args) -> None:  # keep the test output clean
        return


def _plan() -> MatrixPlan:
    ownership = Ownership()
    ownership.add(ObjectRef("invoice", "1001", owner_label="alice",
                            tenant="tenant-a", source="operator",
                            confidence=1.0))
    identities = [
        Identity("alice", role="admin", tenant="tenant-a",
                 session_name="alice-session",
                 liveness="GET /invoices/1001 returns 200"),
        Identity("bob", role="member", tenant="tenant-a",
                 session_name="bob-session",
                 liveness="GET /invoices/1001 returns 403"),
        Identity("anonymous", role="anonymous",
                 liveness="GET /invoices/1001 returns 401"),
    ]
    return MatrixPlan(ownership, identities,
                      [Endpoint("/invoices/1001", object_type="invoice")])


class LiveMatrixTests(unittest.TestCase):

    @classmethod
    def setUpClass(cls):
        cls.server = ThreadingHTTPServer(("127.0.0.1", 0), _Handler)
        cls.port = cls.server.server_address[1]
        cls.thread = threading.Thread(target=cls.server.serve_forever,
                                      daemon=True)
        cls.thread.start()

    @classmethod
    def tearDownClass(cls):
        cls.server.shutdown()
        cls.server.server_close()

    def setUp(self):
        _State.leak = False
        _State.anonymous_login = False

    def _fetch(self, cell):
        cookie = {"alice": "sid=alice", "bob": "sid=bob",
                  "anonymous": ""}[cell.identity]
        headers = {"Cookie": cookie} if cookie else {}
        url = f"http://127.0.0.1:{self.port}{cell.endpoint}"
        request = urllib.request.Request(url, headers=headers)
        started = time.monotonic()
        try:
            with urllib.request.urlopen(request, timeout=5) as response:
                return Response(
                    status=response.status, headers=dict(response.headers),
                    body=response.read(), url=response.geturl(),
                    elapsed_ms=(time.monotonic() - started) * 1000)
        except urllib.error.HTTPError as exc:
            with exc:
                return Response(
                    status=exc.code, headers=dict(exc.headers),
                    body=exc.read(), url=url,
                    elapsed_ms=(time.monotonic() - started) * 1000)

    def test_all_cells_pass_against_a_real_server(self):
        report = MatrixRunner(_plan(), self._fetch).run()
        self.assertEqual(report.summary(), {
            "total": 3, "pass": 3, "fail": 0, "invalid": 0, "blocked": 0})

    def test_leak_is_one_finding_against_a_real_server(self):
        _State.leak = True
        report = MatrixRunner(_plan(), self._fetch).run()
        self.assertEqual(report.summary()["fail"], 1)
        self.assertEqual(report.findings[0].identity, "bob")
        self.assertEqual(report.findings[0].observed_status, 200)

    def test_login_page_is_invalid_against_a_real_server(self):
        _State.anonymous_login = True
        report = MatrixRunner(_plan(), self._fetch).run()
        self.assertEqual(report.summary()["invalid"], 1)
        self.assertEqual(report.invalid[0].identity, "anonymous")
        self.assertTrue(report.invalid[0].evidence["login_page"])


if __name__ == "__main__":
    unittest.main()
