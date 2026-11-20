"""GraphQL introspection on a POST-only endpoint, without opening the gate.

The endpoint answers GET with 405 + ``Allow: POST``.  The same fixed
``__schema`` query is then sent as POST (a read), while every ordinary POST
check still waits behind the mutation gate.
"""
from __future__ import annotations

import json
import threading
import unittest
import urllib.parse
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

from app import active_web


class _Handler(BaseHTTPRequestHandler):
    methods: list[tuple[str, str]] = []

    def log_message(self, *_args):
        pass

    def _send(self, status: int, payload: dict, headers: dict | None = None):
        body = json.dumps(payload).encode()
        self.send_response(status)
        for key, value in (headers or {}).items():
            self.send_header(key, value)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        path = urllib.parse.urlsplit(self.path).path
        type(self).methods.append(("GET", path))
        if path == "/graphql":
            self._send(405, {"detail": "Method Not Allowed"},
                       {"Allow": "POST"})
        else:
            self._send(404, {"detail": "Not Found"})

    def do_POST(self):
        path = urllib.parse.urlsplit(self.path).path
        type(self).methods.append(("POST", path))
        length = int(self.headers.get("Content-Length") or 0)
        raw = self.rfile.read(length) if length else b"{}"
        try:
            body = json.loads(raw or b"{}")
        except ValueError:
            body = {}
        query = str(body.get("query") or "")
        if path == "/graphql" and "__schema" in query:
            self._send(200, {"data": {"__schema": {
                "queryType": {"name": "Query"},
                "types": [{"name": "Query", "kind": "OBJECT"},
                          {"name": "Vehicle", "kind": "OBJECT"}]}}})
        else:
            self._send(400, {"errors": [{"message": "unsupported query"}]})


class GraphqlPostIntrospectionTests(unittest.TestCase):
    server: ThreadingHTTPServer
    base: str

    @classmethod
    def setUpClass(cls):
        cls.server = ThreadingHTTPServer(("127.0.0.1", 0), _Handler)
        cls.base = f"http://127.0.0.1:{cls.server.server_port}"
        cls.thread = threading.Thread(target=cls.server.serve_forever, daemon=True)
        cls.thread.start()

    @classmethod
    def tearDownClass(cls):
        cls.server.shutdown()
        cls.server.server_close()

    def setUp(self):
        _Handler.methods = []

    def test_post_only_introspection_is_detected(self):
        result = active_web.run(None, self.base, checks=["graphql"])
        checks = [row["check"] for row in result["findings"]]
        self.assertIn("graphql_introspection", checks)
        finding = result["findings"][0]
        self.assertTrue(finding["evidence"].startswith("POST /graphql"),
                        finding["evidence"])
        self.assertEqual(finding["raw"]["types"], 2)
        self.assertNotIn("\"types\"", finding["evidence"])
        self.assertIn(("POST", "/graphql"), _Handler.methods)

    def test_ordinary_post_checks_stay_behind_the_mutation_gate(self):
        result = active_web.run(None, self.base, checks=["login"])
        posts = [path for method, path in _Handler.methods if method == "POST"]
        self.assertEqual(posts, [])
        self.assertTrue(result["skipped"])
        self.assertEqual(result["runs"][0]["status"], "blocked")


if __name__ == "__main__":
    unittest.main()
