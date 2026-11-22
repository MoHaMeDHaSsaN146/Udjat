"""GraphQL depth: schema-driven nesting, an unlimited twin and a limited one."""
from __future__ import annotations

import json
import threading
import unittest
import urllib.request
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

from app.capabilities import graphql_depth_probe as module
from app.capabilities.base import Context

SCHEMA = {"data": {"__schema": {
    "queryType": {"name": "Query"},
    "types": [
        {"name": "Query", "kind": "OBJECT", "fields": [
            {"name": "node", "args": [],
             "type": {"kind": "OBJECT", "name": "Node", "ofType": None}}]},
        {"name": "Node", "kind": "OBJECT", "fields": [
            {"name": "child", "args": [],
             "type": {"kind": "OBJECT", "name": "Node", "ofType": None}}]},
        {"name": "String", "kind": "SCALAR", "fields": None},
    ],
}}}

FLAT = {"data": {"__schema": {
    "queryType": {"name": "Query"},
    "types": [
        {"name": "Query", "kind": "OBJECT", "fields": [
            {"name": "name", "args": [],
             "type": {"kind": "SCALAR", "name": "String", "ofType": None}}]},
    ],
}}}


class _Handler(BaseHTTPRequestHandler):
    def do_POST(self):  # noqa: N802 - http.server contract
        size = int(self.headers.get("Content-Length") or 0)
        try:
            body = json.loads(self.rfile.read(size) or b"{}")
        except ValueError:
            body = {}
        query = str(body.get("query") or "")
        if "__schema" in query:
            if self.path == "/graphql-flat":
                payload = FLAT
            elif self.path == "/graphql-broken":
                payload = {"errors": [{"message": "introspection disabled"}]}
            else:
                payload = SCHEMA
        else:
            levels = query.count("child")
            if self.path == "/graphql-limited" and levels > 3:
                payload = {"errors": [{"message":
                                       f"Query depth {levels} exceeds max depth 3"}]}
            else:
                payload = {"data": {"node": {"child": {}}}}
        raw = json.dumps(payload).encode()
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(raw)))
        self.end_headers()
        self.wfile.write(raw)

    def log_message(self, *args):
        pass


class GraphQLDepthTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.server = ThreadingHTTPServer(("127.0.0.1", 0), _Handler)
        cls.thread = threading.Thread(target=cls.server.serve_forever, daemon=True)
        cls.thread.start()
        cls.base = f"http://127.0.0.1:{cls.server.server_address[1]}"

    @classmethod
    def tearDownClass(cls):
        cls.server.shutdown()
        cls.server.server_close()

    def _ctx(self, path):
        return Context(self.base,
                       routes=[{"method": "POST", "path": path}],
                       opener=urllib.request.urlopen)

    def test_accepting_eight_levels_is_a_candidate(self):
        result = module.run(self._ctx("/graphql"))[0]
        self.assertEqual(result.verdict, "candidate", result.as_dict())
        self.assertIn("8-level", result.title)
        self.assertEqual(result.raw["depth"], 8)

    def test_depth_limit_is_a_negative(self):
        result = module.run(self._ctx("/graphql-limited"))[0]
        self.assertEqual(result.verdict, "negative", result.as_dict())
        self.assertIn("depth/complexity", result.title)

    def test_disabled_introspection_is_blocked_with_the_reason(self):
        result = module.run(self._ctx("/graphql-broken"))[0]
        self.assertEqual(result.verdict, "blocked")
        self.assertIn("Introspection is disabled", result.title)

    def test_schema_without_a_cycle_is_blocked(self):
        result = module.run(self._ctx("/graphql-flat"))[0]
        self.assertEqual(result.verdict, "blocked")
        self.assertIn("no recursive object field", result.title)


if __name__ == "__main__":
    unittest.main()
