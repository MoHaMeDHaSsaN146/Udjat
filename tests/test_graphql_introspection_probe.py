"""GraphQL introspection: enabled, disabled, and an endpoint that is not GraphQL."""
from __future__ import annotations

import http.server
import json
import threading
import unittest
import urllib.request

from app.capabilities import graphql_introspection_probe as module
from app.capabilities.base import Context


def _handler(mode: str):
    class Handler(http.server.BaseHTTPRequestHandler):
        def log_message(self, *args):
            pass

        def do_POST(self):  # noqa: N802 - http.server contract
            length = int(self.headers.get("Content-Length") or 0)
            self.rfile.read(length)
            if mode == "enabled":
                body = json.dumps({"data": {"__schema": {
                    "queryType": {"name": "Query"},
                    "types": [{"name": "User"}, {"name": "Order"}]}}}).encode()
                status, ctype = 200, "application/json"
            elif mode == "disabled":
                body = json.dumps({"errors": [{"message":
                        "GraphQL introspection is not allowed"}]}).encode()
                status, ctype = 200, "application/json"
            else:
                body, status, ctype = b"<html>hello</html>", 200, "text/html"
            self.send_response(status)
            self.send_header("Content-Type", ctype)
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

    return Handler


def _serve(handler) -> tuple[http.server.ThreadingHTTPServer, str]:
    server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), handler)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    return server, f"http://127.0.0.1:{server.server_port}"


class GraphqlIntrospectionTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.servers = []
        cls.enabled, cls.enabled_base = _serve(_handler("enabled"))
        cls.servers.append(cls.enabled)
        cls.disabled, cls.disabled_base = _serve(_handler("disabled"))
        cls.servers.append(cls.disabled)
        cls.plain, cls.plain_base = _serve(_handler("plain"))
        cls.servers.append(cls.plain)

    @classmethod
    def tearDownClass(cls):
        for server in cls.servers:
            server.shutdown()
            server.server_close()

    def verdict(self, base):
        ctx = Context(base, profile={"routes": {"graphql": "/graphql"}},
                      opener=urllib.request.urlopen)
        results = module.run(ctx)
        self.assertEqual(len(results), 1)
        return results[0]

    def test_an_answered_schema_is_confirmed(self):
        result = self.verdict(self.enabled_base)
        self.assertEqual(result.verdict, "confirmed", result.evidence)
        self.assertIn("queryType=Query", result.evidence)

    def test_a_disabled_introspection_is_negative(self):
        result = self.verdict(self.disabled_base)
        self.assertEqual(result.verdict, "negative", result.evidence)

    def test_a_non_graphql_answer_is_negative(self):
        result = self.verdict(self.plain_base)
        self.assertEqual(result.verdict, "negative", result.evidence)

    def test_no_route_is_blocked(self):
        ctx = Context(self.enabled_base, opener=urllib.request.urlopen)
        result = module.run(ctx)[0]
        self.assertEqual(result.verdict, "blocked", result.evidence)


if __name__ == "__main__":
    unittest.main()
