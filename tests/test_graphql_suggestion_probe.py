"""GraphQL suggestions: a leaked field name, a plain error, and a gate."""
from __future__ import annotations

import json
import threading
import unittest
import urllib.request
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

from app.capabilities import graphql_suggestion_probe as module
from app.capabilities.base import Context


class _Handler(BaseHTTPRequestHandler):
    def do_POST(self):  # noqa: N802 - http.server contract
        size = int(self.headers.get("Content-Length") or 0)
        try:
            body = json.loads(self.rfile.read(size) or b"{}")
        except ValueError:
            body = {}
        query = str(body.get("query") or "")
        if self.path == "/graphql-gate":
            payload = {"errors": [{"message": "denied"}]}
            self._send(403, payload)
            return
        if "__typename" in query:
            self._send(200, {"data": {"__typename": "Query"}})
        elif self.path == "/graphql-quiet":
            self._send(200, {"errors": [{"message":
                                         "Cannot query field "
                                         "'udjatNoSuchField' on type 'Query'."}]})
        else:
            self._send(200, {"errors": [{
                "message": "Cannot query field 'udjatNoSuchField' on type "
                           "'Query'. Did you mean 'productInformation'?",
                "extensions": {"suggestions": ["productInformation"]}}]})

    def _send(self, status, payload):
        raw = json.dumps(payload).encode()
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(raw)))
        self.end_headers()
        self.wfile.write(raw)

    def log_message(self, *args):
        pass


class GraphQLSuggestionTests(unittest.TestCase):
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

    def test_suggestion_is_a_candidate(self):
        result = module.run(self._ctx("/graphql"))[0]
        self.assertEqual(result.verdict, "candidate", result.as_dict())
        self.assertIn("productInformation", result.raw["suggestions"])

    def test_generic_error_is_negative(self):
        result = module.run(self._ctx("/graphql-quiet"))[0]
        self.assertEqual(result.verdict, "negative", result.as_dict())

    def test_gate_is_blocked(self):
        result = module.run(self._ctx("/graphql-gate"))[0]
        self.assertEqual(result.verdict, "blocked")


if __name__ == "__main__":
    unittest.main()
