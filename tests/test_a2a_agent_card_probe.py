"""Current and legacy agent-card paths, a lookalike JSON, and a 404 host."""
from __future__ import annotations

import http.server
import json
import threading
import unittest
import urllib.request

from app.capabilities import a2a_agent_card_probe as module
from app.capabilities.base import Context

CARD = {
    "name": "Reports Agent",
    "protocolVersion": "0.3.0",
    "url": "https://agent.example/a2a",
    "skills": [{"id": "summarise"}, {"id": "translate"}],
    "capabilities": {"streaming": True},
    "securitySchemes": {},
}


class Handler(http.server.BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def do_GET(self):  # noqa: N802 - http.server contract
        if self.path == "/current/.well-known/agent-card.json":
            body, status = json.dumps(CARD), 200
        elif self.path == "/legacy/.well-known/agent.json":
            body, status = json.dumps({"name": "legacy", "url": "https://legacy.example",
                                       "skills": []}), 200
        elif self.path == "/lookalike/.well-known/agent-card.json":
            body, status = json.dumps({"name": "not a card", "hello": "world"}), 200
        elif self.path == "/text/.well-known/agent-card.json":
            body, status = "plain text", 200
        else:
            body, status = "not found", 404
        raw = body.encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(raw)))
        self.end_headers()
        self.wfile.write(raw)


class A2ACardTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        cls.thread = threading.Thread(target=cls.server.serve_forever, daemon=True)
        cls.thread.start()
        cls.base = f"http://127.0.0.1:{cls.server.server_port}"

    @classmethod
    def tearDownClass(cls):
        cls.server.shutdown()
        cls.server.server_close()

    def verdict(self, prefix):
        ctx = Context(self.base + prefix, opener=urllib.request.urlopen)
        return module.run(ctx)[0]

    def test_the_current_path_is_confirmed(self):
        result = self.verdict("/current")
        self.assertEqual(result.verdict, "confirmed", result.evidence)
        self.assertEqual(result.raw["skills"], 2)
        self.assertIn("no declared security scheme", result.title)

    def test_the_legacy_path_is_read_too(self):
        result = self.verdict("/legacy")
        self.assertEqual(result.verdict, "confirmed", result.evidence)
        self.assertEqual(result.status, 200)

    def test_a_json_document_that_is_not_a_card_is_negative(self):
        result = self.verdict("/lookalike")
        self.assertEqual(result.verdict, "negative", result.evidence)
        self.assertIn("not an agent card", result.evidence)

    def test_a_non_json_200_is_negative(self):
        result = self.verdict("/text")
        self.assertEqual(result.verdict, "negative", result.evidence)
        self.assertIn("not JSON", result.evidence)


if __name__ == "__main__":
    unittest.main()
