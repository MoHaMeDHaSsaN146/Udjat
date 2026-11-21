"""Dangling markup: a swallow, a closed attribute, an encoded tag, no echo."""
from __future__ import annotations

import http.server
import threading
import unittest
import urllib.request

from app.capabilities import dangling_markup_probe as module
from app.capabilities.base import Context

FILLER = "A" * 400


class Handler(http.server.BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def do_GET(self):  # noqa: N802 - http.server contract
        path, _, query = self.path.partition("?")
        value = ""
        for part in query.split("&"):
            if part.startswith("q="):
                value = part.split("=", 1)[1]
        import urllib.parse
        value = urllib.parse.unquote(value)
        body = "<html><body>"
        if path == "/swallow":
            body += f"<input value=\"{value}\">{FILLER}</body></html>"
        elif path == "/closed":
            body += f"<input value=\"{value}\">x'</body></html>"
        elif path == "/encoded":
            body += "<input value=\"" + value.replace("<", "&lt;").replace(">", "&gt;") + "\"></body></html>"
        body += ""
        raw = body.encode()
        self.send_response(200)
        self.send_header("Content-Type", "text/html")
        self.send_header("Content-Length", str(len(raw)))
        self.end_headers()
        self.wfile.write(raw)


class DanglingTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        threading.Thread(target=cls.server.serve_forever, daemon=True).start()
        cls.base = f"http://127.0.0.1:{cls.server.server_port}"

    @classmethod
    def tearDownClass(cls):
        cls.server.shutdown()
        cls.server.server_close()

    def verdict(self, path):
        ctx = Context(self.base,
                      profile={"routes": {"dangling": {"path": path, "param": "q"}}},
                      opener=urllib.request.urlopen)
        return module.run(ctx)[0]

    def test_an_open_attribute_is_confirmed(self):
        result = self.verdict("/swallow")
        self.assertEqual(result.verdict, "confirmed", result.evidence)
        self.assertIn("swallow", result.title.lower())

    def test_an_immediately_closed_attribute_is_negative(self):
        result = self.verdict("/closed")
        self.assertEqual(result.verdict, "negative", result.evidence)

    def test_an_encoded_tag_is_negative(self):
        result = self.verdict("/encoded")
        self.assertEqual(result.verdict, "negative", result.evidence)
        self.assertIn("encoded", result.title.lower())

    def test_without_a_route_it_refuses(self):
        ctx = Context(self.base, routes=[], opener=urllib.request.urlopen)
        self.assertEqual(module.run(ctx)[0].verdict, "blocked")


if __name__ == "__main__":
    unittest.main()
