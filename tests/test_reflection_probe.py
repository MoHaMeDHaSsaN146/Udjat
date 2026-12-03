"""Reflection probe: raw HTML, attribute breakout, escaped twin, absent frame."""
from __future__ import annotations

import html
import http.server
import threading
import unittest
import urllib.parse
import urllib.request

from app.capabilities import reflection_probe as module
from app.capabilities.base import Context


class Handler(http.server.BaseHTTPRequestHandler):
    mode = "raw"

    def log_message(self, *args):
        pass

    def do_GET(self):  # noqa: N802
        query = urllib.parse.parse_qs(
            urllib.parse.urlsplit(self.path).query).get("q", [""])[0]
        if Handler.mode == "raw":
            body = f"<html><body>{query}</body></html>"
        elif Handler.mode == "escaped":
            body = f"<html><body>{html.escape(query)}</body></html>"
        elif Handler.mode == "attr":
            stripped = query.replace("<b>", "").replace("</b>", "")
            body = f'<html><body><input value="{stripped}"></body></html>'
        elif Handler.mode == "token":
            token = urllib.parse.parse_qs(
                urllib.parse.urlsplit(self.path).query).get(
                    "user_token", [""])[0]
            if token == "abc123":
                body = f"<html><body>{query}</body></html>"
            else:
                body = ('<html><form><input type="hidden" name="user_token" '
                        'value="abc123"></form></html>')
        else:
            body = "<html><body>no echo</body></html>"
        raw = body.encode()
        self.send_response(200)
        self.send_header("Content-Type", "text/html")
        self.send_header("Content-Length", str(len(raw)))
        self.end_headers()
        self.wfile.write(raw)


class ReflectionProbeTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        threading.Thread(target=cls.server.serve_forever, daemon=True).start()
        cls.base = f"http://127.0.0.1:{cls.server.server_port}"

    @classmethod
    def tearDownClass(cls):
        cls.server.shutdown()
        cls.server.server_close()

    def _run(self, mode):
        Handler.mode = mode
        profile = {"routes": {"reflection": {"path": "/search", "param": "q"}}}
        return module.run(Context(self.base, profile=profile,
                                 opener=urllib.request.urlopen))[0]

    def test_raw_markup_is_a_candidate(self):
        result = self._run("raw")
        self.assertEqual(result.verdict, "candidate", result.evidence)
        self.assertEqual(result.raw["context"], "html")

    def test_escaped_markup_is_negative(self):
        self.assertEqual(self._run("escaped").verdict, "negative")

    def test_attribute_breakout_is_a_candidate(self):
        result = self._run("attr")
        self.assertEqual(result.verdict, "candidate", result.evidence)
        self.assertEqual(result.raw["context"], "attribute")

    def test_absent_frame_is_inconclusive(self):
        self.assertEqual(self._run("absent").verdict, "inconclusive")

    def test_a_token_gated_page_is_retried_with_its_hidden_token(self):
        result = self._run("token")
        self.assertEqual(result.verdict, "candidate", result.evidence)
        self.assertTrue(result.raw.get("token"), result.raw)
        self.assertIn("user_token", result.evidence)

    def test_no_parameter_is_blocked(self):
        ctx = Context(self.base, opener=urllib.request.urlopen)
        self.assertEqual(module.run(ctx)[0].verdict, "blocked")


if __name__ == "__main__":
    unittest.main()
