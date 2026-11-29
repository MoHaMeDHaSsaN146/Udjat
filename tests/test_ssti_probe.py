"""SSTI probe: three engine syntaxes, a literal twin and an absent field."""
from __future__ import annotations

import http.server
import re
import threading
import unittest
import urllib.parse
import urllib.request

from app.capabilities import ssti_probe as module
from app.capabilities.base import Context

PRODUCT = str(731 * 17)


class Handler(http.server.BaseHTTPRequestHandler):
    mode = "jinja"

    def log_message(self, *args):
        pass

    def _render(self, value: str) -> str:
        if Handler.mode == "jinja":
            return re.sub(r"\{\{(\d+)\*(\d+)\}\}",
                          lambda m: str(int(m.group(1)) * int(m.group(2))), value)
        if Handler.mode == "el":
            return re.sub(r"\$\{(\d+)\*(\d+)\}",
                          lambda m: str(int(m.group(1)) * int(m.group(2))), value)
        if Handler.mode == "erb":
            return re.sub(r"<%= (\d+)\*(\d+) %>",
                          lambda m: str(int(m.group(1)) * int(m.group(2))), value)
        return value

    def do_GET(self):  # noqa: N802
        query = urllib.parse.parse_qs(
            urllib.parse.urlsplit(self.path).query).get("q", [""])[0]
        if Handler.mode == "absent":
            body = "<html><body>hello</body></html>"
        else:
            body = f"<html><body>{self._render(query)}</body></html>"
        raw = body.encode()
        self.send_response(200)
        self.send_header("Content-Type", "text/html")
        self.send_header("Content-Length", str(len(raw)))
        self.end_headers()
        self.wfile.write(raw)


class SstiProbeTests(unittest.TestCase):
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
        profile = {"routes": {"ssti": {"path": "/greet", "param": "q"}}}
        return module.run(Context(self.base, profile=profile,
                                 opener=urllib.request.urlopen))[0]

    def test_jinja_syntax_is_a_candidate(self):
        result = self._run("jinja")
        self.assertEqual(result.verdict, "candidate", result.evidence)
        self.assertEqual(result.raw["syntax"], "jinja")

    def test_el_syntax_is_a_candidate(self):
        result = self._run("el")
        self.assertEqual(result.verdict, "candidate", result.evidence)
        self.assertEqual(result.raw["syntax"], "el")

    def test_erb_syntax_is_a_candidate(self):
        result = self._run("erb")
        self.assertEqual(result.verdict, "candidate", result.evidence)
        self.assertEqual(result.raw["syntax"], "erb")

    def test_literal_echo_is_negative(self):
        self.assertEqual(self._run("literal").verdict, "negative")

    def test_absent_field_is_inconclusive(self):
        self.assertEqual(self._run("absent").verdict, "inconclusive")

    def test_no_parameter_is_blocked(self):
        ctx = Context(self.base, opener=urllib.request.urlopen)
        self.assertEqual(module.run(ctx)[0].verdict, "blocked")


if __name__ == "__main__":
    unittest.main()
