"""CSS injection: style block, style attribute, plain text, filtered braces."""
from __future__ import annotations

import html
import http.server
import threading
import unittest
import urllib.parse
import urllib.request

from app.capabilities import css_injection_probe as module
from app.capabilities.base import Context


class Handler(http.server.BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def do_GET(self):  # noqa: N802 - http.server contract
        parts = urllib.parse.urlsplit(self.path)
        value = urllib.parse.parse_qs(parts.query).get("style", [""])[0]
        if parts.path == "/block":
            status, body = 401, "<html><body>login required</body></html>"
        elif parts.path == "/style":
            status = 200
            body = f"<style>.x{{color:red}} {value}</style><p>ok</p>"
        elif parts.path == "/attribute":
            status = 200
            body = f'<div style="color:red; {value}">ok</div>'
        elif parts.path == "/plain":
            status = 200
            body = f"<p>{value}</p>"
        elif parts.path == "/stripped":
            status = 200
            body = (f"<style>.x{{color:red}} "
                    f"{value.replace('{', '').replace('}', '')}</style>")
        elif parts.path == "/escaped":
            status = 200
            body = f"<p>{html.escape(value)}</p>"
        else:
            status = 200
            body = "<p>no reflection here</p>"
        raw = body.encode()
        self.send_response(status)
        self.send_header("Content-Type", "text/html")
        self.send_header("Content-Length", str(len(raw)))
        self.end_headers()
        self.wfile.write(raw)


class CssInjectionTests(unittest.TestCase):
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
        ctx = Context(
            self.base,
            profile={"routes": {"css": f"{path}?style=1"}},
            opener=urllib.request.urlopen,
        )
        return module.run(ctx)[0]

    def test_a_style_block_with_the_rule_is_confirmed(self):
        result = self.verdict("/style")
        self.assertEqual(result.verdict, "confirmed", result.evidence)
        self.assertIn("style", result.title.lower())

    def test_a_style_attribute_with_the_rule_is_confirmed(self):
        result = self.verdict("/attribute")
        self.assertEqual(result.verdict, "confirmed", result.evidence)

    def test_plain_html_reflection_is_negative(self):
        result = self.verdict("/plain")
        self.assertEqual(result.verdict, "negative", result.evidence)
        self.assertIn("not inside a style context", result.evidence)

    def test_braces_filtered_from_a_style_block_are_negative(self):
        result = self.verdict("/stripped")
        self.assertEqual(result.verdict, "negative", result.evidence)
        self.assertIn("braces", result.evidence)

    def test_html_escaped_reflection_is_negative(self):
        result = self.verdict("/escaped")
        self.assertEqual(result.verdict, "negative", result.evidence)

    def test_a_missing_parameter_is_blocked(self):
        ctx = Context(self.base, profile={"routes": {"css": "/style"}},
                      opener=urllib.request.urlopen)
        result = module.run(ctx)[0]
        self.assertEqual(result.verdict, "blocked", result.evidence)
        self.assertIn("parameter", result.title.lower())

    def test_a_login_gate_is_blocked(self):
        result = self.verdict("/block")
        self.assertEqual(result.verdict, "blocked", result.evidence)
        self.assertIn("session", result.title.lower())


if __name__ == "__main__":
    unittest.main()
