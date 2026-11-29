"""XML tag injection: a parser error, a reflected element, an escaped control."""
from __future__ import annotations

import http.server
import threading
import unittest
import urllib.parse
import urllib.request

from app.capabilities import xml_tag_injection_probe as module
from app.capabilities.base import Context


class Handler(http.server.BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def do_GET(self):  # noqa: N802 - http.server contract
        query = urllib.parse.parse_qs(urllib.parse.urlsplit(self.path).query)
        value = (query.get("name") or [""])[0]
        if self.path.startswith("/escape"):
            body = f"<user><name>{value.replace('<', '&lt;')}</name></user>"
            status = 200
        elif self.path.startswith("/element"):
            body = f"<user><name>{value}</name></user>"
            status = 200
        elif "<" in value:
            body = "SAXParseException: The element type must be terminated"
            status = 500
        else:
            body = f"<user><name>{value}</name></user>"
            status = 200
        raw = body.encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/xml")
        self.send_header("Content-Length", str(len(raw)))
        self.end_headers()
        self.wfile.write(raw)


class XmlTagInjectionTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        threading.Thread(target=cls.server.serve_forever, daemon=True).start()
        cls.base = f"http://127.0.0.1:{cls.server.server_port}"

    @classmethod
    def tearDownClass(cls):
        cls.server.shutdown()
        cls.server.server_close()

    def verdict(self, prefix):
        profile = {"routes": {"xml": {"path": f"{prefix}/record",
                                      "param": "name"}}}
        return module.run(Context(self.base, profile=profile,
                                  opener=urllib.request.urlopen))[0]

    def test_a_parser_error_confirms(self):
        result = self.verdict("")
        self.assertEqual(result.verdict, "confirmed", result.evidence)
        self.assertIn("saxparseexception", result.evidence.lower())

    def test_a_reflected_element_confirms_without_an_error(self):
        result = self.verdict("/element")
        self.assertEqual(result.verdict, "confirmed", result.evidence)
        self.assertEqual(result.raw["elements"], ["element"])

    def test_an_escaped_value_is_negative(self):
        result = self.verdict("/escape")
        self.assertEqual(result.verdict, "negative", result.evidence)

    def test_without_a_route_it_refuses(self):
        result = module.run(Context(self.base,
                                    opener=urllib.request.urlopen))[0]
        self.assertEqual(result.verdict, "blocked")
        self.assertIn("xml", result.evidence.lower())


if __name__ == "__main__":
    unittest.main()
