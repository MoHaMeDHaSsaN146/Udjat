"""A source map embedded in the bundle is readable without a second request."""
from __future__ import annotations

import base64
import json
import unittest
import urllib.parse

from app.capabilities import source_map_probe as module
from app.capabilities.base import Context
from tests.capability_support import Fixture, Response

BASE = "http://127.0.0.1:9"
HTML = "text/html; charset=utf-8"
JS = "application/javascript; charset=utf-8"

MAP = {
    "version": 3,
    "sources": ["src/app.ts", "src/api.ts"],
    "sourcesContent": ["const x = 1;", "export const y = 2;"],
    "mappings": "AAAA",
}


def _base64_map() -> str:
    raw = json.dumps(MAP).encode()
    return ("data:application/json;base64,"
            + base64.b64encode(raw).decode())


def _page(script: str = "/static/app.js") -> bytes:
    return (f"<html><body><script src=\"{script}\"></script></body></html>"
            ).encode()


def _context(fixture):
    return Context(BASE, routes=[{"method": "GET", "path": "/"}],
                   opener=fixture, max_requests=10)


class InlineSourceMapTests(unittest.TestCase):
    def test_base64_inline_map_is_a_candidate_without_a_fetch(self):
        script = (b"console.log(1);\n//# sourceMappingURL="
                  + _base64_map().encode())
        fixture = Fixture({
            ("GET", "/"): Response(200, body=_page(), ctype=HTML),
            ("GET", "/static/app.js"): Response(200, body=script, ctype=JS),
        })
        results = module.run(_context(fixture))
        self.assertEqual([r.verdict for r in results], ["candidate"])
        self.assertTrue(results[0].raw["inline"])
        self.assertEqual(results[0].raw["sources"], 2)
        self.assertEqual(results[0].raw["embedded"], 2)
        self.assertEqual(len(fixture.calls), 2)

    def test_url_encoded_inline_map_is_read(self):
        encoded = urllib.parse.quote(json.dumps(MAP), safe="")
        script = ("//# sourceMappingURL=data:application/json,"
                  + encoded).encode()
        fixture = Fixture({
            ("GET", "/"): Response(200, body=_page(), ctype=HTML),
            ("GET", "/static/app.js"): Response(200, body=script, ctype=JS),
        })
        results = module.run(_context(fixture))
        self.assertEqual([r.verdict for r in results], ["candidate"])
        self.assertTrue(results[0].raw["inline"])

    def test_inline_data_that_is_not_a_map_is_negative(self):
        script = b"//# sourceMappingURL=data:text/plain,hello"
        fixture = Fixture({
            ("GET", "/"): Response(200, body=_page(), ctype=HTML),
            ("GET", "/static/app.js"): Response(200, body=script, ctype=JS),
        })
        results = module.run(_context(fixture))
        self.assertEqual([r.verdict for r in results], ["negative"])

    def test_inline_map_never_requests_the_data_uri(self):
        script = (b"//# sourceMappingURL=" + _base64_map().encode())
        fixture = Fixture({
            ("GET", "/"): Response(200, body=_page(), ctype=HTML),
            ("GET", "/static/app.js"): Response(200, body=script, ctype=JS),
        })
        module.run(_context(fixture))
        self.assertTrue(all("data:" not in call["url"] for call in fixture.calls))


if __name__ == "__main__":
    unittest.main()
