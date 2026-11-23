"""Static alias traversal: a real outside file, a control, and the safe form."""
from __future__ import annotations

import unittest
import urllib.parse

from app.capabilities import static_alias_traversal_probe as module
from app.capabilities.base import Context
from tests.capability_support import Response

BASE = "http://127.0.0.1:9"
ROBOTS = b"User-agent: *\nDisallow: /udjat-canary\n"
CSS = b"body { color: #111; }\n"
GENERIC = b"<html><body><div id=\"app\">loading</div></body></html>\n"


class AliasFixture:
    """An opener that models one or more nginx alias prefixes."""

    def __init__(self, prefixes=("/static",), *, safe=False,
                 catch_all=False, generic_catch_all=False, outside=True,
                 only=""):
        self.prefixes = prefixes
        self.safe = safe
        self.catch_all = catch_all
        self.generic_catch_all = generic_catch_all
        self.outside = outside
        self.only = only
        self.calls: list[str] = []

    def _serves_variant(self, raw: str) -> bool:
        if not self.only:
            return True
        if self.only == "off-by-slash":
            return "%" not in raw
        if self.only == "encoded-slash":
            return "%2f" in raw.lower()
        if self.only == "encoded-dot":
            return "%2e%2e" in raw.lower()
        return False

    def __call__(self, req, timeout=10):
        raw = urllib.parse.urlsplit(req.full_url).path
        decoded = urllib.parse.unquote(raw)
        self.calls.append(decoded)
        if decoded == "/robots.txt":
            return (Response(200, body=ROBOTS, ctype="text/plain")
                    if self.outside else Response(404))
        if decoded in ("/favicon.ico", "/sitemap.xml"):
            return Response(404)
        if self.generic_catch_all and not any(
                decoded == prefix + "/a.css" for prefix in self.prefixes) \
                and not (self.safe and decoded == "/safe/a.css"):
            # A SPA shell or soft-404: every unknown path, including the
            # traversal variants and the random control, gets the same page.
            return Response(200, body=GENERIC, ctype="text/html")
        for prefix in self.prefixes:
            if decoded == prefix + "/a.css":
                return Response(200, body=CSS, ctype="text/css")
            if decoded == prefix + "/robots.txt":
                return Response(404)
            if decoded.startswith(prefix + ".."):
                rest = decoded[len(prefix) + 2:]
                if (rest == "/robots.txt" and self._serves_variant(raw)) \
                        or self.catch_all:
                    return Response(200, body=ROBOTS, ctype="text/plain")
                return Response(404)
        if self.safe and decoded == "/safe/a.css":
            return Response(200, body=CSS, ctype="text/css")
        if decoded.startswith("/safe..") or decoded == "/safe/robots.txt":
            return Response(404)
        return Response(404)


def _context(fixture, routes):
    return Context(BASE, routes=routes, opener=fixture, max_requests=14)


def _routes(*paths):
    return [{"method": "GET", "path": path} for path in paths]


class StaticAliasTraversalTests(unittest.TestCase):
    def test_off_by_slash_alias_confirms(self):
        fixture = AliasFixture(prefixes=("/static",))
        results = module.run(_context(fixture, _routes("/static/a.css")))
        self.assertEqual([r.verdict for r in results], ["confirmed"])
        self.assertEqual(results[0].raw["prefix"], "/static")
        self.assertEqual(results[0].raw["file"], "/robots.txt")
        self.assertEqual(results[0].raw["variant"], "off-by-slash")
        self.assertIn("/robots.txt", fixture.calls)
        self.assertIn("/static/robots.txt", fixture.calls)
        # The control is randomised; assert its shape rather than its name.
        self.assertTrue(any(call.startswith("/static../udjat-")
                            for call in fixture.calls))
        self.assertLessEqual(len(fixture.calls), 24)

    def test_second_and_third_prefixes_confirm(self):
        for prefix in ("/assets", "/media"):
            fixture = AliasFixture(prefixes=(prefix,))
            results = module.run(_context(
                fixture, _routes(f"{prefix}/a.css")))
            self.assertEqual([r.verdict for r in results], ["confirmed"],
                             prefix)

    def test_safe_trailing_slash_prefix_is_negative(self):
        fixture = AliasFixture(prefixes=(), safe=True)
        results = module.run(_context(fixture, _routes("/safe/a.css")))
        self.assertEqual([r.verdict for r in results], ["negative"])

    def test_catch_all_is_inconclusive_not_confirmed(self):
        fixture = AliasFixture(prefixes=("/static",), catch_all=True)
        results = module.run(_context(fixture, _routes("/static/a.css")))
        self.assertEqual([r.verdict for r in results], ["inconclusive"])

    def test_generic_catch_all_is_inconclusive_not_candidate(self):
        # Regression for F2: the control does not echo the reference file, so
        # comparing the variant to the reference alone used to yield candidate.
        fixture = AliasFixture(prefixes=("/static",), generic_catch_all=True)
        results = module.run(_context(fixture, _routes("/static/a.css")))
        self.assertEqual([r.verdict for r in results], ["inconclusive"])
        self.assertNotIn("candidate", [r.verdict for r in results])

    def test_no_reference_file_is_inconclusive(self):
        fixture = AliasFixture(prefixes=("/static",), outside=False)
        results = module.run(_context(fixture, _routes("/static/a.css")))
        self.assertEqual([r.verdict for r in results], ["inconclusive"])

    def test_no_static_prefix_is_blocked(self):
        fixture = AliasFixture(prefixes=())
        results = module.run(_context(fixture, _routes("/login", "/api/v1")))
        self.assertEqual([r.verdict for r in results], ["blocked"])

    def test_each_traversal_shape_confirms_on_its_own(self):
        for label in ("off-by-slash", "encoded-slash", "encoded-dot"):
            fixture = AliasFixture(prefixes=("/static",), only=label)
            results = module.run(_context(
                fixture, _routes("/static/a.css")))
            self.assertEqual([r.verdict for r in results], ["confirmed"],
                             label)
            self.assertEqual(results[0].raw["variant"], label)


if __name__ == "__main__":
    unittest.main()
