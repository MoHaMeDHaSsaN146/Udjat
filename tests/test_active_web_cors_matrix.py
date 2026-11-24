"""CORS matrix: null and sibling-subdomain reflections, plus the URL spellings.

The CORS runner takes a duck-typed probe, so the test supplies the responses
instead of starting a server: the point is which origin shapes are accepted and
how the finding is worded, not how a socket behaves.
"""
from __future__ import annotations

import unittest

from app import active_web


class _Probe:
    """Answers per (path, Origin) from a fixed table."""

    def __init__(self, table):
        self.table = table
        self.calls = 0

    def request(self, method, url, headers=None):
        self.calls += 1
        path = url.split("://", 1)[-1].split("/", 1)[-1]
        path = "/" + path
        origin = (headers or {}).get("Origin", "")
        status, acao, acac = self.table.get((path, origin),
                                            (200, "", ""))
        reply = {"status": status, "headers": {}, "body": b"{}"}
        if acao:
            reply["headers"]["access-control-allow-origin"] = acao
        if acac:
            reply["headers"]["access-control-allow-credentials"] = acac
        return reply


class CorsMatrixTests(unittest.TestCase):
    BASE = "https://app.example.test"

    def test_a_null_origin_reflection_is_named(self):
        probe = _Probe({("/", "null"): (200, "null", "true")})
        findings = active_web._cors(probe, self.BASE)
        self.assertEqual(len(findings), 1)
        self.assertIn("null origin", findings[0]["title"])
        self.assertIn("with credentials", findings[0]["title"])
        self.assertIn("Origin 'null'", findings[0]["evidence"])

    def test_a_sibling_subdomain_reflection_is_named(self):
        probe = _Probe({("/", "https://udjat.app.example.test"):
                        (200, "https://udjat.app.example.test", "")})
        findings = active_web._cors(probe, self.BASE)
        self.assertEqual(len(findings), 1)
        self.assertIn("sibling subdomain", findings[0]["title"])

    def test_a_wildcard_with_credentials_is_reported(self):
        probe = _Probe({("/", active_web.ORIGIN): (200, "*", "true")})
        findings = active_web._cors(probe, self.BASE)
        self.assertEqual(len(findings), 1)
        self.assertIn("arbitrary origin", findings[0]["title"])

    def test_a_policy_that_reflects_nothing_is_not_a_finding(self):
        probe = _Probe({("/", active_web.ORIGIN): (200, "*", "")})
        self.assertEqual(active_web._cors(probe, self.BASE), [])


class RedirectSpellingTests(unittest.TestCase):
    """Every payload must still resolve to the canary host when parsed."""

    def test_every_spelling_parses_to_the_canary(self):
        for payload in active_web.REDIRECT_PAYLOADS:
            with self.subTest(payload=payload):
                self.assertEqual(active_web._redirect_host(payload),
                                 active_web.CANARY_HOST)

    def test_the_new_spellings_are_present(self):
        spellings = active_web.REDIRECT_PAYLOADS
        self.assertIn("http://example.org/udjat-active-web", spellings)
        self.assertIn("https://example.org:443/udjat-active-web", spellings)
        self.assertIn("https://udjat:web@example.org/udjat-active-web",
                      spellings)


if __name__ == "__main__":
    unittest.main()
