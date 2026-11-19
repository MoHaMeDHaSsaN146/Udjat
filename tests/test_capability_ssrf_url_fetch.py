"""SSRF: dossier by default; the callback canary is the only confirmation."""
from __future__ import annotations

import unittest

from app.capabilities import ssrf_url_fetch
from app.capabilities.base import Context
from tests.capability_support import Fixture, Response

BASE = "http://127.0.0.1:9"


def context(fixture, allow=False):
    return Context(
        BASE,
        profile={
            "routes": {"ssrf": "/api/contact"},
            "fields": {"url_field": "mechanic_api"},
            "objects": {"callback_url": "http://127.0.0.1:9/callback"},
            "settings": {"callback_canary": "udjat-ssrf-canary",
                         "method": "POST"},
        },
        headers={"Authorization": "Bearer owner"},
        allow_state_change=allow, opener=fixture, max_requests=5,
    )


class SsrfUrlFetchTests(unittest.TestCase):
    def test_default_is_a_dossier_with_no_request(self):
        fixture = Fixture({})
        results = ssrf_url_fetch.run(context(fixture))
        self.assertEqual([r.verdict for r in results], ["dossier"])
        self.assertEqual(fixture.calls, [])

    def test_canary_returned_by_the_target_is_confirmed(self):
        fixture = Fixture({
            ("POST", "/api/contact"): Response(
                200, {"response_from_api": "udjat-ssrf-canary"}),
        })
        results = ssrf_url_fetch.run(context(fixture, allow=True))
        self.assertEqual([r.verdict for r in results], ["confirmed"])
        self.assertIn(b"127.0.0.1:9/callback",
                      fixture.calls[0]["body"] or b"")
        self.assertEqual(fixture.methods(), ["POST"])

    def test_accepted_without_canary_stays_candidate(self):
        fixture = Fixture({("POST", "/api/contact"):
                           Response(200, {"ok": True})})
        results = ssrf_url_fetch.run(context(fixture, allow=True))
        self.assertEqual([r.verdict for r in results], ["candidate"])

    def test_rejected_callback_is_blocked(self):
        fixture = Fixture({("POST", "/api/contact"):
                           Response(400, {"error": "bad url"})})
        results = ssrf_url_fetch.run(context(fixture, allow=True))
        self.assertEqual([r.verdict for r in results], ["blocked"])


if __name__ == "__main__":
    unittest.main()
