"""Secondary object reference is dossier-only: it must never send the write."""
from __future__ import annotations

import unittest

from app.capabilities import secondary_object_reference
from app.capabilities.base import Context
from tests.capability_support import Fixture

BASE = "http://127.0.0.1:9"


class SecondaryObjectReferenceTests(unittest.TestCase):
    def test_write_route_produces_a_dossier_with_no_request(self):
        fixture = Fixture({})
        ctx = Context(
            BASE,
            profile={"routes": {"secondary_object": "/api/summaries/{id}"}},
            routes=[{"method": "PUT", "path": "/api/summaries/{id}"}],
            headers={"Authorization": "Bearer owner"},
            opener=fixture,
        )
        results = secondary_object_reference.run(ctx)
        self.assertEqual([r.verdict for r in results], ["dossier"])
        self.assertTrue(results[0].critical)
        self.assertEqual(fixture.calls, [])
        rendered = results[0].raw["dossier"]
        self.assertTrue(rendered.startswith(
            "MANUAL VERIFICATION REQUIRED — DO NOT AUTO-RUN"))
        self.assertIn("<peer-object-id>", rendered)
        self.assertNotIn("Bearer owner", rendered)

    def test_no_write_route_is_blocked_and_sends_nothing(self):
        fixture = Fixture({})
        ctx = Context(BASE, profile={}, routes=[
            {"method": "GET", "path": "/api/reports/{id}"},
        ], opener=fixture)
        results = secondary_object_reference.run(ctx)
        self.assertEqual([r.verdict for r in results], ["blocked"])
        self.assertEqual(fixture.calls, [])


if __name__ == "__main__":
    unittest.main()
