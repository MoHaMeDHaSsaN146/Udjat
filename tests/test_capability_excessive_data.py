"""Excessive data: peer object PII fields are reported, values are not."""
from __future__ import annotations

import unittest

from app.capabilities import excessive_data
from app.capabilities.base import Context
from tests.capability_support import Fixture, Response

BASE = "http://127.0.0.1:9"


def context(fixture):
    return Context(
        BASE,
        profile={"routes": {"excessive_data": "/api/orders/{order_id}"},
                 "objects": {"order": "6"}},
        headers={"Authorization": "Bearer owner"},
        peer_headers={"Authorization": "Bearer peer"},
        opener=fixture, max_requests=5,
    )


class ExcessiveDataTests(unittest.TestCase):
    def test_peer_pii_fields_are_confirmed_without_values(self):
        fixture = Fixture({
            ("GET", "/api/orders/6"): Response(200, {
                "id": 6,
                "user": {"email": "victim@example.com", "number": "5550100"},
                "total": 10,
            }),
        })
        results = excessive_data.run(context(fixture))
        self.assertEqual([r.verdict for r in results], ["confirmed"])
        self.assertEqual(fixture.methods(), ["GET"])
        self.assertIn("email", results[0].raw["fields"])
        self.assertNotIn("victim@example.com", results[0].evidence)

    def test_pii_value_under_a_generic_key_is_confirmed(self):
        fixture = Fixture({
            ("GET", "/api/orders/6"): Response(200, {
                "receipt": "6",
                "contacts": [{"type": "email", "value": "victim@example.com"},
                             {"type": "phone", "value": "+20-100-000-0001"}],
                "ship_to": {"line": "1 Example Street, Cairo"},
            }),
        })
        results = excessive_data.run(context(fixture))
        self.assertEqual([r.verdict for r in results], ["confirmed"])
        kinds = {row["kind"] for row in results[0].raw["value_paths"]}
        self.assertEqual(kinds, {"email", "phone"})
        self.assertEqual(results[0].raw["fields"], [])
        self.assertNotIn("victim@example.com", results[0].evidence)
        self.assertNotIn("+20-100-000-0001", results[0].evidence)

    def test_the_callers_own_address_is_not_an_exposure(self):
        fixture = Fixture({
            ("GET", "/api/orders/6"): Response(200, {
                "receipt": "6",
                "contacts": [{"type": "email", "value": "peer@example.com"}],
            }),
        })
        ctx = context(fixture)
        ctx.profile["objects"]["peer_email"] = "peer@example.com"
        results = excessive_data.run(ctx)
        self.assertEqual([r.verdict for r in results], ["negative"])

    def test_peer_denial_is_negative(self):
        fixture = Fixture({("GET", "/api/orders/6"):
                           Response(403, {"error": "forbidden"})})
        results = excessive_data.run(context(fixture))
        self.assertEqual([r.verdict for r in results], ["negative"])

    def test_plain_object_without_pii_is_negative(self):
        fixture = Fixture({("GET", "/api/orders/6"):
                           Response(200, {"id": 6, "total": 10})})
        results = excessive_data.run(context(fixture))
        self.assertEqual([r.verdict for r in results], ["negative"])

    def test_missing_object_id_sends_nothing(self):
        fixture = Fixture({})
        ctx = Context(BASE, profile={"routes": {
            "excessive_data": "/api/orders/{order_id}"}},
            peer_headers={"Authorization": "Bearer peer"}, opener=fixture)
        results = excessive_data.run(ctx)
        self.assertEqual([r.verdict for r in results], ["blocked"])
        self.assertEqual(fixture.calls, [])


if __name__ == "__main__":
    unittest.main()
