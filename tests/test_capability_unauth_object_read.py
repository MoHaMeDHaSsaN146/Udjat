"""Anonymous object read: no Authorization header, empty JSON is not evidence."""
from __future__ import annotations

import unittest

from app.capabilities import unauth_object_read
from app.capabilities.base import Context
from tests.capability_support import Fixture, Response

BASE = "http://127.0.0.1:9"


def context(fixture, routes):
    return Context(BASE, profile={}, routes=routes, opener=fixture,
                   max_requests=10)


class UnauthObjectReadTests(unittest.TestCase):
    def test_anonymous_object_is_confirmed_without_any_authorization(self):
        fixture = Fixture({("GET", "/api/items/7"): Response(200, {"id": 7})})
        results = unauth_object_read.run(context(fixture, [
            {"method": "GET", "path": "/api/items/7"}]))
        self.assertEqual([r.verdict for r in results], ["confirmed"])
        self.assertEqual(fixture.calls[0]["headers"].get("Authorization"), None)
        self.assertEqual(results[0].raw["object_id"], "7")

    def test_protected_route_is_negative(self):
        fixture = Fixture({("GET", "/api/items/7"):
                           Response(401, {"error": "unauthorized"})})
        results = unauth_object_read.run(context(fixture, [
            {"method": "GET", "path": "/api/items/7"}]))
        self.assertEqual([r.verdict for r in results], ["negative"])

    def test_empty_json_is_not_evidence(self):
        fixture = Fixture({("GET", "/api/items/7"):
                           Response(200, {"items": [], "count": 0})})
        results = unauth_object_read.run(context(fixture, [
            {"method": "GET", "path": "/api/items/7"}]))
        self.assertEqual([r.verdict for r in results], ["negative"])

    def test_post_only_inventory_is_blocked(self):
        fixture = Fixture({})
        results = unauth_object_read.run(context(fixture, [
            {"method": "POST", "path": "/api/items"}]))
        self.assertEqual([r.verdict for r in results], ["blocked"])
        self.assertEqual(fixture.calls, [])


if __name__ == "__main__":
    unittest.main()
