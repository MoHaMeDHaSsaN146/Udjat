"""BOLA identity proof: exact JSON scalar plus a soft-404 control.

Two false-positive shapes are pinned here: an identifier that only appears as
a substring of another value (``7`` inside ``17.99``), and a route that
answers 200 with the owner's JSON shape for an identifier that cannot exist.
"""
from __future__ import annotations

import unittest
import urllib.parse
from unittest import mock

from app.capabilities import bola_object_read, bola_query_read
from app.capabilities.base import Context
from tests.capability_support import Fixture, Response

BASE = "http://127.0.0.1:9"


def _headers(req) -> dict[str, str]:
    return {str(k).lower(): str(v) for k, v in req.header_items()}


def _context(fixture, *, route, object_id, query=False):
    profile = {
        "routes": {"bola_query" if query else "bola_object": route},
        "fields": {"query_id": "report_id"},
        "objects": {("report" if query else "vehicle"): object_id},
    }
    return Context(BASE, profile=profile, routes=[], opener=fixture,
                   headers={"Authorization": "Bearer owner"},
                   peer_headers={"Authorization": "Bearer peer"},
                   max_requests=12)


class BolaObjectIdentityTests(unittest.TestCase):
    def test_exact_identifier_confirms(self):
        fixture = Fixture({("GET", "/api/vehicles/veh-a"): Response(200, {
            "id": "veh-a", "owner": "alice", "lat": 30.0, "lon": 31.0})})
        results = bola_object_read.run(_context(
            fixture, route="/api/vehicles/{id}", object_id="veh-a"))
        self.assertEqual([r.verdict for r in results], ["confirmed"])
        self.assertEqual(dict(fixture.calls[-1]["headers"]).get("Authorization"),
                         "Bearer peer")

    def test_identifier_inside_a_number_is_not_identity(self):
        def handler(req, parts):
            if _headers(req).get("authorization") == "Bearer owner":
                return Response(200, {"id": 7, "owner": "alice", "secret": "x"})
            return Response(200, {"id": 17, "owner": "bob", "price": 17.99})

        fixture = Fixture({("GET", "/api/items/7"): handler})
        results = bola_object_read.run(_context(
            fixture, route="/api/items/{id}", object_id="7"))
        # The peer got a different object (17), so it did not read item 7: a
        # definite negative, not an unreadable comparison.
        self.assertEqual([r.verdict for r in results], ["negative"])
        self.assertIn("does not contain the requested object",
                      results[0].title)

    def test_soft_404_route_cannot_confirm(self):
        def handler(req, parts):
            ident = parts.path.rsplit("/", 1)[-1]
            return Response(200, {"id": ident, "owner": "alice", "secret": "x"})

        fixture = Fixture({
            ("GET", "/api/items/7"): handler,
            ("GET", "/api/items/missing-1"): handler,
        })
        with mock.patch.object(bola_object_read, "absent_id",
                               return_value="missing-1"):
            results = bola_object_read.run(_context(
                fixture, route="/api/items/{id}", object_id="7"))
        self.assertEqual([r.verdict for r in results], ["blocked"])
        self.assertIn("cannot exist", results[0].title)
        self.assertIn("cannot prove object access", results[0].evidence)
        # Owner lookup, the owner-sent control, then one peer read: the peer
        # answer is what an ownership-attribution proof would need, and here it
        # names no declared owner account, so the verdict stays blocked.
        auths = [dict(call["headers"]).get("Authorization")
                 for call in fixture.calls]
        self.assertEqual(auths, ["Bearer owner", "Bearer owner", "Bearer peer"])


class BolaQueryIdentityTests(unittest.TestCase):
    def test_exact_query_identifier_confirms(self):
        def handler(req, parts):
            query = urllib.parse.parse_qs(parts.query)
            if query.get("report_id") == ["rep-a"]:
                return Response(200, {"report_id": "rep-a", "total": 10,
                                      "owner": "alice"})
            return Response(404, {"error": "not found"})

        fixture = Fixture({("GET", "/api/reports"): handler})
        results = bola_query_read.run(_context(
            fixture, route="/api/reports", object_id="rep-a", query=True))
        self.assertEqual([r.verdict for r in results], ["confirmed"])

    def test_a_peer_object_with_another_id_does_not_confirm(self):
        def handler(req, parts):
            query = urllib.parse.parse_qs(parts.query)
            if query.get("report_id") != ["rep-a"]:
                return Response(404, {"error": "not found"})
            if _headers(req).get("authorization") == "Bearer owner":
                return Response(200, {"report_id": "rep-a", "total": 10,
                                      "owner": "alice"})
            return Response(200, {"report_id": "rep-b", "total": 107.5,
                                  "owner": "bob"})

        fixture = Fixture({("GET", "/api/reports"): handler})
        results = bola_query_read.run(_context(
            fixture, route="/api/reports", object_id="rep-a", query=True))
        self.assertEqual([r.verdict for r in results], ["blocked"])


if __name__ == "__main__":
    unittest.main()