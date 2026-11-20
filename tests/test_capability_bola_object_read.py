"""BOLA object read: peer 2xx is a candidate, peer 403 is a negative."""
from __future__ import annotations

import unittest

from app.capabilities import bola_object_read
from app.capabilities.base import Context
from tests.capability_support import Fixture, Response

BASE = "http://127.0.0.1:9"


def context(fixture, **profile):
    base = {"routes": {"bola_object": "/api/vehicle/{vehicle_id}/location"},
            "objects": {"vehicle": "101"}}
    base.update(profile)
    return Context(BASE, profile=base,
                   headers={"Authorization": "Bearer owner"},
                   peer_headers={"Authorization": "Bearer peer"},
                   opener=fixture, max_requests=10)


class BolaObjectReadTests(unittest.TestCase):
    def test_peer_read_is_confirmed_with_the_owner_marker(self):
        fixture = Fixture({
            ("GET", "/api/vehicle/101/location"): Response(
                200, {"id": 101, "latitude": 1.0, "longitude": 2.0}),
        })
        results = bola_object_read.run(context(fixture))
        self.assertEqual([r.verdict for r in results], ["confirmed"])
        # owner read, owner-sent random-id control (404 here), peer read
        self.assertEqual(fixture.methods(), ["GET", "GET", "GET"])
        self.assertEqual(fixture.header("Authorization"),
                         ["Bearer owner", "Bearer owner", "Bearer peer"])

    def test_peer_denial_is_negative(self):
        def owner(_req, _parts):
            return Response(200, {"id": 101, "latitude": 1.0})

        def peer(req, parts):
            if req.get_header("Authorization") == "Bearer peer":
                return Response(403, {"error": "forbidden"})
            return Response(200, {"id": 101, "latitude": 1.0})

        fixture = Fixture({("GET", "/api/vehicle/101/location"): peer})
        results = bola_object_read.run(context(fixture))
        self.assertEqual([r.verdict for r in results], ["negative"])

    def test_peer_2xx_without_the_marker_is_not_confirmed(self):
        def handler(req, _parts):
            if req.get_header("Authorization") == "Bearer peer":
                return Response(200, {"message": "ok"})
            return Response(200, {"id": 101, "latitude": 1.0})

        fixture = Fixture({("GET", "/api/vehicle/101/location"): handler})
        results = bola_object_read.run(context(fixture))
        # A 2xx without the object (GraphQL-style null / empty message) is an
        # object-level denial, so this is negative rather than blocked.
        self.assertEqual([r.verdict for r in results], ["negative"])

    def test_missing_object_id_sends_nothing(self):
        fixture = Fixture({})
        ctx = Context(BASE, profile={"routes": {
            "bola_object": "/api/vehicle/{vehicle_id}/location"}},
            headers={"Authorization": "Bearer owner"},
            peer_headers={"Authorization": "Bearer peer"}, opener=fixture)
        results = bola_object_read.run(ctx)
        self.assertEqual([r.verdict for r in results], ["blocked"])
        self.assertEqual(fixture.calls, [])


if __name__ == "__main__":
    unittest.main()
