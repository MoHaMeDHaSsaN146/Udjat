"""BOLA query read: owner/peer replay of an id-named query parameter."""
from __future__ import annotations

import unittest
import urllib.parse

from app.capabilities import bola_query_read
from app.capabilities.base import Context
from tests.capability_support import Fixture, Response

BASE = "http://127.0.0.1:9"


def context(fixture):
    return Context(
        BASE,
        profile={"routes": {"bola_query": "/api/reports"},
                 "fields": {"query_id": "report_id"},
                 "objects": {"report": "6"}},
        headers={"Authorization": "Bearer owner"},
        peer_headers={"Authorization": "Bearer peer"},
        opener=fixture, max_requests=10,
    )


class BolaQueryReadTests(unittest.TestCase):
    def test_peer_read_of_the_query_object_is_confirmed(self):
        def handler(req, parts):
            query = urllib.parse.parse_qs(parts.query)
            if query.get("report_id") != ["6"]:
                return Response(404, {"error": "not found"})
            return Response(200, {"id": 6, "details": "owner report"})

        fixture = Fixture({("GET", "/api/reports"): handler})
        results = bola_query_read.run(context(fixture))
        self.assertEqual([r.verdict for r in results], ["confirmed"])
        self.assertIn("report_id=6", fixture.calls[0]["query"])
        # owner read, owner-sent random-id control (404 here), peer read
        self.assertEqual(fixture.methods(), ["GET", "GET", "GET"])
        self.assertEqual(fixture.header("Authorization"),
                         ["Bearer owner", "Bearer owner", "Bearer peer"])

    def test_peer_denial_is_negative(self):
        def handler(req, parts):
            query = urllib.parse.parse_qs(parts.query)
            if query.get("report_id") != ["6"]:
                return Response(404, {"error": "not found"})
            if req.get_header("Authorization") == "Bearer peer":
                return Response(403, {"error": "forbidden"})
            return Response(200, {"id": 6, "details": "owner report"})

        fixture = Fixture({("GET", "/api/reports"): handler})
        results = bola_query_read.run(context(fixture))
        self.assertEqual([r.verdict for r in results], ["negative"])

    def test_peer_2xx_without_the_identifier_is_not_confirmed(self):
        def handler(req, parts):
            query = urllib.parse.parse_qs(parts.query)
            if query.get("report_id") != ["6"]:
                return Response(404, {"error": "not found"})
            if req.get_header("Authorization") == "Bearer peer":
                return Response(200, {"message": "ok"})
            return Response(200, {"id": 6, "details": "owner report"})

        fixture = Fixture({("GET", "/api/reports"): handler})
        results = bola_query_read.run(context(fixture))
        self.assertEqual([r.verdict for r in results], ["blocked"])

    def test_missing_profile_sends_nothing(self):
        fixture = Fixture({})
        ctx = Context(BASE, profile={}, headers={"Authorization": "Bearer owner"},
                      peer_headers={"Authorization": "Bearer peer"},
                      opener=fixture)
        results = bola_query_read.run(ctx)
        self.assertEqual([r.verdict for r in results], ["blocked"])
        self.assertEqual(fixture.calls, [])


if __name__ == "__main__":
    unittest.main()
