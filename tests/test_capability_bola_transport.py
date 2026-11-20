"""BOLA reads follow the transport the server advertises, or prove ownership.

Three surfaces: a POST-only object path, a POST-only query lookup, and a
GraphQL object that answers any identifier (so the identifier echo proves
nothing and only the ownership field can).  No test talks to a network.
"""
from __future__ import annotations

import json
import unittest

from app.capabilities import bola_object_read, bola_query_read
from app.capabilities.base import Context
from tests.capability_support import Fixture, Response

BASE = "http://127.0.0.1:9"
ALLOW_POST = {"Allow": "POST"}


def context(fixture, *, profile=None):
    return Context(
        BASE,
        profile=profile or {
            "routes": {"bola_object": "/api/objects/{id}"},
            "objects": {"vehicle": "42"},
        },
        headers={"Authorization": "Bearer owner"},
        peer_headers={"Authorization": "Bearer peer"},
        opener=fixture, max_requests=20,
    )


class BolaTransportTests(unittest.TestCase):
    def test_post_only_path_is_replayed_as_post(self):
        def handler(req, parts):
            if req.get_method() == "GET":
                return Response(405, {"detail": "method not allowed"},
                                headers=ALLOW_POST)
            body = json.loads(req.data or b"{}")
            if body.get("id") != "42":
                return Response(404, {"error": "not found"})
            return Response(200, {"id": "42", "owner": "alice",
                                  "latitude": 1.0})

        fixture = Fixture({
            ("GET", "/api/objects/42"): handler,
            ("POST", "/api/objects/42"): handler,
        })
        results = bola_object_read.run(context(fixture))
        self.assertEqual([r.verdict for r in results], ["confirmed"])
        self.assertEqual(results[0].raw["transport"], "POST")
        self.assertEqual(fixture.methods(), ["GET", "POST", "POST", "POST"])

    def test_post_only_query_lookup_sends_the_identifier_in_the_body(self):
        def handler(req, parts):
            if req.get_method() == "GET":
                return Response(405, {"detail": "method not allowed"},
                                headers=ALLOW_POST)
            body = json.loads(req.data or b"{}")
            if body.get("ref") != "rep-a":
                return Response(404, {"error": "not found"})
            return Response(200, {"result": {"case": "rep-a",
                                             "owner": "alice", "total": 1.0}})

        fixture = Fixture({
            ("GET", "/api/lookup"): handler,
            ("POST", "/api/lookup"): handler,
        })
        ctx = context(fixture, profile={
            "routes": {"bola_query": "/api/lookup"},
            "fields": {"query_id": "ref"},
            "objects": {"report": "rep-a"},
        })
        results = bola_query_read.run(ctx)
        self.assertEqual([r.verdict for r in results], ["confirmed"])
        self.assertEqual(results[0].raw["transport"], "POST")
        self.assertEqual(fixture.methods(), ["GET", "POST", "POST", "POST"])
        sent = json.loads(fixture.calls[1]["body"])
        self.assertEqual(sent, {"ref": "rep-a"})

    def test_graphql_object_is_confirmed_by_ownership_not_by_the_echo(self):
        """The route answers veh-a for any id; only the owner field can prove it."""
        fixture = Fixture({
            ("GET", "/api/objects/veh-a"): Response(
                405, {"detail": "method not allowed"}, headers=ALLOW_POST),
            ("POST", "/api/objects/veh-a"): Response(
                405, {"detail": "method not allowed"}, headers=ALLOW_POST),
            ("POST", "/graphql"): Response(200, {"data": {"vehicle": {
                "id": "veh-a", "owner": "alice", "latitude": 1.0}}}),
        })
        ctx = context(fixture, profile={
            "routes": {"bola_object": "/api/objects/{id}",
                       "bola_object_graphql": "/graphql"},
            "fields": {"graphql_object_query":
                       "query($id: ID!) { vehicle(id: $id) { id owner } }"},
            "objects": {"vehicle": "veh-a", "owner_subject": "alice",
                        "peer_subject": "bob"},
        })
        results = bola_object_read.run(ctx)
        self.assertEqual([r.verdict for r in results], ["confirmed"])
        self.assertEqual(results[0].raw["transport"], "POST (GraphQL)")
        self.assertFalse(results[0].raw["object_bound"])
        self.assertEqual(results[0].raw["attribution"], "alice")

    def test_unbound_graphql_without_declared_accounts_stays_blocked(self):
        fixture = Fixture({
            ("GET", "/api/objects/veh-a"): Response(
                405, {"detail": "method not allowed"}, headers=ALLOW_POST),
            ("POST", "/api/objects/veh-a"): Response(
                405, {"detail": "method not allowed"}, headers=ALLOW_POST),
            ("POST", "/graphql"): Response(200, {"data": {"vehicle": {
                "id": "veh-a", "owner": "alice"}}}),
        })
        ctx = context(fixture, profile={
            "routes": {"bola_object": "/api/objects/{id}",
                       "bola_object_graphql": "/graphql"},
            "fields": {"graphql_object_query":
                       "query($id: ID!) { vehicle(id: $id) { id owner } }"},
            "objects": {"vehicle": "veh-a"},
        })
        results = bola_object_read.run(ctx)
        self.assertEqual([r.verdict for r in results], ["blocked"])

    def test_null_graphql_object_for_the_peer_is_a_negative(self):
        """GraphQL denies with 200 + null; that is object authz, not an error."""
        def handler(req, _parts):
            headers = {k.lower(): v for k, v in req.header_items()}
            if str(headers.get("authorization", "")).endswith("owner"):
                return Response(200, {"data": {"vehicle": {
                    "id": "veh-a", "latitude": 1.0}}})
            return Response(200, {"data": {"vehicle": None}})

        fixture = Fixture({
            ("GET", "/api/objects/veh-a"): Response(
                405, {"detail": "method not allowed"}, headers=ALLOW_POST),
            ("POST", "/api/objects/veh-a"): Response(
                405, {"detail": "method not allowed"}, headers=ALLOW_POST),
            ("POST", "/graphql"): handler,
        })
        ctx = context(fixture, profile={
            "routes": {"bola_object": "/api/objects/{id}",
                       "bola_object_graphql": "/graphql"},
            "fields": {"graphql_object_query":
                       "query($id: ID!) { vehicle(id: $id) { id } }"},
            "objects": {"vehicle": "veh-a"},
        })
        results = bola_object_read.run(ctx)
        self.assertEqual([r.verdict for r in results], ["negative"])
        self.assertEqual(results[0].raw["transport"], "POST (GraphQL)")

    def test_plain_get_still_uses_one_owner_control_and_one_peer_read(self):
        fixture = Fixture({
            ("GET", "/api/objects/42"): Response(
                200, {"id": "42", "owner": "alice"}),
        })
        results = bola_object_read.run(context(fixture))
        self.assertEqual([r.verdict for r in results], ["confirmed"])
        self.assertEqual(fixture.methods(), ["GET", "GET", "GET"])


if __name__ == "__main__":
    unittest.main()
