"""GraphQL object read: a peer 200 only counts when the object is proved."""
from __future__ import annotations

import json
import unittest

from app.capabilities import graphql_object_read_probe
from app.capabilities.base import Context

from capability_support import Fixture, Response

QUERY = ("query($id: ID!){ order(id:$id){ id total owner } }")
PROFILE = {
    "routes": {"graphql": "/graphql"},
    "fields": {"graphql_object_query": QUERY,
               "graphql_object_variable": "id",
               "owner": "owner"},
    "objects": {"order": "42"},
}


def _variables(req) -> dict:
    try:
        body = json.loads((req.data or b"{}").decode())
    except ValueError:
        return {}
    return body.get("variables") or {}


def _body(ident: str, total: int = 99, owner: str = "alice") -> dict:
    return {"data": {"order": {"id": ident, "total": total, "owner": owner}}}


class GraphQlObjectReadTests(unittest.TestCase):
    def _run(self, handler, profile=None, peer=True):
        fixture = Fixture({("POST", "/graphql"): handler})
        context = Context(
            "http://app.test", profile=profile or dict(PROFILE),
            headers={"Authorization": "Bearer owner"},
            peer_headers={"Authorization": "Bearer peer"} if peer else {},
            opener=fixture, routes=[])
        return graphql_object_read_probe.run(context), fixture

    def test_a_peer_read_of_the_owner_object_is_confirmed(self):
        def handler(req, parts):
            if _variables(req).get("id") == "42":
                return Response(200, _body("42"))
            return Response(200, {"data": {"order": None},
                                 "errors": [{"message": "not found"}]})

        results, fixture = self._run(handler)
        self.assertEqual(len(results), 1)
        self.assertEqual(results[0].verdict, "confirmed")
        self.assertIn("POST /graphql", results[0].evidence)
        # Three reads: owner, absent-id control, peer.
        self.assertEqual(len(fixture.calls), 3)
        self.assertEqual(fixture.header("authorization"),
                         ["Bearer owner", "Bearer owner", "Bearer peer"])

    def test_a_graphql_null_node_is_a_denial_not_a_blocked_transport(self):
        def handler(req, parts):
            if _variables(req).get("id") == "42" and \
                    req.header_items() and "peer" in str(req.header_items()):
                pass
            headers = {k.lower(): v for k, v in req.header_items()}
            if headers.get("authorization") == "Bearer peer":
                return Response(200, {"data": {"order": None},
                                      "errors": [{"message": "forbidden"}]})
            return Response(200, _body("42"))

        results, _ = self._run(handler)
        self.assertEqual(results[0].verdict, "negative")
        self.assertIn("denied", results[0].title.lower())

    def test_an_endpoint_that_answers_any_identifier_cannot_prove_access(self):
        def handler(req, parts):
            ident = _variables(req).get("id")
            return Response(200, _body(str(ident)))

        results, _ = self._run(handler)
        self.assertEqual(results[0].verdict, "blocked")
        self.assertIn("prove", results[0].title.lower())

    def test_an_owner_read_failure_blocks_the_comparison(self):
        results, _ = self._run(lambda req, parts: Response(404, {"error": "no"}))
        self.assertEqual(results[0].verdict, "blocked")
        self.assertIn("owner", results[0].title.lower())

    def test_an_inline_identifier_is_supported(self):
        profile = dict(PROFILE)
        profile["fields"] = dict(PROFILE["fields"])
        profile["fields"]["graphql_object_query"] = (
            "{ order(id: {id}){ id total owner } }")

        def handler(req, parts):
            body = json.loads((req.data or b"{}").decode())
            query = body.get("query", "")
            if "udjat-no-such" in query:
                return Response(200, {"data": {"order": None},
                                     "errors": [{"message": "not found"}]})
            ident = "42" if "42" in query else "unknown"
            return Response(200, _body(ident))

        results, fixture = self._run(handler, profile=profile)
        self.assertEqual(results[0].verdict, "confirmed")
        self.assertTrue(results[0].raw["inline_id"])
        self.assertNotIn("variables", json.loads(
            (fixture.calls[0]["body"] or b"{}").decode()))

    def test_without_a_peer_session_the_probe_does_not_run(self):
        results, fixture = self._run(
            lambda req, parts: Response(200, _body("42")), peer=False)
        self.assertEqual(results[0].verdict, "blocked")
        self.assertEqual(fixture.calls, [])

    def test_a_missing_query_declaration_blocks(self):
        profile = {"routes": {"graphql": "/graphql"}, "objects": {"order": "42"}}
        results, _ = self._run(lambda req, parts: Response(200, {}),
                               profile=profile)
        self.assertEqual(results[0].verdict, "blocked")
        self.assertIn("query", results[0].title.lower())


if __name__ == "__main__":
    unittest.main()
