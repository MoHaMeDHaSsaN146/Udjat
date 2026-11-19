"""Admin BFLA: OPTIONS is safe; DELETE runs only with explicit state-change opt-in."""
from __future__ import annotations

import unittest

from app.capabilities import admin_bfla
from app.capabilities.base import Context
from tests.capability_support import Fixture, Response

BASE = "http://127.0.0.1:9"


def context(fixture, allow=False, confirm=False):
    profile = {"routes": {"admin_route": "/api/admin/videos/{video_id}"},
               "objects": {"test_object_id": "6"}}
    if confirm:
        profile["settings"] = {"confirm_delete": True}
    return Context(BASE, profile=profile,
                   headers={"Authorization": "Bearer owner"},
                   peer_headers={"Authorization": "Bearer peer"},
                   allow_state_change=allow, opener=fixture, max_requests=10)


class AdminBflaTests(unittest.TestCase):
    def test_reachable_admin_route_is_a_candidate_without_delete(self):
        fixture = Fixture({("OPTIONS", "/api/admin/videos/6"): Response(200, {})})
        results = admin_bfla.run(context(fixture))
        self.assertEqual([r.verdict for r in results], ["candidate"])
        self.assertEqual(fixture.methods(), ["OPTIONS"])
        self.assertEqual(fixture.header("Authorization"), ["Bearer peer"])

    def test_admin_route_denial_is_negative(self):
        fixture = Fixture({("OPTIONS", "/api/admin/videos/6"):
                           Response(403, {"error": "forbidden"})})
        results = admin_bfla.run(context(fixture))
        self.assertEqual([r.verdict for r in results], ["negative"])

    def test_explicit_delete_opt_in_confirms_and_checks_the_owner(self):
        state = {"deleted": False}

        def options(_req, _parts):
            return Response(204, body=b"")

        def delete(_req, _parts):
            state["deleted"] = True
            return Response(200, {"message": "deleted"})

        def owner_get(_req, _parts):
            return Response(404, {"error": "not found"}) if state["deleted"] \
                else Response(200, {"id": 6})

        fixture = Fixture({
            ("OPTIONS", "/api/admin/videos/6"): options,
            ("DELETE", "/api/admin/videos/6"): delete,
            ("GET", "/api/admin/videos/6"): owner_get,
        })
        results = admin_bfla.run(context(fixture, allow=True, confirm=True))
        self.assertEqual([r.verdict for r in results], ["confirmed"])
        self.assertEqual(fixture.methods(), ["OPTIONS", "DELETE", "GET"])

    def test_delete_without_state_change_opt_in_sends_no_delete(self):
        fixture = Fixture({("OPTIONS", "/api/admin/videos/6"): Response(200, {})})
        admin_bfla.run(context(fixture, allow=False, confirm=True))
        self.assertNotIn("DELETE", fixture.methods())


if __name__ == "__main__":
    unittest.main()
