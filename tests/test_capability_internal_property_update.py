"""Internal property update: dossier by default; marker round-trip confirms."""
from __future__ import annotations

import unittest

from app.capabilities import internal_property_update
from app.capabilities.base import Context
from tests.capability_support import Fixture, Response

BASE = "http://127.0.0.1:9"


def context(fixture, allow=False):
    return Context(
        BASE,
        profile={"routes": {
            "internal_property_update": "/api/videos/{video_id}"},
            "objects": {"video": "6"},
            "fields": {"internal_field": "conversion_params"},
            "settings": {"marker": "udjat-capability-marker"}},
        headers={"Authorization": "Bearer owner"},
        allow_state_change=allow, opener=fixture, max_requests=5,
    )


class InternalPropertyUpdateTests(unittest.TestCase):
    def test_default_is_a_dossier_with_no_request(self):
        fixture = Fixture({})
        results = internal_property_update.run(context(fixture))
        self.assertEqual([r.verdict for r in results], ["dossier"])
        self.assertEqual(fixture.calls, [])

    def test_marker_round_trip_is_confirmed(self):
        state = {"value": "-v codec h264"}

        def put(req, _parts):
            import json
            state["value"] = json.loads(req.data.decode())["conversion_params"]
            return Response(200, {"id": 6})

        def get(_req, _parts):
            return Response(200, {"id": 6, "conversion_params": state["value"]})

        fixture = Fixture({
            ("PUT", "/api/videos/6"): put,
            ("GET", "/api/videos/6"): get,
        })
        results = internal_property_update.run(context(fixture, allow=True))
        self.assertEqual([r.verdict for r in results], ["confirmed"])
        self.assertEqual(fixture.methods(), ["PUT", "GET"])

    def test_absent_marker_stays_candidate(self):
        fixture = Fixture({
            ("PUT", "/api/videos/6"): Response(200, {"id": 6}),
            ("GET", "/api/videos/6"): Response(200, {
                "id": 6, "conversion_params": "-v codec h264"}),
        })
        results = internal_property_update.run(context(fixture, allow=True))
        self.assertEqual([r.verdict for r in results], ["candidate"])

    def test_rejected_update_is_blocked(self):
        fixture = Fixture({("PUT", "/api/videos/6"):
                           Response(403, {"error": "forbidden"})})
        results = internal_property_update.run(context(fixture, allow=True))
        self.assertEqual([r.verdict for r in results], ["blocked"])


if __name__ == "__main__":
    unittest.main()
