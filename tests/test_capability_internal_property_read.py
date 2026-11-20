"""Internal property read: declared field confirms, heuristic stays candidate."""
from __future__ import annotations

import unittest

from app.capabilities import internal_property_read
from app.capabilities.base import Context
from tests.capability_support import Fixture, Response

BASE = "http://127.0.0.1:9"


def context(fixture, **fields):
    profile = {"routes": {"internal_property": "/api/videos/{video_id}"},
               "objects": {"video": "6"}}
    if fields:
        profile["fields"] = fields
    return Context(BASE, profile=profile,
                   headers={"Authorization": "Bearer owner"},
                   opener=fixture, max_requests=5)


class InternalPropertyReadTests(unittest.TestCase):
    def test_declared_internal_field_is_confirmed(self):
        fixture = Fixture({("GET", "/api/videos/6"): Response(200, {
            "id": 6, "video_name": "clip", "conversion_params": "-v codec h264",
        })})
        results = internal_property_read.run(
            context(fixture, internal_fields="conversion_params"))
        self.assertEqual([r.verdict for r in results], ["confirmed"])
        self.assertEqual(fixture.methods(), ["GET"])

    def test_heuristic_internal_field_is_a_candidate(self):
        fixture = Fixture({("GET", "/api/videos/6"): Response(200, {
            "id": 6, "role": "admin",
        })})
        results = internal_property_read.run(context(fixture))
        self.assertEqual([r.verdict for r in results], ["candidate"])

    def test_storage_and_processing_names_are_a_candidate(self):
        fixture = Fixture({("GET", "/api/videos/6"): Response(200, {
            "asset": "6", "storage_tier": "hot",
            "processing": {"profile": "hls-720p"},
        })})
        results = internal_property_read.run(context(fixture))
        self.assertEqual([r.verdict for r in results], ["candidate"])
        self.assertIn("storage_tier", results[0].raw["fields"])
        self.assertIn("processing", results[0].raw["fields"])

    def test_ordinary_fields_are_negative(self):
        fixture = Fixture({("GET", "/api/videos/6"): Response(200, {
            "id": 6, "video_name": "clip", "size": 10,
        })})
        results = internal_property_read.run(context(fixture))
        self.assertEqual([r.verdict for r in results], ["negative"])

    def test_owner_denial_is_blocked(self):
        fixture = Fixture({("GET", "/api/videos/6"):
                           Response(403, {"error": "forbidden"})})
        results = internal_property_read.run(context(fixture))
        self.assertEqual([r.verdict for r in results], ["blocked"])


if __name__ == "__main__":
    unittest.main()
