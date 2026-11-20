"""Collector helpers: env gating, profile match, origin and finding mapping."""
from __future__ import annotations

import os
import unittest
from types import SimpleNamespace
from unittest.mock import patch

from app.capabilities.base import Result
from app.collectors import capabilities as collector


class CapabilityCollectorTests(unittest.TestCase):
    def test_off_is_the_default(self):
        with patch.dict(os.environ, {"UDJAT_CAPABILITIES": "off"}):
            self.assertFalse(collector._enabled())
        with patch.dict(os.environ, {"UDJAT_CAPABILITIES": "on"}):
            self.assertTrue(collector._enabled())

    def test_named_modules_are_selected(self):
        with patch.dict(os.environ, {
                "UDJAT_CAPABILITIES": "bola_query_read, coupon_sqli"}):
            self.assertEqual(collector._selected(),
                             ["bola_query_read", "coupon_sqli"])

    def test_on_selects_every_module(self):
        with patch.dict(os.environ, {"UDJAT_CAPABILITIES": "on"}):
            self.assertIsNone(collector._selected())

    def test_crapi_profile_matches_the_lab_host(self):
        path, profile = collector._profile_for("127.0.0.1")
        if path is None:
            self.skipTest("crAPI capability profile is not distributed "
                          "(labs/ is not part of the repository)")
        self.assertIsNotNone(path)
        self.assertEqual(profile.get("name"), "crapi")
        self.assertIn("mechanic_report",
                      profile["routes"]["bola_query"])

    def test_profile_base_url_wins_over_the_bare_root(self):
        project = SimpleNamespace(root_target="127.0.0.1")
        origin = collector._origin(project,
                                   {"base_url": "http://127.0.0.1:8888"})
        self.assertEqual(origin, "http://127.0.0.1:8888")

    def test_only_confirmed_and_candidate_become_findings(self):
        results = [
            Result("a", "AUTHZ", "confirmed", "confirmed title", "e",
                   url="http://h/api/1", status=200),
            Result("b", "AUTHZ", "negative", "negative title", "e"),
            Result("c", "BUSLOGIC", "candidate", "candidate title", "e"),
        ]
        findings = collector._findings(results, "h")
        self.assertEqual(len(findings), 2)
        self.assertEqual(findings[0].kind, "capability_confirmed")
        self.assertEqual(findings[1].kind, "capability_candidate")
        self.assertEqual(findings[0].endpoint_path, "/api/1")


if __name__ == "__main__":
    unittest.main()
