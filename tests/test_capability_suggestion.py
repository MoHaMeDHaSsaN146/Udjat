"""A capability finding admits its playbook as a suggestion, not just a finding."""
from __future__ import annotations

import json
import unittest

from app import playbook_engine


def _finding(capability: str, *, kind: str, value: str, path: str) -> dict:
    return {
        "hostname": "127.0.0.1",
        "category": "INPVAL",
        "kind": kind,
        "value": value,
        "endpoint_path": path,
        "raw_json": json.dumps({"capability": capability,
                                "verdict": kind.split("_", 1)[-1]}),
    }


class CapabilitySuggestionTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.library = {pb.id: pb for pb in playbook_engine.load_playbooks()}

    def test_cspt_capability_is_a_tier_b_anchor(self):
        playbook = self.library["client-side-path-traversal"]
        finding = _finding(
            "client_side_path_traversal_probe", kind="capability_candidate",
            value="A script can build a request path from a location value",
            path="/static/app.js")
        score, matched = playbook_engine.match_score(playbook, finding)
        self.assertGreaterEqual(score, playbook_engine.SUGGEST_THRESHOLD)
        self.assertIn("capabilityclientsidepathtraversalprobe [Tier B]",
                      matched)

    def test_alias_capability_is_a_tier_b_anchor(self):
        playbook = self.library["static-alias-traversal"]
        finding = _finding(
            "static_alias_traversal_probe", kind="capability_confirmed",
            value="A static prefix escapes its directory through an alias",
            path="/static../robots.txt")
        score, matched = playbook_engine.match_score(playbook, finding)
        self.assertGreaterEqual(score, playbook_engine.SUGGEST_THRESHOLD)
        self.assertIn("capabilitystaticaliastraversalprobe [Tier B]",
                      matched)

    def test_a_plain_finding_without_the_capability_id_does_not_match(self):
        playbook = self.library["client-side-path-traversal"]
        finding = _finding(
            "some_other_probe", kind="endpoint",
            value="A script can build a request path from a location value",
            path="/static/app.js")
        score, _ = playbook_engine.match_score(playbook, finding)
        self.assertLess(score, playbook_engine.SUGGEST_THRESHOLD)

    def test_a_robots_finding_without_the_capability_id_does_not_match(self):
        playbook = self.library["static-alias-traversal"]
        finding = {
            "hostname": "127.0.0.1", "category": "CONFIG", "kind": "file",
            "value": "robots.txt is served", "endpoint_path": "/robots.txt",
            "raw_json": "{}",
        }
        score, _ = playbook_engine.match_score(playbook, finding)
        self.assertLess(score, playbook_engine.SUGGEST_THRESHOLD)


if __name__ == "__main__":
    unittest.main()
