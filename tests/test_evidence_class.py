"""Evidence class ([21]): a lead is not a finding and inventory is not noise."""

import json
import unittest

from app import evidence_class as ec


class ClassifyTests(unittest.TestCase):
    def test_inventory_is_static(self):
        row = {"kind": "tech", "value": "nginx 1.24", "raw_json": "{}"}
        self.assertEqual(ec.classify(row), ec.STATIC)

    def test_js_marker_is_static(self):
        row = {"kind": "js_sink", "value": "innerHTML", "raw_json": "{}"}
        self.assertEqual(ec.classify(row), ec.STATIC)

    def test_claim_without_verification_is_a_lead(self):
        row = {"kind": "saas_tool", "value": "reachable Portainer",
               "raw_json": json.dumps({
                   "claim": {"url": "https://h/api/status",
                             "signature": "portainer"}})}
        self.assertEqual(ec.classify(row), ec.LEAD)

    def test_verified_claim_is_confirmed(self):
        row = {"kind": "saas_tool", "value": "reachable Portainer",
               "raw_json": json.dumps({
                   "verification": {"status": "confirmed"}})}
        self.assertEqual(ec.classify(row), ec.CONFIRMED)

    def test_failed_recheck_is_unverified(self):
        row = {"kind": "saas_tool", "value": "reachable Portainer",
               "raw_json": json.dumps({
                   "verification": {"status": "unverified",
                                    "reason": "signature absent now"}})}
        self.assertEqual(ec.classify(row), ec.UNVERIFIED)

    def test_lifecycle_state_wins(self):
        row = {"kind": "tech", "value": "nginx", "raw_json": "{}"}
        self.assertEqual(ec.classify(row, "unverified"), ec.UNVERIFIED)

    def test_policy_note_is_noise(self):
        row = {"kind": "third_party_cname", "value": "docs -> zendesk",
               "raw_json": "{}"}
        self.assertEqual(ec.classify(row), ec.NOISE)

    def test_broken_raw_json_never_raises(self):
        row = {"kind": "endpoint", "value": "/", "raw_json": "not json"}
        self.assertEqual(ec.classify(row), ec.STATIC)

    def test_counts_cover_every_class(self):
        rows = [{"id": 1, "kind": "tech", "raw_json": "{}"},
                {"id": 2, "kind": "ssti", "raw_json": "{}"}]
        counts = ec.counts(rows, {})
        self.assertEqual(set(counts), set(ec.ORDER))
        self.assertEqual(counts[ec.STATIC], 1)
        self.assertEqual(counts[ec.CONFIRMED], 1)


if __name__ == "__main__":
    unittest.main()
