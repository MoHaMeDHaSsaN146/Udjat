"""“Live host” + HTTP 200 is not a vulnerability signal.

Measured on ginandjuice.shop 2026-10-28: after `hdr:location` stopped deciding,
`cache-poisoning-probe` (0.5279) and `http-methods-xst` (0.5426) suggested
themselves on the host root from nothing but the live_host title ("live host")
plus its 200. Neither observation existed: no cache-status header, no OPTIONS
or Allow. The 2026-10-24 rule already said a bare status may only corroborate
real structural evidence; this pins the missing half — a Tier A word from the
VALUE side is a title, not a route.
"""
import json
import unittest

from app import playbook_engine as pe


class TierGateStatusTests(unittest.TestCase):
    def test_host_title_words_cannot_corroborate_a_status(self):
        matched = [("live", "prose", {"value"}),
                   ("host", "prose", {"value", "kind"}),
                   ("2xx", "status", {"value"})]
        self.assertFalse(pe._tier_gate(matched))

    def test_two_lookalike_route_words_are_one_signal(self):
        # Both words come from the same field, so the Tier A independence rule
        # still refuses: a status never turns one field into two signals.
        matched = [("actuator", "seg", {"path"}),
                   ("env", "seg", {"path"}),
                   ("status:200", "status", {"value"})]
        self.assertFalse(pe._tier_gate(matched))

    def test_a_structural_token_still_corroborates_a_status(self):
        matched = [("hdr:allow", "hdr", {"value"}),
                   ("2xx", "status", {"value"})]
        self.assertTrue(pe._tier_gate(matched))


class LiveHostDoesNotSuggestHostWideProbes(unittest.TestCase):
    def setUp(self):
        self.pbs = {p.id: p for p in pe.load_playbooks()}
        self.finding = {
            "id": 7, "hostname": "shop.test", "kind": "live_host",
            "category": "INFO",
            "value": "shop.test [200] Home - Gin & Juice Shop",
            "endpoint_path": "",
            "raw_json": json.dumps({"host": "shop.test"}),
        }

    def test_cache_poisoning_is_not_suggested_from_a_title(self):
        pb = self.pbs.get("cache-poisoning-probe")
        self.assertIsNotNone(pb)
        self.assertEqual(pe.match_score(pb, self.finding)[0], 0.0)

    def test_http_methods_xst_is_not_suggested_from_a_title(self):
        pb = self.pbs.get("http-methods-xst")
        self.assertIsNotNone(pb)
        self.assertEqual(pe.match_score(pb, self.finding)[0], 0.0)


if __name__ == "__main__":
    unittest.main()
