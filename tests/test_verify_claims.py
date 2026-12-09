"""verify_claims ([11]): the comparison rules that decide confirmed/unverified.

The 2026-12-08 round had 6 Portainer false positives, 4 PII false positives
and 2 CORS claims that the target never sent.  These tests pin the rules that
would have downgraded them without a human.
"""

import unittest

from app import verify_claims as vc


class CompareClaimTests(unittest.TestCase):
    def test_signature_still_present(self):
        block = {"url": "https://h/", "method": "GET", "status": 200,
                 "signature": "portainer"}
        verdict, _ = vc.compare_claim(
            block, 200, {}, '<html>Portainer UI</html>')
        self.assertEqual(verdict, "confirmed")

    def test_signature_absent_is_unverified(self):
        block = {"url": "https://h/", "method": "GET", "status": 200,
                 "signature": "portainer"}
        verdict, reason = vc.compare_claim(block, 200, {}, "<html>404</html>")
        self.assertEqual(verdict, "unverified")
        self.assertIn("absent", reason)

    def test_json_keys_must_all_be_present(self):
        block = {"url": "https://h/api/status", "method": "GET",
                 "status": 200, "json_keys": ["Edition", "Version"]}
        verdict, _ = vc.compare_claim(
            block, 200, {}, '{"Edition": "CE", "Version": "2.19"}')
        self.assertEqual(verdict, "confirmed")
        verdict, reason = vc.compare_claim(block, 200, {}, '{"Edition": "CE"}')
        self.assertEqual(verdict, "unverified")
        self.assertIn("Version", reason)

    def test_non_json_body_is_unverified(self):
        block = {"url": "https://h/", "method": "GET", "json_keys": ["Edition"]}
        verdict, _ = vc.compare_claim(block, 200, {}, "<html>not json</html>")
        self.assertEqual(verdict, "unverified")

    def test_status_change_is_unverified(self):
        block = {"url": "https://h/", "method": "GET", "status": 200,
                 "signature": "x"}
        verdict, reason = vc.compare_claim(block, 404, {}, "x")
        self.assertEqual(verdict, "unverified")
        self.assertIn("status changed", reason)

    def test_missing_header_is_unverified(self):
        block = {"url": "https://h/", "method": "GET",
                 "header": {"name": "access-control-allow-origin",
                            "value": "*"}}
        verdict, _ = vc.compare_claim(block, 200, {}, "")
        self.assertEqual(verdict, "unverified")
        verdict, _ = vc.compare_claim(
            block, 200, {"access-control-allow-origin": "*"}, "")
        self.assertEqual(verdict, "confirmed")

    def test_status_only_claim_is_skipped(self):
        block = {"url": "https://h/", "method": "GET", "status": 200}
        verdict, reason = vc.compare_claim(block, 200, {}, "")
        self.assertEqual(verdict, "skip")
        self.assertIn("status-only", reason)

    def test_relative_url_is_skipped(self):
        block = {"url": "/api/status", "signature": "x"}
        verdict, _ = vc.compare_claim(block, 200, {}, "x")
        self.assertEqual(verdict, "skip")

    def test_claim_builder_keeps_only_observed_facts(self):
        block = vc.claim("https://h/x", signature="tool", status=200)
        self.assertEqual(block["url"], "https://h/x")
        self.assertEqual(block["signature"], "tool")
        self.assertNotIn("json_keys", block)


if __name__ == "__main__":
    unittest.main()
