"""Mocked tests for the opencode S3-listing pilot (H1 #778931).
No network anywhere - app.checks._http is patched."""
import os
import sys
import unittest
from unittest.mock import patch

sys.path.insert(0, os.path.dirname(__file__))

from app import scope

from pilot_opencode_fixture import PilotCase, load_pilot
opencode_s3_listing = load_pilot("opencode_s3_listing")

BUCKET = "https://example-test-bucket.s3.amazonaws.com"
ROOT = ("<ListBucketResult><Name>example-test-bucket</Name>"
        "<Key>app/config.json</Key><Key>app/db.sql</Key></ListBucketResult>")


class S3ListingTests(PilotCase):
    def setUp(self):
        super().setUp()
        scope.write_scope(self.root, ["https://example-test-bucket.s3.amazonaws.com",
                                      "https://example.test"])

    def _run(self, http, inputs=None):
        inputs = inputs or {"url": BUCKET}
        with patch("app.checks._http", side_effect=http):
            return opencode_s3_listing.check_s3_bucket_listing(
                {"hostname": "example.test"}, inputs, self.project)

    def test_list_bucket_result_confirms_count_only(self):
        def http(method, url, **kwargs):
            self.assertEqual((method, url), ("GET", BUCKET))
            return 200, {}, ROOT
        result = self._run(http)
        self.assertEqual(result.verdict, "confirmed")
        self.assertIn("keys_count=2", result.evidence)
        self.assertNotIn("config.json", result.evidence)

    def test_anonymous_refusal_is_not_found(self):
        result = self._run(lambda m, u, **k: (403, {}, "AccessDenied"))
        self.assertEqual(result.verdict, "not_found")

    def test_missing_root_marker_is_not_found(self):
        result = self._run(lambda m, u, **k: (200, {}, "<html>bucket page</html>"))
        self.assertEqual(result.verdict, "not_found")

    def test_transport_failure_is_inconclusive(self):
        result = self._run(OSError("refused"))
        self.assertEqual(result.verdict, "inconclusive")


if __name__ == "__main__":
    unittest.main()
