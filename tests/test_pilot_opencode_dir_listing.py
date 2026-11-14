"""Mocked tests for the opencode directory-listing pilot (H1 #1948562).

Bounded to two requests; autoindex signature only, no listed files fetched.
No network anywhere - app.checks._http is patched.
"""
import os
import sys
import unittest
from unittest.mock import patch

sys.path.insert(0, os.path.dirname(__file__))

from app import checks

from pilot_opencode_fixture import PilotCase, load_pilot
opencode_dir_listing = load_pilot("opencode_dir_listing")

BASE = "https://example.test/uploads"


class DirListingTests(PilotCase):
    def _finding(self):
        return {"hostname": "example.test"}

    def _run(self, http, inputs=None):
        inputs = inputs or {"url": BASE}
        with patch("app.checks._http", side_effect=http):
            return opencode_dir_listing.check_directory_listing(
                self._finding(), inputs, self.project)

    def test_autoindex_signature_confirms_first_variant(self):
        calls = []

        def http(method, url, **kwargs):
            calls.append(url)
            if url.endswith("/"):
                pass
            captures = kwargs.get("capture")
            if captures is not None:
                captures.append(checks.HTTPExchange("GET " + url, "HTTP 200 index"))
            return 200, {}, "<html><title>Index of /uploads</title>"
        result = self._run(http)
        self.assertEqual(result.verdict, "confirmed")
        self.assertIn("files_fetched=none", result.evidence)
        self.assertEqual(len(calls), 1)

    def test_second_variant_trailing_slash_confirms(self):
        calls = []

        def http(method, url, **kwargs):
            calls.append(url)
            if url == BASE + "/":
                return 200, {}, "Directory listing for /uploads/"
            return 404, {}, ""
        result = self._run(http)
        self.assertEqual(result.verdict, "confirmed")
        self.assertEqual(calls[1], BASE + "/")

    def test_guarded_directory_is_not_found_and_bounded(self):
        calls = []

        def http(method, url, **kwargs):
            calls.append(url)
            return 403, {}, ""
        result = self._run(http)
        self.assertEqual(result.verdict, "not_found")
        self.assertEqual(len(calls), opencode_dir_listing.REQUEST_CAP)

    def test_content_without_signature_is_not_found(self):
        def http(method, url, **kwargs):
            return 200, {}, "<html>regular page</html>"
        result = self._run(http)
        self.assertEqual(result.verdict, "not_found")

    def test_transport_failure_is_inconclusive(self):
        def http(method, url, **kwargs):
            raise OSError("refused")
        result = self._run(http)
        self.assertEqual(result.verdict, "inconclusive")

    def test_trailing_slash_input_runs_once(self):
        calls = []

        def http(method, url, **kwargs):
            calls.append(url)
            return 403, {}, ""
        result = self._run(http, {"url": BASE + "/"})
        self.assertEqual(result.verdict, "not_found")
        self.assertEqual(len(calls), 1)

    def test_out_of_scope_refuses(self):
        def http(method, url, **kwargs):
            raise AssertionError("must not be called")
        result = self._run(http, {"url": "https://foreign.test/x"})
        self.assertEqual(result.verdict, "error")
        self.assertIn("scope refusal", result.summary)


if __name__ == "__main__":
    unittest.main()
