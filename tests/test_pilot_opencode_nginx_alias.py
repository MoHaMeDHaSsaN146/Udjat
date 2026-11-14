"""Mocked tests for the opencode nginx-alias pilot (H1 #317201).
No network anywhere - app.checks._http is patched."""
import os
import sys
import unittest
from unittest.mock import patch

sys.path.insert(0, os.path.dirname(__file__))

from pilot_opencode_fixture import PilotCase, load_pilot
opencode_nginx_alias = load_pilot("opencode_nginx_alias")

ALIAS = "https://example.test/static"
INDEX = "<html><head><title>Index of /</title></head><body><a href=\"file.txt\">"


class NginxAliasTests(PilotCase):
    def _run(self, http, inputs=None):
        inputs = inputs or {"url": ALIAS}
        with patch("app.checks._http", side_effect=http):
            return opencode_nginx_alias.check_nginx_alias_off_by_slash(
                {"hostname": "example.test"}, inputs, self.project)

    def test_stitched_index_confirms_with_marker_only(self):
        def http(method, url, **kwargs):
            if url == ALIAS + "../":
                return 200, {}, INDEX + "<a href=\"secret/\">secret listing path"
            return 200, {}, "css asset"
        result = self._run(http)
        self.assertEqual(result.verdict, "confirmed")
        self.assertIn("marker=directory-index", result.evidence)
        self.assertNotIn("secret listing path", result.evidence)

    def test_refusal_status_is_not_found(self):
        result = self._run(lambda m, u, **k: (404, {}, "nginx 404"))
        self.assertEqual(result.verdict, "not_found")

    def test_root_url_alias_rejected_as_error(self):
        result = self._run(lambda m, u, **k: self.fail("no request"),
                           {"url": "https://example.test"})
        self.assertEqual(result.verdict, "error")

    def test_scope_refusal_before_request(self):
        result = self._run(lambda m, u, **k: self.fail("no request"),
                           {"url": "https://foreign.test/static"})
        self.assertEqual(result.verdict, "error")
        self.assertIn("scope refusal", result.summary)


if __name__ == "__main__":
    unittest.main()
