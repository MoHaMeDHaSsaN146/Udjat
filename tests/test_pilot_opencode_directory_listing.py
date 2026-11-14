"""Pilot acceptance: web-root autoindex / directory-listing exposure.

One no-follow GET; confirmed only on HTTP 200 plus a known autoindex
signature (Apache "Index of /", nginx "Directory listing for", or IIS
"To Parent Directory" with >=3 anchors). A 200 without a signature is
not_found (soft-404/normal page); 401/403/404 not_found; 5xx/429
inconclusive. Listed files are never fetched.
"""
import unittest
from unittest.mock import patch

from app import checks, db
from app.checks_pilot import opencode_directory_listing as mod
from test_regressions import ProjectCase


class _Fake:
    def __init__(self, code, body):
        self.code = code
        self.body = body
        self.calls = []

    def __call__(self, method, url, **kwargs):
        self.calls.append(url)
        capture = kwargs.get("capture")
        if capture is not None:
            capture.append(checks.HTTPExchange(f"{method} {url}",
                                               f"HTTP {self.code}\n\n"))
        return self.code, {}, self.body


APACHE = "<html><head><title>Index of /assets/</title></head><body>" \
         "<a href=\"a.js\">a.js</a><a href=\"b.css\">b.css</a></body></html>"
IIS = "<pre><a href=\"secret.zip\">secret.zip</a>" \
      "<a href=\"notes.doc\">notes.doc</a><a href=\"img/\">img/</a>" \
      "<a href=\"..\">[To Parent Directory]</a></pre>"


class DirectoryListingTests(ProjectCase):
    def _finding(self):
        return {"hostname": "example.test", "category": "INFO",
                "kind": "exposure", "value": "example.test/assets/",
                "raw_json": "{}",
                "scan_id": db.create_scan(self.project.db_path)}

    def _run(self, fake):
        with patch.object(checks, "_http", side_effect=fake):
            return mod.check_directory_listing(
                self._finding(), {"url": "http://example.test/assets/"},
                self.project)

    def test_confirmed_on_apache_index_of(self):
        result = self._run(_Fake(200, APACHE))
        self.assertEqual(result.verdict, "confirmed")
        self.assertIn("index of /", result.summary)
        self.assertEqual(len(result.evidence.split("signature=")[1].split(";")[0]),
                         len("index of /"))
        self.assertIn("not fetched", result.evidence)

    def test_confirmed_on_iis_parent_directory_with_anchors(self):
        result = self._run(_Fake(200, IIS))
        self.assertEqual(result.verdict, "confirmed")
        self.assertIn("to parent directory", result.summary)

    def test_iis_parent_without_enough_anchors_is_not_found(self):
        result = self._run(_Fake(200, "<p>[To Parent Directory]</p>"))
        self.assertEqual(result.verdict, "not_found")

    def test_200_without_signature_is_not_found(self):
        result = self._run(_Fake(200, "<html><body>welcome</body></html>"))
        self.assertEqual(result.verdict, "not_found")

    def test_forbidden_and_404_are_not_found(self):
        for code in (403, 404):
            self.assertEqual(self._run(_Fake(code, "")).verdict,
                             "not_found", code)

    def test_500_is_inconclusive(self):
        self.assertEqual(self._run(_Fake(500, "")).verdict, "inconclusive")

    def test_missing_url_is_error(self):
        with patch.object(checks, "_http", side_effect=_Fake(200, "")):
            result = mod.check_directory_listing(self._finding(), {},
                                                 self.project)
        self.assertEqual(result.verdict, "error")


if __name__ == "__main__":
    unittest.main()
