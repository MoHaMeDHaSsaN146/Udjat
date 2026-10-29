"""Pilot acceptance: server version banner disclosure.

One no-follow GET: any checked banner containing digit.digit →
confirmed with the banner quoted; unversioned-only banners → not_found;
no banners → not_found; transport failure → inconclusive.
"""
import unittest
from unittest.mock import patch

from app import checks, db
from app.checks_pilot import opencode_server_banner_disclosure as mod
from test_regressions import ProjectCase


class _Fake:
    def __init__(self, hdrs, fail=False):
        self.hdrs = hdrs
        self.fail = fail

    def __call__(self, method, url, **kwargs):
        if self.fail:
            raise OSError("connection refused")
        capture = kwargs.get("capture")
        if capture is not None:
            capture.append(checks.HTTPExchange(f"{method} {url}",
                                               "HTTP 200\n\n"))
        return 200, self.hdrs, ""


class ServerBannerDisclosureTests(ProjectCase):
    def _finding(self):
        return {"hostname": "example.test", "category": "INFO",
                "kind": "disclosure", "value": "example.test/",
                "raw_json": "{}",
                "scan_id": db.create_scan(self.project.db_path)}

    def _run(self, fake):
        with patch.object(checks, "_http", side_effect=fake):
            return mod.check_server_banner_disclosure(
                self._finding(), {"url": "http://example.test/"},
                self.project)

    def test_confirmed_on_versioned_server_header(self):
        result = self._run(_Fake({"server": "nginx/1.24.0"}))
        self.assertEqual(result.verdict, "confirmed")
        self.assertIn("nginx/1.24.0", result.evidence)
        self.assertIn("server", result.summary)

    def test_confirmed_on_x_powered_by(self):
        result = self._run(_Fake({"x-powered-by": "PHP/8.2.11"}))
        self.assertEqual(result.verdict, "confirmed")
        self.assertIn("PHP/8.2.11", result.evidence)

    def test_unversioned_banner_is_not_found(self):
        result = self._run(_Fake({"server": "nginx"}))
        self.assertEqual(result.verdict, "not_found")
        self.assertIn("unversioned", result.summary)

    def test_no_banners_is_not_found(self):
        result = self._run(_Fake({}))
        self.assertEqual(result.verdict, "not_found")

    def test_transport_failure_is_inconclusive(self):
        result = self._run(_Fake({}, fail=True))
        self.assertEqual(result.verdict, "inconclusive")


if __name__ == "__main__":
    unittest.main()
