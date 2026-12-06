"""WPScan collector: read-only parsing, WordPress gating, metered profile."""

from __future__ import annotations

import unittest

from app.collectors import _shell
from app.collectors import wpscan


class WpscanParserTests(unittest.TestCase):
    def test_version_user_and_interesting_finding(self) -> None:
        report = {
            "version": {"number": "6.4.2", "status": "insecure"},
            "users": {"admin": {"url": "https://example.test/author/admin"}},
            "interesting_findings": [
                {"to_s": "XML-RPC seems to be enabled", "type": "xmlrpc"},
            ],
        }
        rows = wpscan.parse_wpscan_report(report)
        kinds = {row["kind"] for row in rows}
        self.assertEqual(kinds, {"tech", "wpscan_user", "wpscan"})
        tech = next(row for row in rows if row["kind"] == "tech")
        self.assertEqual(tech["value"], "WordPress 6.4.2")
        self.assertEqual(tech["raw"]["source"], "wpscan")

    def test_vulnerable_plugin_is_a_config_finding(self) -> None:
        report = {"plugins": {"akismet": {
            "version": "5.3",
            "vulnerabilities": [{"title": "Akismet < 5.4 is vulnerable",
                                 "cve": ["CVE-2024-0001"]}],
        }}}
        rows = wpscan._vulnerable_components("example.test", report)
        self.assertEqual(len(rows), 1)
        self.assertEqual(rows[0]["category"], "CONFIG")
        self.assertIn("akismet", rows[0]["value"])
        self.assertIn("CVE-2024-0001", str(rows[0]["raw"]["cve"]))

    def test_error_report_is_empty(self) -> None:
        self.assertEqual(wpscan.parse_wpscan_report({"error": "boom"}), [])

    def test_wordpress_gate_is_case_insensitive(self) -> None:
        self.assertTrue(wpscan._is_wordpress(
            [{"software_name": "WordPress", "version": "6.4"}]))
        self.assertTrue(wpscan._is_wordpress(
            [{"software_name": "wordpress-seo"}]))
        self.assertFalse(wpscan._is_wordpress(
            [{"software_name": "Drupal", "version": "10"}]))


class WpscanProfileTests(unittest.TestCase):
    def _cmd(self, proxy: str | None) -> list[str]:
        cmd = ["wpscan", "--url", "https://example.test", "--format", "json",
               "--output", "/tmp/out.json", "--stealthy",
               "--disable-tls-checks", "--enumerate", "vp,vt,u"]
        if proxy:
            cmd += ["--proxy", proxy]
        return cmd

    def test_metered_shape_is_bounded(self) -> None:
        self.assertTrue(_shell._bounded_profile(
            self._cmd("http://127.0.0.1:4321")))

    def test_unmetered_or_credential_shape_is_refused(self) -> None:
        self.assertFalse(_shell._bounded_profile(self._cmd(None)))
        self.assertFalse(_shell._bounded_profile(
            self._cmd("http://127.0.0.1:4321") + ["--passwords", "rockyou"]))


if __name__ == "__main__":
    unittest.main()
