"""cms_scan (droopescan) and the ghauri manual-only contract."""

from __future__ import annotations

import unittest

from app import adapters, scan
from app.collectors import _shell, cms_scan


class CmsScanParserTests(unittest.TestCase):
    def test_version_url_and_note(self) -> None:
        text = "\n".join([
            "[+] Version found: 7.56",
            "[+] Plugins found:",
            "    http://example.test/sites/all/modules/views",
            "    http://other.test/not-ours",
            "[!] CHANGELOG.txt found",
        ])
        rows = cms_scan.parse_droopescan_output(text, "example.test", "drupal")
        kinds = [row["kind"] for row in rows]
        self.assertIn("tech", kinds)
        tech = next(row for row in rows if row["kind"] == "tech")
        self.assertEqual(tech["value"], "Drupal 7.56")
        urls = [row["url"] for row in rows if row["kind"] == "cms_url"]
        self.assertEqual(urls, ["http://example.test/sites/all/modules/views"])
        self.assertTrue(any(row["kind"] == "cms_note" for row in rows))

    def test_unrelated_output_is_empty(self) -> None:
        self.assertEqual(
            cms_scan.parse_droopescan_output("no cms here", "example.test",
                                             "drupal"), [])

    def test_gate_matches_fingerprint_rows(self) -> None:
        self.assertEqual(cms_scan._cms_kind(
            [{"software_name": "Drupal", "version": "10"}]), "drupal")
        self.assertEqual(cms_scan._cms_kind(
            [{"software_name": "Joomla CMS"}]), "joomla")
        self.assertIsNone(cms_scan._cms_kind(
            [{"software_name": "nginx"}]))


class CmsScanProfileTests(unittest.TestCase):
    def _cmd(self) -> list[str]:
        return ["droopescan", "scan", "drupal", "-u",
                "https://example.test", "-e", "p,v"]

    def test_env_proxy_is_required(self) -> None:
        env = {"HTTP_PROXY": "http://127.0.0.1:4321",
               "HTTPS_PROXY": "http://127.0.0.1:4321",
               "http_proxy": "http://127.0.0.1:4321",
               "https_proxy": "http://127.0.0.1:4321"}
        self.assertTrue(_shell._bounded_profile(self._cmd(), env))
        self.assertFalse(_shell._bounded_profile(self._cmd(), {}))

    def test_url_file_shape_is_refused(self) -> None:
        env = {"HTTP_PROXY": "http://127.0.0.1:4321",
               "HTTPS_PROXY": "http://127.0.0.1:4321"}
        self.assertFalse(_shell._bounded_profile(
            self._cmd() + ["-U", "/tmp/targets.txt"], env))

    def test_registration(self) -> None:
        self.assertIn("cms_scan", scan.COLLECTORS)
        self.assertEqual(scan.COLLECTOR_DEPS["cms_scan"],
                         {"tech_fingerprint"})
        self.assertIn("droopescan", adapters.CONTRACTS)


class GhauriManualContractTests(unittest.TestCase):
    def test_registered_but_cannot_run_automatically(self) -> None:
        contract = adapters.CONTRACTS["ghauri"]
        self.assertEqual(contract.budget, "gateway")
        self.assertNotIn("ghauri", _shell.BOUNDED_PROFILES)
        self.assertTrue(_shell.budget_blocked(
            ["ghauri", "-u", "https://example.test/?id=1", "--batch",
             "--proxy", "http://127.0.0.1:4321"]))


if __name__ == "__main__":
    unittest.main()
