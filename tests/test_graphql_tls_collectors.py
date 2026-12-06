"""graphql_scan (graphql-cop) and tls_scan (testssl.sh) collectors."""

from __future__ import annotations

import unittest

from app import adapters, scan
from app.collectors import _shell, graphql_scan, tls_scan


class GraphqlCopParserTests(unittest.TestCase):
    def test_only_true_results_survive_and_dedupe(self) -> None:
        report = ('[{"title":"Introspection","result":true,"severity":"MEDIUM",'
                  '"description":"d","impact":"i"},'
                  '{"title":"Introspection","result":true,"severity":"MEDIUM"},'
                  '{"title":"Field suggestions","result":false,"severity":"LOW"}]')
        rows = graphql_scan.parse_graphql_cop_report(report)
        self.assertEqual([row["title"] for row in rows], ["Introspection"])
        self.assertEqual(rows[0]["severity"], "MEDIUM")

    def test_detection_prefix_before_json_is_tolerated(self) -> None:
        text = ('/graphql does not seem to be running GraphQL\n'
                '[{"title":"Batching","result":true,"severity":"LOW"}]')
        rows = graphql_scan.parse_graphql_cop_report(text)
        self.assertEqual([row["title"] for row in rows], ["Batching"])

    def test_profile_requires_the_gateway_and_forbids_tor(self) -> None:
        cmd = ["graphql-cop", "-t", "https://example.test/graphql",
               "-o", "json"]
        self.assertTrue(_shell._bounded_profile(
            cmd + ["-x", "http://127.0.0.1:4321"]))
        self.assertFalse(_shell._bounded_profile(cmd))
        self.assertFalse(_shell._bounded_profile(
            cmd + ["-x", "http://127.0.0.1:4321", "--tor"]))

    def test_contract_and_registrations(self) -> None:
        self.assertIn("graphql-cop", adapters.CONTRACTS)
        self.assertIn("graphql_scan", scan.COLLECTORS)
        self.assertEqual(scan.COLLECTOR_DEPS["graphql_scan"],
                         {"graphql_detect"})


class TestsslParserTests(unittest.TestCase):
    def test_actionable_severities_only(self) -> None:
        report = {
            "scanResult": [
                {"id": "SSLv2", "severity": "OK", "finding": "not offered"},
                {"id": "TLS1", "severity": "LOW",
                 "finding": "offered (deprecated)"},
                {"id": "cipherlist_NULL", "severity": "INFO",
                 "finding": "no NULL ciphers"},
                {"id": "cert_chain_of_trust", "severity": "CRITICAL",
                 "finding": "certificate validation failed"},
            ],
            "targetHost": "example.test",
            "protocols": [
                {"id": "TLS1_1", "severity": "MEDIUM",
                 "finding": "offered"},
            ],
        }
        rows = tls_scan.parse_testssl_report(report)
        self.assertEqual([row["id"] for row in rows],
                         ["cert_chain_of_trust", "TLS1_1", "TLS1"])
        self.assertTrue(all(row["severity"] != "OK" for row in rows))

    def test_profile_needs_hostport_proxy(self) -> None:
        cmd = ["testssl.sh", "--quiet", "--color", "0",
               "--jsonfile-pretty", "/tmp/out.json"]
        self.assertTrue(_shell._bounded_profile(
            cmd + ["--proxy", "127.0.0.1:4321", "https://example.test"]))
        self.assertFalse(_shell._bounded_profile(
            cmd + ["https://example.test"]))
        # A full URL is silently useless to testssl; the profile refuses it.
        self.assertFalse(_shell._bounded_profile(
            cmd + ["--proxy", "http://127.0.0.1:4321",
                   "https://example.test"]))

    def test_contract_and_opt_in_registration(self) -> None:
        self.assertIn("testssl.sh", adapters.CONTRACTS)
        self.assertIn("tls_scan", scan.COLLECTORS)
        self.assertEqual(scan.OPT_IN_DEPS["tls_scan"], {"live_hosts"})


class SslyzeFallbackTests(unittest.TestCase):
    def test_protocol_and_vulnerability_rows(self) -> None:
        report = {"server_scan_results": [{"scan_result": {
            "ssl_3_0_cipher_suites": {"status": "COMPLETED",
                                      "result": {"is_tls_version_supported": True}},
            "tls_1_0_cipher_suites": {"status": "COMPLETED",
                                      "result": {"is_tls_version_supported": True}},
            "tls_1_1_cipher_suites": {"status": "COMPLETED",
                                      "result": {"is_tls_version_supported": False}},
            "heartbleed": {"status": "COMPLETED",
                           "result": {"is_vulnerable_to_heartbleed": False}},
        }}]}
        rows = tls_scan.parse_sslyze_report(report)
        self.assertEqual([row["id"] for row in rows], ["SSLv3", "TLS1.0"])
        self.assertEqual(rows[0]["severity"], "CRITICAL")

    def test_profile_requires_the_tunnel(self) -> None:
        cmd = ["sslyze", "--json_out", "/tmp/out.json",
               "example.test:443"]
        self.assertTrue(_shell._bounded_profile(
            cmd + ["--https_tunnel", "http://127.0.0.1:4321"]))
        self.assertFalse(_shell._bounded_profile(cmd))

    def test_contract_and_fallback_registration(self) -> None:
        self.assertIn("sslyze", adapters.CONTRACTS)
        self.assertIn("sslyze", adapters.COLLECTOR_ADAPTERS["tls_scan"])


if __name__ == "__main__":
    unittest.main()
