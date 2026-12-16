"""content_discovery (feroxbuster/dirsearch), nikto_scan and paramspider."""

from __future__ import annotations

import unittest

from app import adapters, scan
from app.collectors import (_shell, content_discovery, nikto_scan,
                            param_discovery)


class ContentDiscoveryParserTests(unittest.TestCase):
    def test_feroxbuster_ndjson_keeps_only_responses(self) -> None:
        report = "\n".join([
            '{"type":"configuration","target_url":"https://example.test/"}',
            '{"type":"response","url":"https://example.test/admin",'
            '"status":301}',
            '{"type":"response","url":"https://example.test/missing",'
            '"status":404}',
            '{"type":"response","url":"https://example.test/admin",'
            '"status":301}',
        ])
        rows = content_discovery.parse_feroxbuster_report(report)
        self.assertEqual(rows, [{"url": "https://example.test/admin",
                                 "status": 301, "source": "feroxbuster"}])

    def test_dirsearch_json_results(self) -> None:
        report = ('{"results":[{"url":"https://example.test/api",'
                  '"status":200},{"url":"https://example.test/x","status":404}]}')
        rows = content_discovery.parse_dirsearch_report(report)
        self.assertEqual([row["url"] for row in rows],
                         ["https://example.test/api"])

    def test_403_wall_rows_are_dropped_by_both_parsers(self) -> None:
        ferox = ('{"type":"response","url":"https://example.test/.git",'
                 '"status":403}')
        dirsearch = ('{"results":[{"url":"https://example.test/.git",'
                     '"status":403}]}')
        self.assertEqual(content_discovery.parse_feroxbuster_report(ferox), [])
        self.assertEqual(content_discovery.parse_dirsearch_report(dirsearch), [])
        self.assertNotIn(403, content_discovery.KEEP_STATUS)

    def test_both_engines_are_registered_as_opt_in(self) -> None:
        self.assertIn("content_discovery", scan.COLLECTORS)
        self.assertEqual(scan.OPT_IN_DEPS["content_discovery"],
                         {"live_hosts"})
        self.assertIn("content_discovery",
                      adapters.COLLECTOR_ADAPTERS)


class ContentDiscoveryProfileTests(unittest.TestCase):
    def test_feroxbuster_needs_the_metered_proxy(self) -> None:
        cmd = ["feroxbuster", "-u", "https://example.test", "-w", "/tmp/w",
               "--json", "-o", "/tmp/o"]
        self.assertTrue(_shell._bounded_profile(
            cmd + ["-p", "http://127.0.0.1:4321"]))
        self.assertFalse(_shell._bounded_profile(cmd))
        self.assertFalse(_shell._bounded_profile(
            cmd + ["-p", "http://127.0.0.1:4321", "--replay-proxy",
                   "http://elsewhere.test"]))

    def test_dirsearch_needs_the_metered_proxy(self) -> None:
        cmd = ["dirsearch", "-u", "https://example.test", "-w", "/tmp/w",
               "--format=json", "-o", "/tmp/o"]
        self.assertTrue(_shell._bounded_profile(
            cmd + ["--proxy", "http://127.0.0.1:4321"]))
        self.assertFalse(_shell._bounded_profile(cmd))


class NiktoParserTests(unittest.TestCase):
    def test_items_and_server_banner(self) -> None:
        text = "\n".join([
            "+ Server: nginx/1.24.0",
            "+ [007352] /: The X-Content-Type-Options header is not set.",
            "+ [007352] /: The X-Content-Type-Options header is not set.",
            "+ 8194 requests: 4 errors",
        ])
        rows = nikto_scan.parse_nikto_text(text)
        self.assertEqual(len(rows), 2)
        self.assertEqual(rows[0]["kind"], "tech")
        self.assertEqual(rows[1]["id"], "007352")
        self.assertEqual(rows[1]["path"], "/")

    def test_profile_needs_useproxy(self) -> None:
        cmd = ["nikto", "-h", "https://example.test", "-nointeractive",
               "-ask", "no", "-maxtime", "90s", "-Tuning", "123b"]
        self.assertTrue(_shell._bounded_profile(
            cmd + ["-useproxy", "http://127.0.0.1:4321"]))
        self.assertFalse(_shell._bounded_profile(cmd))

    def test_opt_in_registration(self) -> None:
        self.assertIn("nikto_scan", scan.COLLECTORS)
        self.assertEqual(scan.OPT_IN_DEPS["nikto_scan"], {"live_hosts"})


class ParamspiderParserTests(unittest.TestCase):
    def test_only_same_host_query_urls_survive(self) -> None:
        text = "\n".join([
            "http://example.test/item?id=1",
            "http://api.example.test/v1?x=2",
            "https://example.test/plain",
            "http://EXAMPLE.test/admin?debug=1",
        ])
        rows = param_discovery.parse_paramspider_urls(text, "example.test")
        self.assertEqual(rows, ["/item?id=1", "/admin?debug=1"])

    def test_passive_query_is_allowed_without_a_gateway(self) -> None:
        self.assertFalse(_shell.budget_blocked(
            ["paramspider", "-d", "example.test", "-s"]))
        self.assertIn("paramspider", adapters.CONTRACTS)
        self.assertIn("paramspider",
                      adapters.COLLECTOR_ADAPTERS["param_discovery"])


if __name__ == "__main__":
    unittest.main()
