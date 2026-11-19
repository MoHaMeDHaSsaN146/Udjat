"""Small regression tests for the independent Omni lab fixtures."""

from __future__ import annotations

import json
import threading
import unittest
import urllib.error
import urllib.request

from labs.omni import lab_app, phase2
from labs.omni.catalog import NON_CRITICAL, classify_check


class OmniLabTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.server = lab_app.make_server(0)
        cls.port = cls.server.server_address[1]
        cls.thread = threading.Thread(target=cls.server.serve_forever, daemon=True)
        cls.thread.start()
        cls.base = f"http://127.0.0.1:{cls.port}"

    @classmethod
    def tearDownClass(cls):
        cls.server.shutdown()
        cls.server.server_close()
        cls.thread.join(timeout=2)

    def _get(self, path, headers=None):
        req = urllib.request.Request(self.base + path, headers=headers or {})
        with urllib.request.urlopen(req, timeout=5) as response:
            return response.status, response.read().decode("utf-8", "replace")

    def test_health_and_scenarios(self):
        status, body = self._get("/__lab/health")
        self.assertEqual(status, 200)
        self.assertEqual(json.loads(body)["lab"], "omni")
        self.assertEqual(len(lab_app.SCENARIOS), 22)

    def test_disclosure_and_ua(self):
        status, body = self._get("/robots.txt")
        self.assertEqual(status, 200)
        self.assertIn("Disallow: /admin", body)
        _, desktop = self._get("/lab/ua", {"User-Agent": "Mozilla/5.0 (X11; Linux x86_64)"})
        _, mobile = self._get(
            "/lab/ua",
            {"User-Agent": "Mozilla/5.0 (iPhone; CPU iPhone OS 17_0 like Mac OS X)"},
        )
        self.assertIn("not a smartphone", desktop)
        self.assertIn("smartphone or a tablet", mobile)
        self.assertNotIn("not a smartphone", mobile)

    def test_header_override_sentinel(self):
        sentinel = lab_app.SENTINEL
        try:
            self._get(sentinel)
        except urllib.error.HTTPError as exc:
            self.assertEqual(exc.code, 404)
            exc.close()
        status, _ = self._get(sentinel, {"X-Original-URL": "/"})
        self.assertEqual(status, 200)

    def test_graphql_and_phpinfo(self):
        req = urllib.request.Request(
            self.base + "/lab/graphql",
            data=json.dumps({"query": "{__schema{types{name}}}"}).encode(),
            headers={"Content-Type": "application/json"},
            method="POST",
        )
        with urllib.request.urlopen(req, timeout=5) as response:
            body = response.read().decode()
        self.assertIn("__schema", body)
        status, php = self._get("/lab/phpinfo.php")
        self.assertEqual(status, 200)
        self.assertIn("phpinfo()", php)


class OmniPhase2Test(unittest.TestCase):
    def test_phase2_surface_contracts(self):
        report = phase2.run()
        summary = report["summary"]
        self.assertEqual(summary["active_web"], 12)
        self.assertEqual(summary["active_web_findings"], 12)
        self.assertEqual(summary["active_web_gated_dossiers"], 3)
        self.assertEqual(summary["browser"], 8)
        self.assertEqual(summary["browser_findings"], 8)
        self.assertEqual(summary["capabilities"], 13)
        self.assertEqual(summary["capabilities_confirmed"], 6)
        self.assertEqual(summary["capabilities_candidate"], 1)
        self.assertEqual(summary["capabilities_dossier"], 6)
        self.assertEqual(summary["critical_requests_sent"], 0)
        for section in ("active_web", "browser", "capabilities"):
            for row in report[section]:
                self.assertNotEqual(row["verdict"], "miss", row)


class OmniCatalogTest(unittest.TestCase):
    def test_allow_list_is_read_only(self):
        self.assertEqual(len(NON_CRITICAL), 22)
        self.assertIn("http-methods-xst", NON_CRITICAL)
        self.assertNotIn("sqlmap-injection-probe", NON_CRITICAL)
        self.assertTrue(classify_check("sqlmap-injection-probe")["critical"])
        self.assertFalse(classify_check("http-methods-xst")["critical"])
        self.assertEqual(classify_check("http-methods-xst")["execution"], "execute")
        self.assertEqual(classify_check("sqlmap-injection-probe")["execution"], "dossier")


if __name__ == "__main__":
    unittest.main()
