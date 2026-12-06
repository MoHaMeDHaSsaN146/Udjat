"""Read-only exports: report.json, report.sarif, findings.csv and the graph."""

from __future__ import annotations

import unittest
from unittest.mock import patch

from fastapi.testclient import TestClient

from app import web
from test_regressions import ProjectCase


class ExportPageTests(ProjectCase):

    def setUp(self):
        super().setUp()
        self.client = TestClient(web.app, base_url="http://localhost",
                                 client=("127.0.0.1", 50004))

    def test_report_json_is_the_plain_data_report(self):
        with patch.object(web, "get_project_or_404", return_value=self.project):
            response = self.client.get("/projects/fixture/report.json")

        self.assertEqual(response.status_code, 200)
        body = response.json()
        self.assertEqual(body["project"], self.project.name)
        self.assertIn("counts", body)
        self.assertIn("generated_at", body)

    def test_report_sarif_has_version_and_runs(self):
        with patch.object(web, "get_project_or_404", return_value=self.project):
            response = self.client.get("/projects/fixture/report.sarif")

        self.assertEqual(response.status_code, 200)
        self.assertIn("application/sarif+json", response.headers["content-type"])
        body = response.json()
        self.assertEqual(body["version"], "2.1.0")
        self.assertTrue(body["runs"])

    def test_graph_renders_filters_and_export(self):
        with patch.object(web, "get_project_or_404", return_value=self.project):
            response = self.client.get("/projects/fixture/graph")

        self.assertEqual(response.status_code, 200)
        self.assertIn("Export PNG", response.text)
        self.assertIn("worst category", response.text)
        self.assertIn("Target graph", response.text)

    def test_target_export_is_one_downloadable_json_document(self):
        with patch.object(web, "get_project_or_404", return_value=self.project):
            response = self.client.get("/projects/fixture/target-export.json")

        self.assertEqual(response.status_code, 200)
        self.assertIn("attachment", response.headers["content-disposition"])
        self.assertEqual(response.headers["cache-control"], "no-store")
        body = response.json()
        self.assertEqual(body["schema"], "udjat.target-export.v1")
        for key in ("hosts", "subdomains", "endpoints", "params", "forms", "page_edges",
                    "relationships", "counts", "warnings"):
            self.assertIn(key, body)

    def test_map_and_old_graph_aliases_use_the_same_payload(self):
        with patch.object(web, "get_project_or_404", return_value=self.project):
            mapped = self.client.get("/api/projects/fixture/map")
            legacy = self.client.get("/api/projects/fixture/graph")

        self.assertEqual(mapped.status_code, 200)
        self.assertEqual(legacy.status_code, 200)
        self.assertEqual(mapped.json()["layout"], "domain-radial")
        self.assertEqual(mapped.json()["nodes"], legacy.json()["nodes"])

    def test_graph_data_carries_host_context_and_technique_counts(self):
        from app import db, tools

        scan_id = db.create_scan(self.project.db_path)
        host_id = db.upsert_host(
            self.project.db_path, "example.test", "example.test", scan_id,
            is_root=True, status="alive")
        db.add_tech(self.project.db_path, host_id, "MySQL", "8.0", "httpx")
        db.add_finding(
            self.project.db_path, scan_id, host_id, None, "INFO",
            "dns_record", "example.test -> 10.0.0.1, 10.0.0.2", "{}")
        db.add_finding(
            self.project.db_path, scan_id, host_id, None, "CONFIG", "waf",
            "Cloudflare", "{}")
        db.add_finding(
            self.project.db_path, scan_id, host_id, None, "CONFIG",
            "technique:security-headers", "http://example.test/",
            '{"verdict": "confirmed", "pack_id": "security-headers"}')
        db.add_finding(
            self.project.db_path, scan_id, host_id, None, "INPVAL",
            "reflection", "one injected value came back", "{}")

        with patch.object(tools, "_project_db",
                          return_value=self.project.db_path):
            data = tools.get_graph("fixture")

        node = next(item for item in data["nodes"]
                    if item["label"] == "example.test")
        self.assertEqual(node["ips"], ["10.0.0.1", "10.0.0.2"])
        self.assertEqual(node["waf"], ["Cloudflare"])
        self.assertEqual(node["dbms"], ["mysql"])
        self.assertEqual(node["technique"]["confirmed"], 1)
        self.assertEqual(node["endpoints"], 0)
        # Severity beats frequency: one INPVAL is worse than two CONFIG rows.
        self.assertEqual(node["worst"], "INPVAL")

    def test_findings_csv_has_a_stable_header(self):
        with patch.object(web, "get_project_or_404", return_value=self.project):
            response = self.client.get("/projects/fixture/findings.csv")

        self.assertEqual(response.status_code, 200)
        self.assertIn("text/csv", response.headers["content-type"])
        self.assertTrue(response.text.startswith(
            "finding_id,hostname,category,kind,value,endpoint,scan_id,created_at"))


class ToolsTests(unittest.TestCase):

    def test_list_techniques_counts_match_the_cards(self):
        from app import tools

        got = tools.list_techniques()

        self.assertEqual(len(got["cards"]), 95)
        self.assertEqual(got["counts"]["executable"] + got["counts"]["suggestion"]
                         + got["counts"]["control_gap"]
                         + got["counts"]["reference"], 95)
        self.assertEqual(got["errors"], [])

    def test_list_playbook_drafts_is_a_plain_read(self):
        from app import tools

        rows = tools.list_playbook_drafts(limit=5)

        self.assertLessEqual(len(rows), 5)
        for row in rows:
            self.assertIn("id", row)
            self.assertIn("file", row)


if __name__ == "__main__":
    unittest.main()
