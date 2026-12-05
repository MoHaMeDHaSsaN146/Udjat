"""Graph export tests for the host-context graph change."""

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

    def test_graph_renders_filters_and_export(self):
        with patch.object(web, "get_project_or_404", return_value=self.project):
            response = self.client.get("/projects/fixture/graph")

        self.assertEqual(response.status_code, 200)
        self.assertIn("Export PNG", response.text)
        self.assertIn("worst category", response.text)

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


if __name__ == "__main__":
    unittest.main()
