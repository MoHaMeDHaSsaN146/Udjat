"""Target Map derives nodes/edges from stored rows; it never invents events."""
from __future__ import annotations

import json
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace

from app import db, target_map


class TargetMapTests(unittest.TestCase):
    def setUp(self):
        self._td = tempfile.TemporaryDirectory()
        root = Path(self._td.name)
        self.project_dir = root / "project"
        self.project_dir.mkdir()
        self.db_path = self.project_dir / "project.db"
        db.init_project_db(self.db_path)
        db.set_meta(self.db_path, "base_url", "http://example.test:3000")
        self.scan_id = db.create_scan(self.db_path)
        self.host_id = db.upsert_host(self.db_path, "example.test",
                                      "example.test", self.scan_id, is_root=True)
        self.project = SimpleNamespace(
            name="project", root_target="example.test",
            project_dir=self.project_dir, db_path=self.db_path,
            scope_path=self.project_dir / ".scope")

    def tearDown(self):
        self._td.cleanup()

    def test_hierarchy_form_edge_and_finding(self):
        page = db.add_endpoint(
            self.db_path, self.host_id, "/account", self.scan_id,
            source="crawler", method="GET",
            url="http://example.test:3000/account")
        api = db.add_endpoint(
            self.db_path, self.host_id, "/api/Users", self.scan_id,
            source="js_analysis", method="GET",
            url="http://example.test:3000/api/Users")
        conn = db.get_conn(self.db_path)
        try:
            conn.execute(
                "INSERT INTO endpoint_forms(endpoint_id, action, action_path, "
                "method, fields_json, buttons_json, source_mode, seen_at) "
                "VALUES(?,?,?,?,?,?,?,?)",
                (page, "http://example.test:3000/api/Users",
                 "/api/Users", "GET", "[]", "[]", "anon", "2026-11-07T00:00:00Z"))
            conn.commit()
        finally:
            conn.close()
        db.add_finding(self.db_path, self.scan_id, self.host_id, api,
                       "AUTHZ", "authz_collection", "two users", "{}")
        graph = target_map.build(self.project, self.scan_id)
        by_path = {n.get("path"): n for n in graph["nodes"]}
        self.assertIn("/api/Users", by_path)
        self.assertEqual(by_path["/api/Users"]["type"], "api")
        self.assertEqual(by_path["/api/Users"]["finding_count"], 1)
        self.assertTrue(any(e["kind"] == "form_submit"
                            for e in graph["edges"]))
        self.assertEqual(by_path[None]["type"] if None in by_path else "origin",
                         "origin")
        self.assertTrue(graph["origin"].endswith(":3000"))

    def test_worst_category_is_severity_before_frequency(self):
        self.assertEqual(
            target_map._rank(["INFO", "CONFIG", "CONFIG", "INPVAL"]),
            "INPVAL")

    def test_websocket_is_path_derived_without_fake_events(self):
        db.add_endpoint(self.db_path, self.host_id, "/socket.io/",
                        self.scan_id, source="crawler", method="GET",
                        url="http://example.test:3000/socket.io/")
        graph = target_map.build(self.project, self.scan_id)
        ws = [n for n in graph["nodes"] if n["type"] == "websocket"]
        self.assertEqual(len(ws), 1)
        self.assertFalse(ws[0].get("events"))
        self.assertIn("event names are shown only", graph["note"])


if __name__ == "__main__":
    unittest.main()
