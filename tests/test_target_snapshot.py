"""Target Model v2 and the unified graph share one honest projection."""

from __future__ import annotations

import unittest

from app import db, target_graph, target_snapshot
from test_regressions import ProjectCase


class TargetSnapshotTests(ProjectCase):
    def setUp(self):
        super().setUp()
        self.scan_id = db.create_scan(self.project.db_path)
        self.root_id = db.upsert_host(
            self.project.db_path, "example.test", "example.test",
            self.scan_id, is_root=True, status="alive")
        self.api_id = db.upsert_host(
            self.project.db_path, "api.example.test", "example.test",
            self.scan_id, status="alive")
        self.admin = db.add_endpoint(
            self.project.db_path, self.root_id, "/admin", self.scan_id,
            source="crawler", method="GET", url="http://example.test/admin")
        self.users = db.add_endpoint(
            self.project.db_path, self.root_id, "/api/users", self.scan_id,
            source="js_analysis", method="GET",
            url="http://example.test/api/users")
        self.sub_admin = db.add_endpoint(
            self.project.db_path, self.api_id, "/admin", self.scan_id,
            source="crawler", method="GET",
            url="http://api.example.test/admin")
        self.sub_api = db.add_endpoint(
            self.project.db_path, self.api_id, "/api/admin", self.scan_id,
            source="crawler", method="GET",
            url="http://api.example.test/api/admin")
        db.upsert_host(self.project.db_path, "api.example.test",
                       "example.test", self.scan_id, status="alive")

    def test_same_path_on_two_hosts_stays_two_endpoints(self):
        db.replace_endpoint_inputs(
            self.project.db_path, self.admin,
            {"anon": {"forms": [{"action": "http://example.test/api/users",
                                 "action_path": "/api/users", "method": "post",
                                 "fields": [{"name": "role", "type": "text"}]}],
                      "params": ["debug"]}},
            discovery_source="crawler")
        db.add_endpoint_param(
            self.project.db_path, self.admin, "debug",
            discovery_source="param_discovery", source_mode="anon",
            scan_id=self.scan_id)
        db.add_endpoint_edge(
            self.project.db_path, source_url="http://example.test/admin",
            target_url="http://example.test/api/users",
            relation_kind="links_to", source_mode="anon",
            scan_id=self.scan_id)
        db.add_finding(
            self.project.db_path, self.scan_id, self.root_id, None,
            "CONFIG", "waf", "Cloudflare", "{}")
        db.add_tech(self.project.db_path, self.root_id, "nginx", "1.24",
                    "banner-grab")

        snapshot = target_snapshot.build(self.project, self.scan_id)
        self.assertEqual(snapshot["schema"], "udjat.target-export.v1")
        endpoints = {row["id"]: row for row in snapshot["endpoints"]}
        self.assertIn(self.admin, endpoints)
        self.assertIn(self.sub_admin, endpoints)
        self.assertEqual(endpoints[self.admin]["path"], "/admin")
        self.assertEqual(endpoints[self.sub_admin]["host"], "api.example.test")
        self.assertEqual(
            {row["name"] for row in endpoints[self.admin]["params"]}, {"debug"})
        self.assertEqual(
            {row["action_path"] for row in endpoints[self.admin]["forms"]},
            {"/api/users"})
        form = endpoints[self.admin]["forms"][0]
        self.assertIn("crawler", form["discovery_sources"])
        param = endpoints[self.admin]["params"][0]
        self.assertIn("crawler", param["discovery_sources"])
        self.assertIn("param_discovery", param["discovery_sources"])
        self.assertTrue(any(row["endpoint_id"] == self.admin
                            and row["name"] == "debug"
                            for row in snapshot["params"]))
        self.assertTrue(any(row["endpoint_id"] == self.admin
                            for row in snapshot["forms"]))
        relations = snapshot["page_edges"]
        self.assertTrue(any(edge["kind"] == "links_to"
                            and edge["target_endpoint_id"] == self.users
                            for edge in relations))
        self.assertTrue(any(edge["kind"] == "form_submit"
                            and edge["target_endpoint_id"] == self.users
                            for edge in relations))
        root_host = next(row for row in snapshot["hosts"]
                         if row["hostname"] == "example.test")
        self.assertEqual(root_host["waf"], ["Cloudflare"])

    def test_graph_is_host_scoped_and_uses_the_same_page_edges(self):
        db.add_endpoint_edge(
            self.project.db_path, source_url="http://example.test/admin",
            target_url="http://example.test/api/users",
            relation_kind="calls_api", source_mode="anon",
            scan_id=self.scan_id)
        graph = target_graph.build(self.project, self.scan_id)
        endpoint_nodes = {node["id"]: node for node in graph["nodes"]
                          if node.get("kind") == "endpoint"}
        self.assertIn(f"endpoint:{self.admin}", endpoint_nodes)
        self.assertIn(f"endpoint:{self.sub_admin}", endpoint_nodes)
        self.assertNotEqual(
            endpoint_nodes[f"endpoint:{self.admin}"]["hostname"],
            endpoint_nodes[f"endpoint:{self.sub_admin}"]["hostname"])
        dir_nodes = {node["id"] for node in graph["nodes"]
                     if node["type"] == "dir"}
        self.assertIn("dir:example.test|/api", dir_nodes)
        self.assertIn("dir:api.example.test|/api", dir_nodes)
        self.assertTrue(any(edge["from"] == f"endpoint:{self.admin}"
                            and edge["to"] == f"endpoint:{self.users}"
                            and edge["kind"] == "calls_api"
                            for edge in graph["edges"]))
        self.assertIn("domain-radial", graph["layout"])


if __name__ == "__main__":
    unittest.main()
