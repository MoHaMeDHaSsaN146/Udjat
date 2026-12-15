"""B2: external hosts stay external in the graph data and are hidden by default."""

from __future__ import annotations

from pathlib import Path

from app import db, target_graph, target_snapshot
from test_regressions import ProjectCase


class ExternalHostGraphTests(ProjectCase):
    def setUp(self):
        super().setUp()
        self.scan_id = db.create_scan(self.project.db_path)
        self.root_id = db.upsert_host(
            self.project.db_path, "example.test", "example.test",
            self.scan_id, is_root=True, status="alive")
        self.api_id = db.upsert_host(
            self.project.db_path, "api.example.test", "example.test",
            self.scan_id, status="alive")
        self.external_id = db.upsert_unconfirmed_host(
            self.project.db_path, "cdn.other.test", self.scan_id)

    def test_snapshot_marks_external_hosts_and_keeps_them_out_of_subdomains(self):
        snap = target_snapshot.build(self.project, self.scan_id)
        hosts = {h["hostname"]: h for h in snap["hosts"]}
        self.assertFalse(hosts["api.example.test"]["external"])
        self.assertTrue(hosts["cdn.other.test"]["external"])
        self.assertNotIn("cdn.other.test", snap["subdomains"])
        self.assertIn("api.example.test", snap["subdomains"])
        self.assertEqual(snap["counts"]["external"], 1)

    def test_graph_keeps_external_host_with_its_own_edge_kind(self):
        graph = target_graph.build(self.project, self.scan_id)
        nodes = {n["id"]: n for n in graph["nodes"]}
        external = nodes["host:cdn.other.test"]
        self.assertTrue(external["external"])
        self.assertEqual(external["kind"], "external")
        self.assertEqual(external["type"], "host")
        self.assertFalse(nodes["host:api.example.test"].get("external", False))

        edges = {(e["from"], e["to"]): e["kind"] for e in graph["edges"]}
        self.assertEqual(edges[("host:example.test", "host:cdn.other.test")],
                         "references_external")
        self.assertEqual(edges[("host:example.test", "host:api.example.test")],
                         "contains_host")
        self.assertEqual(graph["counts"]["external"], 1)
        self.assertEqual(graph["counts"]["hosts"], 2)  # root + api, not external

    def test_template_has_the_hidden_by_default_external_toggle(self):
        template = (Path(__file__).resolve().parent.parent
                    / "templates" / "target_graph.html").read_text(encoding="utf-8")
        self.assertIn('id="tg-show-external"', template)
        self.assertNotIn('id="tg-show-external" checked', template)
        self.assertIn("node.external", template)


if __name__ == "__main__":
    pass
