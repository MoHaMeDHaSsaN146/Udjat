"""Multi-target projects: one project, one scan per root, grouped results."""

from __future__ import annotations

import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from app import db, scan, scope, target_budget
from app.models import Finding, Project


class MultiTargetTests(unittest.TestCase):
    def setUp(self):
        self._temp = tempfile.TemporaryDirectory()
        self.root = Path(self._temp.name)
        self.db_path = self.root / "project.db"
        db.init_project_db(self.db_path)
        db.set_meta(self.db_path, "name", "multi")
        db.set_meta(self.db_path, "root_target", "example.com")
        self.project = Project(
            "multi", "example.com", self.root, self.db_path,
            self.root / ".scope")
        scope.write_scope(self.root, ["example.com"])

    def tearDown(self):
        self._temp.cleanup()

    def test_a_single_target_project_falls_back_to_the_root(self):
        self.assertEqual(scan.project_targets(self.project), ["example.com"])
        self.assertEqual(
            db.get_meta(self.db_path, "root_target"), "example.com")

    def test_targets_are_normalized_deduplicated_and_rooted(self):
        values = scan.set_project_targets(
            self.project,
            ["api.example.org", "example.com", "API.example.org"])
        self.assertEqual(values, ["example.com", "api.example.org"])
        self.assertEqual(
            scan.project_targets(self.project), ["example.com", "api.example.org"])
        lines = scope.load_scope_lines(self.root)
        self.assertIn("example.com", lines)
        self.assertIn("api.example.org", lines)

    def test_a_missing_root_is_kept_first(self):
        values = scan.set_project_targets(self.project, ["api.example.org"])
        self.assertEqual(values, ["example.com", "api.example.org"])

    def test_a_cidr_is_not_a_scan_target(self):
        with self.assertRaises(ValueError):
            scan.set_project_targets(self.project, ["10.0.0.0/24"])

    def test_scan_rows_carry_their_target(self):
        first = db.create_scan(self.db_path, target="example.com")
        second = db.create_scan(self.db_path, target="api.example.org")
        self.assertEqual(db.get_scan(self.db_path, first)["target"], "example.com")
        self.assertEqual(
            db.get_scan(self.db_path, second)["target"], "api.example.org")
        targets = [row["target"] for row in db.list_scans(self.db_path)]
        self.assertEqual(targets[:2], ["api.example.org", "example.com"])

    def test_findings_are_grouped_by_target(self):
        root_scan = db.create_scan(self.db_path, target="example.com")
        scan._persist(self.project, root_scan, [
            Finding(hostname="www.example.com", category="INFO",
                    kind="live_host", value="www.example.com [200]"),
        ])
        child = scan.target_project(self.project, "api.example.org")
        child_scan = db.create_scan(self.db_path, target="api.example.org")
        scan._persist(child, child_scan, [
            Finding(hostname="api.example.org", category="INFO",
                    kind="live_host", value="api.example.org [401]"),
        ])
        rows = {row["target"]: row for row in db.target_breakdown(self.db_path)}
        self.assertIn("example.com", rows)
        self.assertIn("api.example.org", rows)
        self.assertEqual(rows["example.com"]["hosts"], 1)
        self.assertEqual(rows["api.example.org"]["hosts"], 1)

    def test_a_foreign_host_keeps_its_owner_group(self):
        first = db.create_scan(self.db_path, target="example.com")
        scan._persist(self.project, first, [
            Finding(hostname="api.example.com", category="INFO",
                    kind="live_host", value="api.example.com [200]"),
        ])
        other = scan.target_project(self.project, "other.org")
        other_scan = db.create_scan(self.db_path, target="other.org")
        scan._persist(other, other_scan, [
            Finding(hostname="api.example.com", category="INFO",
                    kind="endpoint", value="https://api.example.com/",
                    endpoint_path="/"),
        ])
        self.assertEqual(
            db.host_parent_domain(self.db_path, "api.example.com"),
            "example.com")

    def test_target_budget_skips_wildcard_scope_rules(self):
        scope.write_scope(self.root, ["example.com", "*.example.org"])
        hosts = target_budget.hosts(self.project)
        self.assertIn("example.com", hosts)
        self.assertTrue(all("*" not in host for host in hosts))

    def test_auto_scope_covers_every_target_and_keeps_denies(self):
        lines = scan.auto_scope_lines_many(
            ["example.com", "api.example.org"], True,
            ["!bad.example.com"])
        self.assertIn("example.com", lines)
        self.assertIn("api.example.org", lines)
        self.assertIn("!bad.example.com", lines)

    def test_target_project_shares_state_but_changes_the_root(self):
        clone = scan.target_project(self.project, "api.example.org")
        self.assertEqual(clone.root_target, "api.example.org")
        self.assertEqual(clone.db_path, self.project.db_path)
        self.assertEqual(clone.project_dir, self.project.project_dir)

    def test_ensure_project_records_the_default_target(self):
        with patch.object(scan, "PROJECTS_DIR", self.root):
            project = scan.ensure_project("example.com", "fresh")
        self.assertEqual(scan.project_targets(project), ["example.com"])


if __name__ == "__main__":
    unittest.main()
