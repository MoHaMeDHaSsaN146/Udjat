"""Controls for active_web: safe default, per-check toggles, history, API/UI."""
from __future__ import annotations

import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

from fastapi.testclient import TestClient

from app import active_web, active_web_config, db, scan, web


class ActiveWebControlTests(unittest.TestCase):
    def setUp(self):
        self._td = tempfile.TemporaryDirectory()
        root = Path(self._td.name)
        self.project_dir = root / "project"
        self.project_dir.mkdir()
        self.db_path = self.project_dir / "project.db"
        db.init_project_db(self.db_path)
        self.project = SimpleNamespace(
            name="project", root_target="http://127.0.0.1:3000",
            project_dir=self.project_dir, db_path=self.db_path,
            scope_path=self.project_dir / ".scope")
        (self.project_dir / ".scope").write_text(
            "http://127.0.0.1:3000\n", encoding="utf-8")

    def tearDown(self):
        self._td.cleanup()

    def test_safe_default_is_in_normal_scan_and_full_is_opt_in(self):
        self.assertIn("active_web_safe", scan.DEFAULT_ORDER)
        self.assertNotIn("active_web", scan.DEFAULT_ORDER)
        self.assertIn("active_web", scan.OPT_IN_DEPS)
        self.assertIn("active_web_safe", scan.COLLECTORS)
        self.assertNotIn("active_web", scan.OPT_IN_DEPS.get("active_web_safe", set()))

    def test_config_selects_safe_only_for_default(self):
        safe = active_web_config.selected_ids(self.project, "safe")
        full = active_web_config.selected_ids(self.project, "full")
        self.assertEqual(safe, list(active_web.SAFE_CHECK_IDS))
        self.assertEqual(full, [spec["id"] for spec in active_web.CHECK_SPECS])
        self.assertFalse(set(safe) & set(active_web.GATED_CHECK_IDS))

    def test_disable_toggle_is_per_check_and_validates_ids(self):
        active_web_config.set_enabled(self.project, "exposed", False)
        self.assertNotIn("exposed", active_web_config.selected_ids(self.project, "safe"))
        self.assertIn("cors", active_web_config.selected_ids(self.project, "safe"))
        active_web_config.set_enabled(self.project, "login", False)
        self.assertNotIn("login", active_web_config.selected_ids(self.project, "full"))
        self.assertIn("authz", active_web_config.selected_ids(self.project, "full"))
        with self.assertRaises(ValueError):
            active_web_config.set_enabled(self.project, "not-a-check", True)
        self.assertEqual(active_web_config.disabled(self.project), ["exposed", "login"])

    def test_scope_refusal_is_a_block_not_an_error(self):
        def opener(req, timeout=0):
            raise PermissionError(
                f"target {req.full_url!r} is NOT in scope; active request refused")

        probe = active_web.Probe(opener=opener)
        self.assertIsNone(probe.request(
            "GET", "http://127.0.0.1:3000/ftp/package.json.bak%2500.md"))
        self.assertEqual(probe.errors, [])
        self.assertEqual(len(probe.skipped), 1)
        self.assertIn("scope", probe.skipped[0]["why"])

    def test_history_round_trip(self):
        db.add_active_web_run(self.db_path, check_id="cors", status="clean",
                              safe_default=True, requests=3,
                              detail="no reflection")
        db.add_active_web_run(self.db_path, check_id="login", status="blocked",
                              safe_default=False, requests=0,
                              detail="mutation gate refused")
        rows = db.list_active_web_runs(self.db_path, limit=10)
        self.assertEqual([row["check_id"] for row in rows], ["login", "cors"])
        self.assertEqual(rows[0]["status"], "blocked")
        page = active_web_config.overview(self.project)
        self.assertIsNotNone(next(c for c in page if c["id"] == "cors")["last_run"])

    def test_api_catalog_toggle_and_manual_wiring(self):
        client = TestClient(web.app, base_url="http://localhost",
                            client=("127.0.0.1", 50002))
        with patch.object(web, "get_project_or_404", return_value=self.project):
            catalog = client.get("/api/projects/project/active-web/checks")
            self.assertEqual(catalog.status_code, 200)
            checks = {c["id"]: c for c in catalog.json()["checks"]}
            self.assertTrue(checks["exposed"]["default_scan"])
            self.assertTrue(checks["login"]["gated"])
            self.assertFalse(checks["login"]["default_scan"])

            toggled = client.post(
                "/api/projects/project/active-web/checks/exposed",
                json={"enabled": False})
            self.assertEqual(toggled.status_code, 200)
            self.assertFalse(toggled.json()["enabled"])
            self.assertIn("exposed", toggled.json()["disabled"])

            fake = {"runs": [{"check": "cors", "status": "clean",
                              "findings": 0}], "findings": []}
            with patch("app.collectors.active_web.run_one", return_value=fake):
                run = client.post(
                    "/api/projects/project/active-web/checks/cors/run")
            self.assertEqual(run.status_code, 200)
            self.assertEqual(run.json()["runs"][0]["status"], "clean")

            page = client.get("/projects/project/active-web")
            self.assertEqual(page.status_code, 200)
            self.assertIn("Active web checks", page.text)
            self.assertIn("Default scan", page.text)

    def test_page_rejects_unknown_check(self):
        client = TestClient(web.app, base_url="http://localhost",
                            client=("127.0.0.1", 50002))
        with patch.object(web, "get_project_or_404", return_value=self.project):
            response = client.post(
                "/api/projects/project/active-web/checks/nope",
                json={"enabled": True})
        self.assertEqual(response.status_code, 404)


if __name__ == "__main__":
    unittest.main()
