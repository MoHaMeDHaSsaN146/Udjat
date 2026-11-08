"""Per-project target budget and automatic-check input tests."""
from __future__ import annotations

import json
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace

from app import auto_checks, budget, db, sessions, target_budget
from app.fuzzer import runner as fuzz_runner


def _project(tmp: Path):
    project_dir = tmp / "project"
    project_dir.mkdir()
    db_path = project_dir / "project.db"
    db.init_project_db(db_path)
    db.set_meta(db_path, "root_target", "https://example.test:8443")
    scope_path = project_dir / ".scope"
    scope_path.write_text("https://example.test:8443\n", encoding="utf-8")
    return SimpleNamespace(name="project", root_target="https://example.test:8443",
                           project_dir=project_dir, db_path=db_path,
                           scope_path=scope_path)


class TargetBudgetTests(unittest.TestCase):
    def test_save_get_and_cap(self):
        with tempfile.TemporaryDirectory() as td:
            project = _project(Path(td))
            self.assertEqual(target_budget.get(project), target_budget.DEFAULTS)
            saved = target_budget.save(project, 5, 5, 3)
            self.assertEqual(saved, {"rate": 5.0, "burst": 5, "inflight": 3})
            self.assertEqual(target_budget.get(project)["rate"], 5.0)
            self.assertEqual(target_budget.cap_rate(project, 20), 5)
            self.assertEqual(target_budget.cap_rate(project, 1), 1)

    def test_hosts_include_root_and_drop_cidr(self):
        with tempfile.TemporaryDirectory() as td:
            project = _project(Path(td))
            project.scope_path.write_text(
                "https://example.test:8443\n10.0.0.0/24\n=api.example.test\n",
                encoding="utf-8")
            hosts = target_budget.hosts(project)
            self.assertIn("example.test", hosts)
            self.assertIn("api.example.test", hosts)
            self.assertNotIn("10.0.0.0/24", hosts)

    def test_auto_fuzz_keeps_explicit_port(self):
        with tempfile.TemporaryDirectory() as td:
            project = _project(Path(td))
            origins = fuzz_runner._candidate_origins(project, "example.test")
            self.assertIn("https://example.test:8443", origins)
            self.assertNotIn("https://example.test", origins)

    def test_reset_adaptive_clears_cooldown(self):
        with tempfile.TemporaryDirectory() as td:
            store = budget.Budget(str(Path(td) / "budget.sqlite3"))
            store.configure("example.test", 2, 2, 2)
            store.reset_adaptive("example.test", 7, 7, 4)
            state = store.snapshot()[0]
            self.assertEqual(state["rate"], 7.0)
            self.assertEqual(state["burst"], 7)
            self.assertEqual(state["inflight"], 4)
            self.assertEqual(state["level"], 0)


class AutoCheckInputTests(unittest.TestCase):
    def test_sqlmap_inputs_come_from_raw_json(self):
        match = {
            "hostname": "example.test", "endpoint_path": "/search",
            "raw_json": json.dumps({"host": "example.test", "path": "/search",
                                    "param": "q", "url": "http://example.test:3000/search"}),
        }
        inputs, why = auto_checks.inputs_for("sqlmap-injection-probe", match)
        self.assertEqual(why, "")
        self.assertEqual(inputs["param"], "q")
        self.assertIn("q=", inputs["url"])
        self.assertEqual(inputs["confirm"], "on")

    def test_stored_session_cookie_is_host_port_bound(self):
        with tempfile.TemporaryDirectory() as td:
            project = _project(Path(td))
            sessions.save_session(project, "operator", "authenticated",
                                  "example.test:8443", "sid=test-value")
            cookie = auto_checks._stored_cookie_for(
                project, "https://example.test:8443/search?q=1")
            self.assertEqual(cookie, "sid=test-value")
            self.assertEqual(auto_checks._stored_cookie_for(
                project, "https://other.test:8443/search?q=1"), "")

    def test_unknown_allowlist_id_is_dropped(self):
        with tempfile.TemporaryDirectory() as td:
            project = _project(Path(td))
            saved = auto_checks.save(project, "sqlmap-injection-probe,not-a-playbook")
            self.assertEqual(saved, ["sqlmap-injection-probe"])
            self.assertEqual(auto_checks.configured(project), ["sqlmap-injection-probe"])


if __name__ == "__main__":
    unittest.main()
