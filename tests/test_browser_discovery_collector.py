"""Collector and bridge contracts for browser_discovery.

No browser is launched.  The tests pin the DB funnel (add_endpoint +
replace_endpoint_inputs), the opt-in registration, and the two generic AUTHZ
suggestions that consume the recorder's url/param.
"""

from __future__ import annotations

import json
import tempfile
import unittest
from pathlib import Path

from app import db
from app.browser.recorder import EndpointObservation
from app.collectors import browser_discovery
from app.models import Project
from app.scan import (
    COLLECTORS, COLLECTOR_DEPS, DEFAULT_ORDER, OPT_IN_DEPS,
    _bridge_browser_discovery_authz, plan_tiers,
)


class _Engine:
    def __init__(self):
        self.seen = set()

    def _deduped(self, project, hostname, playbook_id, service_id=None):
        key = (hostname, playbook_id)
        if key in self.seen:
            return True
        self.seen.add(key)
        return False


def _project(root: Path) -> Project:
    db_path = root / "project.db"
    db.init_project_db(db_path)
    return Project(
        name="browser-test", root_target="app.test",
        project_dir=root, db_path=db_path, scope_path=root / ".scope",
    )


class RegistrationTests(unittest.TestCase):
    def test_collector_is_registered_and_opt_in_only(self):
        self.assertIn("browser_discovery", COLLECTORS)
        self.assertIn("browser_discovery", OPT_IN_DEPS)
        self.assertNotIn("browser_discovery", COLLECTOR_DEPS)
        self.assertNotIn("browser_discovery", DEFAULT_ORDER)
        self.assertEqual(plan_tiers(["browser_discovery"]), [["browser_discovery"]])


class PersistenceTests(unittest.TestCase):
    def test_endpoint_and_inputs_use_existing_db_apis(self):
        with tempfile.TemporaryDirectory() as tmp:
            project = _project(Path(tmp))
            scan_id = db.create_scan(project.db_path)
            observation = EndpointObservation(
                method="GET", path="/orders/12345",
                url="http://app.test/orders/12345",
                query=["tab"], body=["note"], path_params=["id"])
            written = browser_discovery._persist_inputs(
                project, scan_id, [observation], "app.test")
            self.assertEqual(written, 1)
            rows = db.list_endpoint_inventory(project.db_path, scan_id)
            self.assertEqual(len(rows), 1)
            row = rows[0]
            self.assertEqual(row["source"], "browser_discovery")
            self.assertEqual(row["params"],
                             [{"name": "id", "source_mode": "auth",
                               "discovery_sources": ["browser_discovery"]},
                              {"name": "note", "source_mode": "auth",
                               "discovery_sources": ["browser_discovery"]},
                              {"name": "tab", "source_mode": "auth",
                               "discovery_sources": ["browser_discovery"]}])
            self.assertEqual(len(row["forms"]), 1)
            self.assertEqual(row["forms"][0]["method"], "post")

    def test_findings_carry_url_and_param_for_prefill(self):
        observation = EndpointObservation(
            method="GET", path="/settings",
            url="http://app.test/settings",
            query=["admin"])
        findings = browser_discovery._findings(
            None, [observation], "app.test")
        self.assertEqual(len(findings), 1)
        raw = json.loads(findings[0].raw_json)
        self.assertEqual(raw["param"], "admin")
        self.assertEqual(raw["url"], "http://app.test/settings")
        self.assertEqual(raw["query_params"], ["admin"])
        self.assertEqual(findings[0].endpoint_source, "browser_discovery")


class BridgeTests(unittest.TestCase):
    def _seed(self, project, scan_id, param, path, url):
        host_id = db.upsert_host(
            project.db_path, "app.test", "app.test", scan_id, is_root=True)
        endpoint_id = db.add_endpoint(
            project.db_path, host_id, path, scan_id,
            source="browser_discovery", method="GET", url=url)
        raw = {
            "host": "app.test", "path": path, "param": param, "url": url,
            "source": "browser_discovery", "query_params": [param],
        }
        finding_id = db.add_finding(
            project.db_path, scan_id, host_id, endpoint_id, "INFO",
            "discovered_param", f"app.test{path} ? {param}",
            json.dumps(raw))
        return finding_id, endpoint_id

    def test_identifier_and_boolean_parameters_get_assisted_suggestions(self):
        from app import checks
        with tempfile.TemporaryDirectory() as tmp:
            project = _project(Path(tmp))
            scan_id = db.create_scan(project.db_path)
            self._seed(project, scan_id, "userId", "/account",
                       "http://app.test/account")
            self._seed(project, scan_id, "admin", "/settings",
                       "http://app.test/settings")
            n = _bridge_browser_discovery_authz(
                project, scan_id, _Engine())
            self.assertEqual(n, 2)
            suggestions = db.get_suggestions_for_scan(project.db_path, scan_id)
            self.assertEqual({row["playbook_id"] for row in suggestions},
                             {"idor-swap", "boolean-param-access"})
            rows = db.query_findings(
                project.db_path, kind="discovered_param", scan_id=scan_id)
            for row in rows:
                raw = json.loads(row["raw_json"])
                fields = checks.INPUT_SPECS[
                    "boolean-param-access"
                    if raw["param"] == "admin" else "idor-swap"]
                prefilled = {field.name: field.default
                             for field in checks.prefill_fields(row, fields)}
                self.assertTrue(prefilled["url"].startswith(raw["url"]))
                self.assertIn(raw["param"] + "=", prefilled["url"])
                if raw["param"] == "admin":
                    self.assertEqual(prefilled["param"], "admin")

    def _seed_path_param(self, project, scan_id, param, path, url):
        host_id = db.upsert_host(
            project.db_path, "app.test", "app.test", scan_id, is_root=True)
        endpoint_id = db.add_endpoint(
            project.db_path, host_id, path, scan_id,
            source="browser_discovery", method="GET", url=url)
        raw = {
            "host": "app.test", "path": path, "param": param, "url": url,
            "method": "GET", "source": "browser_discovery",
            "query_params": [], "path_params": [param],
        }
        finding_id = db.add_finding(
            project.db_path, scan_id, host_id, endpoint_id, "INFO",
            "discovered_param", f"app.test{path} ? {param}",
            json.dumps(raw))
        return finding_id, endpoint_id

    def test_path_parameter_is_not_prefilled_as_a_query(self):
        from app import checks
        with tempfile.TemporaryDirectory() as tmp:
            project = _project(Path(tmp))
            scan_id = db.create_scan(project.db_path)
            finding_id, _ = self._seed_path_param(
                project, scan_id, "id", "/profile/123",
                "http://app.test/profile/123")
            row = dict(db.query_findings(
                project.db_path, kind="discovered_param",
                scan_id=scan_id)[0])
            self.assertEqual(row["id"], finding_id)
            fields = checks.prefill_fields(
                row, checks.INPUT_SPECS["idor-swap"])
            defaults = {field.name: field.default for field in fields}
            self.assertEqual(defaults["url"], "http://app.test/profile/123")
            self.assertNotIn("param", defaults)
            self.assertNotIn("id=", defaults["url"])

    def test_idor_result_does_not_claim_param_prefill(self):
        with tempfile.TemporaryDirectory() as tmp:
            project = _project(Path(tmp))
            scan_id = db.create_scan(project.db_path)
            self._seed_path_param(
                project, scan_id, "id", "/profile/123",
                "http://app.test/profile/123")
            n = _bridge_browser_discovery_authz(
                project, scan_id, _Engine())
            self.assertEqual(n, 1)
            row = next(
                row for row in db.get_suggestions_for_scan(
                    project.db_path, scan_id)
                if row["playbook_id"] == "idor-swap")
            self.assertIn("url prefilled", row["result"])
            self.assertNotIn("param prefilled", row["result"])

    def test_non_browser_findings_are_ignored(self):
        with tempfile.TemporaryDirectory() as tmp:
            project = _project(Path(tmp))
            scan_id = db.create_scan(project.db_path)
            host_id = db.upsert_host(
                project.db_path, "app.test", "app.test", scan_id, is_root=True)
            db.add_finding(
                project.db_path, scan_id, host_id, None, "INFO",
                "discovered_param", "app.test/x ? id=1",
                json.dumps({"param": "id", "url": "http://app.test/x",
                            "source": "other"}))
            self.assertEqual(
                _bridge_browser_discovery_authz(project, scan_id, _Engine()), 0)


if __name__ == "__main__":
    unittest.main()
