"""Endpoint explorer, parameters page, scan history and interceptor (2026-12-22).

Covers the operator-facing cleanup round:
- duplicate endpoint rows (ports, query variants, crawled twice) merge once;
- the graph snapshot remaps edges/findings from merged ids to the canonical id;
- the explorer tree and parameter inventory helpers;
- every historical scan stays listed and has JSON/CSV downloads;
- the interceptor stays inside .scope and behind the mutation gate.
"""

from __future__ import annotations

import unittest
from unittest.mock import patch

from fastapi.testclient import TestClient

from test_regressions import ProjectCase

from app import db, explorer, inputs, interceptor, target_snapshot, web


class MergedInventoryTests(ProjectCase):
    def setUp(self):
        super().setUp()
        self.scan_id = db.create_scan(self.project.db_path)
        self.root_id = db.upsert_host(
            self.project.db_path, "example.test", "example.test",
            self.scan_id, is_root=True, status="alive")
        self.api_id = db.upsert_host(
            self.project.db_path, "api.example.test", "example.test",
            self.scan_id, status="alive")

    def test_same_host_and_path_across_services_and_queries_is_one_row(self):
        e_http = db.add_endpoint(
            self.project.db_path, self.root_id, "/login", self.scan_id,
            source="katana", url="http://example.test/login")
        e_https = db.add_endpoint(
            self.project.db_path, self.root_id, "/login", self.scan_id,
            source="python-crawler,katana", url="https://example.test/login")
        db.add_endpoint(
            self.project.db_path, self.root_id, "/login?ray=1", self.scan_id,
            source="js_analysis", url="http://example.test/login?ray=1")
        db.add_endpoint(
            self.project.db_path, self.root_id, "/login?ray=2", self.scan_id,
            source="js_analysis", url="http://example.test/login?ray=2")
        other_host = db.add_endpoint(
            self.project.db_path, self.api_id, "/login", self.scan_id,
            source="katana", url="https://api.example.test/login")
        forms = inputs.parse_forms(
            "<form method='post' action='/login'>"
            "<input name='user'><input name='pass' type='password'></form>",
            "https://example.test/login")
        db.add_endpoint_param(
            self.project.db_path, e_https, "next",
            discovery_source="param_discovery", source_mode="anon",
            scan_id=self.scan_id)
        db.replace_endpoint_inputs(
            self.project.db_path, e_https,
            {"anon": {"forms": forms, "params": ["next"]}},
            discovery_source="browser_discovery")
        db.add_finding(
            self.project.db_path, self.scan_id, self.root_id, e_http,
            "INFO", "endpoint", "http://example.test/login", "{}")
        db.add_finding(
            self.project.db_path, self.scan_id, self.root_id, e_https,
            "CONFIG", "header", "x-frame-options", "{}")

        rows = db.list_endpoint_inventory(self.project.db_path, self.scan_id)
        self.assertEqual(len(rows), 2)
        self.assertEqual(
            db.count_unique_endpoints(self.project.db_path), 2)
        row = next(item for item in rows
                   if item["hostname"] == "example.test")
        self.assertEqual(row["full_path"], "/login")
        self.assertIn(e_http, row["ids"])
        self.assertIn(e_https, row["ids"])
        self.assertGreaterEqual(len(row["ids"]), 4)
        self.assertEqual(set(row["sources"]),
                         {"js_analysis", "katana", "python-crawler"})
        self.assertGreaterEqual(row["finding_count"], 2)
        names = {param["name"] for param in row["params"]}
        self.assertTrue({"next", "ray"} <= names)
        self.assertEqual(len(row["forms"]), 1)
        form = row["forms"][0]
        self.assertEqual({field["name"] for field in form["fields"]},
                         {"user", "pass"})
        self.assertIn("browser_discovery", form["discovery_sources"])
        param = next(item for item in row["params"]
                     if item["name"] == "next")
        self.assertIn("param_discovery", param["discovery_sources"])
        origins = set(row["origins"])
        self.assertIn("http://example.test", origins)
        self.assertIn("https://example.test", origins)
        api_row = next(item for item in rows
                       if item["hostname"] == "api.example.test")
        self.assertEqual(api_row["id"], other_host)

    def test_snapshot_remaps_edges_and_findings_from_merged_ids(self):
        login_http = db.add_endpoint(
            self.project.db_path, self.root_id, "/login", self.scan_id,
            source="katana", url="http://example.test/login")
        login_https = db.add_endpoint(
            self.project.db_path, self.root_id, "/login", self.scan_id,
            source="crawler", url="https://example.test/login")
        admin_http = db.add_endpoint(
            self.project.db_path, self.root_id, "/admin", self.scan_id,
            source="katana", url="http://example.test/admin")
        admin_https = db.add_endpoint(
            self.project.db_path, self.root_id, "/admin", self.scan_id,
            source="crawler", url="https://example.test/admin")
        db.add_endpoint_edge(
            self.project.db_path, source_url="https://example.test/login",
            target_url="https://example.test/admin", relation_kind="calls_api",
            source_endpoint_id=login_https,
            target_endpoint_id=admin_https, method="POST",
            evidence="login then call", source_mode="auth",
            scan_id=self.scan_id)
        db.add_finding(
            self.project.db_path, self.scan_id, self.root_id, login_https,
            "INFO", "endpoint", "https://example.test/login", "{}")
        db.add_finding(
            self.project.db_path, self.scan_id, self.root_id, login_https,
            "CONFIG", "cookie", "session", "{}")
        snapshot = target_snapshot.build(self.project, self.scan_id)
        login_rows = [row for row in snapshot["endpoints"]
                      if row["host"] == "example.test"
                      and row["path"] == "/login"]
        admin_rows = [row for row in snapshot["endpoints"]
                      if row["host"] == "example.test"
                      and row["path"] == "/admin"]
        self.assertEqual(len(login_rows), 1)
        self.assertEqual(len(admin_rows), 1)
        canonical = login_rows[0]
        self.assertEqual(set(canonical["sources"]), {"katana", "crawler"})
        self.assertGreaterEqual(canonical["finding_count"], 2)
        self.assertIn(login_https, canonical["ids"])
        edge = next(item for item in snapshot["page_edges"]
                    if item["kind"] == "calls_api")
        self.assertEqual(canonical["id"], min(login_http, login_https))
        self.assertEqual(admin_rows[0]["id"], min(admin_http, admin_https))
        self.assertEqual(edge["source_endpoint_id"], canonical["id"])
        self.assertEqual(edge["target_endpoint_id"], admin_rows[0]["id"])
        self.assertNotEqual(canonical["id"], login_https)


class ExplorerHelperTests(ProjectCase):
    def setUp(self):
        super().setUp()
        self.scan_id = db.create_scan(self.project.db_path)
        root = db.upsert_host(
            self.project.db_path, "example.test", "example.test",
            self.scan_id, is_root=True, status="alive")
        api = db.upsert_host(
            self.project.db_path, "api.example.test", "example.test",
            self.scan_id, status="alive")
        nested = db.upsert_host(
            self.project.db_path, "v2.api.example.test", "example.test",
            self.scan_id, status="alive")
        db.add_endpoint(
            self.project.db_path, root, "/login", self.scan_id,
            source="katana", url="https://example.test/login")
        db.add_endpoint(
            self.project.db_path, api, "/v1/users?page=1", self.scan_id,
            source="crawler",
            url="https://api.example.test/v1/users?page=1")
        db.add_endpoint(
            self.project.db_path, api, "/v1/admin", self.scan_id,
            source="js_analysis", url="https://api.example.test/v1/admin")
        db.add_endpoint(
            self.project.db_path, nested, "/health", self.scan_id,
            source="katana", url="https://v2.api.example.test/health")
        login = next(row for row in db.list_endpoint_inventory(
            self.project.db_path) if row["path"] == "/login")
        forms = inputs.parse_forms(
            "<form method='post' action='/login'>"
            "<input name='user'><input type='password' name='pass'></form>",
            "https://example.test/login")
        db.replace_endpoint_inputs(
            self.project.db_path, login["id"],
            {"anon": {"forms": forms, "params": ["next"]}},
            discovery_source="browser_discovery")

    def test_tree_groups_subdomains_dirs_and_endpoints(self):
        rows = db.list_endpoint_inventory(self.project.db_path)
        tree = explorer.build_endpoint_tree("example.test", rows)
        self.assertEqual(len(tree["hosts"]), 1)
        root = tree["hosts"][0]
        self.assertEqual(root["hostname"], "example.test")
        self.assertTrue(root["is_root"])
        self.assertEqual([h["hostname"] for h in root["children"]],
                         ["api.example.test"])
        api = root["children"][0]
        self.assertEqual([h["hostname"] for h in api["children"]],
                         ["v2.api.example.test"])
        self.assertEqual([row["path"] for row in root["endpoints"]], ["/login"])
        self.assertEqual([d["path"] for d in api["dirs"]], ["/v1"])
        v1 = api["dirs"][0]
        self.assertEqual({row["path"] for row in v1["endpoints"]},
                         {"/v1/users", "/v1/admin"})
        self.assertEqual(v1["counts"]["endpoints"], 2)
        self.assertEqual(root["counts"]["hosts"], 2)
        self.assertEqual(root["counts"]["endpoints"], 4)
        self.assertIn("katana", root["sources"])
        self.assertIn("browser_discovery", root["sources"])
        nested = api["children"][0]
        self.assertEqual([row["path"] for row in nested["endpoints"]],
                         ["/health"])

    def test_parameter_inventory_lists_query_and_form_fields(self):
        rows = db.list_endpoint_inventory(self.project.db_path)
        inventory = explorer.parameter_inventory(rows)
        names = {entry["name"] for entry in inventory["entries"]}
        self.assertTrue({"page", "user", "pass", "next"} <= names)
        page = next(entry for entry in inventory["entries"]
                    if entry["name"] == "page")
        self.assertEqual(page["kind"], "query")
        self.assertEqual(page["host"], "api.example.test")
        password = next(entry for entry in inventory["entries"]
                        if entry["name"] == "pass")
        self.assertEqual(password["kind"], "form")
        self.assertEqual(password["type"], "password")
        self.assertEqual(inventory["query_count"], 2)  # page + next
        self.assertEqual(inventory["form_count"], 2)   # user + pass
        self.assertIn("browser_discovery",
                      {src for entry in inventory["entries"]
                       for src in entry["sources"]})


class WebUiTests(ProjectCase):
    def setUp(self):
        super().setUp()
        self.client = TestClient(web.app, base_url="http://localhost",
                                 client=("127.0.0.1", 50012))
        self.scan_id = db.create_scan(self.project.db_path)
        self.root_id = db.upsert_host(
            self.project.db_path, "example.test", "example.test",
            self.scan_id, is_root=True, status="alive")
        interceptor.clear(self.project.name)

    def _add_login_endpoints(self):
        db.add_endpoint(
            self.project.db_path, self.root_id, "/login", self.scan_id,
            source="katana", url="http://example.test/login")
        https = db.add_endpoint(
            self.project.db_path, self.root_id, "/login", self.scan_id,
            source="python-crawler", url="https://example.test/login")
        forms = inputs.parse_forms(
            "<form method='post' action='/login'>"
            "<input name='user'><input name='pass' type='password'></form>",
            "https://example.test/login")
        db.replace_endpoint_inputs(
            self.project.db_path, https,
            {"anon": {"forms": forms, "params": ["next"]}},
            discovery_source="browser_discovery")
        db.add_endpoint(
            self.project.db_path, self.root_id, "/search?q=1", self.scan_id,
            source="katana", url="https://example.test/search?q=1")
        return https

    def test_endpoints_page_is_a_deduped_tree_with_tool_sources(self):
        self._add_login_endpoints()
        with patch.object(web, "get_project_or_404",
                          return_value=self.project):
            response = self.client.get("/projects/fixture/endpoints")
        self.assertEqual(response.status_code, 200, response.text[:400])
        text = response.text
        self.assertIn("Endpoint explorer", text)
        self.assertEqual(text.count('id="ep-'), 2)
        self.assertIn("id=\"ep-", text)
        self.assertIn("found by:", text)
        self.assertIn("katana", text)
        self.assertIn("python-crawler", text)
        self.assertIn("http://example.test/login", text)
        self.assertIn("https://example.test/login", text)
        self.assertIn("parameter slots →", text)
        self.assertIn("<datalist id=\"playbook-list\">", text)
        self.assertNotIn("<select name=\"playbook_id\">", text)
        self.assertEqual(response.headers.get("content-encoding"), "gzip")

    def test_parameters_page_lists_every_parameter(self):
        self._add_login_endpoints()
        with patch.object(web, "get_project_or_404",
                          return_value=self.project):
            response = self.client.get("/projects/fixture/parameters")
        self.assertEqual(response.status_code, 200, response.text[:400])
        text = response.text
        self.assertIn("Parameters", text)
        self.assertIn("next", text)
        self.assertIn("password", text)
        self.assertIn("query string", text)
        self.assertIn("form field", text)

    def test_project_overview_lists_all_scans_with_downloads(self):
        for _ in range(11):
            db.create_scan(self.project.db_path)
        self.assertEqual(len(db.list_scans(self.project.db_path, 1000)), 12)
        with patch.object(web, "get_project_or_404",
                          return_value=self.project):
            response = self.client.get("/projects/fixture")
        self.assertEqual(response.status_code, 200, response.text[:400])
        text = response.text
        self.assertIn("/projects/fixture/scans/1", text)
        self.assertIn("/projects/fixture/scans/1/export.json", text)
        self.assertIn("/projects/fixture/scans/1/findings.csv", text)
        self.assertIn("every historical run stays listed", text)

    def test_scan_detail_page_and_downloads(self):
        self._add_login_endpoints()
        db.add_finding(
            self.project.db_path, self.scan_id, self.root_id, None,
            "CONFIG", "header", "x-frame-options", "{}")
        with patch.object(web, "get_project_or_404",
                          return_value=self.project):
            page = self.client.get(f"/projects/fixture/scans/{self.scan_id}")
            export = self.client.get(
                f"/projects/fixture/scans/{self.scan_id}/export.json")
            csv_resp = self.client.get(
                f"/projects/fixture/scans/{self.scan_id}/findings.csv")
            missing = self.client.get("/projects/fixture/scans/9999")
        self.assertEqual(page.status_code, 200, page.text[:400])
        self.assertIn(f"Scan {self.scan_id}", page.text)
        self.assertIn("Download JSON export", page.text)
        self.assertIn("Download findings CSV", page.text)
        self.assertEqual(export.status_code, 200)
        self.assertIn("attachment",
                      export.headers.get("content-disposition", ""))
        self.assertIn(f"scan-{self.scan_id}.json",
                      export.headers.get("content-disposition", ""))
        body = export.json()
        self.assertEqual(body["schema"], "udjat.target-export.v1")
        self.assertEqual(body["scan_id"], self.scan_id)
        self.assertIn("target", body)
        self.assertEqual(csv_resp.status_code, 200)
        self.assertIn("text/csv", csv_resp.headers.get("content-type", ""))
        self.assertTrue(csv_resp.text.startswith("finding_id,hostname,"))
        self.assertIn("x-frame-options", csv_resp.text)
        self.assertEqual(missing.status_code, 404)

    def test_graph_page_has_compact_controls_and_operations(self):
        with patch.object(web, "get_project_or_404",
                          return_value=self.project):
            response = self.client.get("/projects/fixture/map")
        self.assertEqual(response.status_code, 200)
        text = response.text
        for needle in ("Target graph", "Export PNG", "worst category",
                       "Show all operations", "Subdomains", "Directories",
                       "Operations", "tg-show-external", "node.external",
                       "startHostOperations", "getBoundingBox", "opsHost",
                       "setGrid", 'src="/vendor/vis-network.min.js"'):
            self.assertIn(needle, text)
        self.assertNotIn('id="tg-show-external" checked', text)

    def test_vendored_graph_library_is_served_locally(self):
        response = self.client.get("/vendor/vis-network.min.js")
        self.assertEqual(response.status_code, 200)
        self.assertIn("vis-network", response.text[:400])
        self.assertIn("g.Network=", response.text)
        self.assertGreater(len(response.content), 500_000)

    def test_interceptor_page_and_history(self):
        with patch.object(web, "get_project_or_404",
                          return_value=self.project):
            page = self.client.get("/projects/fixture/interceptor")
        self.assertEqual(page.status_code, 200, page.text[:400])
        self.assertIn("Interceptor", page.text)
        self.assertIn("Compose request", page.text)
        self.assertIn("History", page.text)
        self.assertIn("No requests sent from Interceptor yet.", page.text)

    def test_interceptor_refuses_out_of_scope_without_sending(self):
        fake = {"count": 1, "elapsed_ms": 1, "results": []}
        with patch.object(web, "get_project_or_404",
                          return_value=self.project), \
             patch("app.probe_http.request_burst", return_value=fake) as burst, \
             patch("app.mutation.permit", return_value=True):
            response = self.client.post(
                "/projects/fixture/interceptor",
                data={"method": "GET", "url": "https://evil.test/steal",
                      "headers": "{}", "reason": "test"})
        self.assertEqual(response.status_code, 200)
        self.assertIn("out of scope", response.text.lower())
        burst.assert_not_called()
        history = interceptor.history(self.project.name)
        self.assertEqual(len(history), 1)
        self.assertTrue(history[0]["error"])

    def test_interceptor_sends_in_scope_request_and_records_history(self):
        def fake_burst(url, method, body, headers, timeout, count):
            return {"count": 1, "elapsed_ms": 7, "results": [{
                "method": method, "url": url, "status": 200,
                "body_len": 5, "headers": {"content-type": "text/plain"},
                "body": "hello", "error": "", "elapsed_ms": 7, "index": 0}]}

        with patch.object(web, "get_project_or_404",
                          return_value=self.project), \
             patch("app.probe_http.request_burst",
                   side_effect=fake_burst) as burst, \
             patch("app.mutation.permit", return_value=True) as permit:
            response = self.client.post(
                "/projects/fixture/interceptor",
                data={"method": "GET", "url": "https://example.test/login",
                      "headers": '{"X-Test": "1"}', "reason": "replay"})
        self.assertEqual(response.status_code, 200, response.text[:400])
        self.assertIn("Response", response.text)
        self.assertIn("hello", response.text)
        burst.assert_called_once()
        permit.assert_called_once()
        history = interceptor.history(self.project.name)
        self.assertEqual(len(history), 1)
        self.assertEqual(history[0]["status"], 200)
        self.assertEqual(history[0]["url"], "https://example.test/login")
        self.assertEqual(history[0]["request_headers"].get("X-Test"), "1")

    def test_interceptor_state_change_uses_mutation_gate(self):
        with patch.object(web, "get_project_or_404",
                          return_value=self.project), \
             patch("app.probe_http.request_burst") as burst, \
             patch("app.mutation.permit", return_value=False):
            response = self.client.post(
                "/projects/fixture/interceptor",
                data={"method": "POST", "url": "https://example.test/login",
                      "headers": "{}", "body": "user=a", "reason": "test"})
        self.assertEqual(response.status_code, 200)
        self.assertIn("mutation gate refused", response.text)
        burst.assert_not_called()


class GraphDataCleanupTests(unittest.TestCase):
    def test_waf_verdicts_drop_terminal_colour_escapes(self):
        from types import SimpleNamespace

        from app.collectors import waf_detect
        from app.techniques import context

        raw = ("\x1b[1;94mhttps://example.test\x1b[0m is behind "
               "\x1b[1;96mCloudflare (Cloudflare Inc.)\x1b[0m WAF.")
        self.assertEqual(context._waf_value(raw),
                         "https://example.test is behind Cloudflare (Cloudflare Inc.) WAF.")
        fake = SimpleNamespace(missing_binary=False, stdout=raw + "\n",
                               stderr="", returncode=0)
        with patch.object(waf_detect._shell, "run", return_value=fake):
            verdict = waf_detect._via_wafw00f("example.test")
        self.assertNotIn("\x1b", verdict)
        self.assertIn("is behind", verdict)
        self.assertIn("cloudflare", verdict.lower())


class InterceptorUnitTests(unittest.TestCase):
    def setUp(self):
        interceptor.clear("unit-test")

    def test_history_is_bounded(self):
        for index in range(interceptor.MAX_HISTORY + 5):
            interceptor.record("unit-test", interceptor.make_entry(
                method="GET", url=f"https://example.test/{index}",
                session="", reason="", status=200, elapsed_ms=1, body_len=1))
        history = interceptor.history("unit-test")
        self.assertEqual(len(history), interceptor.MAX_HISTORY)
        self.assertEqual(history[0]["url"],
                         f"https://example.test/{interceptor.MAX_HISTORY + 4}")

    def test_validate_target_rejects_non_http_and_credentials(self):
        from types import SimpleNamespace
        project = SimpleNamespace(project_dir=None)
        for url in ("ftp://example.test/x", "/relative", "https://user:pw@example.test/"):
            with self.assertRaises(interceptor.InterceptorError):
                interceptor.validate_target(url, project)


if __name__ == "__main__":
    unittest.main()
