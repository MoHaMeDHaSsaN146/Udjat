"""Phase 17 decision 9 — API schema import (OpenAPI / GraphQL / .well-known)
and traversal-safe sourcemap reconstruction.

Acceptance under test: GET and POST on one path are two endpoint entities;
out-of-scope $refs are never fetched; introspection-disabled is reported as
"API may still exist", never as absence of an API; a map carrying path
traversal writes nothing outside the project store; dedup keeps every source
label. Local imports touch no network; defaults/examples never become stored
credentials; templates are never sendable endpoints.
"""

import json
import posixpath
import socket
import unittest
import urllib.parse
import urllib.request
from pathlib import Path
from unittest.mock import patch

from app import api_specs, db, runtime, scope, services, web
from app.collectors import js_analysis
from test_regressions import ProjectCase

APP = "app.example.test"

PETSTORE = {
    "openapi": "3.0.3",
    "info": {"title": "Petstore", "version": "1.0.0"},
    "paths": {
        "/pets": {
            "get": {"operationId": "listPets", "tags": ["pets"],
                    "parameters": [{"name": "limit", "in": "query",
                                    "schema": {"type": "integer"},
                                    "example": "SUPERSECRET-DEFAULT"}]},
            "post": {"operationId": "createPet", "tags": ["pets"],
                     "requestBody": {"content": {"application/json": {}}}},
        },
        "/pets/{petId}": {
            "get": {"operationId": "getPet",
                    "parameters": [{"name": "petId", "in": "path",
                                    "required": True,
                                    "schema": {"type": "string"}}]},
        },
    },
}


class FakeResponse:
    def __init__(self, status, body):
        self.status = status
        self._body = body.encode("utf-8")

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        return False

    def read(self, amount=-1):
        return self._body if amount is None or amount < 0 else self._body[:amount]


class FakeTransport:
    def __init__(self, project, pages):
        self.project = project
        self.pages = pages
        self.network = []

    def __call__(self, url, *args, **kwargs):
        full = url.full_url if isinstance(url, urllib.request.Request) else str(url)
        scope.check_or_raise(full, self.project.project_dir)
        body = ""
        if isinstance(url, urllib.request.Request) and url.data:
            body = url.data.decode("utf-8", "replace")
        self.network.append((full, body))
        parts = urllib.parse.urlsplit(full)
        entry = self.pages.get((parts.netloc, parts.path))
        if entry is None:
            return FakeResponse(404, "")
        return FakeResponse(entry[0], entry[1])


class SpecCase(ProjectCase):
    def setUp(self):
        super().setUp()
        scope.write_scope(self.root, [f"https://{APP}"])
        self.fake = FakeTransport(self.project, {})

    def _import(self, doc=PETSTORE, label="petstore", **kwargs):
        with runtime.run_context(self.project):
            return api_specs.import_openapi(self.project, doc, label, **kwargs)

    def _record(self, result):
        return api_specs.record(self.project, result)

    def _endpoint_rows(self):
        conn = db.get_conn(self.project.db_path)
        try:
            return [dict(row) for row in conn.execute(
                "SELECT path, method, source FROM endpoints ORDER BY path, method")]
        finally:
            conn.close()


class OpenApiImportTests(SpecCase):
    def test_get_and_post_on_one_path_are_two_entities(self):
        result = self._record(self._import())
        rows = self._endpoint_rows()
        pets = [(row["path"], row["method"]) for row in rows if row["path"] == "/pets"]
        self.assertEqual(sorted(pets), [("/pets", "GET"), ("/pets", "POST")])
        self.assertNotIn(("/pets/{petId}", "GET"), [(r["path"], r["method"]) for r in rows])
        self.assertEqual(result["templates"], 1)  # placeholder is not sendable
        ops = api_specs.list_operations(self.project)
        template = [op for op in ops if op["path"] == "/pets/{petId}"][0]
        self.assertTrue(template["template"])
        self.assertEqual(template["source"], "openapi:petstore")
        self.assertEqual(template["spec_version"], "openapi 3.0.3")

    def test_values_defaults_never_become_stored_credentials(self):
        self._record(self._import())
        conn = db.get_conn(self.project.db_path)
        try:
            blobs = [row[0] or "" for row in conn.execute(
                "SELECT raw_json FROM findings WHERE kind='api_operation'")]
        finally:
            conn.close()
        joined = "\n".join(blobs)
        self.assertNotIn("SUPERSECRET-DEFAULT", joined)
        payload = json.loads([b for b in blobs if "listPets" in b][0])
        params = {p["name"]: p for p in payload["parameters"]}
        self.assertEqual(params["limit"]["in"], "query")
        self.assertEqual(params["limit"]["type"], "integer")
        self.assertNotIn("example", params["limit"])
        self.assertEqual(payload["completeness"], "full")

    def test_unresolved_internal_ref_marks_partial(self):
        doc = json.loads(json.dumps(PETSTORE))
        doc["paths"]["/pets"]["get"]["parameters"] = [
            {"$ref": "#/components/parameters/Missing"}]
        result = self._import(doc)
        op = [o for o in result["operations"] if o["operation_id"] == "listPets"][0]
        self.assertEqual(op["completeness"], "partial")
        self.assertEqual(op["parameters"][0]["name"], "<unresolved-ref>")

    def test_local_import_never_touches_network(self):
        with patch("socket.create_connection",
                   side_effect=AssertionError("local import must not use the network")), \
                patch("app.scope.urlopen",
                      side_effect=AssertionError("local import must not use the opener")):
            result = self._import()
            self._record(result)

    def test_dedup_keeps_every_source(self):
        self._record(self._import(label="a"))
        self._record(self._import(label="b"))
        rows = [row for row in self._endpoint_rows() if row["path"] == "/pets"]
        combined = " ".join(row["source"] or "" for row in rows)
        self.assertIn("openapi:a", combined)
        self.assertIn("openapi:b", combined)
        self.assertEqual(len(rows), 2)  # GET+POST stay two entities after dedup

    def test_document_validation(self):
        with self.assertRaises(api_specs.SpecError):
            self._import({"openapi": "3.0.3"})  # no paths
        with self.assertRaises(api_specs.SpecError):
            self._import("{not json")
        with patch.object(api_specs, "MAX_DOC_BYTES", 50):
            with self.assertRaises(api_specs.SpecError):
                self._import("x" * 200)

    def test_external_ref_out_of_scope_is_never_fetched(self):
        doc = json.loads(json.dumps(PETSTORE))
        doc["paths"]["/pets"]["post"]["requestBody"] = {
            "$ref": "https://outside.test/schema.json#/Pet"}
        with runtime.run_context(self.project), patch("app.scope.urlopen", self.fake):
            result = api_specs.import_openapi(self.project, doc, "guarded")
        self.assertEqual(result["coverage"]["ref_out_of_scope"], 1)
        self.assertEqual(self.fake.network, [])

    def test_external_ref_in_scope_fetched_with_caps(self):
        schema_url = f"https://{APP}/schema.json"
        self.fake.pages[(APP, "/schema.json")] = (
            200, json.dumps({"Pet": {"type": "object"}}))
        doc = json.loads(json.dumps(PETSTORE))
        doc["paths"]["/pets"]["post"]["requestBody"] = {"$ref": schema_url + "#/Pet"}
        with runtime.run_context(self.project), patch("app.scope.urlopen", self.fake):
            result = api_specs.import_openapi(self.project, doc, "external")
        self.assertEqual(result["coverage"]["refs_fetched"], 1)
        self.assertEqual(result["coverage"]["ref_out_of_scope"], 0)
        self.assertEqual([url for url, _ in self.fake.network], [schema_url])
        with runtime.run_context(self.project), \
                patch.object(api_specs, "MAX_REFS", 0), \
                patch("app.scope.urlopen", self.fake):
            capped = api_specs.import_openapi(self.project, doc, "capped")
        self.assertEqual(capped["coverage"]["ref_cap"], 1)
        with runtime.run_context(self.project), \
                patch.object(api_specs, "MAX_REF_DEPTH", 0), \
                patch("app.scope.urlopen", self.fake):
            deep = api_specs.import_openapi(self.project, doc, "deep")
        self.assertEqual(deep["coverage"]["ref_depth"], 1)

    def test_fetch_openapi_is_scope_checked(self):
        doc_url = f"https://{APP}/openapi.json"
        self.fake.pages[(APP, "/openapi.json")] = (200, json.dumps(PETSTORE))
        with runtime.run_context(self.project), patch("app.scope.urlopen", self.fake):
            result = api_specs.fetch_openapi(self.project, doc_url, "fetched")
        self.assertEqual(result["fetched_from"], doc_url)
        self.assertEqual(result["coverage"]["operations_total"], 3)
        with self.assertRaises(PermissionError):
            api_specs.fetch_openapi(self.project, "https://outside.test/openapi.json")


class GraphQLTests(SpecCase):
    def _schema_response(self):
        return json.dumps({"data": {"__schema": {
            "queryType": {"name": "Query"}, "mutationType": {"name": "Mutation"},
            "types": [
                {"name": "Query", "fields": [
                    {"name": "user", "args": [{"name": "id", "type": {"name": "ID"}}]}]},
                {"name": "Mutation", "fields": [
                    {"name": "updateUser", "args": [{"name": "input",
                                                     "type": {"name": "UserInput"}}]}]},
            ]}}})

    def test_introspection_operations_recorded(self):
        url = f"https://{APP}/graphql"
        self.fake.pages[(APP, "/graphql")] = (200, self._schema_response())
        with runtime.run_context(self.project), patch("app.scope.urlopen", self.fake):
            result = api_specs.introspect_graphql(self.project, url, "gql")
        self.assertEqual(result["coverage"]["introspection"], "answered")
        ids = [op["operation_id"] for op in result["operations"]]
        self.assertEqual(sorted(ids), ["MUTATION updateUser", "QUERY user"])
        op = result["operations"][0]
        self.assertEqual(op["method"], "POST")
        self.assertEqual(op["parameters"][0]["in"], "graphql-args")
        request_url, body = self.fake.network[0]
        self.assertIn("__schema", body)  # active POST, scope+budget checked
        self._record(result)
        self.assertTrue(api_specs.list_operations(self.project))

    def test_introspection_disabled_is_not_absence_of_api(self):
        url = f"https://{APP}/graphql"
        self.fake.pages[(APP, "/graphql")] = (
            200, json.dumps({"errors": [{"message": "introspection disabled"}]}))
        with runtime.run_context(self.project), patch("app.scope.urlopen", self.fake):
            result = api_specs.introspect_graphql(self.project, url, "gql")
        self.assertEqual(result["coverage"]["introspection"], "disabled")
        self.assertEqual(result["operations"], [])
        self.assertIn("may still exist", result["note"])
        recorded = self._record(result)
        self.assertEqual(recorded["operations"], 0)
        self.assertIn("may still exist", recorded["note"])


class WellKnownTests(SpecCase):
    def _config(self):
        return json.dumps({
            "issuer": f"https://{APP}",
            "authorization_endpoint": f"https://{APP}/oauth/authorize",
            "token_endpoint": "https://auth.other.test/token",
        })

    def test_openid_configuration_endpoints_become_operations(self):
        self.fake.pages[(APP, "/.well-known/openid-configuration")] = (200, self._config())
        self.fake.pages[(APP, "/.well-known/security.txt")] = (200, "Contact: mailto:s@x")
        with runtime.run_context(self.project), patch("app.scope.urlopen", self.fake):
            result = api_specs.fetch_well_known(self.project, APP)
        same_root = [op for op in result["operations"] if op["same_root"]]
        off_root = [op for op in result["operations"] if not op["same_root"]]
        self.assertTrue(any(op["path"] == "/oauth/authorize" for op in same_root))
        self.assertTrue(all(op["declared_url"].startswith("https://auth.other.test")
                            for op in off_root))
        recorded = self._record(result)
        rows = self._endpoint_rows()
        self.assertIn(("/oauth/authorize", "GET"), [(r["path"], r["method"]) for r in rows])
        self.assertNotIn("/token", [r["path"] for r in rows])  # declared, never sendable
        self.assertEqual(recorded["templates"], len(off_root))
        fetched = [url for url, _ in self.fake.network]
        self.assertFalse(any("auth.other.test" in url for url in fetched))

    def test_missing_files_give_explicit_coverage(self):
        with runtime.run_context(self.project), patch("app.scope.urlopen", self.fake):
            result = api_specs.fetch_well_known(self.project, APP)
        self.assertEqual(result["operations"], [])
        file_coverage = {key: value for key, value in result["coverage"].items()
                         if key != "operations_total"}
        self.assertEqual(len(file_coverage), len(api_specs.WELL_KNOWN_FILES))
        self.assertTrue(all(value in ("http 404", "unreachable")
                            for value in file_coverage.values()))


class SourcemapReconstructTests(ProjectCase):
    def _map(self, sources, contents, **extra):
        return json.dumps({"version": 3, "sources": sources,
                          "sourcesContent": contents, **extra})

    def test_sources_written_inside_store(self):
        counts = js_analysis.reconstruct_sources(
            self.root, APP, f"https://{APP}/app.js.map",
            self._map(["src/app.js", "src/lib/util.ts"],
                      ["console.log('app')", "export const x = 1;"]))
        self.assertEqual(counts["files"], 2)
        base = self.root / "sourcemaps" / APP
        self.assertEqual((base / "src" / "app.js").read_text(), "console.log('app')")
        self.assertTrue((base / "src" / "lib" / "util.ts").exists())

    def test_traversal_writes_nothing_outside_store(self):
        counts = js_analysis.reconstruct_sources(
            self.root, APP, f"https://{APP}/app.js.map",
            self._map(["../../evil.js", "/etc/passwd", "..\\..\\win.js", "C:/abs.js"],
                      ["p1", "p2", "p3", "p4"]))
        # the leading-slash entry is contained under the store (project-relative);
        # every escape attempt is refused and counted
        self.assertEqual(counts["files"], 1)
        self.assertGreaterEqual(counts["traversal_skipped"], 3)
        store = self.root / "sourcemaps" / APP
        self.assertEqual((store / "etc" / "passwd").read_text(), "p2")
        outside = [p for p in (self.root / "evil.js", self.root.parent / "evil.js",
                               self.root / "win.js", self.root / "abs.js") if p.exists()]
        self.assertEqual(outside, [])

    def test_source_root_traversal_also_refused(self):
        counts = js_analysis.reconstruct_sources(
            self.root, APP, f"https://{APP}/app.js.map",
            self._map(["evil.js"], ["p"], sourceRoot="../.."))
        self.assertEqual(counts["files"], 0)
        self.assertEqual(counts["traversal_skipped"], 1)
        self.assertFalse((self.root.parent / "evil.js").exists())

    def test_corrupt_sections_and_caps_are_explicit(self):
        self.assertEqual(js_analysis.reconstruct_sources(
            self.root, APP, "u", "{bad json")["corrupt"], 1)
        self.assertEqual(js_analysis.reconstruct_sources(
            self.root, APP, "u", json.dumps({"sections": []}))["sections_unsupported"], 1)
        with patch.object(js_analysis, "RECON_MAX_FILE_BYTES", 5):
            counts = js_analysis.reconstruct_sources(
                self.root, APP, "u", self._map(["a.js"], ["x" * 100]))
        self.assertEqual(counts["oversized"], 1)
        with patch.object(js_analysis, "RECON_TOTAL_BYTES", 5):
            counts = js_analysis.reconstruct_sources(
                self.root, APP, "u", self._map(["a.js", "b.js"], ["x" * 4, "y" * 4]))
        self.assertEqual(counts["total_cap"], 1)
        self.assertEqual(counts["files"], 1)

    def test_reconstruction_is_evidence_only_and_never_executed(self):
        payload = "process.exit(1); eval('boom'); require('fs');"
        counts = js_analysis.reconstruct_sources(
            self.root, APP, "u", self._map(["danger.js"], [payload]))
        self.assertEqual(counts["files"], 1)
        stored = (self.root / "sourcemaps" / APP / "danger.js").read_text()
        self.assertEqual(stored, payload)  # verbatim evidence, no evaluation path


class ApiSpecsWebTests(SpecCase):
    def _client(self):
        from fastapi.testclient import TestClient
        return TestClient(web.app, base_url="http://localhost",
                          client=("127.0.0.1", 50000))

    def test_page_lists_operations(self):
        with runtime.run_context(self.project):
            self._record(api_specs.import_openapi(self.project, PETSTORE, "petstore"))
        with patch.object(web, "get_project_or_404", return_value=self.project):
            page = self._client().get("/projects/fixture/api-specs")
        self.assertEqual(page.status_code, 200)
        self.assertIn("/pets", page.text)
        self.assertIn("petstore", page.text)
        self.assertIn("not sendable", page.text)

    def test_local_import_via_web_is_passive(self):
        with patch.object(web, "get_project_or_404", return_value=self.project), \
                patch("socket.create_connection",
                      side_effect=AssertionError("local import must not use the network")):
            response = self._client().post("/projects/fixture/api-specs", data={
                "action": "import", "label": "webimport",
                "document": json.dumps(PETSTORE)})
        self.assertEqual(response.status_code, 200)
        self.assertIn("no request was sent", response.text)
        ops = api_specs.list_operations(self.project)
        self.assertTrue(any(op["source"] == "openapi:webimport" for op in ops))

    def test_active_actions_require_consent_and_scope(self):
        with patch.object(web, "get_project_or_404", return_value=self.project):
            client = self._client()
            denied = client.post("/projects/fixture/api-specs", data={
                "action": "fetch", "target": f"https://{APP}/openapi.json"})
            self.assertEqual(denied.status_code, 400)
            self.assertIn("consent", denied.text)
        self.fake.pages[(APP, "/openapi.json")] = (200, json.dumps(PETSTORE))
        with patch.object(web, "get_project_or_404", return_value=self.project), \
                patch("app.scope.urlopen", self.fake):
            fetched = self._client().post("/projects/fixture/api-specs", data={
                "action": "fetch", "target": f"https://{APP}/openapi.json",
                "label": "consented", "consent": "on"})
            out_of_scope = self._client().post("/projects/fixture/api-specs", data={
                "action": "fetch", "target": "https://outside.test/openapi.json",
                "consent": "on"})
        self.assertEqual(fetched.status_code, 200)
        self.assertIn("consented", fetched.text)
        self.assertEqual(out_of_scope.status_code, 400)
        self.assertNotIn("outside.test", [url for url, _ in self.fake.network])


if __name__ == "__main__":
    unittest.main()
