"""API schema exposure: three spellings of the same disclosure, plus controls.

L1 is the framework default name at the root, L2 is a different framework's
default, L3 is a legacy Swagger 2.0 document under a context prefix.  The
negative controls are the ones that matter: a catch-all HTML handler, a
credential-gated definition, a JSON body that is not a definition, and a
documented-public operation that is in fact denied.
"""
from __future__ import annotations

import http.server
import json
import threading
import unittest
import urllib.request

from app.capabilities import api_schema_exposure_probe as module
from app.capabilities.base import Context

L1 = {
    "openapi": "3.1.0",
    "info": {"title": "orders", "version": "1"},
    "servers": [{"url": "https://internal.example.local"}],
    "components": {"securitySchemes": {
        "bearerAuth": {"type": "http", "scheme": "bearer"}}},
    "paths": {
        "/api/status": {"get": {"operationId": "status"}},
        "/api/orders/{id}": {"get": {"operationId": "order"}},
        "/api/admin/users": {"get": {"operationId": "users",
                                     "security": [{"bearerAuth": []}]}},
        "/api/orders": {"post": {"operationId": "create"}},
    },
}

L2 = {
    "openapi": "3.0.1",
    "info": {"title": "billing", "version": "2"},
    "paths": {"/billing/health": {"get": {"operationId": "health"}}},
}

L3 = {
    "swagger": "2.0",
    "info": {"title": "legacy", "version": "1"},
    "host": "api.internal.example.local",
    "basePath": "/v1",
    "securityDefinitions": {"api_key": {"type": "apiKey", "name": "X-Key",
                                       "in": "header"}},
    "paths": {"/ping": {"get": {"operationId": "ping"}}},
}

CATCH_ALL = "<html><head><title>App</title></head><body>spa shell</body></html>"

# A definition is target-controlled data.  Its paths must never become a
# request to a third party, so an absolute URL is skipped.
ABSOLUTE = {
    "openapi": "3.0.0",
    "info": {"title": "hostile", "version": "1"},
    "paths": {
        "https://udjat-invalid.example/x": {"get": {"operationId": "x"}},
        "/admin": {"get": {"operationId": "admin",
                           "security": [{"b": []}]}},
    },
}


class Handler(http.server.BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, status: int, body: str, kind: str = "application/json"):
        raw = body.encode()
        self.send_response(status)
        self.send_header("Content-Type", kind)
        self.send_header("Content-Length", str(len(raw)))
        self.end_headers()
        self.wfile.write(raw)

    def do_GET(self):  # noqa: N802 - http.server contract
        path = self.path.split("?", 1)[0]
        self.server.seen.append(path)  # type: ignore[attr-defined]
        mode = self.server.mode  # type: ignore[attr-defined]
        if mode == "l1" and path == "/openapi.json":
            return self._send(200, json.dumps(L1))
        if mode == "l1" and path == "/api/status":
            return self._send(200, json.dumps({"state": "ok"}))
        if mode == "l2" and path == "/v3/api-docs":
            return self._send(200, json.dumps(L2))
        if mode == "l2" and path == "/billing/health":
            return self._send(200, json.dumps({"ok": True}))
        if mode == "l3" and path == "/svc/api/v1/openapi.json":
            return self._send(200, json.dumps(L3))
        if mode == "l3" and path == "/svc/ping":
            return self._send(200, json.dumps({"pong": True}))
        if mode == "denied" and path == "/openapi.json":
            return self._send(401, json.dumps({"error": "auth"}))
        if mode == "denied-public" and path == "/openapi.json":
            return self._send(200, json.dumps(L1))
        if mode == "denied-public" and path == "/api/status":
            return self._send(401, json.dumps({"error": "auth"}))
        if mode == "error-json" and path == "/openapi.json":
            return self._send(200, json.dumps(L1))
        if mode == "error-json" and path == "/api/status":
            return self._send(200, json.dumps({"error": "forbidden",
                                               "status": 403}))
        if mode == "absolute-path" and path == "/openapi.json":
            return self._send(200, json.dumps(ABSOLUTE))
        if mode == "not-a-schema" and path == "/openapi.json":
            return self._send(200, json.dumps({"status": "ok"}))
        if mode == "soft-404":
            return self._send(200, CATCH_ALL, "text/html")
        return self._send(404, json.dumps({"error": "not found"}))


class SchemaExposureTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        cls.server.mode = "l1"  # type: ignore[attr-defined]
        cls.server.seen = []  # type: ignore[attr-defined]
        threading.Thread(target=cls.server.serve_forever, daemon=True).start()
        cls.port = cls.server.server_port

    @classmethod
    def tearDownClass(cls):
        cls.server.shutdown()
        cls.server.server_close()

    def _run(self, mode: str, path: str = "", **kwargs):
        self.server.mode = mode  # type: ignore[attr-defined]
        self.server.seen = []  # type: ignore[attr-defined]
        base = f"http://127.0.0.1:{self.port}{path}"
        return module.run(Context(base, opener=urllib.request.urlopen, **kwargs))

    def test_l1_framework_default_is_confirmed_with_public_read(self):
        results = self._run("l1")
        self.assertEqual(results[0].verdict, "confirmed", results[0].as_dict())
        self.assertIn("4 operations", results[0].evidence)
        self.assertIn("3 without a security requirement", results[0].evidence)
        self.assertIn("internal.example.local", results[0].evidence)
        self.assertEqual(results[0].raw["security_schemes"], ["bearerAuth"])
        self.assertEqual(results[1].verdict, "candidate")
        self.assertEqual(results[1].raw["public_reads"], ["/api/status"])
        # The templated path must never be filled with a guess.
        self.assertNotIn("/api/orders/1", self.server.seen)  # type: ignore[attr-defined]

    def test_l2_second_framework_default_is_found(self):
        results = self._run("l2")
        self.assertEqual(results[0].verdict, "confirmed", results[0].as_dict())
        self.assertIn("/v3/api-docs", results[0].evidence)
        self.assertEqual(results[0].raw["operations"], 1)
        self.assertEqual(results[1].raw["public_reads"], ["/billing/health"])

    def test_l3_legacy_swagger_under_a_context_prefix(self):
        results = self._run("l3", path="/svc")
        self.assertEqual(results[0].verdict, "confirmed", results[0].as_dict())
        self.assertEqual(results[0].raw["version"], "2.0")
        self.assertIn("version 2.0", results[0].evidence)
        self.assertIn("api.internal.example.local", results[0].evidence)
        self.assertEqual(results[0].raw["security_schemes"], ["api_key"])
        self.assertEqual(results[1].raw["public_reads"], ["/ping"])

    def test_credential_gated_definition_is_negative(self):
        results = self._run("denied")
        self.assertEqual(results[0].verdict, "negative")
        self.assertIn("/openapi.json=401", results[0].evidence)

    def test_a_json_body_that_is_not_a_definition_is_negative(self):
        results = self._run("not-a-schema")
        self.assertEqual(results[0].verdict, "negative")
        self.assertEqual(len(results), 1)

    def test_catch_all_handler_is_inconclusive_not_confirmed(self):
        results = self._run("soft-404")
        self.assertEqual(results[0].verdict, "inconclusive")
        self.assertIn("soft 404", results[0].title.lower())

    def test_documented_public_but_denied_is_reported_honestly(self):
        results = self._run("denied-public")
        self.assertEqual(results[0].verdict, "confirmed")
        self.assertEqual(results[1].verdict, "negative")
        self.assertIn("401", results[1].evidence)

    def test_a_200_error_envelope_is_not_a_public_read(self):
        results = self._run("error-json")
        self.assertEqual(results[0].verdict, "confirmed")
        self.assertEqual(results[1].verdict, "negative")
        self.assertIn("error envelope", results[1].evidence)

    def test_an_absolute_path_in_the_definition_is_never_fetched(self):
        results = self._run("absolute-path")
        self.assertEqual(results[0].verdict, "confirmed")
        self.assertEqual(len(results), 1)  # no public read was attempted
        self.assertNotIn("udjat-invalid", results[0].evidence)
        for path in self.server.seen:  # type: ignore[attr-defined]
            self.assertFalse(path.startswith("http"))

    def test_request_budget_is_respected(self):
        results = self._run("not-a-schema", max_requests=2)
        self.assertLessEqual(len(self.server.seen), 2)  # type: ignore[attr-defined]
        self.assertEqual(results[0].verdict, "negative")

    def test_module_is_anonymous_and_read_only(self):
        self.assertTrue(getattr(module, "ANONYMOUS", False))
        self.assertEqual(module.INTENT, "read_only")
        self.assertEqual(module.CATEGORY, "API")


if __name__ == "__main__":
    unittest.main()
