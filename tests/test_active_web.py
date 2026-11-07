"""Local-fixture tests for app.active_web: true positives and clean negatives."""
from __future__ import annotations

import json
import tempfile
import threading
import unittest
import urllib.parse
import urllib.request
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from types import SimpleNamespace

from app import active_web
from app.models import Project
from app.runtime import run_context
from app.scope import urlopen


class _Handler(BaseHTTPRequestHandler):
    clean = False

    def log_message(self, *args):
        pass

    def _send(self, status: int, body: bytes = b"", headers: dict | None = None):
        self.send_response(status)
        for key, value in (headers or {}).items():
            self.send_header(key, value)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        if body:
            self.wfile.write(body)

    def _json(self, status: int, payload: dict, headers: dict | None = None):
        body = json.dumps(payload).encode()
        self._send(status, body, {"Content-Type": "application/json",
                                  **(headers or {})})

    def do_GET(self):
        clean = self.clean
        parsed = urllib.parse.urlsplit(self.path)
        path = urllib.parse.unquote(parsed.path)
        if path == "/":
            self._send(200, b'<div id="app">fixture</div>',
                       {"Content-Type": "text/html"})
        elif path == "/api/Feedbacks":
            records = [{"comment": "contact der@demo.test"}]
            if not clean:
                records.append({"UserId": 7,
                                "comment": "reach me at sec@demo.test"})
                records.append({"UserId": 8, "comment":
                    "wallet phrase: purpose betray marriage blame crunch monitor "
                    "spin slide donate sport lift clutch"})
            self._json(200, {"status": "success", "data": records})
        elif path == "/api/Users":
            auth = self.headers.get("Authorization", "")
            if not clean and auth == "Bearer fixture-normal":
                self._json(200, {"status": "success",
                                 "data": [{"id": 1}, {"id": 2}]})
            else:
                self._json(401, {"error": "unauthorized"})
        elif path == "/rest/products/search" and not clean:
            query = urllib.parse.parse_qs(parsed.query).get("q", [""])[0]
            if "OR" in query:
                self._send(500, b"SequelizeDatabaseError: SQLITE_ERROR: incomplete input\n")
            else:
                self._json(200, {"status": "success", "data": [{
                    "description": "try <iframe src=\"javascript:alert(`xss`)\">"}]})
        elif path == "/backup.zip" and not clean:
            self._send(200, b"PK\x03\x04fixture", {"Content-Type": "application/zip"})
        elif path == "/metrics" and not clean:
            self._send(200, b"# HELP udjat fixture\n", {"Content-Type": "text/plain"})
        elif path == "/ftp/" and not clean:
            self._send(200, b"Index of /ftp\n", {"Content-Type": "text/html"})
        elif path == "/graphql" and not clean:
            query = urllib.parse.parse_qs(parsed.query).get("query", [""])[0]
            if "__schema" in query:
                self._json(200, {"data": {"__schema": {
                    "queryType": {"name": "Query"},
                    "types": [{"name": "Query", "kind": "OBJECT"},
                              {"name": "User", "kind": "OBJECT"}]}}})
            else:
                self._json(400, {"errors": [{"message": "query required"}]})
        elif path == "/api/Challenges":
            if clean:
                self._json(404, {"error": "not found"})
            else:
                headers = {}
                origin = self.headers.get("Origin")
                if origin:
                    headers = {"Access-Control-Allow-Origin": origin,
                               "Access-Control-Allow-Credentials": "true"}
                self._json(200, {"data": [{"key": "fixture", "solved": False}]},
                           headers)
        elif path == "/rest/admin/application-configuration" and not clean:
            self._json(200, {"config": {"server": {"port": 3000},
                                         "application": {"name": "fixture"}}})
        elif path == "/.well-known/csaf/provider-metadata.json" and not clean:
            self._json(200, {"canonical_url": "https://fixture/csaf"})
        elif path == "/encryptionkeys/jwt.pub" and not clean:
            self._send(200, b"-----BEGIN RSA PUBLIC KEY-----\nfixture\n"
                            b"-----END RSA PUBLIC KEY-----\n",
                       {"Content-Type": "application/x-pem-file"})
        elif path == "/support/logs/" and not clean:
            self._send(200, b"<title>listing directory /support/logs</title>"
                            b'<a href="access.log">access.log</a>',
                       {"Content-Type": "text/html"})
        elif path == "/support/logs/access.log" and not clean:
            self._send(200, b'127.0.0.1 - - "GET /api/Challenges HTTP/1.1" 200\n',
                       {"Content-Type": "text/plain"})
        elif path == "/ftp/package.json.bak" and not clean:
            self._send(403, b"Only .md and .pdf files are allowed")
        elif path == "/ftp/package.json.bak%00.md" and not clean:
            self._json(200, {"name": "fixture", "dependencies": {"x": "1"}})
        elif path == "/ftp/coupons_2013.md.bak%00.md" and not clean:
            self._send(200, b"fixture-coupon", {"Content-Type": "application/octet-stream"})
        elif path == "/ftp/suspicious_errors.yml%00.md" and not clean:
            self._send(200, b"title: fixture\n", {"Content-Type": "text/yaml"})
        elif path == "/redirect" and not clean:
            target = urllib.parse.parse_qs(parsed.query).get("to", [""])[0]
            self._send(302, b"", {"Location": target})
        elif path.startswith("/rest/products/") and not clean:
            self._send(500, b"SequelizeDatabaseError: SQLITE_ERROR\n"
                            b"    at handler (/app/server.js:10:2)")
        elif path == "/rest/user/authentication-details" and not clean:
            if self.headers.get("Authorization") == "Bearer fixture-normal":
                self._json(200, {"status": "success", "data": [
                    {"id": 1, "password": "hash-1"},
                    {"id": 2, "password": "hash-2"}]})
            else:
                self._json(401, {"error": "unauthorized"})
        elif path == "/login":
            self._json(404, {"error": "not found"})
        else:
            self._json(404, {"error": "not found"})

    def do_POST(self):
        clean = self.clean
        parsed = urllib.parse.urlsplit(self.path)
        path = parsed.path
        length = int(self.headers.get("Content-Length") or 0)
        raw = self.rfile.read(length) if length else b"{}"
        try:
            data = json.loads(raw.decode() or "{}")
        except ValueError:
            data = {}
        if path == "/rest/user/login":
            email = str(data.get("email") or "")
            password = str(data.get("password") or "")
            if not clean and email.startswith("udjat-normal-") and password:
                self._json(200, {"authentication": {"token": "fixture-normal"}})
            elif not clean and email == "admin@demo.test" and password == "admin123":
                self._json(200, {"authentication": {"token": "fixture-token"}})
            elif not clean and email == "' OR 1=1--":
                self._json(200, {"authentication": {"token": "fixture-token"}})
            else:
                self._json(401, {"error": "Invalid credentials"})
        elif path == "/echo":
            self._json(200, {"method": "POST",
                             "origin": self.headers.get("Origin"),
                             "body": raw.decode()})
        elif path == "/api/Users":
            if clean:
                self._json(400, {"error": "invalid"})
            elif data.get("email") == "" and data.get("password") == "":
                self._json(201, {"id": 1, "email": ""})
            elif data.get("role") == "admin":
                self._json(201, {"status": "success", "data": {
                    "id": 2, "email": data.get("email"), "role": "admin"}})
            else:
                self._json(201, {"status": "success", "data": {
                    "id": 3, "role": "customer"}})
        else:
            self._json(404, {"error": "not found"})


class ActiveWebTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.server = ThreadingHTTPServer(("127.0.0.1", 0), _Handler)
        cls.thread = threading.Thread(target=cls.server.serve_forever, daemon=True)
        cls.thread.start()
        cls.base = f"http://127.0.0.1:{cls.server.server_port}/"

    @classmethod
    def tearDownClass(cls):
        cls.server.shutdown()
        cls.server.server_close()

    def setUp(self):
        _Handler.clean = False

    def _run(self, **kwargs):
        project = SimpleNamespace(name="fixture")
        kwargs.setdefault("confirm", lambda *a, **k: True)
        return active_web.run(project, self.base, **kwargs)

    def test_detects_active_families(self):
        result = self._run()
        kinds = {item["check"] for item in result["findings"]}
        for expected in {
            "default_credentials", "sqli_login_bypass", "empty_registration",
            "registration_role_mass_assignment", "exposed_path",
            "cors_reflection", "error_disclosure", "open_redirect",
            "public_pii", "stored_markup", "graphql_introspection",
            "authz_collection", "backup_null_byte", "null_byte_filter_bypass",
            "access_log_exposure", "admin_config_exposure",
            "scoreboard_exposure", "sql_error_disclosure",
            "password_hash_collection", "public_secret_material",
        }:
            self.assertIn(expected, kinds)
        self.assertGreaterEqual(result["requests"], 8)
        self.assertFalse(result["errors"])
        # Every finding carries evidence and never a token/password.
        for item in result["findings"]:
            self.assertTrue(item["evidence"])
            self.assertNotIn("fixture-token", json.dumps(item))
            self.assertNotIn("admin123", json.dumps(item))

    def test_clean_target_has_no_findings(self):
        _Handler.clean = True
        result = self._run()
        self.assertEqual(result["findings"], [])
        self.assertGreater(result["requests"], 0)

    def test_safe_profile_never_runs_a_gated_family(self):
        result = self._run(checks=active_web.SAFE_CHECK_IDS)
        kinds = {item["check"] for item in result["findings"]}
        self.assertFalse(kinds & {
            "default_credentials", "sqli_login_bypass", "empty_registration",
            "registration_role_mass_assignment", "authz_collection",
            "password_hash_collection", "idor_basket",
        })
        self.assertTrue(all(run["safe_default"] for run in result["runs"]))
        self.assertEqual([run["check"] for run in result["runs"]],
                         list(active_web.SAFE_CHECK_IDS))

    def test_gated_profile_stays_behind_the_mutation_gate(self):
        result = self._run(checks=active_web.GATED_CHECK_IDS,
                           confirm=lambda *a, **k: False)
        kinds = {item["check"] for item in result["findings"]}
        self.assertFalse(kinds & {"default_credentials", "sqli_login_bypass",
                                  "empty_registration",
                                  "registration_role_mass_assignment",
                                  "authz_collection"})
        self.assertGreaterEqual(len(result["skipped"]), 2)
        self.assertEqual({run["check"] for run in result["runs"]},
                         set(active_web.GATED_CHECK_IDS))
        self.assertTrue(any(run["status"] == "blocked" for run in result["runs"]))

    def test_gate_refusal_skips_state_changing_checks(self):
        result = self._run(confirm=lambda *a, **k: False)
        kinds = {item["check"] for item in result["findings"]}
        self.assertNotIn("default_credentials", kinds)
        self.assertNotIn("sqli_login_bypass", kinds)
        self.assertNotIn("empty_registration", kinds)
        self.assertGreaterEqual(len(result["skipped"]), 2)
        self.assertIn("exposed_path", kinds)

    def test_request_budget_is_hard(self):
        result = self._run(max_requests=2)
        self.assertLessEqual(result["requests"], 2)
        self.assertIn("budget", " ".join(result["errors"]).lower())

    def test_scope_transport_preserves_post_body_and_headers(self):
        """A Request already in scope must not be downgraded to a bare GET."""
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            (root / ".scope").write_text(self.base.rstrip("/") + "\n",
                                          encoding="utf-8")
            project = Project(name="fixture", root_target="127.0.0.1",
                              project_dir=root, db_path=root / "fixture.db",
                              scope_path=root / ".scope")
            body = b'{"probe": true}'
            req = urllib.request.Request(
                self.base + "echo", data=body, method="POST",
                headers={"Content-Type": "application/json",
                         "Origin": "https://udjat.example"})
            with run_context(project, scope_lines=[self.base.rstrip("/")]):
                with urlopen(req, timeout=5, follow_redirects=False) as resp:
                    payload = json.loads(resp.read())
        self.assertEqual(payload["method"], "POST")
        self.assertEqual(payload["origin"], "https://udjat.example")
        self.assertEqual(payload["body"], body.decode())


if __name__ == "__main__":
    unittest.main()
