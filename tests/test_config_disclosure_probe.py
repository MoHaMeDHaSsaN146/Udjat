"""Config disclosure: JSON, YAML, properties, public JSON, HTML, catch-all."""
from __future__ import annotations

import http.server
import json
import threading
import unittest
import urllib.request

from app.capabilities import config_disclosure_probe as module
from app.capabilities.base import Context


class Handler(http.server.BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, body: str, ctype: str = "application/json"):
        raw = body.encode()
        self.send_response(200)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(raw)))
        self.end_headers()
        self.wfile.write(raw)

    def do_GET(self):  # noqa: N802
        path = self.path.split("?", 1)[0]
        if path == "/config.json":
            return self._send(json.dumps({"db_password": "s3cret",
                                          "db_host": "db.internal"}))
        if path == "/settings.yml":
            return self._send("database:\n  password: s3cret\n  host: db\n",
                              "text/yaml")
        if path == "/app.properties":
            return self._send("mail.password=s3cret\nmail.host=smtp\n",
                              "text/plain")
        if path == "/web.config":
            return self._send(
                "<configuration><system.web><machineKey "
                "validationKey=\"ABCDEF123456\" decryptionKey=\"123456ABCDEF\"/>"
                "<connectionStrings><add name=\"db\" connectionString=\"Server=db;"
                "User Id=app;Password=s3cret;\"/></connectionStrings>"
                "</system.web></configuration>", "text/xml")
        if path == "/appsettings.json":
            return self._send(json.dumps({"ConnectionStrings": {
                "Default": "Server=db;User Id=app;Password=s3cret;"}}))
        if path == "/public.json":
            return self._send(json.dumps({"theme": "dark", "locale": "en"}))
        if path.startswith("/catchall"):
            return self._send(json.dumps({"db_password": "s3cret"}))
        if path == "/page.html":
            return self._send("<html><body>config page</body></html>",
                              "text/html")
        return self._send("<html><body>not found</body></html>", "text/html")


class ConfigDisclosureTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        threading.Thread(target=cls.server.serve_forever, daemon=True).start()
        cls.base = f"http://127.0.0.1:{cls.server.server_port}"

    @classmethod
    def tearDownClass(cls):
        cls.server.shutdown()
        cls.server.server_close()

    def _run(self, path):
        profile = {"routes": {"config": path}}
        return module.run(Context(self.base, profile=profile,
                                  opener=urllib.request.urlopen))[0]

    def test_json_with_a_password_is_confirmed(self):
        result = self._run("/config.json")
        self.assertEqual(result.verdict, "confirmed", result.evidence)
        self.assertIn("db_password", result.raw["keys"])

    def test_yaml_with_a_password_is_confirmed(self):
        result = self._run("/settings.yml")
        self.assertEqual(result.verdict, "confirmed", result.evidence)

    def test_properties_with_a_password_is_confirmed(self):
        result = self._run("/app.properties")
        self.assertEqual(result.verdict, "confirmed", result.evidence)

    def test_xml_machine_key_is_confirmed(self):
        result = self._run("/web.config")
        self.assertEqual(result.verdict, "confirmed", result.evidence)
        self.assertEqual(result.raw["format"], "xml")

    def test_embedded_connection_string_is_confirmed(self):
        result = self._run("/appsettings.json")
        self.assertEqual(result.verdict, "confirmed", result.evidence)
        self.assertIn("value:password", result.raw["keys"])

    def test_public_json_is_only_a_candidate(self):
        self.assertEqual(self._run("/public.json").verdict, "candidate")

    def test_html_is_negative(self):
        self.assertEqual(self._run("/page.html").verdict, "negative")

    def test_a_catch_all_is_blocked(self):
        self.assertEqual(self._run("/catchall/config.json").verdict, "blocked")

    def test_no_route_is_blocked(self):
        ctx = Context(self.base, opener=urllib.request.urlopen)
        self.assertEqual(module.run(ctx)[0].verdict, "blocked")


if __name__ == "__main__":
    unittest.main()
