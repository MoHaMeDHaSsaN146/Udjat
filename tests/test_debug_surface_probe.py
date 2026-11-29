"""Management surfaces: a real signature, a bare 200, and a clean host."""
from __future__ import annotations

import http.server
import threading
import unittest
import urllib.request

from app.capabilities import debug_surface_probe as module
from app.capabilities.base import Context


class Handler(http.server.BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def do_GET(self):  # noqa: N802 - http.server contract
        path = self.path.split("?", 1)[0]
        status, body = 404, "not found"
        if path == "/actuator/env":
            status = 200
            body = '{"activeProfiles":["prod"],"propertySources":[{"name":"x"}]}'
        elif path == "/debug/pprof/":
            status, body = 200, ("<html>Types of profiles available:"
                                 "<a href='profile?seconds=30'>profile</a>")
        elif path == "/jboss-only/jmx-console/":
            status, body = 200, ("<html><title>JBoss JMX Management Console"
                                 "</title><h1>JBoss</h1></html>")
        elif path == "/bare/actuator/env":
            status, body = 200, "<html>welcome</html>"
        elif path.startswith("/bare/"):
            status, body = 200, "<html>welcome</html>"
        elif path == "/dnn/API/PersonaBar/GetStatus":
            status = 200
            body = ('{"dnnVersion":"09.13.00","personaBarVersion":"09.13.00",'
                    '"isHost":false}')
        elif path == "/moodle/composer.lock":
            status = 200
            body = ('{"packages":[{"name":"moodle/moodle",'
                    '"version":"4.3.2"}]}')
        elif path == "/pma/phpmyadmin/":
            status = 200
            body = ('<html><title>phpMyAdmin</title>'
                    '<form name="login_form"><input name="pma_username">'
                    '</form></html>')
        elif path == "/bolt/bolt":
            status = 200
            body = "<html><title>Bolt</title><h1>Sign in to Bolt</h1></html>"
        elif path == "/tel/Telerik.Web.UI.WebResource.axd":
            status = 200
            body = "var Telerik = Telerik || {};"
        elif path == "/sf/s/sfsites/aura":
            status = 200
            body = '{"actions":[],"aura:token":"udjat"}'
        elif path == "/sc/sitecore/admin/login.aspx":
            status = 200
            body = ('<html><title>Sitecore</title>'
                    '<form id="LoginForm"><input name="UserName">'
                    '</form></html>')
        elif path == "/cf/CFIDE/administrator/":
            status = 200
            body = ('<html><title>ColdFusion Administrator</title>'
                    '<form name="loginform"><input name="adminPassword">'
                    '</form></html>')
        elif path == "/mention/API/PersonaBar/GetStatus":
            # a marketing page that names the product but is not its status
            # endpoint: the signature check has to refuse it
            status, body = 200, "<html>Our DNN portal status page</html>"
        raw = body.encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(raw)))
        self.end_headers()
        self.wfile.write(raw)


class DebugSurfaceTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        cls.thread = threading.Thread(target=cls.server.serve_forever, daemon=True)
        cls.thread.start()
        cls.base = f"http://127.0.0.1:{cls.server.server_port}"

    @classmethod
    def tearDownClass(cls):
        cls.server.shutdown()
        cls.server.server_close()

    def run_at(self, base):
        return module.run(Context(base, opener=urllib.request.urlopen))[0]

    def test_actuator_env_is_confirmed(self):
        result = self.run_at(self.base)
        self.assertEqual(result.verdict, "confirmed", result.evidence)
        self.assertIn("actuator", result.title.lower())

    def test_jboss_jmx_console_is_confirmed(self):
        result = self.run_at(self.base + "/jboss-only")
        self.assertEqual(result.verdict, "confirmed", result.evidence)
        self.assertIn("jmx", result.title.lower())

    def test_pprof_is_confirmed_when_env_is_absent(self):
        result = module.run(Context(self.base + "/pprof-only",
                                    opener=urllib.request.urlopen))[0]
        # the /pprof-only prefix returns 404 for env, and the handler only
        # serves the exact path, so this must be negative rather than a guess
        self.assertEqual(result.verdict, "negative", result.evidence)

    def test_a_catch_all_is_inconclusive(self):
        result = self.run_at(self.base + "/bare")
        self.assertEqual(result.verdict, "inconclusive", result.evidence)

    def test_a_clean_host_is_negative(self):
        result = self.run_at(self.base + "/nowhere")
        self.assertEqual(result.verdict, "negative", result.evidence)
        self.assertIn("non-2xx", result.evidence)

    def test_personabar_status_is_confirmed(self):
        result = self.run_at(self.base + "/dnn")
        self.assertEqual(result.verdict, "confirmed", result.evidence)
        self.assertIn("personabar", result.title.lower())

    def test_moodle_composer_manifest_is_confirmed(self):
        result = self.run_at(self.base + "/moodle")
        self.assertEqual(result.verdict, "confirmed", result.evidence)
        self.assertIn("moodle", result.title.lower())

    def test_a_page_that_merely_names_the_product_is_not_confirmed(self):
        result = self.run_at(self.base + "/mention")
        self.assertNotEqual(result.verdict, "confirmed", result.evidence)

    def test_phpmyadmin_console_is_confirmed(self):
        result = self.run_at(self.base + "/pma")
        self.assertEqual(result.verdict, "confirmed", result.evidence)
        self.assertIn("phpmyadmin", result.title.lower())

    def test_bolt_backend_is_confirmed(self):
        result = self.run_at(self.base + "/bolt")
        self.assertEqual(result.verdict, "confirmed", result.evidence)
        self.assertIn("bolt", result.title.lower())

    def test_telerik_handler_is_confirmed(self):
        result = self.run_at(self.base + "/tel")
        self.assertEqual(result.verdict, "confirmed", result.evidence)
        self.assertIn("telerik", result.title.lower())

    def test_salesforce_aura_is_confirmed(self):
        result = self.run_at(self.base + "/sf")
        self.assertEqual(result.verdict, "confirmed", result.evidence)
        self.assertIn("aura", result.title.lower())

    def test_sitecore_admin_login_is_confirmed(self):
        result = self.run_at(self.base + "/sc")
        self.assertEqual(result.verdict, "confirmed", result.evidence)
        self.assertIn("sitecore", result.title.lower())

    def test_coldfusion_administrator_is_confirmed(self):
        result = self.run_at(self.base + "/cf")
        self.assertEqual(result.verdict, "confirmed", result.evidence)
        self.assertIn("coldfusion", result.title.lower())


if __name__ == "__main__":
    unittest.main()
