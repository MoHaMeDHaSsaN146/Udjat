"""Default credentials: dossier without approval, one pass with it, a denying twin."""
from __future__ import annotations

import unittest
import urllib.request

from app.capabilities import default_credentials_probe as module
from app.capabilities.base import Context
from tests import _bypass_fixture


class DefaultCredentialsTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.server, cls.base = _bypass_fixture.start()

    @classmethod
    def tearDownClass(cls):
        cls.server.shutdown()
        cls.server.server_close()

    def context(self, path="/login", allow=False, pairs=None):
        profile = {"routes": {"login": path},
                   "settings": {"default_credentials":
                                pairs or ["admin:admin", "guest:guest"]}}
        return Context(self.base, profile=profile, allow_state_change=allow,
                       opener=urllib.request.urlopen)

    def test_without_approval_it_is_a_dossier_and_sends_nothing(self):
        ctx = self.context()
        result = module.run(ctx)[0]
        self.assertEqual(result.verdict, "dossier")
        self.assertEqual(ctx.requests, 0)
        self.assertIn("MANUAL VERIFICATION REQUIRED", result.raw["dossier"])

    def test_with_approval_a_declared_pair_is_reported(self):
        result = module.run(self.context(allow=True))[0]
        self.assertEqual(result.verdict, "candidate", result.evidence)
        self.assertIn("accepted_username", result.raw)

    def test_a_hardened_login_is_negative(self):
        result = module.run(self.context(path="/login/hardened",
                                         allow=True))[0]
        self.assertEqual(result.verdict, "negative", result.evidence)
        self.assertEqual(result.raw["attempts"], 2)

    def test_form_encoded_pair_is_reported(self):
        import http.server
        import threading
        import urllib.parse

        class Handler(http.server.BaseHTTPRequestHandler):
            def log_message(self, *args):
                pass

            def do_POST(self):  # noqa: N802
                length = int(self.headers.get("Content-Length") or 0)
                body = self.rfile.read(length).decode()
                values = urllib.parse.parse_qs(body)
                if values.get("name") == ["Admin"] and \
                        values.get("password") == ["zabbix"]:
                    self.send_response(200)
                    self.send_header("Set-Cookie", "zbx_session=abc; Path=/")
                    self.send_header("Content-Length", "0")
                    self.end_headers()
                else:
                    self.send_response(200)
                    self.send_header("Content-Length", "0")
                    self.end_headers()

        server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        threading.Thread(target=server.serve_forever, daemon=True).start()
        try:
            base = f"http://127.0.0.1:{server.server_port}"
            profile = {"routes": {"login": "/index.php"},
                       "settings": {"default_credentials": ["Admin:zabbix"],
                                    "default_credentials_format": "form"},
                       "fields": {"username": "name", "password": "password"}}
            ctx = Context(base, profile=profile, allow_state_change=True,
                          opener=urllib.request.urlopen)
            result = module.run(ctx)[0]
            self.assertEqual(result.verdict, "candidate", result.evidence)
        finally:
            server.shutdown()
            server.server_close()

    def test_basic_auth_pair_is_reported(self):
        result = module.run(self.context(path="/basic/manager", allow=True))[0]
        self.assertEqual(result.verdict, "candidate", result.evidence)
        self.assertEqual(result.raw["transport"], "basic")

    def test_basic_auth_rejects_unknown_pairs(self):
        result = module.run(self.context(path="/basic/manager", allow=True,
                                         pairs=["guest:guest"]))[0]
        self.assertEqual(result.verdict, "negative", result.evidence)
        self.assertEqual(result.raw["transport"], "basic")

    def test_no_declared_pairs_is_blocked(self):
        profile = {"routes": {"login": "/login"}, "settings": {}}
        ctx = Context(self.base, profile=profile, allow_state_change=True,
                      opener=urllib.request.urlopen)
        result = module.run(ctx)[0]
        self.assertEqual(result.verdict, "blocked")
        self.assertIn("default_credentials", result.evidence)


if __name__ == "__main__":
    unittest.main()


class RedirectingLoginTests(unittest.TestCase):
    """A framework that logs in by redirecting: 302 + Set-Cookie is acceptance."""

    @classmethod
    def setUpClass(cls):
        import http.server
        import threading

        class Handler(http.server.BaseHTTPRequestHandler):
            def log_message(self, *args):
                pass

            def do_POST(self):  # noqa: N802 - http.server contract
                self.send_response(302)
                self.send_header("Location", "/dashboard")
                self.send_header("Set-Cookie", "session=abc; Path=/")
                self.send_header("Content-Length", "0")
                self.end_headers()

        cls.server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        threading.Thread(target=cls.server.serve_forever, daemon=True).start()
        cls.base = f"http://127.0.0.1:{cls.server.server_port}"

    @classmethod
    def tearDownClass(cls):
        cls.server.shutdown()
        cls.server.server_close()

    def test_a_redirect_with_a_cookie_is_accepted(self):
        import urllib.error

        class _NoRedirect(urllib.request.HTTPRedirectHandler):
            def redirect_request(self, req, fp, code, msg, headers, newurl):
                return None

            def http_error_302(self, req, fp, code, msg, headers):
                return fp

        opener = urllib.request.build_opener(_NoRedirect).open
        profile = {"routes": {"login": "/login"},
                   "settings": {"default_credentials": ["admin:admin"]}}
        ctx = Context(self.base, profile=profile, allow_state_change=True,
                      opener=opener)
        result = module.run(ctx)[0]
        self.assertEqual(result.verdict, "candidate", result.evidence)

    def test_a_redirect_back_to_the_form_is_not_accepted(self):
        accepted = module._accepted({"status": 302,
                                     "headers": {"set-cookie": "s=1",
                                                 "location": "/login?error=1"}})
        self.assertFalse(accepted)
