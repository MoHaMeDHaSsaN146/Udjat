"""Generic account provisioning: one explicit POST, never a credential store."""

import json
import threading
import unittest
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

from app import account_setup, scope
from test_regressions import ProjectCase

PASSWORD = "Signup-Secret-Value-123"


def _server(*, status=200, body=None, redirect=False):
    seen = {"posts": 0, "gets": 0, "path": "", "body": "", "content_type": ""}

    class Handler(BaseHTTPRequestHandler):
        def _send(self, code, payload, headers=()):
            raw = payload.encode()
            self.send_response(code)
            for key, value in headers:
                self.send_header(key, value)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(raw)))
            self.end_headers()
            self.wfile.write(raw)

        def do_GET(self):
            seen["gets"] += 1
            self._send(200, "{}")

        def do_POST(self):
            seen["posts"] += 1
            seen["path"] = self.path
            seen["content_type"] = self.headers.get("Content-Type", "")
            length = int(self.headers.get("Content-Length", "0"))
            seen["body"] = self.rfile.read(length).decode()
            if redirect:
                self._send(302, "{}", [("Location", "/after")])
                return
            self._send(status, json.dumps(body if body is not None else {"ok": True}))

        def log_message(self, *args):
            pass

    server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    return server, seen


class AccountSetupTests(ProjectCase):
    def setUp(self):
        super().setUp()
        scope.write_scope(self.root, ["127.0.0.1"])

    def _register(self, *, fields=None, encoding="json", **server_kw):
        server, seen = _server(**server_kw)
        self.addCleanup(server.server_close)
        self.addCleanup(server.shutdown)
        result = account_setup.register(
            self.project, f"http://127.0.0.1:{server.server_port}/signup",
            fields or {"email": "a@example.test", "name": "A"},
            PASSWORD, format=encoding)
        return result, seen

    def test_json_signup_sends_one_post_with_the_password_only_in_the_body(self):
        result, seen = self._register()
        self.assertEqual(result["verdict"], "accepted")
        self.assertEqual(seen["posts"], 1)
        self.assertEqual(seen["gets"], 0)
        self.assertEqual(seen["content_type"], "application/json")
        body = json.loads(seen["body"])
        self.assertEqual(body["email"], "a@example.test")
        self.assertEqual(body["password"], PASSWORD)
        self.assertNotIn(PASSWORD, json.dumps(result))
        self.assertNotIn("password", result["fields"])

    def test_form_signup_uses_form_encoding(self):
        result, seen = self._register(fields={"login": "a"}, encoding="form")
        self.assertEqual(result["mode"], "form")
        self.assertEqual(seen["content_type"],
                         "application/x-www-form-urlencoded")
        self.assertIn("login=a", seen["body"])

    def test_a_redirect_is_not_followed(self):
        result, seen = self._register(redirect=True)
        self.assertEqual(result["verdict"], "accepted")
        self.assertEqual(seen["posts"], 1)
        self.assertEqual(seen["gets"], 0)
        self.assertEqual(result["status"], 302)

    def test_a_rejection_is_reported_honestly(self):
        result, _ = self._register(status=403, body={"message": "exists"})
        self.assertEqual(result["verdict"], "rejected")
        self.assertIn("403", result["reason"])

    def test_a_2xx_failure_body_is_not_called_success(self):
        result, _ = self._register(status=200, body={"success": False})
        self.assertEqual(result["verdict"], "rejected")

    def test_out_of_scope_signup_is_refused_before_a_request(self):
        server, seen = _server()
        self.addCleanup(server.server_close)
        self.addCleanup(server.shutdown)
        with self.assertRaises(account_setup.RegistrationError):
            account_setup.register(
                self.project, f"http://192.0.2.1:{server.server_port}/signup",
                {"email": "a@example.test"}, PASSWORD)
        self.assertEqual(seen["posts"], 0)

    def test_the_password_cannot_be_supplied_as_a_normal_field(self):
        with self.assertRaises(account_setup.RegistrationError):
            account_setup.register(
                self.project, "http://127.0.0.1:1/signup",
                {"email": "a@example.test", "password": PASSWORD}, PASSWORD)


class AccountSetupCliTests(ProjectCase):
    def test_there_is_no_password_flag_in_argv(self):
        from app.cli import build_parser
        with self.assertRaises(SystemExit):
            build_parser().parse_args(
                ["--target", "x", "--signup-pass", "secret"])

    def test_the_password_comes_from_the_environment(self):
        import os
        from app.cli import _signup_password
        os.environ["UDJAT_TEST_SIGNUP_PW"] = PASSWORD
        self.addCleanup(os.environ.pop, "UDJAT_TEST_SIGNUP_PW", None)
        args = type("A", (), {"signup_pass_env": "UDJAT_TEST_SIGNUP_PW",
                              "signup_pass_file": None})()
        self.assertEqual(_signup_password(args), PASSWORD)

    def test_secret_looking_fields_are_refused(self):
        from app.cli import _signup_fields
        with self.assertRaises(ValueError):
            _signup_fields(["email=a@example.test", "password=oops"], "password")

    def test_confirmation_is_required(self):
        from app.cli import build_parser
        args = build_parser().parse_args(
            ["--target", "example.test", "--signup-url",
             "http://127.0.0.1/signup", "--signup-field", "email=a@example.test"])
        self.assertFalse(args.signup_confirm)


if __name__ == "__main__":
    unittest.main()
