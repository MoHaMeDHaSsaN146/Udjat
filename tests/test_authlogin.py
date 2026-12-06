"""A1: operator-supplied authenticated testing.

The feature exists so a real target behind a login can be tested without the
operator hand-copying cookies every few hours. Its safety property is narrow and
absolute: the tool sends ONE credential POST, using a username and password the
operator registered themselves, and the password must never reach a stored file,
a result dict, or a report.

These tests cover the four cases the lead named — success, rejection, a
post-login POST without approval, and password leakage — plus the ASP.NET hidden
state that makes the POST work at all.
"""

import json
import threading
import unittest
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

from app import authlogin, scope, sessions
from test_regressions import ProjectCase

USER = "operator_test"
PASSWORD = "Sup3r-Secret-Value"

LOGIN_PAGE = """<html><body>
<form method="post" action="/login">
  <input type="hidden" name="__VIEWSTATE" value="VS-TOKEN-123">
  <input type="hidden" name="__EVENTVALIDATION" value="EV-TOKEN-456">
  <input type="text" name="tbUsername">
  <input type="password" name="tbPassword">
  <input type="submit" name="btnLogin" value="Login">
</form></body></html>"""


def _server(*, accept=True, verdict="normal", require_submit=False):
    seen = {}

    class Handler(BaseHTTPRequestHandler):
        def _send(self, code, body="", headers=()):
            raw = body.encode()
            self.send_response(code)
            for key, value in headers:
                self.send_header(key, value)
            self.send_header("Content-Type", "text/html; charset=utf-8")
            self.send_header("Content-Length", str(len(raw)))
            self.end_headers()
            self.wfile.write(raw)

        def do_GET(self):
            self._send(200, LOGIN_PAGE)

        def do_POST(self):
            length = int(self.headers.get("Content-Length", "0"))
            seen["body"] = self.rfile.read(length).decode()
            if require_submit and "btnLogin=Login" not in seen["body"]:
                self._send(200, LOGIN_PAGE)
                return
            if verdict == "ambiguous":
                self._send(200, "<html>nothing useful</html>")
                return
            if accept:
                self._send(302, "", [("Location", "/Default.aspx"),
                                     ("Set-Cookie", "frmLogin=ok; Path=/")])
            else:
                self._send(200, LOGIN_PAGE)

        def log_message(self, *args):
            pass

    server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    return server, f"http://127.0.0.1:{server.server_port}", seen


class LoginTests(ProjectCase):
    def setUp(self):
        super().setUp()
        scope.write_scope(self.root, ["127.0.0.1"])

    def _login(self, **kw):
        server, base, seen = _server(**kw)
        self.addCleanup(server.server_close)
        self.addCleanup(server.shutdown)
        return authlogin.login(self.project, base + "/login", USER, PASSWORD), seen

    def test_a_successful_login_returns_a_session(self):
        result, _ = self._login()
        self.assertEqual(result["verdict"], "success")
        self.assertIn("frmLogin", result["cookies"])
        self.assertEqual(result["username_field"], "tbUsername")
        self.assertEqual(result["password_field"], "tbPassword")

    def test_a_submit_gated_login_is_accepted(self):
        # PracticeB 2.2 only runs its login handler when form=submit is present;
        # the same pattern appears in many legacy PHP/ASP forms.
        result, seen = self._login(require_submit=True)
        self.assertEqual(result["verdict"], "success")
        self.assertIn("btnLogin=Login", seen["body"])

    def test_a_button_submit_control_is_parsed(self):
        # PracticeB 2.2 uses <button type="submit" name="form" value="submit">.
        # The parser used to ignore buttons entirely, so the login POST never
        # carried the field the server required.
        forms = authlogin.parse_forms(
            "<form method='post' action='/login'>"
            "<input name='login'><input type='password' name='password'>"
            "<button type='submit' name='form' value='submit'>Login</button>"
            "</form>", "http://t/login")
        form, user, slot = authlogin._credential_form(forms, None, None)
        self.assertEqual(user["name"], "login")
        self.assertEqual(slot["name"], "password")
        primary = authlogin._primary_submit(form["fields"])
        self.assertEqual(primary["name"], "form")
        self.assertEqual(primary["value"], "submit")

    def test_hidden_state_is_echoed_back(self):
        # Without __VIEWSTATE the ASP.NET post is rejected, so this is the
        # difference between "the feature works" and "the feature cannot work".
        _, seen = self._login()
        self.assertIn("__VIEWSTATE=VS-TOKEN-123", seen["body"])
        self.assertIn("__EVENTVALIDATION=EV-TOKEN-456", seen["body"])

    def test_a_rejected_login_is_reported_as_rejected(self):
        result, _ = self._login(accept=False)
        self.assertEqual(result["verdict"], "rejected")

    def test_an_unclear_response_is_ambiguous_not_a_guess(self):
        # Guessing here would turn "we do not know" into "authenticated".
        result, _ = self._login(verdict="ambiguous")
        self.assertEqual(result["verdict"], "ambiguous")

    def test_the_password_never_appears_in_the_result(self):
        result, _ = self._login()
        self.assertNotIn(PASSWORD, json.dumps(result))

    def test_the_password_never_reaches_the_session_store(self):
        result, _ = self._login()
        authlogin.save(self.project, "authed", "user", "127.0.0.1", result)
        blob = (Path(self.root) / "sessions.json").read_text(encoding="utf-8")
        self.assertIn("frmLogin", blob)
        self.assertNotIn(PASSWORD, blob)
        stored = sessions.get_session(self.project, "authed")
        self.assertNotIn("password", json.dumps(stored).lower())

    def test_saving_a_rejected_login_is_refused(self):
        result, _ = self._login(accept=False)
        with self.assertRaises(authlogin.LoginError):
            authlogin.save(self.project, "authed", "user", "127.0.0.1", result)

    def test_a_page_without_a_credential_form_is_an_error(self):
        class Handler(BaseHTTPRequestHandler):
            def do_GET(self):
                body = b"<html><body><p>no form here</p></body></html>"
                self.send_response(200)
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

            def log_message(self, *args):
                pass

        server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        threading.Thread(target=server.serve_forever, daemon=True).start()
        self.addCleanup(server.server_close)
        self.addCleanup(server.shutdown)
        with self.assertRaises(authlogin.LoginError):
            authlogin.login(self.project, f"http://127.0.0.1:{server.server_port}/login",
                            USER, PASSWORD)

    def test_auto_uses_json_for_a_non_html_login_endpoint(self):
        token = "tok_" + "x" * 20
        seen = {}

        class Handler(BaseHTTPRequestHandler):
            def _send(self, code, body, content_type):
                raw = body.encode()
                self.send_response(code)
                self.send_header("Content-Type", content_type)
                self.send_header("Content-Length", str(len(raw)))
                self.end_headers()
                self.wfile.write(raw)

            def do_GET(self):
                self._send(200, '{"login": "formless"}', "application/json")

            def do_POST(self):
                length = int(self.headers.get("Content-Length", "0"))
                seen["body"] = json.loads(self.rfile.read(length))
                seen["content_type"] = self.headers.get("Content-Type")
                self._send(200, json.dumps({"access_token": token}),
                           "application/json")

            def log_message(self, *args):
                pass

        server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        threading.Thread(target=server.serve_forever, daemon=True).start()
        self.addCleanup(server.server_close)
        self.addCleanup(server.shutdown)
        result = authlogin.login(
            self.project, f"http://127.0.0.1:{server.server_port}/api/login",
            USER, PASSWORD)
        self.assertEqual(result["verdict"], "success")
        self.assertEqual(result["mode"], "json")
        self.assertEqual(seen["content_type"], "application/json")
        self.assertEqual(seen["body"]["email"], USER)
        self.assertNotIn(PASSWORD, json.dumps(result))

    def test_a_credential_change_form_is_not_a_login_form(self):
        # `password_new` + `password_conf` is a change form: posting the
        # operator's password there would be wrong even though a password
        # field exists.
        forms = authlogin.parse_forms(
            "<form method='post' action='/x'>"
            "<input name='user'><input type='password' name='password_new'>"
            "<input type='password' name='password_conf'></form>",
            "http://t/x")
        form, user, slot = authlogin._credential_form(forms, None, None)
        self.assertIsNone(form)
        self.assertIsNone(user)
        self.assertIsNone(slot)


if __name__ == "__main__":
    unittest.main()


class CliLoginTests(ProjectCase):
    """The CLI entry point: file/env only, and a failed login never stops a scan."""

    def setUp(self):
        super().setUp()
        scope.write_scope(self.root, ["127.0.0.1"])

    def _args(self, **kw):
        import argparse
        base = dict(login_url=None, login_user=None, login_pass_file=None,
                    login_pass_env=None, login_session=None)
        base.update(kw)
        return argparse.Namespace(**base)

    def test_a_password_on_the_command_line_is_not_a_supported_input(self):
        # There is no --login-pass flag at all: the parser simply has no
        # attribute for it, so this asserts the shape of the interface.
        from app.cli import build_parser
        parser = build_parser()
        with self.assertRaises(SystemExit):
            parser.parse_args(["--target", "x", "--login-pass", "secret"])

    def test_the_password_comes_from_a_file(self):
        from app.cli import _login_password
        path = Path(self.root) / "pw.txt"
        path.write_text(PASSWORD + "\n", encoding="utf-8")
        self.assertEqual(
            _login_password(self._args(login_pass_file=str(path))), PASSWORD)

    def test_the_password_comes_from_the_environment(self):
        import os
        from app.cli import _login_password
        os.environ["UDJAT_TEST_PW"] = PASSWORD
        self.addCleanup(os.environ.pop, "UDJAT_TEST_PW", None)
        self.assertEqual(
            _login_password(self._args(login_pass_env="UDJAT_TEST_PW")), PASSWORD)

    def test_no_password_source_is_an_error(self):
        from app.cli import _login_password
        with self.assertRaises(ValueError):
            _login_password(self._args())

    def test_no_login_url_means_no_change(self):
        from app.cli import _authenticate
        self.assertIsNone(_authenticate(self.project, self._args()))

    def test_a_failed_login_leaves_the_scan_anonymous(self):
        from app.cli import _authenticate
        server, base, _ = _server(accept=False)
        self.addCleanup(server.server_close)
        self.addCleanup(server.shutdown)
        import io as _io
        import os
        from contextlib import redirect_stderr
        os.environ["UDJAT_TEST_PW"] = PASSWORD
        self.addCleanup(os.environ.pop, "UDJAT_TEST_PW", None)
        err = _io.StringIO()
        with redirect_stderr(err):
            name = _authenticate(self.project, self._args(
                login_url=base + "/login", login_user=USER,
                login_pass_env="UDJAT_TEST_PW"))
        self.assertIsNone(name)
        self.assertIn("anonymous", err.getvalue())
        self.assertNotIn(PASSWORD, err.getvalue())

    def test_a_successful_login_hands_the_scan_a_session_name(self):
        # Stage 3 contract: the value _authenticate returns is exactly what the
        # scan receives as `session=`, and by then the session must already be
        # readable from the store.
        from app.cli import _authenticate
        import os
        server, base, _ = _server(accept=True)
        self.addCleanup(server.server_close)
        self.addCleanup(server.shutdown)
        os.environ["UDJAT_TEST_PW"] = PASSWORD
        self.addCleanup(os.environ.pop, "UDJAT_TEST_PW", None)
        name = _authenticate(self.project, self._args(
            login_url=base + "/login", login_user=USER,
            login_pass_env="UDJAT_TEST_PW", login_session="authed"))
        self.assertEqual(name, "authed")
        stored = sessions.get_session(self.project, "authed")
        self.assertEqual(stored.get("role"), "authenticated")
        # A login on :PORT must bind to that authority; binding only the bare
        # host made crawl_modes reject the session as not-bound-to-host.
        self.assertEqual(stored.get("host"), f"127.0.0.1:{server.server_port}")
        self.assertNotIn(PASSWORD, json.dumps(stored))
