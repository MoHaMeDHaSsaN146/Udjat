"""ORM injection: the parser's own error is the signal, never a valid clause."""
from __future__ import annotations

import http.server
import threading
import unittest
import urllib.parse
import urllib.request

from app.capabilities import orm_injection_probe as module
from app.capabilities.base import Context

ERROR = "org.hibernate.QuerySyntaxException: unexpected token: '"
DJANGO = ("django.core.exceptions.FieldError: Cannot resolve keyword "
          "'udjat' into field. Choices are: id, email")
POSTGREST = ('{"code":"PGRST100","message":"failed to parse filter '
             '(line 1, column 8)"}')


class Handler(http.server.BaseHTTPRequestHandler):
    mode = "orm"

    def log_message(self, *args):
        pass

    def do_GET(self):  # noqa: N802
        value = urllib.parse.parse_qs(
            urllib.parse.urlsplit(self.path).query).get("q", [""])[0]
        if Handler.mode == "orm" and "'" in value:
            status, body = 500, ERROR
        elif Handler.mode == "postgrest" and "'" in value:
            status, body = 400, POSTGREST
        elif Handler.mode == "django" and "'" in value:
            status, body = 500, DJANGO
        elif Handler.mode == "plain" and "'" in value:
            status, body = 500, "SQL syntax error near '"
        else:
            status, body = 200, "ok"
        raw = body.encode()
        self.send_response(status)
        self.send_header("Content-Length", str(len(raw)))
        self.end_headers()
        self.wfile.write(raw)


class OrmInjectionTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        threading.Thread(target=cls.server.serve_forever, daemon=True).start()
        cls.base = f"http://127.0.0.1:{cls.server.server_port}/search?q=x"

    @classmethod
    def tearDownClass(cls):
        cls.server.shutdown()
        cls.server.server_close()

    def _run(self, mode):
        Handler.mode = mode
        return module.run(Context(self.base, opener=urllib.request.urlopen))[0]

    def test_an_orm_parser_error_is_a_candidate(self):
        result = self._run("orm")
        self.assertEqual(result.verdict, "candidate", result.evidence)
        self.assertIn("hibernate", result.evidence.lower())

    def test_a_django_field_error_is_a_candidate(self):
        result = self._run("django")
        self.assertEqual(result.verdict, "candidate", result.evidence)
        self.assertIn("django", result.evidence.lower())

    def test_a_postgrest_filter_error_is_a_candidate(self):
        result = self._run("postgrest")
        self.assertEqual(result.verdict, "candidate", result.evidence)
        self.assertIn("pgrst", result.evidence.lower())

    def test_a_plain_sql_error_is_not_an_orm_error(self):
        self.assertEqual(self._run("plain").verdict, "negative")

    def test_no_parameter_is_blocked(self):
        ctx = Context("http://127.0.0.1:9/", opener=urllib.request.urlopen)
        self.assertEqual(module.run(ctx)[0].verdict, "blocked")


if __name__ == "__main__":
    unittest.main()
