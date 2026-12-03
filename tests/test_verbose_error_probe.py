"""Verbose errors: a full trace, a single marker, and a generic answer."""
from __future__ import annotations

import http.server
import threading
import unittest
import urllib.request

from app.capabilities import verbose_error_probe as module
from app.capabilities.base import Context

TRACE = ("Traceback (most recent call last):\n"
         "  File \"/var/www/app/views.py\", line 42\n"
         "ValueError: invalid literal")


class Handler(http.server.BaseHTTPRequestHandler):
    session_id = ""

    def log_message(self, *args):
        pass

    def do_POST(self):  # noqa: N802 - http.server contract
        length = int(self.headers.get("Content-Length") or 0)
        body = self.rfile.read(length).decode("utf-8", "replace")
        from urllib.parse import parse_qs
        Handler.session_id = parse_qs(body).get("id", [""])[0]
        raw = b"ok"
        self.send_response(200)
        self.send_header("Content-Type", "text/plain")
        self.send_header("Content-Length", str(len(raw)))
        self.end_headers()
        self.wfile.write(raw)

    def do_GET(self):  # noqa: N802 - http.server contract
        path, _, query = self.path.partition("?")
        status, body = 200, "ok"
        if path == "/primed":
            from urllib.parse import parse_qs
            value = parse_qs(query).get("id", [""])[0]
            if value == "'" and Handler.session_id == value:
                status, body = 500, "Something went wrong"
            else:
                status, body = 200, "ok"
        if path == "/trace" and query:
            status, body = 500, TRACE
        elif path == "/single" and query:
            status, body = 500, "Warning: mysql error near 'x'"
        elif path == "/ora" and query:
            status, body = 500, "ORA-01756: quoted string not properly terminated"
        elif path == "/mssql" and query:
            status, body = 500, ("Unclosed quotation mark after the "
                                 "character string ''.<br>"
                                 "Incorrect syntax near ''.")
        elif path == "/generic":
            status, body = 400, '{"error":"bad request","id":"abc"}'
        elif path == "/custom" and query:
            status, body = 500, "Something went wrong"
        elif path == "/custom-baseline":
            status, body = 200, "Something went wrong"
        raw = body.encode()
        self.send_response(status)
        self.send_header("Content-Type", "text/html")
        self.send_header("Content-Length", str(len(raw)))
        self.end_headers()
        self.wfile.write(raw)


class VerboseErrorTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        threading.Thread(target=cls.server.serve_forever, daemon=True).start()
        cls.base = f"http://127.0.0.1:{cls.server.server_port}"

    @classmethod
    def tearDownClass(cls):
        cls.server.shutdown()
        cls.server.server_close()

    def verdict(self, path):
        ctx = Context(self.base,
                      profile={"routes": {"verbose_error": path}},
                      opener=urllib.request.urlopen)
        return module.run(ctx)[0]

    def test_a_full_trace_is_confirmed(self):
        result = self.verdict("/trace")
        self.assertEqual(result.verdict, "confirmed", result.evidence)
        self.assertIn("stack trace", result.title.lower())

    def test_one_marker_is_a_candidate(self):
        result = self.verdict("/single")
        self.assertEqual(result.verdict, "candidate", result.evidence)

    def test_a_generic_error_is_negative(self):
        result = self.verdict("/generic")
        self.assertEqual(result.verdict, "negative", result.evidence)

    def test_the_quote_shape_is_actually_sent(self):
        calls = []
        original = module.Context.get

        def counting(self, url, **kw):
            calls.append(url)
            return original(self, url, **kw)

        import unittest.mock
        with unittest.mock.patch.object(module.Context, "get", counting):
            self.verdict("/generic")
        self.assertTrue(any("%27" in url for url in calls), calls)

    def test_a_profile_marker_can_name_a_target_error_page(self):
        ctx = Context(self.base,
                      profile={"routes": {"verbose_error": "/custom"},
                               "settings": {"error_markers":
                                            ["something went wrong"]}},
                      opener=urllib.request.urlopen)
        result = module.run(ctx)[0]
        self.assertEqual(result.verdict, "candidate", result.evidence)
        self.assertIn("something went wrong", result.raw["markers"])

    def test_a_session_primed_page_uses_the_generic_prepare_hook(self):
        Handler.session_id = ""
        ctx = Context(
            self.base,
            profile={"routes": {"verbose_error": "/primed"},
                     "settings": {"error_markers": ["something went wrong"],
                                  "error_min_markers": 1,
                                  "verbose_prepare": [{
                                      "path": "/session",
                                      "params": {"id": "{value}"}}]}},
            opener=urllib.request.urlopen)
        result = module.run(ctx)[0]
        self.assertEqual(result.verdict, "confirmed", result.evidence)
        self.assertIn("threshold=1", result.evidence)

    def test_the_same_page_without_prepare_is_negative(self):
        Handler.session_id = ""
        ctx = Context(
            self.base,
            profile={"routes": {"verbose_error": "/primed"},
                     "settings": {"error_markers": ["something went wrong"],
                                  "error_min_markers": 1}},
            opener=urllib.request.urlopen)
        self.assertEqual(module.run(ctx)[0].verdict, "negative")

    def test_a_profile_marker_is_not_read_without_the_profile(self):
        result = self.verdict("/custom")
        self.assertEqual(result.verdict, "negative", result.evidence)

    def test_a_marker_already_in_the_baseline_cannot_confirm(self):
        ctx = Context(self.base,
                      profile={"routes": {"verbose_error": "/custom-baseline"},
                               "settings": {"error_markers":
                                            ["something went wrong"]}},
                      opener=urllib.request.urlopen)
        result = module.run(ctx)[0]
        self.assertEqual(result.verdict, "negative", result.evidence)

    def test_without_a_route_it_refuses(self):
        ctx = Context(self.base, routes=[], opener=urllib.request.urlopen)
        self.assertEqual(module.run(ctx)[0].verdict, "blocked")

    def test_one_engine_phrase_names_the_engine(self):
        """A single Oracle code is a candidate, and the evidence says which."""
        result = self.verdict("/ora")
        self.assertEqual(result.verdict, "candidate", result.evidence)
        self.assertEqual(result.raw.get("dbms"), "oracle")
        self.assertIn("dbms=oracle", result.evidence)

    def test_two_engine_phrases_confirm_and_name_the_engine(self):
        result = self.verdict("/mssql")
        self.assertEqual(result.verdict, "confirmed", result.evidence)
        self.assertEqual(result.raw.get("dbms"), "mssql")

    def test_engine_phrases_are_transcribed_not_invented(self):
        """Every phrase below is copied from the PayloadsAllTheThings table."""
        for phrase in ("you have an error in your sql syntax",
                       "unterminated quoted string",
                       "unclosed quotation mark after the character string",
                       "incorrect syntax near",
                       "ora-01756",
                       "ora-00933",
                       "unrecognized token:",
                       "db2 sql error"):
            self.assertIn(phrase, module.MARKERS, phrase)

    def test_the_jet_phrases_come_from_the_access_page(self):
        # HackTricks, MS Access SQL injection: the engine names itself.
        for phrase in ("microsoft jet database engine",
                       "data type mismatch in criteria expression",
                       "syntax error (missing operator) in query expression"):
            self.assertIn(phrase, module.MARKERS, phrase)

    def test_a_marker_counted_once_cannot_confirm_by_itself(self):
        """De-duplication matters: one banner must not read as two markers."""
        self.assertEqual(len(module.MARKERS), len(set(module.MARKERS)))


if __name__ == "__main__":
    unittest.main()
