"""Text interpolation: the lookup value appears and the literal disappears."""
from __future__ import annotations

import datetime
import http.server
import threading
import unittest
import urllib.parse
import urllib.request

from app.capabilities import text_interpolation_probe as module
from app.capabilities.base import Context


class Handler(http.server.BaseHTTPRequestHandler):
    mode = "interp"

    def log_message(self, *args):
        pass

    def do_GET(self):  # noqa: N802
        query = urllib.parse.parse_qs(urllib.parse.urlsplit(self.path).query)
        value = query.get("q", [""])[0]
        second = query.get("name", [""])[0]
        if Handler.mode == "interp" and value == "${date:yyyy}":
            body = "year: " + str(datetime.datetime.now().year)
        elif Handler.mode == "interp_second" and second == "${date:yyyy}":
            # Only the SECOND parameter reaches the interpolator; the first is
            # echoed. Trying one parameter only would call this negative.
            body = "year: " + str(datetime.datetime.now().year)
        else:
            body = "echo: " + value + second
        raw = body.encode()
        self.send_response(200)
        self.send_header("Content-Length", str(len(raw)))
        self.end_headers()
        self.wfile.write(raw)


class InterpTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        threading.Thread(target=cls.server.serve_forever, daemon=True).start()
        cls.base = f"http://127.0.0.1:{cls.server.server_port}/s?q=x"

    @classmethod
    def tearDownClass(cls):
        cls.server.shutdown()
        cls.server.server_close()

    def _run(self, mode):
        Handler.mode = mode
        return module.run(Context(self.base, opener=urllib.request.urlopen))[0]

    def test_an_evaluated_lookup_is_a_candidate(self):
        result = self._run("interp")
        self.assertEqual(result.verdict, "candidate", result.evidence)

    def test_a_reflected_literal_is_negative(self):
        self.assertEqual(self._run("echo").verdict, "negative")

    def test_a_second_parameter_is_probed(self):
        ctx = Context(self.base + "&name=y", opener=urllib.request.urlopen)
        Handler.mode = "interp_second"
        result = module.run(ctx)[0]
        self.assertEqual(result.verdict, "candidate", result.evidence)

    def test_no_parameter_is_blocked(self):
        ctx = Context("http://127.0.0.1:9/", opener=urllib.request.urlopen)
        self.assertEqual(module.run(ctx)[0].verdict, "blocked")


if __name__ == "__main__":
    unittest.main()
