"""Lockfile exposure: package names are the evidence, not the file body."""
from __future__ import annotations

import http.server
import threading
import unittest
import urllib.request

from app.capabilities import lockfile_exposure_probe as module
from app.capabilities.base import Context


class Handler(http.server.BaseHTTPRequestHandler):
    mode = "composer"

    def log_message(self, *args):
        pass

    def do_GET(self):  # noqa: N802
        if Handler.mode == "composer" and self.path == "/composer.lock":
            status, body = 200, '{"packages":[{"name":"monolog/monolog"},{"name":"guzzlehttp/guzzle"}]}'
        elif Handler.mode == "yarn" and self.path == "/yarn.lock":
            status, body = 200, '"lodash@^4.17.0":\n  version "4.17.20"\n'
        elif Handler.mode == "html":
            status, body = 200, "<html>welcome</html>"
        else:
            status, body = 404, "not found"
        raw = body.encode()
        self.send_response(status)
        self.send_header("Content-Length", str(len(raw)))
        self.end_headers()
        self.wfile.write(raw)


class LockfileTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        threading.Thread(target=cls.server.serve_forever, daemon=True).start()
        cls.base = f"http://127.0.0.1:{cls.server.server_port}/"

    @classmethod
    def tearDownClass(cls):
        cls.server.shutdown()
        cls.server.server_close()

    def _run(self, mode):
        Handler.mode = mode
        return module.run(Context(self.base, opener=urllib.request.urlopen))[0]

    def test_a_served_composer_lock_is_a_candidate(self):
        result = self._run("composer")
        self.assertEqual(result.verdict, "candidate", result.evidence)
        self.assertIn("monolog/monolog", result.raw["packages"])

    def test_a_yarn_lock_is_a_candidate(self):
        self.assertEqual(self._run("yarn").verdict, "candidate")

    def test_an_html_answer_is_negative(self):
        self.assertEqual(self._run("html").verdict, "negative")


if __name__ == "__main__":
    unittest.main()
