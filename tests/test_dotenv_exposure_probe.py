"""A public .env is proven by key names, never by copying the values."""
from __future__ import annotations

import http.server
import threading
import unittest
import urllib.request

from app.capabilities import dotenv_exposure_probe as module
from app.capabilities.base import Context


class Handler(http.server.BaseHTTPRequestHandler):
    mode = "exposed"

    def log_message(self, *args):
        pass

    def do_GET(self):  # noqa: N802
        if Handler.mode == "exposed" and self.path.startswith("/.env"):
            status, body = 200, "APP_KEY=base64:AAAA\nDB_PASSWORD=hunter2\nDB_HOST=db\n"
        elif Handler.mode == "symfony" and self.path.startswith("/.env"):
            status, body = 200, ("APP_ENV=prod\nAPP_SECRET=udjat-secret\n"
                                 "DATABASE_URL=mysql://app:pass@db/app\n")
        elif Handler.mode == "html" and self.path.startswith("/.env"):
            status, body = 200, "<html>welcome</html>"
        else:
            status, body = 404, "not found"
        raw = body.encode()
        self.send_response(status)
        self.send_header("Content-Length", str(len(raw)))
        self.end_headers()
        self.wfile.write(raw)


class DotenvTests(unittest.TestCase):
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

    def test_an_exposed_env_is_confirmed_with_key_names(self):
        result = self._run("exposed")
        self.assertEqual(result.verdict, "confirmed", result.evidence)
        self.assertIn("APP_KEY", result.raw["keys"])
        self.assertNotIn("hunter2", result.evidence)

    def test_symfony_keys_are_recognised(self):
        result = self._run("symfony")
        self.assertEqual(result.verdict, "confirmed", result.evidence)
        self.assertIn("APP_SECRET", result.raw["keys"])
        self.assertIn("DATABASE_URL", result.raw["keys"])

    def test_an_html_answer_is_negative(self):
        self.assertEqual(self._run("html").verdict, "negative")

    def test_a_404_is_negative(self):
        self.assertEqual(self._run("missing").verdict, "negative")


if __name__ == "__main__":
    unittest.main()
