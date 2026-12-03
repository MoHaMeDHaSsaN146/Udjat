"""The harmless echo is gated, confirms execution, and rejects reflection."""
from __future__ import annotations

import re
import threading
import unittest
import urllib.request
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlsplit

from app.capabilities import command_echo_probe as module
from app.capabilities.base import Context


class _Handler(BaseHTTPRequestHandler):
    def do_GET(self):  # noqa: N802 - http.server contract
        values = parse_qs(urlsplit(self.path).query)
        value = (values.get("ip") or [""])[0]
        marker = re.search(r"UDJAT_ECHO_[A-Z0-9]+", value)
        if self.path.startswith("/exec") and marker and "echo " in value:
            body = marker.group(0).encode()
        else:
            body = b"ping failed"
        self.send_response(200)
        self.send_header("Content-Type", "text/plain")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, *args):
        pass


class CommandEchoTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.server = ThreadingHTTPServer(("127.0.0.1", 0), _Handler)
        cls.thread = threading.Thread(target=cls.server.serve_forever,
                                      daemon=True)
        cls.thread.start()
        cls.base = f"http://127.0.0.1:{cls.server.server_address[1]}"

    @classmethod
    def tearDownClass(cls):
        cls.server.shutdown()
        cls.server.server_close()

    def context(self, path="/exec", allow=False):
        return Context(
            self.base,
            profile={"settings": {"command_path": path,
                                   "command_params": ["ip"]}},
            opener=urllib.request.urlopen,
            allow_critical=allow,
        )

    def test_without_approval_it_returns_a_dossier_and_sends_nothing(self):
        ctx = self.context()
        result = module.run(ctx)[0]
        self.assertEqual(result.verdict, "dossier")
        self.assertTrue(result.raw["dossier"].startswith(
            "MANUAL VERIFICATION REQUIRED"))
        self.assertEqual(ctx.requests, 0)

    def test_with_approval_the_marker_confirms_execution(self):
        result = module.run(self.context(allow=True))[0]
        self.assertEqual(result.verdict, "confirmed", result.evidence)
        self.assertIn("echo", result.title)
        self.assertEqual(result.raw.get("separator"), ";")

    def test_a_page_that_never_echoes_is_negative(self):
        result = module.run(self.context(path="/noexec", allow=True))[0]
        self.assertEqual(result.verdict, "negative", result.evidence)
        self.assertIn("did not run", result.title)


if __name__ == "__main__":
    unittest.main()
