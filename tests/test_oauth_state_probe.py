"""OAuth: an authorize request the page publishes is judged by the shared review."""
from __future__ import annotations

import http.server
import threading
import unittest
import urllib.request

from app.capabilities import oauth_state_probe as module
from app.capabilities.base import Context


class Handler(http.server.BaseHTTPRequestHandler):
    mode = "unbound"

    def log_message(self, *args):
        pass

    def do_GET(self):  # noqa: N802
        if Handler.mode == "unbound":
            body = ('<html><a href="/auth/authorize?response_type=code'
                    '&client_id=demo&redirect_uri=https://app.example/cb">'
                    'sign in</a></html>')
        elif Handler.mode == "form":
            body = ('<html><form action="/auth/authorize?response_type=code'
                    '&client_id=demo"><button>go</button></form></html>')
        elif Handler.mode == "bound":
            body = ('<html><a href="/auth/authorize?response_type=code'
                    '&client_id=demo&state=abc&code_challenge=xyz'
                    '&redirect_uri=https://app.example/cb">sign in</a></html>')
        else:
            body = "<html><p>no oauth here</p></html>"
        raw = body.encode()
        self.send_response(200)
        self.send_header("Content-Type", "text/html")
        self.send_header("Content-Length", str(len(raw)))
        self.end_headers()
        self.wfile.write(raw)


class OAuthStateTests(unittest.TestCase):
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

    def test_a_link_without_state_is_a_candidate(self):
        result = self._run("unbound")
        self.assertEqual(result.verdict, "candidate", result.evidence)
        self.assertIn("no state parameter", " ".join(result.raw["problems"]))

    def test_a_form_action_is_found_too(self):
        result = self._run("form")
        self.assertEqual(result.verdict, "candidate", result.evidence)
        self.assertIn("redirect_uri", " ".join(result.raw["problems"]))

    def test_a_bound_request_is_negative(self):
        self.assertEqual(self._run("bound").verdict, "negative")

    def test_a_page_without_oauth_is_negative(self):
        self.assertEqual(self._run("plain").verdict, "negative")

    def test_the_url_is_parsed_and_not_followed(self):
        ctx = Context(self.base, opener=urllib.request.urlopen)
        Handler.mode = "unbound"
        module.run(ctx)
        self.assertEqual(ctx.requests, 1)


if __name__ == "__main__":
    unittest.main()
