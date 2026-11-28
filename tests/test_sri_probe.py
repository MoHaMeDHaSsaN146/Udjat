"""SRI: a cross-origin script without integrity is the finding."""
from __future__ import annotations

import http.server
import threading
import unittest
import urllib.request

from app.capabilities import sri_probe as module
from app.capabilities.base import Context


class Handler(http.server.BaseHTTPRequestHandler):
    mode = "bare"

    def log_message(self, *args):
        pass

    def do_GET(self):  # noqa: N802
        if Handler.mode == "bare":
            body = '<html><script src="https://cdn.test/lib.js"></script></html>'
        elif Handler.mode == "preload":
            body = ('<html><link rel="preload" as="script" '
                    'href="https://cdn.test/app.js"></html>')
        elif Handler.mode == "modulepreload":
            body = ('<html><link rel="modulepreload" '
                    'href="https://cdn.test/mod.js"></html>')
        elif Handler.mode == "preload_image":
            body = ('<html><link rel="preload" as="image" '
                    'href="https://cdn.test/hero.png"></html>')
        elif Handler.mode == "hashed":
            body = ('<html><script src="https://cdn.test/lib.js" '
                    'integrity="sha384-abc" crossorigin></script></html>')
        else:
            body = '<html><script src="/local.js"></script></html>'
        raw = body.encode()
        self.send_response(200)
        self.send_header("Content-Type", "text/html")
        self.send_header("Content-Length", str(len(raw)))
        self.end_headers()
        self.wfile.write(raw)


class SriTests(unittest.TestCase):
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

    def test_a_bare_cdn_script_is_a_candidate(self):
        result = self._run("bare")
        self.assertEqual(result.verdict, "candidate", result.evidence)
        self.assertIn("cdn.test", result.raw["hosts"])

    def test_an_integrity_hash_is_negative(self):
        self.assertEqual(self._run("hashed").verdict, "negative")

    def test_a_same_origin_script_is_negative(self):
        self.assertEqual(self._run("local").verdict, "negative")

    def test_a_preloaded_cross_origin_script_is_a_candidate(self):
        # rel=preload as=script still executes later; the missing integrity
        # hash is the same edge-case the lab recorded for the stylesheet form.
        result = self._run("preload")
        self.assertEqual(result.verdict, "candidate", result.evidence)

    def test_a_modulepreload_without_integrity_is_a_candidate(self):
        result = self._run("modulepreload")
        self.assertEqual(result.verdict, "candidate", result.evidence)

    def test_a_preloaded_image_is_not_judged(self):
        # An image is not code: a missing integrity hash there is not this claim.
        self.assertEqual(self._run("preload_image").verdict, "negative")


if __name__ == "__main__":
    unittest.main()
