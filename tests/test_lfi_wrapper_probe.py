"""PHP wrapper read: a base64 blob that decodes to `<?php` is the proof."""
from __future__ import annotations

import base64
import http.server
import threading
import unittest
import unittest.mock
import urllib.parse
import urllib.request

from app.capabilities import lfi_wrapper_probe as module
from app.capabilities.base import Context

SOURCE = base64.b64encode(b"<?php echo 'udjat'; ?>").decode()


class Handler(http.server.BaseHTTPRequestHandler):
    mode = "vulnerable"

    def log_message(self, *args):
        pass

    def do_GET(self):  # noqa: N802 - http.server contract
        value = urllib.parse.parse_qs(
            urllib.parse.urlsplit(self.path).query).get("page", [""])[0]
        body = "<html>home</html>"
        if (Handler.mode == "file-only"
                and value.startswith("file:///etc/passwd")):
            body = "<html>root:x:0:0:root:/root:/bin/bash</html>"
        elif value.startswith("php://filter"):
            if Handler.mode == "vulnerable":
                body = f"<html>{SOURCE}</html>"
            elif Handler.mode == "blob-baseline":
                body = "<html>home</html>"
        elif Handler.mode == "blob-baseline":
            body = f"<html>{SOURCE}</html>"
        raw = body.encode()
        self.send_response(200)
        self.send_header("Content-Type", "text/html")
        self.send_header("Content-Length", str(len(raw)))
        self.end_headers()
        self.wfile.write(raw)


class LfiWrapperTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        threading.Thread(target=cls.server.serve_forever, daemon=True).start()
        cls.base = f"http://127.0.0.1:{cls.server.server_port}/view?page=home"

    @classmethod
    def tearDownClass(cls):
        cls.server.shutdown()
        cls.server.server_close()

    def _run(self, mode):
        Handler.mode = mode
        return module.run(Context(self.base, opener=urllib.request.urlopen))[0]

    def test_a_wrapper_that_returns_source_is_confirmed(self):
        result = self._run("vulnerable")
        self.assertEqual(result.verdict, "confirmed", result.evidence)
        self.assertIn("php source", result.evidence)
        self.assertEqual(result.raw["parameter"], "page")

    def test_a_filtered_wrapper_is_negative(self):
        result = self._run("filtered")
        self.assertEqual(result.verdict, "negative", result.evidence)

    def test_a_baseline_that_already_carries_the_blob_is_not_a_confirmation(self):
        result = self._run("blob-baseline")
        self.assertEqual(result.verdict, "negative", result.evidence)

    def test_a_file_url_read_is_confirmed(self):
        result = self._run("file-only")
        self.assertEqual(result.verdict, "confirmed", result.evidence)
        self.assertIn("file:///etc/passwd", result.raw["payload"])

    def test_no_file_parameter_is_blocked(self):
        ctx = Context("http://127.0.0.1:9/", opener=urllib.request.urlopen)
        result = module.run(ctx)[0]
        self.assertEqual(result.verdict, "blocked")
        self.assertIn("file-shaped", result.title)

    def test_a_profile_can_name_a_resource_that_is_not_the_self_including_script(self):
        calls = []
        original = module.Context.get

        def counting(self, url, **kw):
            calls.append(url)
            return original(self, url, **kw)

        with unittest.mock.patch.object(module.Context, "get", counting):
            ctx = Context(self.base, opener=urllib.request.urlopen,
                          profile={"settings": {"file_resource": "include.php"}})
            module.run(ctx)
        self.assertTrue(calls)
        wrappers = [url for url in calls if "php%3A" in url or "php://" in url]
        self.assertTrue(all("include" in url for url in wrappers), calls)
        self.assertFalse(any("index.php" in url for url in calls))

    def test_budget_is_one_baseline_plus_three_wrappers(self):
        calls = []
        original = module.Context.get

        def counting(self, url, **kw):
            calls.append(url)
            return original(self, url, **kw)

        with unittest.mock.patch.object(module.Context, "get", counting):
            self._run("filtered")  # no confirmation, so every wrapper is tried
        self.assertEqual(len(calls), 6)


if __name__ == "__main__":
    unittest.main()
