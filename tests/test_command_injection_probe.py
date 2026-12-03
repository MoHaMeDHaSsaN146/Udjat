"""Command injection: a shell error is the signal, never an executed command."""
from __future__ import annotations

import http.server
import threading
import unittest
import unittest.mock
import urllib.parse
import urllib.request

from app.capabilities import command_injection_probe as module
from app.capabilities.base import Context

SHELL_ERROR = "sh: 1: Syntax error: Unterminated quoted string"


class Handler(http.server.BaseHTTPRequestHandler):
    mode = "shell"

    def log_message(self, *args):
        pass

    def _send(self, value):
        status, body = 200, "ok"
        if Handler.mode in ("shell", "post-shell") and any(
                token in value for token in ("'", '"', "$(", "`")):
            status, body = 500, SHELL_ERROR
        elif Handler.mode == "echo-app":
            status, body = 200, "template syntax error in widget"
        elif Handler.mode == "clean":
            status, body = 200, "ok"
        raw = body.encode()
        self.send_response(status)
        self.send_header("Content-Type", "text/plain")
        self.send_header("Content-Length", str(len(raw)))
        self.end_headers()
        self.wfile.write(raw)

    def do_GET(self):  # noqa: N802 - http.server contract
        value = urllib.parse.parse_qs(
            urllib.parse.urlsplit(self.path).query).get("cmd", [""])[0]
        self._send(value)

    def do_POST(self):  # noqa: N802 - http.server contract
        length = int(self.headers.get("Content-Length") or 0)
        body = self.rfile.read(length).decode("utf-8", "replace")
        value = urllib.parse.parse_qs(body).get("ip", [""])[0]
        self._send(value)


class CommandInjectionTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        threading.Thread(target=cls.server.serve_forever, daemon=True).start()
        cls.base = f"http://127.0.0.1:{cls.server.server_port}/run?cmd=ping"

    @classmethod
    def tearDownClass(cls):
        cls.server.shutdown()
        cls.server.server_close()

    def _run(self, mode, **kw):
        Handler.mode = mode
        ctx = Context(self.base, opener=urllib.request.urlopen, **kw)
        return module.run(ctx)

    def test_a_shell_error_is_a_candidate(self):
        result = self._run("shell")[0]
        self.assertEqual(result.verdict, "candidate", result.evidence)
        self.assertIn("sh: 1:", result.evidence.lower())
        self.assertEqual(result.raw["parameter"], "cmd")

    def test_a_clean_app_is_negative(self):
        result = self._run("clean")[0]
        self.assertEqual(result.verdict, "negative", result.evidence)

    def test_an_application_error_that_looks_like_a_shell_error_is_not_a_hit(self):
        result = self._run("echo-app")[0]
        self.assertEqual(result.verdict, "negative", result.evidence)

    def test_a_declared_post_form_is_probed_with_the_same_unbalanced_payloads(self):
        Handler.mode = "post-shell"
        ctx = Context(self.base, opener=urllib.request.urlopen,
                      profile={"settings": {"command_method": "POST",
                                            "command_params": ["ip"],
                                            "command_extra": {"Submit": "Submit"}}})
        result = module.run(ctx)[0]
        self.assertEqual(result.verdict, "candidate", result.evidence)
        self.assertIn("method=POST", result.evidence)

    def test_no_parameter_is_blocked(self):
        ctx = Context("http://127.0.0.1:9/", opener=urllib.request.urlopen)
        result = module.run(ctx)[0]
        self.assertEqual(result.verdict, "blocked")
        self.assertIn("No parameter", result.title)

    def test_budget_is_one_baseline_plus_four_payloads(self):
        calls = []
        original = module.Context.get

        def counting(self, url, **kw):
            calls.append(url)
            return original(self, url, **kw)

        Handler.mode = "clean"
        with unittest.mock.patch.object(module.Context, "get", counting):
            module.run(Context(self.base, opener=urllib.request.urlopen))
        self.assertEqual(len(calls), 1 + len(module.PAYLOADS))


if __name__ == "__main__":
    unittest.main()
