"""CSP execution: a same-origin JSONP script runs, while no CSP is negative."""
from __future__ import annotations

import importlib.util
import threading
import unittest
import urllib.parse
import urllib.request
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

from app.capabilities import csp_execution_probe as module
from app.capabilities.base import Context

PAGE = """<html><body>
<form method="post" action="/csp"><input name="include"></form>
</body></html>"""


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _reply(self, body: str, status: int = 200,
               content_type: str = "text/html", csp: str = "") -> None:
        raw = body.encode()
        self.send_response(status)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(raw)))
        if csp:
            self.send_header("Content-Security-Policy", csp)
        self.end_headers()
        self.wfile.write(raw)

    def _jsonp(self, content_type: str = "application/javascript") -> None:
        callback = urllib.parse.parse_qs(
            urllib.parse.urlsplit(self.path).query).get("callback", [""])[0]
        self._reply(f"{callback}({{\"ok\":true}})", content_type=content_type)

    def do_GET(self):  # noqa: N802 - http.server contract
        path = urllib.parse.urlsplit(self.path).path
        if path == "/jsonp":
            self._jsonp()
            return
        if path == "/json":
            # A JSONP endpoint may label its executable body application/json.
            self._jsonp(content_type="application/json")
            return
        if path == "/fixed":
            self._reply("solve({\"ok\":true})",
                        content_type="application/javascript")
            return
        if path in ("/csp", "/inline"):
            csp = ("script-src 'unsafe-inline'" if path == "/inline"
                   else "script-src 'self'")
            self._reply(PAGE, csp=csp)
            return
        if path == "/nocsp":
            self._reply(PAGE)
            return
        self._reply("not found", 404)

    def do_POST(self):  # noqa: N802 - http.server contract
        length = int(self.headers.get("Content-Length") or 0)
        body = self.rfile.read(length).decode("utf-8", "replace")
        value = urllib.parse.parse_qs(body).get("include", [""])[0]
        path = urllib.parse.urlsplit(self.path).path
        if path == "/inline":
            self._reply(f"<html><body>{value}</body></html>",
                        csp="script-src 'unsafe-inline'")
            return
        if value.lstrip().startswith("<script"):
            rendered = f"<html><body>{value}</body></html>"
        else:
            rendered = f"<html><body><script src='{value}'></script></body></html>"
        self._reply(rendered, csp="script-src 'self'")


def _ctx(base: str, path: str = "/csp", modes=None,
         jsonp: str = "/jsonp", **kw) -> Context:
    return Context(
        base,
        profile={"settings": {"csp_execution": {
            "path": path,
            "param": "include",
            "method": "POST",
            "jsonp_url": jsonp,
            "modes": modes or ["raw", "src"],
        }}},
        opener=urllib.request.urlopen,
        allow_critical=kw.pop("allow_critical", True),
        **kw,
    )


class CspExecutionGateTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        threading.Thread(target=cls.server.serve_forever, daemon=True).start()
        cls.base = f"http://127.0.0.1:{cls.server.server_port}"

    @classmethod
    def tearDownClass(cls):
        cls.server.shutdown()
        cls.server.server_close()

    def test_without_critical_approval_it_returns_a_dossier(self):
        ctx = _ctx(self.base, allow_critical=False)
        result = module.run(ctx)[0]
        self.assertEqual(result.verdict, "dossier", result.evidence)
        self.assertIn("MANUAL VERIFICATION REQUIRED", result.raw["dossier"])

    def test_no_csp_header_is_a_negative_not_a_bypass(self):
        ctx = _ctx(self.base)
        ctx.profile["settings"]["csp_execution"]["path"] = "/nocsp"
        result = module.run(ctx)[0]
        self.assertEqual(result.verdict, "negative", result.evidence)
        self.assertIn("no enforced", result.title)

    def test_a_fixed_jsonp_wrapper_is_blocked(self):
        ctx = _ctx(self.base)
        ctx.profile["settings"]["csp_execution"]["jsonp_url"] = "/fixed"
        result = module.run(ctx)[0]
        self.assertEqual(result.verdict, "blocked", result.evidence)
        self.assertIn("callback", result.title)


@unittest.skipUnless(importlib.util.find_spec("playwright"),
                     "Playwright is not installed in this interpreter")
class LiveCspExecutionTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        threading.Thread(target=cls.server.serve_forever, daemon=True).start()
        cls.base = f"http://127.0.0.1:{cls.server.server_port}"

    @classmethod
    def tearDownClass(cls):
        cls.server.shutdown()
        cls.server.server_close()

    def test_a_same_origin_jsonp_script_executes_under_self(self):
        result = module.run(_ctx(self.base))[0]
        self.assertEqual(result.verdict, "confirmed", result.evidence)
        self.assertIn("same-origin", result.title)
        self.assertTrue(result.critical)

    def test_a_json_labelled_jsonp_body_is_accepted(self):
        result = module.run(_ctx(self.base, jsonp="/json"))[0]
        self.assertEqual(result.verdict, "confirmed", result.evidence)

    def test_an_inline_script_under_unsafe_inline_is_confirmed(self):
        result = module.run(_ctx(self.base, path="/inline",
                                 modes=["raw", "inline"], jsonp=""))[0]
        self.assertEqual(result.verdict, "confirmed", result.evidence)
        self.assertIn("inline", result.evidence)


if __name__ == "__main__":
    unittest.main()
