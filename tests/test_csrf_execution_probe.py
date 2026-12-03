"""CSRF execution: low accepts any origin, medium checks Referer, token wins."""
from __future__ import annotations

import threading
import unittest
import urllib.parse
import urllib.request
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

from app.capabilities import csrf_execution_probe as module
from app.capabilities.base import Context

FORM = "<html><body><form>Change password</form></body></html>"


class Handler(BaseHTTPRequestHandler):
    mode = "low"

    def log_message(self, *args):
        pass

    def _reply(self, body: str, status: int = 200) -> None:
        raw = body.encode()
        self.send_response(status)
        self.send_header("Content-Type", "text/html")
        self.send_header("Content-Length", str(len(raw)))
        self.end_headers()
        self.wfile.write(raw)

    def _answer(self) -> None:
        if Handler.mode == "low":
            self._reply("Password Changed")
            return
        if Handler.mode == "medium":
            referer = self.headers.get("Referer", "")
            wanted = f"http://127.0.0.1:{self.server.server_port}/change"
            if referer == wanted:
                self._reply("Password Changed")
            else:
                self._reply("That request didn't look correct.")
            return
        if Handler.mode in ("substring", "canonical"):
            referer = self.headers.get("Referer", "")
            wanted = "localhost" if Handler.mode == "canonical" else "127.0.0.1"
            if wanted in referer:
                self._reply("Password Changed")
            else:
                self._reply("That request didn't look correct.")
            return
        # A token-gated endpoint: neither request carries the token.
        self._reply("CSRF token is incorrect")

    def do_GET(self):  # noqa: N802 - http.server contract
        if urllib.parse.urlsplit(self.path).path == "/change":
            if "password_new" in self.path:
                self._answer()
            else:
                self._reply(FORM)
            return
        self._reply("not found", 404)

    def do_POST(self):  # noqa: N802 - http.server contract
        length = int(self.headers.get("Content-Length") or 0)
        body = self.rfile.read(length).decode("utf-8", "replace")
        if urllib.parse.urlsplit(self.path).path == "/change":
            if "password_new" in body:
                self._answer()
            else:
                self._reply(FORM)
            return
        self._reply("not found", 404)


def _spec() -> dict:
    return {
        "path": "/change",
        "method": "GET",
        "params": {"password_new": "{marker}", "password_conf": "{marker}",
                   "Change": "Change"},
        "success": ["password changed"],
        "foreign_referer": "https://udjat-csrf.invalid/",
        "control": True,
    }


class CsrfExecutionTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        threading.Thread(target=cls.server.serve_forever, daemon=True).start()
        cls.base = f"http://127.0.0.1:{cls.server.server_port}"

    @classmethod
    def tearDownClass(cls):
        cls.server.shutdown()
        cls.server.server_close()

    def _ctx(self, mode: str, **kw) -> Context:
        Handler.mode = mode
        return Context(
            self.base,
            profile={"settings": {"csrf_execution": _spec()}},
            opener=urllib.request.urlopen,
            allow_critical=kw.pop("allow_critical", True),
            allow_state_change=True,
            **kw,
        )

    def test_a_foreign_get_that_succeeds_is_confirmed(self):
        result = module.run(self._ctx("low"))[0]
        self.assertEqual(result.verdict, "confirmed", result.evidence)
        self.assertIn("foreign", result.evidence)
        self.assertTrue(result.critical)

    def test_a_referer_check_is_a_negative_with_the_control(self):
        result = module.run(self._ctx("medium"))[0]
        self.assertEqual(result.verdict, "negative", result.evidence)
        self.assertIn("control_success=True", result.evidence)
        self.assertIn("referer", result.evidence.lower())

    def test_a_substring_referer_check_is_confirmed_by_a_forged_path(self):
        result = module.run(self._ctx("substring"))[0]
        self.assertEqual(result.verdict, "confirmed", result.evidence)
        self.assertIn("/127.0.0.1/", result.raw["foreign_referer"])
        self.assertIn("foreign_referers", result.raw)

    def test_a_profile_needle_covers_a_canonical_server_name(self):
        ctx = self._ctx("canonical")
        ctx.profile["settings"]["csrf_execution"]["referer_needles"] = [
            "localhost"]
        result = module.run(ctx)[0]
        self.assertEqual(result.verdict, "confirmed", result.evidence)
        self.assertIn("/localhost/", result.raw["foreign_referer"])

    def test_a_declared_control_referer_matches_a_canonical_server_name(self):
        ctx = self._ctx("canonical")
        ctx.profile["settings"]["csrf_execution"]["control_referer"] = (
            f"http://localhost:{self.server.server_port}/change")
        result = module.run(ctx)[0]
        self.assertEqual(result.verdict, "negative", result.evidence)
        self.assertIn("control_success=True", result.evidence)
        self.assertIn("control_referer", result.evidence)

    def test_a_token_gated_endpoint_rejects_both(self):
        result = module.run(self._ctx("token"))[0]
        self.assertEqual(result.verdict, "negative", result.evidence)
        self.assertIn("both", result.title.lower())

    def test_without_critical_approval_no_request_is_sent(self):
        ctx = self._ctx("low", allow_critical=False)
        result = module.run(ctx)[0]
        self.assertEqual(result.verdict, "dossier", result.evidence)
        self.assertEqual(ctx.requests, 0)
        self.assertIn("MANUAL VERIFICATION REQUIRED", result.raw["dossier"])

    def test_without_a_success_phrase_it_refuses_to_guess(self):
        ctx = self._ctx("low")
        ctx.profile["settings"]["csrf_execution"].pop("success")
        result = module.run(ctx)[0]
        self.assertEqual(result.verdict, "blocked")
        self.assertIn("success phrase", result.title)

    def test_the_marker_is_not_a_real_credential(self):
        ctx = self._ctx("low", allow_critical=False)
        result = module.run(ctx)[0]
        request = result.raw["requests"][0]
        self.assertIn("password_new=Udjat", request)
        self.assertNotIn("Password1", request)


if __name__ == "__main__":
    unittest.main()
