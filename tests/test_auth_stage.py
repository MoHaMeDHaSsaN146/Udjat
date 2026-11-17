"""Regression tests for the run-scoped authenticated-request stage.

The bug these pin is not "can the store return a token" — it always could.
The bug is that a collector called ``urlopen`` directly and the token never
reached the request.  The local HTTP fixture records the actual Authorization
header, so a test cannot pass on the token merely existing in sessions.json.
"""
from __future__ import annotations

import json
import tempfile
import threading
import unittest
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

from app import active_web, sessions
from app.auth_stage import AuthStage
from app.models import Project


class _AuthHandler(BaseHTTPRequestHandler):
    seen: list[str] = []

    def log_message(self, *args):
        pass

    def do_GET(self):
        type(self).seen.append(self.headers.get("Authorization", ""))
        body = b'{"error": "not found"}'
        self.send_response(404)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)


class AuthStageTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.server = ThreadingHTTPServer(("127.0.0.1", 0), _AuthHandler)
        cls.thread = threading.Thread(target=cls.server.serve_forever, daemon=True)
        cls.thread.start()
        cls.port = cls.server.server_port
        cls.base = f"http://127.0.0.1:{cls.port}/"
        cls.host = f"127.0.0.1:{cls.port}"

    @classmethod
    def tearDownClass(cls):
        cls.server.shutdown()
        cls.server.server_close()

    def setUp(self):
        _AuthHandler.seen = []
        self._td = tempfile.TemporaryDirectory()
        root = Path(self._td.name)
        (root / ".scope").write_text(self.base.rstrip("/") + "\n", encoding="utf-8")
        self.project = Project(
            name="auth-fixture", root_target="127.0.0.1",
            project_dir=root, db_path=root / "project.db",
            scope_path=root / ".scope")

    def tearDown(self):
        self._td.cleanup()

    def _session(self, host: str | None = None, *, https_only: bool = False):
        sessions.save_session(
            self.project, "fixture-auth", "tester", host or self.host, "",
            bearer="fixture-token", https_only=https_only)

    def test_bound_bearer_is_attached_to_the_real_request(self):
        self._session()
        result = active_web.run(
            self.project, self.base, checks=["exposed"],
            session_name="fixture-auth")

        self.assertGreater(result["requests"], 0)
        self.assertEqual(result["auth"]["session"], "fixture-auth")
        self.assertGreater(result["auth"]["attached"], 0)
        self.assertEqual(result["auth"]["unattached"], 0)
        self.assertTrue(_AuthHandler.seen)
        self.assertTrue(all(value == "Bearer fixture-token"
                            for value in _AuthHandler.seen),
                        _AuthHandler.seen)

    def test_wrong_host_never_receives_the_token(self):
        self._session(host="other.test")
        stage = AuthStage(self.project, session_name="fixture-auth")
        self.assertEqual(stage.headers_for(self.base), {})
        self.assertEqual(stage.unattached, 1)
        self.assertIn("not bound", stage.last_reason)

        result = active_web.run(
            self.project, self.base, checks=["exposed"],
            session_name="fixture-auth")
        self.assertGreater(result["auth"]["unattached"], 0)
        self.assertTrue(_AuthHandler.seen)
        self.assertTrue(all(value == "" for value in _AuthHandler.seen),
                        _AuthHandler.seen)

    def test_https_only_session_is_refused_over_cleartext_http(self):
        self._session(https_only=True)
        stage = AuthStage(self.project, session_name="fixture-auth")
        self.assertEqual(stage.headers_for(self.base), {})
        self.assertEqual(stage.unattached, 1)

    def test_explicit_request_headers_win_over_the_run_session(self):
        self._session()
        stage = AuthStage(self.project, session_name="fixture-auth")
        merged = stage.apply(self.base,
                             {"Authorization": "Bearer throwaway"})
        self.assertEqual(merged["Authorization"], "Bearer throwaway")

    def test_no_session_keeps_the_request_anonymous(self):
        stage = AuthStage(self.project)
        self.assertFalse(stage.configured)
        self.assertEqual(stage.headers_for(self.base), {})
        self.assertEqual(stage.summary()["attached"], 0)
        self.assertEqual(stage.summary()["unattached"], 0)


if __name__ == "__main__":
    unittest.main()
