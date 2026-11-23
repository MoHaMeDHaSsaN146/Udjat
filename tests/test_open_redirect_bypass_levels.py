"""Before/after: the open-redirect spellings against three filter shapes.

Each level is a different allowlist bug, not a different payload:

* L1 has no filter at all;
* L2 blocks a literal ``//``, a backslash, ``://`` and ``%2f``;
* L3 blocks any value that contains the canary string.

The legacy three spellings (absolute, protocol-relative, backslash) are run
first on the same server, then the eight-spelling table.  The assertion is the
number, so the improvement cannot silently rot: 1 of 3 levels before, 3 of 3
after, and the on-origin control is never flagged in either run.
"""
from __future__ import annotations

import http.server
import threading
import unittest
import urllib.parse
from unittest.mock import patch

from app import checks, db, runtime, scope
from test_regressions import ProjectCase


class Handler(http.server.BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, status: int, location: str = ""):
        self.send_response(status)
        if location:
            # A real server percent-encodes a non-ASCII Location; sending the
            # raw ideographic dot would break the header codec, not the test.
            self.send_header("Location",
                             urllib.parse.quote(location, safe="/:?=&%"))
        self.send_header("Content-Length", "0")
        self.end_headers()

    def do_GET(self):  # noqa: N802 - http.server contract
        parts = urllib.parse.urlsplit(self.path)
        value = urllib.parse.parse_qs(parts.query).get("next", [""])[0]
        path = parts.path
        if path == "/l1":
            return self._send(302, value)
        if path == "/l2":
            lowered = value.lower()
            if "//" in value or "\\" in value or "://" in value or "%2f" in lowered:
                return self._send(400)
            return self._send(302, value)
        if path == "/l3":
            if "example.org" in value:
                return self._send(400)
            return self._send(302, value)
        if path == "/safe":
            # A correct allowlist: one leading slash, no backslash, no scheme,
            # no host-looking segment.  None of the eight spellings may pass.
            if (value.startswith("/") and not value.startswith("//")
                    and "\\" not in value and ":" not in value
                    and "example.org" not in value):
                return self._send(302, value)
            return self._send(400)
        return self._send(404)


class OpenRedirectLevels(ProjectCase):
    @classmethod
    def setUpClass(cls):
        cls.server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        threading.Thread(target=cls.server.serve_forever, daemon=True).start()
        cls.port = cls.server.server_port

    @classmethod
    def tearDownClass(cls):
        cls.server.shutdown()
        cls.server.server_close()

    def setUp(self):
        super().setUp()
        scope.write_scope(self.root, ["example.test", "127.0.0.1"])
        lines = scope.load_scope_lines(self.root)
        scan_id = db.create_scan(self.project.db_path)
        token = runtime.current.set({"project": self.project,
                                     "scope": lines, "scan_id": scan_id})
        self.addCleanup(runtime.current.reset, token)

    def _finding(self):
        return {"hostname": "127.0.0.1", "endpoint_path": "/l1",
                "category": "INPVAL", "kind": "discovered_param",
                "value": "127.0.0.1/l1 ? next", "raw_json": "{}",
                "scan_id": db.create_scan(self.project.db_path)}

    def _run(self, path: str, variants=None):
        inputs = {"url": f"http://127.0.0.1:{self.port}{path}?next=/home",
                  "param": "next"}
        if variants is None:
            return checks.check_open_redirect(self._finding(), inputs,
                                              self.project)
        with patch.object(checks, "OPEN_REDIRECT_VARIANTS", variants):
            return checks.check_open_redirect(self._finding(), inputs,
                                              self.project)

    def test_legacy_three_spellings_catch_one_level_of_three(self):
        caught = 0
        for path in ("/l1", "/l2", "/l3"):
            result = self._run(path, checks.LEGACY_OPEN_REDIRECT_VARIANTS)
            if result.verdict == "confirmed":
                caught += 1
        self.assertEqual(caught, 1)
        self.assertEqual(
            self._run("/l2", checks.LEGACY_OPEN_REDIRECT_VARIANTS).verdict,
            "not_found")
        self.assertEqual(
            self._run("/l3", checks.LEGACY_OPEN_REDIRECT_VARIANTS).verdict,
            "not_found")

    def test_eight_spellings_catch_all_three_levels(self):
        caught = 0
        for path in ("/l1", "/l2", "/l3"):
            result = self._run(path)
            self.assertEqual(result.verdict, "confirmed",
                             (path, result.summary, result.evidence))
            caught += 1
        self.assertEqual(caught, 3)

    def test_the_levels_are_caught_by_different_spellings(self):
        l1 = self._run("/l1")
        l2 = self._run("/l2")
        l3 = self._run("/l3")
        self.assertIn("absolute", l1.summary)
        self.assertIn("scheme-no-slash", l2.summary)
        self.assertIn("unicode-dot", l3.summary)

    def test_on_origin_control_is_not_flagged(self):
        for variants in (checks.LEGACY_OPEN_REDIRECT_VARIANTS, None):
            result = self._run("/safe", variants)
            self.assertEqual(result.verdict, "not_found", result.evidence)


if __name__ == "__main__":
    unittest.main()
