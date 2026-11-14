"""Session-bound scan pipeline (operator directive: wire sessions into scans).

Acceptance under test: a scan may name one saved session; only the crawler
consumes it, only through ``sessions.jar_for`` (bound host, https_only), so a
session for host A is never sent to host B. With no session the run context
carries ``session=None`` — identical to the previous anonymous behavior.
"""

import json
import unittest
from unittest.mock import patch

from app import db, runtime, scan, sessions
from app.collectors import crawler
from test_regressions import ProjectCase


class _Response:
    def __init__(self, body=b"ok"):
        self._body = body

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        return False

    def read(self, amount=-1):
        return self._body


class RunContextTests(ProjectCase):
    def test_context_carries_session_name_or_none(self):
        with runtime.run_context(self.project, session="alice") as ctx:
            self.assertEqual(ctx["session"], "alice")
        with runtime.run_context(self.project) as ctx:
            self.assertIsNone(ctx["session"])


class CookieBindingTests(ProjectCase):
    def test_fetch_text_sends_cookie_only_to_bound_host(self):
        sessions.save_session(self.project, "alice", "user", "app.example.test",
                              "sid=abc")
        seen = []

        def fake(url, *args, **kwargs):
            seen.append(dict(getattr(url, "headers", {}) or {}))
            return _Response()

        with runtime.run_context(self.project, session="alice"), \
                patch.object(crawler.scope, "urlopen", fake):
            crawler._fetch_text("https://app.example.test/private")
            crawler._fetch_text("https://other.example.test/private")

        self.assertEqual(seen[0].get("Cookie"), "sid=abc")
        self.assertNotIn("Cookie", seen[1])

    def test_https_only_session_never_sent_over_cleartext(self):
        sessions.save_session(self.project, "alice", "user", "app.example.test",
                              "sid=abc", https_only=True)
        seen = []

        seen = []

        def fake(url, *args, **kwargs):
            seen.append((getattr(url, "full_url", ""),
                         dict(getattr(url, "headers", {}) or {})))
            return _Response()

        with runtime.run_context(self.project, session="alice"), \
                patch.object(crawler.scope, "urlopen", fake):
            crawler._fetch_text("http://app.example.test/")

        # The invariant is *cleartext*, not "any request": the authenticated
        # pass upgrades the http seed to its https twin, where the cookie
        # belongs. No request that actually goes out over http may carry it.
        cleartext = [headers for url, headers in seen if url.startswith("http://")]
        self.assertFalse([h for h in cleartext if "Cookie" in h],
                         "session cookie sent over cleartext")
        self.assertTrue(any("Cookie" in headers for url, headers in seen
                            if url.startswith("https://")),
                        "the https twin did not carry the session")

    def test_deleted_session_fails_loudly(self):
        sessions.save_session(self.project, "alice", "user", "app.example.test",
                              "sid=abc")
        sessions.delete_session(self.project, "alice")
        with runtime.run_context(self.project, session="alice"):
            with self.assertRaises(sessions.SessionError):
                crawler._fetch_text("https://app.example.test/")


class ScanWiringTests(ProjectCase):
    def _fixture(self, seen):
        def collector(project, workdir):
            seen.update(runtime.current.get())
            return []
        return {"fixture": collector}

    def test_scan_binds_session_and_persists_it(self):
        sessions.save_session(self.project, "alice", "user", "example.test",
                              "sid=abc")
        seen = {}
        with patch.dict(scan.COLLECTORS, self._fixture(seen), clear=True), \
                patch.dict(scan.COLLECTOR_DEPS, {"fixture": set()}, clear=True), \
                patch.dict(scan.OPT_IN_DEPS, {}, clear=True), \
                patch("app.playbook_engine.match_and_record", return_value=[]), \
                patch("app.watchlist.store.upsert_project_tech", return_value=0):
            sid = scan.run_scan(self.project, ["fixture"], session="alice")
        self.assertEqual(seen["session"], "alice")
        settings = json.loads(db.get_meta(self.project.db_path,
                                          f"scan_config:{sid}"))
        self.assertEqual(settings["session"], "alice")

    def test_scan_without_session_stays_anonymous(self):
        seen = {}
        with patch.dict(scan.COLLECTORS, self._fixture(seen), clear=True), \
                patch.dict(scan.COLLECTOR_DEPS, {"fixture": set()}, clear=True), \
                patch.dict(scan.OPT_IN_DEPS, {}, clear=True), \
                patch("app.playbook_engine.match_and_record", return_value=[]), \
                patch("app.watchlist.store.upsert_project_tech", return_value=0):
            sid = scan.run_scan(self.project, ["fixture"])
        self.assertIsNone(seen["session"])
        settings = json.loads(db.get_meta(self.project.db_path,
                                          f"scan_config:{sid}"))
        self.assertIsNone(settings["session"])

    def test_unknown_session_refused_before_collectors(self):
        def collector(*args, **kwargs):
            raise AssertionError("collector must not run for an unknown session")
        with patch.dict(scan.COLLECTORS, {"fixture": collector}, clear=True), \
                patch.dict(scan.COLLECTOR_DEPS, {"fixture": set()}, clear=True), \
                patch.dict(scan.OPT_IN_DEPS, {}, clear=True):
            with self.assertRaises(ValueError):
                scan.run_scan(self.project, ["fixture"], session="missing")


if __name__ == "__main__":
    unittest.main()
