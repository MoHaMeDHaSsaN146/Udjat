"""Dual-mode observation (operator rule 2026-10-24): anon + session, both.

A route that only the session can reach is a login-gated route, and that is
data the operator must be able to see and that the matcher must be able to
cite. These tests pin: the exact classification precedence, cookie binding and
redaction, that a missing session is recorded as *uncompared* (never "no
difference"), and that captured response evidence reaches the Tier B gate.
"""

import json
import unittest
from pathlib import Path
from unittest.mock import patch

from app import crawl_modes, db, playbook_engine as pe, runtime, sessions
from app.collectors import crawler
from test_regressions import ProjectCase


class _Headers:
    def __init__(self, pairs):
        self._pairs = list(pairs)

    def items(self):
        return list(self._pairs)

    def get(self, key, default=None):
        for name, value in self._pairs:
            if name.lower() == key.lower():
                return value
        return default


class _Response:
    def __init__(self, status=200, headers=(), body=b"<title>Home</title>",
                 url="https://app.example.test/x"):
        self.status = status
        self.headers = _Headers(headers)
        self._body = body
        self._url = url

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        return False

    def read(self, amount=-1):
        return self._body

    def geturl(self):
        return self._url


def _obs(status, final="https://app.example.test/x", location="", title="Home",
         error=None, headers=None):
    return {"status": status, "final_url": final, "location": location,
            "title": title, "length": 10, "content_type": "text/html",
            "headers": headers or {}, "error": error}


class ClassifyTests(unittest.TestCase):
    def test_same_page_in_both_modes(self):
        self.assertEqual(crawl_modes.classify(_obs(200), _obs(200)), "same")

    def test_401_then_200_is_a_login_wall(self):
        self.assertEqual(crawl_modes.classify(_obs(401), _obs(200)), "auth-gated")

    def test_redirect_to_login_then_200_is_a_login_wall(self):
        anon = _obs(302, location="https://app.example.test/login?next=/admin")
        self.assertEqual(crawl_modes.classify(anon, _obs(200)), "auth-gated")

    def test_different_title_in_session_is_reviewable(self):
        anon = _obs(200, title="Public")
        auth = _obs(200, title="My dashboard")
        self.assertEqual(crawl_modes.classify(anon, auth), "auth-diff")

    def test_session_blocked_is_never_silently_called_same(self):
        self.assertEqual(crawl_modes.classify(_obs(200), _obs(401)),
                         "auth-blocked")

    def test_no_session_is_uncompared_not_same(self):
        self.assertEqual(crawl_modes.classify(_obs(200), None), "uncompared")

    def test_transport_failure_is_unreachable(self):
        self.assertEqual(crawl_modes.classify(_obs(None, error="URLError"), None),
                         "unreachable")


class CaptureTests(ProjectCase):
    def setUp(self):
        super().setUp()
        sessions.save_session(self.project, "alice", "user", "app.example.test",
                              "sid=secret")

    def test_anonymous_capture_never_sends_cookies(self):
        seen = []

        def fake(url, *args, **kwargs):
            seen.append(dict(getattr(url, "headers", {}) or {}))
            return _Response()

        with runtime.run_context(self.project), \
                patch.object(crawl_modes.scope, "urlopen", fake):
            crawl_modes.capture("https://app.example.test/private",
                                auth=False, project=self.project)
        self.assertNotIn("Cookie", seen[0])

    def test_authenticated_capture_is_host_bound_and_redacts_secrets(self):
        seen = []

        def fake(url, *args, **kwargs):
            seen.append(dict(getattr(url, "headers", {}) or {}))
            return _Response(headers=[
                ("Server", "nginx"), ("X-Api-Key", "super-secret"),
                ("Set-Cookie", "sid=secret"), ("Location", "/login")])

        with runtime.run_context(self.project), \
                patch.object(crawl_modes.scope, "urlopen", fake):
            row = crawl_modes.capture("https://app.example.test/private",
                                      auth=True, project=self.project,
                                      session={"name": "alice", "role": "user"})
            foreign = crawl_modes.capture(
                "https://other.example.test/", auth=True, project=self.project,
                session={"name": "alice", "role": "user"})
        self.assertEqual(seen[0].get("Cookie"), "sid=secret")
        self.assertEqual(len(seen), 1)  # a foreign host is refused before sending
        self.assertEqual(foreign["error"], "session-not-bound-to-host")
        self.assertEqual(row["headers"]["x-api-key"], "[redacted]")
        self.assertNotIn("set-cookie", row["headers"])
        self.assertEqual(row["location"], "/login")

    def test_302_is_observed_instead_of_followed(self):
        import urllib.error
        error = urllib.error.HTTPError(
            "https://app.example.test/admin", 302, "Found",
            _Headers([("Location", "/login")]), None)

        def fake(*args, **kwargs):
            raise error

        with runtime.run_context(self.project), \
                patch.object(crawl_modes.scope, "urlopen", fake):
            row = crawl_modes.capture("https://app.example.test/admin",
                                      auth=False, project=self.project)
        self.assertEqual(row["status"], 302)
        self.assertEqual(row["location"], "/login")


class RecordTests(ProjectCase):
    def test_rows_persist_and_mirror_into_the_run_directory(self):
        scan_id = db.create_scan(self.project.db_path)
        rows = [
            {"host": "app.example.test", "path": "/admin",
             "url": "https://app.example.test/admin",
             "classification": "auth-gated", "anon": _obs(401),
             "auth": _obs(200), "session_name": "alice", "role": "user"},
            {"host": "app.example.test", "path": "/public",
             "url": "https://app.example.test/public",
             "classification": "uncompared", "anon": _obs(200),
             "auth": None, "session_name": None, "role": None},
        ]
        result = crawl_modes.record(self.project, scan_id, rows, self.root)
        self.assertEqual(result["by_class"],
                         {"auth-gated": 1, "uncompared": 1})
        self.assertTrue(result["auth_available"])  # the gate row had a session
        stored = db.list_crawl_modes(self.project.db_path, scan_id)
        self.assertEqual({row["classification"] for row in stored},
                         {"auth-gated", "uncompared"})
        self.assertEqual([row["path"] for row in stored if row["auth"]], ["/admin"])
        artifact = json.loads((self.root / "crawl-modes.json").read_text("utf-8"))
        self.assertEqual(artifact["summary"],
                         {"auth-gated": 1, "uncompared": 1})

    def test_enrichment_attaches_the_response_to_the_endpoint_finding(self):
        scan_id = db.create_scan(self.project.db_path)
        conn = db.get_conn(self.project.db_path)
        try:
            conn.execute("INSERT INTO hosts(hostname, parent_domain, is_root) "
                         "VALUES('app.example.test','example.test',0)")
            host_id = conn.execute("SELECT id FROM hosts").fetchone()["id"]
            conn.execute("INSERT INTO endpoints(host_id, path, method) "
                         "VALUES(?, '/admin', 'GET')", (host_id,))
            endpoint_id = conn.execute("SELECT id FROM endpoints").fetchone()["id"]
            conn.execute("INSERT INTO findings(scan_id, host_id, endpoint_id, "
                         "category, kind, value, raw_json, created_at) "
                         "VALUES(?,?,?,'INFO','endpoint','app.example.test/admin',"
                         "'{}','2026-10-24T00:00:00+00:00')",
                         (scan_id, host_id, endpoint_id))
            conn.commit()
        finally:
            conn.close()
        rows = [{"host": "app.example.test", "path": "/admin",
                 "url": "https://app.example.test/admin",
                 "classification": "auth-gated", "anon": _obs(401),
                 "auth": _obs(200), "session_name": "alice", "role": "user"}]
        self.assertEqual(crawl_modes._attach(self.project, scan_id, rows), 1)
        finding = db.endpoint_findings(self.project.db_path, scan_id)[0]
        payload = json.loads(finding["raw_json"])
        self.assertEqual(payload["response"]["classification"], "auth-gated")
        self.assertEqual(payload["response"]["modes"], "anon+auth")


class CrawlModesPageTests(ProjectCase):
    def test_page_shows_the_comparison_and_the_missing_auth_mode(self):
        from fastapi.testclient import TestClient
        from app import web
        scan_id = db.create_scan(self.project.db_path)
        crawl_modes.record(self.project, scan_id, [
            {"host": "app.example.test", "path": "/admin",
             "url": "https://app.example.test/admin",
             "classification": "auth-gated", "anon": _obs(401),
             "auth": _obs(200), "session_name": "alice", "role": "user"},
        ], self.root)
        client = TestClient(web.app, base_url="http://localhost",
                            client=("127.0.0.1", 50002))
        with patch.object(web, "get_project_or_404", return_value=self.project):
            response = client.get(f"/projects/fixture/crawl-modes?scan_id={scan_id}")
        self.assertEqual(response.status_code, 200)
        self.assertIn("/admin", response.text)
        self.assertIn("auth-gated", response.text)
        self.assertIn("401", response.text)


class MatcherGateTests(ProjectCase):
    def _finding(self, raw):
        return {"id": 1, "hostname": "app.example.test", "kind": "endpoint",
                "value": "app.example.test/admin", "endpoint_path": "/admin",
                "category": "INFO", "raw_json": raw}

    def test_response_tokens_promote_structural_evidence_only(self):
        raw = json.dumps({"response": {
            "modes": "anon",
            "anon": {"status": 401,
                     "headers": {"x-forwarded-vdom": "root",
                                 "content-type": "text/html",
                                 "server": "nginx"}}}})
        tokens = crawl_modes and pe._response_tokens(self._finding(raw))
        self.assertEqual(tokens["hdr:x-forwarded-vdom"], (1.0, "hdr"))
        self.assertEqual(tokens["status:401"], (1.0, "status"))
        self.assertNotIn("hdr:content-type", tokens)  # weak, name not enough
        self.assertNotIn("hdr:server", tokens)

    def test_captured_header_reaches_the_tier_b_gate(self):
        pb = pe.Playbook.model_validate({
            "id": "t-response", "category": "AUTHN",
            "trigger": {"indicator": "X-Forwarded-Vdom header on /admin"},
            "technique": "test", "confidence": "low", "severity": "info",
            "source": "test"})
        raw = json.dumps({"response": {"anon": {"status": 200, "headers": {
            "x-forwarded-vdom": "root"}}}})
        score, matched = pe.match_score(pb, self._finding(raw))
        self.assertGreaterEqual(score, pe.SUGGEST_THRESHOLD)
        self.assertIn("x-forwarded-vdom (header) [Tier B]", matched)
        # Same route, no captured response: a lone route word is gated out.
        self.assertEqual(pe.match_score(pb, self._finding("{}")), (0.0, []))


class BodyFormatTests(ProjectCase):
    def test_real_formats_are_detected_and_unrelated_pages_are_not(self):
        self.assertEqual(pe.detect_body_formats(
            b"<title>Index of /uploads</title><pre>Parent Directory</pre>"),
            ["autoindex"])
        self.assertEqual(pe.detect_body_formats(
            b"# HELP go_gc_duration_seconds A summary\n# TYPE go_gc summary\n"),
            ["prometheus"])
        self.assertEqual(pe.detect_body_formats(
            b"<html><title>Welcome</title><body>Shop</body></html>"), [])

    def test_json_field_names_are_evidence_but_values_are_not(self):
        body = json.dumps({"chosen_products": [],
                           "chosen_discount": "0",
                           "email": "alice@lab.test"}).encode()
        keys = crawl_modes._json_keys(body, "application/json")
        self.assertIn("chosen_discount", keys)
        self.assertNotIn("alice@lab.test", " ".join(keys))
        self.assertEqual(crawl_modes._json_keys(b"not json", "application/json"), [])
        self.assertEqual(crawl_modes._json_keys(body, "text/html"), [])

    def test_captured_json_key_satisfies_the_gate_for_a_named_field(self):
        pb = pe.Playbook.model_validate({
            "id": "t-mass-assign", "category": "BUSLOGIC",
            "trigger": {"indicator": "Mass assignment on `chosen_discount`"},
            "technique": "test", "confidence": "low", "severity": "info",
            "source": "test"})
        raw = json.dumps({"response": {"anon": {
            "status": 200, "json_keys": ["chosen_products", "chosen_discount"]}}})
        finding = {"id": 1, "hostname": "app.example.test", "kind": "endpoint",
                   "value": "app.example.test/api/checkout",
                   "endpoint_path": "/api/checkout", "category": "INFO",
                   "raw_json": raw}
        score, matched = pe.match_score(pb, finding)
        self.assertGreaterEqual(score, pe.SUGGEST_THRESHOLD)
        self.assertIn("chosen_discount (parameter) [Tier B]", matched)

    def test_body_format_is_tier_b_when_the_draft_names_it(self):
        pb = pe.Playbook.model_validate({
            "id": "t-autoindex", "category": "INFO",
            "trigger": {"indicator": "Directory listing enabled on /uploads"},
            "technique": "test", "confidence": "low", "severity": "info",
            "source": "test"})
        self.assertIn("body:autoindex", pe._playbook_evidence(pb))
        raw = json.dumps({"response": {"anon": {"status": 200,
                                                 "formats": ["autoindex"]}}})
        finding = {"id": 1, "hostname": "app.example.test", "kind": "endpoint",
                   "value": "app.example.test/uploads", "endpoint_path": "/uploads",
                   "category": "INFO", "raw_json": raw}
        score, matched = pe.match_score(pb, finding)
        self.assertGreaterEqual(score, pe.SUGGEST_THRESHOLD)
        self.assertIn("autoindex (body format) [Tier B]", matched)

    def test_a_plain_200_still_cannot_carry_a_route_word(self):
        pb = pe.Playbook.model_validate({
            "id": "t-plain", "category": "INFO",
            "trigger": {"indicator": "Directory listing enabled on /uploads"},
            "technique": "test", "confidence": "low", "severity": "info",
            "source": "test"})
        raw = json.dumps({"response": {"anon": {"status": 200}}})
        finding = {"id": 1, "hostname": "app.example.test", "kind": "endpoint",
                   "value": "app.example.test/uploads", "endpoint_path": "/uploads",
                   "category": "INFO", "raw_json": raw}
        self.assertEqual(pe.match_score(pb, finding), (0.0, []))


class CrawlerDualModeTests(ProjectCase):
    def test_both_modes_run_when_engines_fail(self):
        calls = []

        def fake_python(host, project, auth=True):
            calls.append(auth)
            return [(host, f"https://{host}/{'private' if auth else 'public'}")]

        def no_external(*args, **kwargs):
            return None

        sessions.save_session(self.project, "alice", "user", "example.test",
                              "sid=abc")
        with runtime.run_context(self.project, session="alice"), \
                patch.object(crawler, "_external", no_external), \
                patch.object(crawler, "_python", fake_python):
            findings = crawler.run(self.project, self.root)
        self.assertEqual(sorted(calls), [False, True])
        paths = {finding.endpoint_path for finding in findings}
        self.assertEqual(paths, {"/private", "/public"})

    def test_anonymous_scan_does_not_invent_an_authenticated_pass(self):
        calls = []

        def fake_python(host, project, auth=True):
            calls.append(auth)
            return [(host, f"https://{host}/only")]

        with runtime.run_context(self.project), \
                patch.object(crawler, "_external", lambda *a, **k: None), \
                patch.object(crawler, "_python", fake_python):
            crawler.run(self.project, self.root)
        self.assertEqual(calls, [False])


if __name__ == "__main__":
    unittest.main()
