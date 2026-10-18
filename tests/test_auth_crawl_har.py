"""Phase 17 decision 8 — authenticated crawling + role-diff + passive HAR import.

Acceptance under test: a fake transport proves zero network on HAR import;
fixtures cover role-diff candidates, login expiry (abort, no login attempt),
out-of-scope redirect refusal, and no cookie/jar mixing; every crawl request
goes through the single scope.urlopen opener (scope + budget) under the page
caps (100 pages / depth 3 defaults). A role-diff difference is only ever a
matrix-4 candidate — never persisted as an authorization verdict.
"""

import json
import socket
import unittest
import urllib.parse
import urllib.request
from unittest.mock import patch

from app import authcrawl, db, har_import, role_diff, runtime, scope, sessions, web
from test_regressions import ProjectCase

APP = "app.example.test"
API = "api.example.test"
USER_COOKIE = "sid=user123"
ADMIN_COOKIE = "sid=admin123"


class FakeResponse:
    def __init__(self, status, final_url, body):
        self.status = status
        self._final = final_url
        self._body = body.encode("utf-8")

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        return False

    def read(self, amount=-1):
        return self._body if amount is None or amount < 0 else self._body[:amount]

    def geturl(self):
        return self._final


class FakeTransport:
    """Stands in for app.scope.urlopen: faithful scope refusal first, then a
    local page table — the network log only records pages actually served."""

    def __init__(self, project, pages, refused=()):
        self.project = project
        self.pages = pages
        self.refused = set(refused)
        self.network = []

    def __call__(self, url, *args, **kwargs):
        full = url.full_url if isinstance(url, urllib.request.Request) else str(url)
        headers = getattr(url, "headers", {}) or {}
        scope.check_or_raise(full, self.project.project_dir)
        parts = urllib.parse.urlsplit(full)
        key = (sessions.canonical_host(parts.netloc), parts.path)
        if key in self.refused:
            raise PermissionError(f"out-of-scope redirect refused: {full}")
        cookie = headers.get("Cookie")
        self.network.append((full, cookie))
        table = self.pages(cookie) if callable(self.pages) else self.pages
        entry = table.get(key)
        if entry is None:
            return FakeResponse(404, full, "")
        status, body, final = entry
        return FakeResponse(status, final or full, body)

    def cookies_for(self, host):
        return [cookie for full, cookie in self.network
                if sessions.canonical_host(
                    urllib.parse.urlsplit(full).netloc) == host]


class AuthCrawlCase(ProjectCase):
    def setUp(self):
        super().setUp()
        scope.write_scope(self.root, [f"https://{APP}", f"https://{API}"])
        self.user = sessions.save_session(
            self.project, "user-a", "customer", APP, USER_COOKIE)
        self.admin = sessions.save_session(
            self.project, "admin-b", "administrator", APP, ADMIN_COOKIE)

    def _role_pages(self, cookie):
        user = bool(cookie and USER_COOKIE in cookie)
        admin = bool(cookie and ADMIN_COOKIE in cookie)
        home = '<a href="/profile">p</a><a href="/admin">a</a>'
        if user:
            home += '<a href="/orders">o</a>'
        if admin:
            home += '<a href="/admin/users">u</a>'
        return {
            (APP, "/"): (200, home, None),
            (APP, "/robots.txt"): (200, "", None),
            (APP, "/sitemap.xml"): (200, "", None),
            (APP, "/profile"): (200, '<a href="/settings">s</a>', None),
            (APP, "/settings"): (200, "", None),
            (APP, "/admin"): (200, '<a href="/admin/users">u</a>', None)
            if admin else (403, "denied", None),
            (APP, "/admin/users"): (200, "", None) if admin else (403, "", None),
            (APP, "/orders"): (200, "", None) if user else (404, "", None),
        }


class SessionStoreTests(ProjectCase):
    def test_save_list_and_delete_never_expose_cookie_values(self):
        sessions.save_session(self.project, "admin", "administrator", APP,
                              "sid=SECRETVALUE; theme=dark", notes="prod login")
        listed = sessions.list_sessions(self.project)
        self.assertEqual(len(listed), 1)
        self.assertEqual(listed[0]["cookie_count"], 2)
        self.assertNotIn("SECRETVALUE", json.dumps(listed))
        self.assertIn("SECRETVALUE", (self.root / "sessions.json").read_text())
        internal = sessions.get_session(self.project, "admin")
        self.assertEqual(internal["cookies"], ["sid=SECRETVALUE", "theme=dark"])
        self.assertTrue(sessions.delete_session(self.project, "admin"))
        self.assertEqual(sessions.list_sessions(self.project), [])

    def test_save_update_and_unknown_session(self):
        sessions.save_session(self.project, "a", "role", APP, "x=1")
        sessions.save_session(self.project, "a", "role2", APP, "x=2; y=3")
        listed = sessions.list_sessions(self.project)
        self.assertEqual(listed[0]["role"], "role2")
        self.assertEqual(listed[0]["cookie_count"], 2)
        with self.assertRaises(sessions.SessionError):
            sessions.get_session(self.project, "missing")

    def test_cookie_validation(self):
        for bad in ("", "plain", "a=1\nb=2", "a=1; b=has space"):
            with self.assertRaises(sessions.SessionError, msg=bad):
                sessions.parse_cookies(bad)
        self.assertEqual(sessions.parse_cookies(" a=1 ; b=2 "), ["a=1", "b=2"])
        with self.assertRaises(sessions.SessionError):
            sessions.parse_cookies("; ".join(f"c{i}=v" for i in range(60)))

    def test_host_validation(self):
        for bad in ("https://app.example.test", "app.example.test/x",
                    "app.example.test:99999", "a b", "@x"):
            with self.assertRaises(sessions.SessionError, msg=bad):
                sessions.normalize_host(bad)
        self.assertEqual(sessions.normalize_host("App.Example.TEST:8443"),
                         "app.example.test:8443")

    def test_jar_is_host_locked(self):
        sessions.save_session(self.project, "s", "role", APP, "sid=abc")
        self.assertEqual(sessions.jar_for(self.project, "s", APP), "sid=abc")
        self.assertEqual(sessions.jar_for(self.project, "s", "api.example.test"), None)
        self.assertEqual(sessions.jar_for(self.project, "s", "evil.test"), None)

    def test_https_only_session_denies_http_jar(self):
        sessions.save_session(self.project, "secure", "admin", APP, "sid=abc",
                              https_only=True)
        sessions.save_session(self.project, "plain", "admin", APP, "sid=def")
        self.assertEqual(
            sessions.jar_for(self.project, "secure", APP, scheme="https"), "sid=abc")
        self.assertEqual(
            sessions.jar_for(self.project, "secure", APP, scheme="http"), None)
        self.assertEqual(
            sessions.jar_for(self.project, "plain", APP, scheme="http"), "sid=def")
        advertised = {row["name"]: row["https_only"]
                      for row in sessions.list_sessions(self.project)}
        self.assertEqual(advertised, {"plain": False, "secure": True})

    def test_redact_text_masks_credentials(self):
        out = sessions.redact_text(
            "Authorization: Bearer ABCDEF123456\ncookie: sid=abcdef123\n"
            "?token=SECRETXYZ&x=1 secret=hiddenvalue")
        for secret in ("ABCDEF123456", "abcdef123", "SECRETXYZ", "hiddenvalue"):
            self.assertNotIn(secret, out)


class AuthCrawlTests(AuthCrawlCase):
    def _crawl(self, fake, name, **kwargs):
        with runtime.run_context(self.project), patch("app.scope.urlopen", fake):
            return authcrawl.crawl(self.project, name, **kwargs)

    def test_crawl_requires_run_context(self):
        with self.assertRaises(RuntimeError):
            authcrawl.crawl(self.project, "user-a", max_pages=1)

    def test_cookies_only_for_bound_host_and_never_mixed(self):
        pages = self._role_pages
        pages_dict = pages(USER_COOKIE)
        pages_dict[(API, "/status")] = (200, "", None)
        pages_dict[(APP, "/")] = (200, pages_dict[(APP, "/")][1]
                                  + f'<a href="https://{API}/status">s</a>', None)

        def table(cookie):
            return pages_dict
        fake = FakeTransport(self.project, table)
        result = self._crawl(fake, "user-a", max_pages=20, max_depth=2)
        app_cookies = fake.cookies_for(APP)
        api_cookies = fake.cookies_for(API)
        self.assertTrue(app_cookies and all(c == USER_COOKIE for c in app_cookies))
        self.assertTrue(api_cookies and all(c is None for c in api_cookies))
        self.assertNotIn(ADMIN_COOKIE, "".join(c or "" for c in app_cookies))
        self.assertIn(f"https://{API}/status", [row["url"] for row in result["pages"]])

    def test_login_expiry_aborts_without_attempting_login(self):
        for status, final in ((401, None),
                              (302, f"https://{APP}/login?next=/")):
            pages = {(APP, "/"): (status, "", final),
                     (APP, "/robots.txt"): (200, "", None),
                     (APP, "/sitemap.xml"): (200, "", None)}
            fake = FakeTransport(self.project, pages)
            with self.assertRaises(authcrawl.SessionExpired) as ctx:
                self._crawl(fake, "user-a", max_pages=5)
            self.assertIn("refresh it explicitly", str(ctx.exception))
            self.assertFalse(any("/login" in url for url, _ in fake.network))

    def test_mid_crawl_expiry_after_repeated_401(self):
        body = "".join(f'<a href="/p{i}">x</a>' for i in range(10))
        pages = {(APP, "/"): (200, body, None)}
        for i in range(10):
            pages[(APP, f"/p{i}")] = (401, "", None)
        fake = FakeTransport(self.project, pages)
        with self.assertRaises(authcrawl.SessionExpired):
            self._crawl(fake, "user-a", max_pages=30, max_depth=1)

    def test_out_of_scope_redirect_is_refused_and_counted(self):
        pages = self._role_pages(USER_COOKIE)
        pages[(APP, "/profile")] = (302, "", None)
        fake = FakeTransport(self.project, pages, refused={(APP, "/profile")})
        result = self._crawl(fake, "user-a", max_pages=10, max_depth=1)
        self.assertEqual(result["blocked"], 1)
        self.assertNotIn(f"https://{APP}/profile",
                         [url for url, _ in fake.network])

    def test_page_caps_stop_the_crawl(self):
        body = "".join(f'<a href="/p{i}">x</a>' for i in range(20))
        pages = {(APP, "/"): (200, body, None),
                 (APP, "/robots.txt"): (200, "", None),
                 (APP, "/sitemap.xml"): (200, "", None)}
        for i in range(20):
            pages[(APP, f"/p{i}")] = (200, f'<a href="/q{i}">x</a>', None)
            pages[(APP, f"/q{i}")] = (200, "", None)
        fake = FakeTransport(self.project, pages)
        result = self._crawl(fake, "user-a", max_pages=5, max_depth=3)
        self.assertEqual(len(result["pages"]), 5)
        self.assertTrue(result["truncated"])
        self.assertEqual(len(fake.network), 5)  # every request via the opener
        self.assertEqual(authcrawl.MAX_AUTH_PAGES, 100)  # documented defaults
        self.assertEqual(authcrawl.MAX_AUTH_DEPTH, 3)

    def test_depth_cap_limits_discovery(self):
        pages = {(APP, "/"): (200, '<a href="/deep">d</a>', None),
                 (APP, "/robots.txt"): (200, "", None),
                 (APP, "/sitemap.xml"): (200, "", None),
                 (APP, "/deep"): (200, "", None)}
        fake = FakeTransport(self.project, pages)
        result = self._crawl(fake, "user-a", max_pages=10, max_depth=0)
        self.assertEqual(len(result["pages"]), 3)
        self.assertNotIn(f"https://{APP}/deep", [url for url, _ in fake.network])

    def test_run_pair_role_diff_persists_candidates_not_verdicts(self):
        fake = FakeTransport(self.project, self._role_pages)
        with runtime.run_context(self.project), patch("app.scope.urlopen", fake):
            run = authcrawl.run_pair(self.project, "user-a", "admin-b",
                                     max_pages=20, max_depth=2)
        diff = run["diff"]
        self.assertEqual({row["path"] for row in diff["only_in_a"]}, {"/orders"})
        self.assertEqual({row["path"] for row in diff["only_in_b"]},
                         {"/admin/users"})
        self.assertEqual([(r["path"], r["status_a"], r["status_b"])
                          for r in diff["status_diff"]], [("/admin", 403, 200)])
        summary = authcrawl.record_run(self.project, run)
        self.assertGreaterEqual(summary["candidates"], 3)
        candidates = role_diff.list_candidates(self.project)
        kinds = sorted({row["kind"] for row in candidates})
        self.assertEqual(kinds, ["only-in-a", "only-in-b", "status-diff"])
        self.assertTrue(all(row["note"] == role_diff.CANDIDATE_NOTE
                            for row in candidates))
        conn = db.get_conn(self.project.db_path)
        try:
            kinds_db = [row[0] for row in conn.execute(
                "SELECT kind FROM findings WHERE category='AUTHZ'")]
        finally:
            conn.close()
        self.assertEqual(set(kinds_db), {role_diff.CANDIDATE_KIND})
        conn = db.get_conn(self.project.db_path)
        try:
            status = conn.execute("SELECT status FROM scans WHERE id=?",
                                  (summary["scan_id"],)).fetchone()[0]
        finally:
            conn.close()
        self.assertEqual(status, "done")

    def test_run_pair_rejects_mismatched_or_identical_sessions(self):
        sessions.save_session(self.project, "other", "role", API, "sid=x")
        with self.assertRaises(ValueError):
            authcrawl.run_pair(self.project, "user-a", "other")
        with self.assertRaises(ValueError):
            authcrawl.run_pair(self.project, "user-a", "user-a")

    def test_run_pair_accepts_default_port_spelling_variants(self):
        # A-34: "app.example.test" and "app.example.test:443" are one host;
        # the raw string compare used to refuse this pair as a mismatch.
        sessions.save_session(self.project, "admin-443", "administrator",
                              APP + ":443", ADMIN_COOKIE)

        def stub_crawl(project, name, **kwargs):
            session = sessions.get_session(project, name)
            return {"session": name, "role": session["role"],
                    "host": session["host"], "pages": [], "blocked": 0,
                    "failed": 0, "truncated": False}

        with patch.object(authcrawl, "crawl", side_effect=stub_crawl):
            run = authcrawl.run_pair(self.project, "user-a", "admin-443",
                                     max_pages=5, max_depth=0)
        self.assertEqual(run["label_b"], "admin-443")

    def test_failed_https_is_never_retried_in_cleartext(self):
        scope.write_scope(self.root, [APP])  # bare rule: http is in scope too

        class DowngradeProbe(FakeTransport):
            """Only the https homepage links to /boom; the https /boom fetch fails."""

            def __call__(self, url, *args, **kwargs):
                full = url.full_url if isinstance(url, urllib.request.Request) else str(url)
                headers = getattr(url, "headers", {}) or {}
                scope.check_or_raise(full, self.project.project_dir)
                self.network.append((full, headers.get("Cookie")))
                if full == f"https://{APP}/boom":
                    raise OSError("tls reset")
                body = '<a href="/boom">b</a>' if full == f"https://{APP}/" else ""
                return FakeResponse(200, full, body)

        fake = DowngradeProbe(self.project, {})
        with runtime.run_context(self.project), patch("app.scope.urlopen", fake):
            result = authcrawl.crawl(self.project, "user-a", max_pages=10, max_depth=1)
        self.assertGreaterEqual(result["failed"], 1)
        self.assertNotIn(f"http://{APP}/boom", [url for url, _ in fake.network])

    def test_https_only_session_never_sends_cookies_over_http(self):
        scope.write_scope(self.root, [APP])  # dual-scheme seeds exist
        sessions.save_session(self.project, "secure", "customer", APP, USER_COOKIE,
                              https_only=True)
        fake = FakeTransport(self.project, self._role_pages(USER_COOKIE))
        self._crawl(fake, "secure", max_pages=10, max_depth=1)
        http_requests = [(url, cookie) for url, cookie in fake.network
                         if url.startswith("http://")]
        https_requests = [(url, cookie) for url, cookie in fake.network
                          if url.startswith("https://")]
        self.assertTrue(http_requests)  # http seeds still crawled — anonymously
        self.assertTrue(all(cookie is None for _, cookie in http_requests))
        self.assertTrue(https_requests)
        self.assertTrue(all(cookie == USER_COOKIE for _, cookie in https_requests))

    def test_cleartext_http_seed_is_logged_loudly(self):
        scope.write_scope(self.root, [APP])
        fake = FakeTransport(self.project, self._role_pages(USER_COOKIE))
        with self.assertLogs("app.authcrawl", level="WARNING") as captured:
            self._crawl(fake, "user-a", max_pages=5, max_depth=0)
        self.assertTrue(any("cleartext http request" in line.lower()
                            for line in captured.output), captured.output)


def _har_file(tmp, entries):
    path = tmp / "capture.har"
    path.write_text(json.dumps({"log": {"version": "1.2", "entries": entries}}),
                    encoding="utf-8")
    return path


class HarImportTests(ProjectCase):
    def setUp(self):
        super().setUp()
        scope.write_scope(self.root, [f"https://{APP}", f"https://{API}"])

    def _entry(self, url, method="GET", status=200, headers=(), cookies=(),
               body=None):
        entry = {
            "request": {"url": url, "method": method,
                        "headers": [{"name": n, "value": v} for n, v in headers],
                        "cookies": [{"name": n, "value": v} for n, v in cookies]},
            "response": {"status": status, "headers": [], "cookies": []},
        }
        if body is not None:
            entry["request"]["postData"] = {"text": body}
        return entry

    def _fixture_entries(self):
        return [
            self._entry(f"https://{APP}/orders?token=SUPERSECRET123&keep=1",
                        headers=[("Authorization", "Bearer SUPERSECRET123")],
                        cookies=[("sid", "SUPERSECRET123")],
                        body="password=SUPERSECRET123"),
            self._entry(f"https://{APP}/orders?token=SUPERSECRET123&keep=1"),
            self._entry("https://outside.test/admin", status=403),
        ]

    def test_import_is_fully_passive_with_zero_network(self):
        path = _har_file(self.root, self._fixture_entries())
        with patch("socket.socket.connect",
                   side_effect=AssertionError("HAR import must not touch the network")), \
                patch("app.scope.urlopen",
                      side_effect=AssertionError("HAR import must not use the opener")):
            summary = har_import.import_har(self.project, path, "pentest1")
            har_import.record(self.project, summary)
        self.assertEqual(summary["entries_total"], 3)
        self.assertEqual(summary["unique_urls"], 2)
        self.assertEqual(len(summary["seeds"]), 1)
        self.assertEqual(summary["out_of_scope"], 1)
        self.assertGreaterEqual(summary["redactions"], 3)
        self.assertEqual(summary["bodies_omitted"], 1)

    def test_secrets_never_reach_storage_or_summary(self):
        path = _har_file(self.root, self._fixture_entries())
        summary = har_import.import_har(self.project, path, "pentest1")
        har_import.record(self.project, summary)
        blobs = [json.dumps(summary),
                 (self.root / "har_imports" / "pentest1-out-of-scope.txt").read_text()]
        conn = db.get_conn(self.project.db_path)
        try:
            for table, columns in (("findings", "value, raw_json"),
                                   ("endpoints", "path, method, source")):
                for row in conn.execute(f"SELECT {columns} FROM {table}"):
                    blobs.append(" ".join(str(value) for value in row))
        finally:
            conn.close()
        joined = "\n".join(blobs)
        self.assertNotIn("SUPERSECRET123", joined)
        self.assertIn("token=REDACTED", json.dumps(summary["seeds"]))
        self.assertIn("keep=1", json.dumps(summary["seeds"]))

    def test_provenance_and_session_label_are_recorded(self):
        path = _har_file(self.root, self._fixture_entries())
        summary = har_import.import_har(self.project, path, "pentest1")
        har_import.record(self.project, summary)
        conn = db.get_conn(self.project.db_path)
        try:
            sources = [row[0] for row in conn.execute(
                "SELECT DISTINCT source FROM endpoints WHERE source LIKE 'har:%'")]
            raw = [row[0] for row in conn.execute(
                "SELECT raw_json FROM findings WHERE kind='endpoint' "
                "AND raw_json LIKE '%har-import%'")]
        finally:
            conn.close()
        self.assertEqual(sources, ["har:pentest1"])
        self.assertTrue(any(json.loads(blob).get("session_label") == "pentest1"
                            for blob in raw))
        self.assertEqual(sessions.list_sessions(self.project), [])  # never auto-auth

    def test_out_of_scope_file_is_discovery_only(self):
        path = _har_file(self.root, self._fixture_entries())
        har_import.import_har(self.project, path, "pentest1")
        content = (self.root / "har_imports" / "pentest1-out-of-scope.txt").read_text()
        self.assertIn("discovery-only", content)
        self.assertIn("never widen scope", content)
        self.assertIn("outside.test/admin", content)
        self.assertEqual(scope.load_scope_lines(self.root), [f"https://{APP}", f"https://{API}"])

    def test_caps_and_validation(self):
        entries = self._fixture_entries()
        path = _har_file(self.root, entries)
        with patch.object(har_import, "MAX_ENTRIES", 2):
            summary = har_import.import_har(self.project, path, "pentest1")
        self.assertTrue(summary["truncated"])
        self.assertEqual(summary["entries_used"], 2)
        with patch.object(har_import, "MAX_FILE_BYTES", 10):
            with self.assertRaises(har_import.HarError):
                har_import.import_har(self.project, path, "pentest1")
        long_url = f"https://{APP}/{'a' * (har_import.MAX_URL_LEN + 5)}"
        long_path = _har_file(self.root, [self._entry(long_url)])
        summary = har_import.import_har(self.project, long_path, "pentest1")
        self.assertEqual(summary["skipped_long"], 1)
        self.assertEqual(summary["unique_urls"], 0)
        with self.assertRaises(har_import.HarError):
            har_import.import_har(self.project, path, "../escape")
        bad = self.root / "bad.har"
        bad.write_text("not json", encoding="utf-8")
        with self.assertRaises(har_import.HarError):
            har_import.import_har(self.project, bad, "pentest1")
        with self.assertRaises(har_import.HarError):
            har_import.import_har(self.project, self.root / "nope.har", "pentest1")

    def test_traversal_label_rejected_before_any_write(self):
        path = _har_file(self.root, self._fixture_entries())
        for label in ("..\\..\\escape", "../escape", "a\\b", "x/../y", ""):
            with self.assertRaises(har_import.HarError, msg=label):
                har_import.import_har(self.project, path, label)
            self.assertFalse(har_import.valid_label(label), label)
        self.assertFalse((self.root / "har_imports").exists())
        self.assertTrue(har_import.valid_label("pentest-1.x"))

    def test_malformed_entries_skip_individually_without_abort(self):
        entries = [
            "not-a-dict",
            {"request": "not-a-dict"},
            {"request": {"url": f"https://{APP}/good", "headers": "nope",
                         "cookies": "nope", "postData": "nope"},
             "response": ["not-a-dict"]},
            {"request": {"url": f"https://{APP}/good2"},
             "response": {"status": "weird", "cookies": "nope"}},
            {"request": {"url": 42}},
            {"request": {"url": f"https://{APP}/good3"}},
        ]
        path = _har_file(self.root, entries)
        summary = har_import.import_har(self.project, path, "ragged")
        self.assertEqual(summary["entries_total"], 6)
        self.assertEqual(summary["unique_urls"], 3)
        good2 = [row for row in summary["seeds_meta"]
                 if row["url"].endswith("/good2")][0]
        self.assertIsNone(good2["status"])
        recorded = har_import.record(self.project, summary)
        self.assertEqual(recorded["recorded"], 3)


class SessionsWebTests(AuthCrawlCase):
    def _client(self):
        from fastapi.testclient import TestClient
        return TestClient(web.app, base_url="http://localhost",
                          client=("127.0.0.1", 50000))

    def test_page_lists_sessions_without_cookie_values(self):
        with patch.object(web, "get_project_or_404", return_value=self.project):
            page = self._client().get("/projects/fixture/sessions")
        self.assertEqual(page.status_code, 200)
        self.assertIn("user-a", page.text)
        self.assertIn("customer", page.text)
        self.assertNotIn("user123", page.text)
        self.assertIn("Role-diff candidates", page.text)

    def test_save_and_delete_via_web(self):
        from app import sessions
        with patch.object(web, "get_project_or_404", return_value=self.project):
            client = self._client()
            saved = client.post("/projects/fixture/sessions", data={
                "action": "save", "session_name": "auditor", "role": "auditor",
                "host": APP, "cookies": "sid=webtest1", "notes": "web form"})
            self.assertEqual(saved.status_code, 200)
            self.assertIn("auditor", saved.text)
            self.assertNotIn("webtest1", saved.text)
            deleted = client.post("/projects/fixture/sessions", data={
                "action": "delete", "session_name": "auditor"})
        self.assertEqual(deleted.status_code, 200)
        self.assertNotIn("auditor", [s["name"] for s in sessions.list_sessions(self.project)])

    def test_crawl_via_web_records_candidates(self):
        fake = FakeTransport(self.project, self._role_pages)
        with patch.object(web, "get_project_or_404", return_value=self.project), \
                patch("app.scope.urlopen", fake):
            response = self._client().post("/projects/fixture/sessions", data={
                "action": "crawl", "session_a": "user-a", "session_b": "admin-b"})
        self.assertEqual(response.status_code, 200)
        self.assertIn("Crawl recorded", response.text)
        self.assertIn("matrix review", response.text)
        self.assertTrue(role_diff.list_candidates(self.project))

    def test_save_session_with_https_only_checkbox(self):
        with patch.object(web, "get_project_or_404", return_value=self.project):
            response = self._client().post("/projects/fixture/sessions", data={
                "action": "save", "session_name": "sec", "role": "admin",
                "host": APP, "cookies": "sid=zz", "https_only": "on"})
        self.assertEqual(response.status_code, 200)
        rows = {row["name"]: row for row in sessions.list_sessions(self.project)}
        self.assertTrue(rows["sec"]["https_only"])

    def test_har_upload_ragged_entries_survive_and_bad_label_gets_400(self):
        har = json.dumps({"log": {"version": "1.2", "entries": [
            {"request": "garbage", "response": {"status": 200}},
            {"request": {"url": f"https://{APP}/ok"},
             "response": {"status": 200}},
        ]}}).encode("utf-8")
        with patch.object(web, "get_project_or_404", return_value=self.project):
            client = self._client()
            ok = client.post("/projects/fixture/sessions",
                             data={"action": "har", "label": "ragged1"},
                             files={"har": ("c.har", har, "application/json")})
            bad = client.post("/projects/fixture/sessions",
                              data={"action": "har", "label": "..\\..\\evil"},
                              files={"har": ("c.har", har, "application/json")})
        self.assertEqual(ok.status_code, 200)
        self.assertEqual(bad.status_code, 400)
        self.assertIn("label", bad.text)
        self.assertFalse(any("evil" in path.name for path in self.root.rglob("*evil*")))

    def test_har_upload_via_web_is_passive_and_never_creates_sessions(self):
        from app import sessions
        har = json.dumps({"log": {"version": "1.2", "entries": [
            {"request": {"url": f"https://{APP}/weborders?token=WEBHARSECRET",
                         "method": "GET",
                         "headers": [{"name": "cookie", "value": "sid=WEBHARSECRET"}],
                         "cookies": []},
             "response": {"status": 200, "headers": [], "cookies": []}},
        ]}}).encode("utf-8")
        with patch.object(web, "get_project_or_404", return_value=self.project), \
                patch("socket.create_connection",
                      side_effect=AssertionError("HAR upload must not use the network")), \
                patch("app.scope.urlopen",
                      side_effect=AssertionError("HAR upload must not use the opener")):
            response = self._client().post(
                "/projects/fixture/sessions",
                data={"action": "har", "label": "pentest1"},
                files={"har": ("capture.har", har, "application/json")})
        self.assertEqual(response.status_code, 200)
        self.assertNotIn("WEBHARSECRET", response.text)
        names = [s["name"] for s in sessions.list_sessions(self.project)]
        self.assertEqual(names, ["admin-b", "user-a"])  # no session from the HAR
        self.assertFalse((self.root / "har_imports" / "upload-pentest1.har").exists())


if __name__ == "__main__":
    unittest.main()
