"""Dual-mode observation (operator rule 2026-10-24): anon + session, both.

A route that only the session can reach is a login-gated route, and that is
data the operator must be able to see and that the matcher must be able to
cite. These tests pin: the exact classification precedence, cookie binding and
redaction, that a missing session is recorded as *uncompared* (never "no
difference"), and that captured response evidence reaches the Tier B gate.
"""

import json
import os
import unittest
from pathlib import Path
from unittest.mock import patch

# Building the app calls reconcile_interrupted_scans(), which marks ANY
# `running` scan row as failed. With a second process scanning the same
# projects dir that row is live, not stale. Measured 2026-10-27: a test run
# marked a concurrent PracticeA14-high scan failed while it was still writing.
# Set before any app is created; harmless for every other test in the run.
os.environ.setdefault("UDJAT_DISABLE_RECONCILE", "1")

from app import crawl_modes, db, playbook_engine as pe, runtime, sessions  # noqa: E402
from app.collectors import crawler  # noqa: E402
from test_regressions import ProjectCase  # noqa: E402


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

    def test_identical_404_is_same_not_anon_only(self):
        # PracticeB /js/GET: both modes receive the same 404 page. The old
        # fallthrough called that anon-only even though anonymous did not see
        # the route either; the label must describe the observation.
        self.assertEqual(crawl_modes.classify(_obs(404), _obs(404)), "same")

    def test_401_then_200_is_a_login_wall(self):
        self.assertEqual(crawl_modes.classify(_obs(401), _obs(200)), "auth-gated")

    def test_redirect_to_login_then_200_is_a_login_wall(self):
        anon = _obs(302, location="https://app.example.test/login?next=/admin")
        self.assertEqual(crawl_modes.classify(anon, _obs(200)), "auth-gated")

    def test_redirect_to_login_script_is_a_login_wall(self):
        # PracticeA redirects to `../../login.php`; PHP/ASP/.NET apps redirect to
        # login.php/login.aspx/login.do. A trailing `/` requirement missed
        # all of them, so 20 login-walled routes were labelled "auth-diff".
        for location in ("../../login.php", "/login.php", "/login.aspx",
                         "/auth/login.do", "login.html"):
            with self.subTest(location=location):
                anon = _obs(302, location=location)
                self.assertEqual(crawl_modes.classify(anon, _obs(200)),
                                 "auth-gated")

    def test_login_help_is_not_treated_as_a_login_wall(self):
        anon = _obs(302, location="/login-help")
        auth = _obs(200, title="Login help")
        self.assertEqual(crawl_modes.classify(anon, auth), "auth-diff")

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


class CookieFactsTests(unittest.TestCase):
    """A cookie's NAME and attributes are evidence; its VALUE never is.

    `Set-Cookie` is redacted whole by SENSITIVE_HEADER, which also made two
    classes invisible: a weak session identifier, and CSRF exposure (SameSite
    is the defence). These pin the narrow slice that is kept.
    """

    def test_name_and_attributes_without_the_value(self):
        facts = crawl_modes.cookie_facts([
            "PHPSESSID=s3cr3tvalue; expires=Wed, 28 Oct 2026 11:24:29 GMT; "
            "Max-Age=86400; path=/; HttpOnly; SameSite=Strict"])
        self.assertEqual(len(facts), 1)
        self.assertEqual(facts[0]["name"], "PHPSESSID")
        self.assertEqual(facts[0]["samesite"], "strict")
        self.assertTrue(facts[0]["httponly"])
        self.assertFalse(facts[0]["secure"])
        # The value must not survive anywhere, not even inside another field.
        self.assertNotIn("s3cr3tvalue", json.dumps(facts))

    def test_absent_samesite_is_recorded_as_absent(self):
        facts = crawl_modes.cookie_facts(["PHPSESSID=abc; path=/"])
        self.assertEqual(facts[0]["samesite"], "")
        self.assertFalse(facts[0]["secure"])

    def test_a_secret_looking_name_is_dropped_whole(self):
        facts = crawl_modes.cookie_facts(["csrf_token=abc", "app_key=abc"])
        self.assertEqual([f["name"] for f in facts], ["[redacted]", "[redacted]"])

    def test_an_unprintable_name_is_skipped(self):
        self.assertEqual(crawl_modes.cookie_facts(["bad name=1", "noequals"]), [])

    def test_every_set_cookie_header_is_read(self):
        # A dict() of headers keeps only the last duplicate, which would hide
        # the session cookie whenever the app also sets a preference cookie.
        facts = crawl_modes.cookie_facts([
            "theme=dark; path=/", "PHPSESSID=abc; path=/"])
        self.assertEqual([f["name"] for f in facts], ["theme", "PHPSESSID"])


class JsRouteHintTests(unittest.TestCase):
    """A route named in a JS handler is a route the crawl must reach.

    PracticeA's high-level SQL Injection renders no form and no input — only
    `onclick="javascript:popUp('session-input.php')"` — so the parameter that
    is actually injectable sits one hop away. Measured 2026-10-27: sqli and
    sqli_blind were the only PracticeA modules still missing at `high`.
    """

    def test_the_PracticeA_popup_shape_is_extracted(self):
        body = ('<a href="#" onclick="javascript:popUp(\'session-input.php\');'
                'return false;">here to change your ID</a>')
        self.assertEqual(
            [m.group(1) for m in crawler.JS_ROUTE_RE.finditer(body)],
            ["session-input.php"])

    def test_spa_route_forms_are_extracted(self):
        body = ("<script>fetch('/api/v1/users');location.href='/next?step=2';"
                'window.open("/pop","_blank")</script>')
        self.assertEqual(
            [m.group(1) for m in crawler.JS_ROUTE_RE.finditer(body)],
            ["/api/v1/users", "/next?step=2", "/pop"])

    def test_plain_javascript_is_not_a_route(self):
        body = ("<script>console.log('hello');"
                "var x = compute('a', 'b'); open();</script>")
        self.assertEqual(
            [m.group(1) for m in crawler.JS_ROUTE_RE.finditer(body)], [])


class PostActionTests(unittest.TestCase):
    """A POST form that submits nothing is an action, not markup.

    `inputs.parse_forms` keeps only forms with a named field, so this shape
    was invisible to the whole pipeline. Measured on PracticeA's weak_id module
    (2026-10-27): the generator page parsed to zero forms, which made the one
    route that reissues the session identifier look inert.
    """

    URL = "http://app.example.test/vulnerabilities/weak_id/"

    def test_the_PracticeA_generator_shape_is_extracted(self):
        body = (b'<h1>Weak Session IDs</h1><form method="post">'
                b'<input type="submit" value="Generate" /></form>')
        self.assertEqual(crawl_modes.post_actions(body, self.URL),
                         [{"action_path": "/vulnerabilities/weak_id/",
                           "method": "post"}])

    def test_a_named_field_makes_it_an_ordinary_form(self):
        body = (b'<form method="post"><input name="id" value="1">'
                b'<input type="submit" value="Go"></form>')
        self.assertEqual(crawl_modes.post_actions(body, self.URL), [])

    def test_a_hidden_token_makes_it_an_ordinary_form(self):
        body = (b'<form method="post"><input type="hidden" name="csrf" value="x">'
                b'<input type="submit"></form>')
        self.assertEqual(crawl_modes.post_actions(body, self.URL), [])

    def test_a_form_without_a_submit_control_is_not_an_action(self):
        body = b'<form method="post"></form>'
        self.assertEqual(crawl_modes.post_actions(body, self.URL), [])

    def test_a_get_form_is_not_an_action(self):
        body = b'<form method="get"><input type="submit"></form>'
        self.assertEqual(crawl_modes.post_actions(body, self.URL), [])

    def test_the_action_is_resolved_against_the_page(self):
        body = b'<form action="/admin/rotate" method="POST"><button></button></form>'
        self.assertEqual(crawl_modes.post_actions(body, self.URL),
                         [{"action_path": "/admin/rotate", "method": "post"}])

    def test_the_list_is_bounded(self):
        body = (b'<form method="post"><input type="submit"></form>' * 40)
        self.assertEqual(len(crawl_modes.post_actions(body, self.URL)),
                         crawl_modes._FieldlessPostForms.MAX_FORMS)


class ScriptRefTests(unittest.TestCase):
    """An endpoint named only inside a script is still a route.

    PracticeA's `get_user_data.php` appears nowhere in any page — only as
    `xhr.open('GET', 'get_user_data.php')` in `authbypass.js`. That endpoint
    is the authorization finding: it returns every user's record to a
    non-admin session. The crawl never reached it before this.
    """

    URL = "http://app.example.test/js/app.js"

    def test_the_PracticeA_xhr_shape_is_extracted(self):
        body = (b"function populate_form() { var xhr = new XMLHttpRequest();"
                b"xhr.open('GET', 'get_user_data.php', true); }")
        self.assertEqual(crawl_modes.script_refs(body, self.URL),
                         ["/js/get_user_data.php"])

    def test_fetch_and_jquery_url_keys_are_extracted(self):
        body = (b"fetch('/api/users.json');"
                b"$.ajax({url: '/api/orders.php', method: 'GET'});")
        self.assertEqual(crawl_modes.script_refs(body, self.URL),
                         ["/api/users.json", "/api/orders.php"])

    def test_cross_origin_and_inline_schemes_are_refused(self):
        body = (b"fetch('https://other.example/x.json');"
                b"fetch('data:application/json,{}');")
        self.assertEqual(crawl_modes.script_refs(body, self.URL), [])

    def test_a_string_that_is_not_an_endpoint_is_not_a_route(self):
        body = b"fetch('/static/logo.svg'); fetch('/help');"
        self.assertEqual(crawl_modes.script_refs(body, self.URL), [])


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

    # --- https transport failure retries the http twin ---------------------
    # Measured 2026-10-30: testaspnet.vulnweb.com answered on :80 and timed out
    # on :443, so 26 of 34 captures came back "URLError" and every header-based
    # check lost its evidence while the routes were fine.

    def test_https_transport_failure_retries_the_http_twin(self):
        import urllib.error
        seen = []

        def fake(url, *args, **kwargs):
            seen.append(url if isinstance(url, str) else url.full_url)
            if seen[-1].startswith("https://"):
                raise urllib.error.URLError("timed out")
            return _Response(url="http://app.example.test/private")

        with runtime.run_context(self.project),                 patch.object(crawl_modes.scope, "urlopen", fake):
            row = crawl_modes.capture("https://app.example.test/private",
                                      auth=False, project=self.project)
        self.assertNotIn("error", row)
        self.assertEqual(seen, ["https://app.example.test/private",
                                "http://app.example.test/private"])
        self.assertEqual(row["final_url"], "http://app.example.test/private")

    def test_http_twin_is_refused_when_scope_forbids_it(self):
        import urllib.error

        def fake(*args, **kwargs):
            raise urllib.error.URLError("timed out")

        seen = []

        def deny(target, project_dir):
            seen.append(target)
            raise PermissionError("https only")

        with runtime.run_context(self.project),                 patch.object(crawl_modes.scope, "urlopen", fake),                 patch.object(crawl_modes.scope, "check_or_raise", deny):
            row = crawl_modes.capture("https://app.example.test/private",
                                      auth=False, project=self.project)
        self.assertEqual(row["error"], "URLError")
        self.assertEqual(row["final_url"], "https://app.example.test/private")
        self.assertEqual(seen, ["http://app.example.test/private"])

    def test_an_http_url_has_no_twin(self):
        import urllib.error

        def fake(*args, **kwargs):
            raise urllib.error.URLError("timed out")

        with runtime.run_context(self.project),                 patch.object(crawl_modes.scope, "urlopen", fake):
            row = crawl_modes.capture("http://app.example.test/private",
                                      auth=False, project=self.project)
        self.assertEqual(row["error"], "URLError")

    def test_transport_failure_records_why_it_failed(self):
        # "URLError" on its own sent the operator back to curl to learn whether
        # it was a timeout, a refusal or DNS (G-27).
        import urllib.error

        def fake(*args, **kwargs):
            raise urllib.error.URLError(TimeoutError("timed out"))

        with runtime.run_context(self.project),                 patch.object(crawl_modes.scope, "urlopen", fake):
            row = crawl_modes.capture("http://app.example.test/down",
                                      auth=False, project=self.project)
        self.assertEqual(row["error"], "URLError")
        self.assertIn("timed out", row["error_detail"])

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


class HeaderCaptureTests(ProjectCase):
    """Repeated headers and the two CORS headers that used to be dropped.

    `dict(response.headers.items())` keeps only the LAST copy of a repeated
    header, and `SAFE_HEADERS` did not list `access-control-allow-headers`,
    `access-control-expose-headers` or `vary` at all. Both losses were silent:
    the capture looked successful and the matcher simply never saw the fact.
    """

    def _capture(self, pairs):
        def fake(*args, **kwargs):
            return _Response(headers=list(pairs))

        with runtime.run_context(self.project), \
                patch.object(crawl_modes.scope, "urlopen", fake):
            return crawl_modes.capture("https://app.example.test/x",
                                       auth=False, project=self.project)

    def test_repeated_header_keeps_every_copy(self):
        row = self._capture([("Vary", "Origin"), ("Vary", "Accept-Encoding")])
        self.assertEqual(row["headers"]["vary"], "Origin, Accept-Encoding")

    def test_cors_headers_are_captured(self):
        row = self._capture([
            ("Access-Control-Allow-Origin", "*"),
            ("Access-Control-Allow-Headers", "x-api-key"),
            ("Access-Control-Expose-Headers", "*"),
        ])
        self.assertEqual(row["headers"]["access-control-allow-origin"], "*")
        self.assertEqual(
            row["headers"]["access-control-allow-headers"], "x-api-key")
        self.assertEqual(
            row["headers"]["access-control-expose-headers"], "*")

    def test_repeated_redacted_header_never_leaks(self):
        row = self._capture([("X-Api-Key", "one"), ("X-Api-Key", "two")])
        self.assertEqual(row["headers"]["x-api-key"], "[redacted]")

    def test_repeated_set_cookie_keeps_both_facts(self):
        row = self._capture([
            ("Set-Cookie", "a=1; Path=/"),
            ("Set-Cookie", "b=2; Path=/; HttpOnly"),
        ])
        names = sorted(fact["name"] for fact in row["cookies"])
        self.assertEqual(names, ["a", "b"])

    def test_repeated_header_stays_bounded(self):
        row = self._capture([("Vary", "x" * 400), ("Vary", "y" * 400)])
        self.assertLessEqual(len(row["headers"]["vary"]), 600)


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


class ProjectionTests(unittest.TestCase):
    """`endpoint_evidence` is the only door from a capture to the matcher.

    A field the capture computes but this function drops is invisible to
    `_response_tokens`, no matter how correct the capture is — which is
    exactly how `cookies` and `signals` were lost. These tests pin the two
    doors open and keep the whitelist closed to everything else.
    """

    def _row(self, **extra):
        obs = _obs(200)
        obs.update(extra)
        return {"host": "app.example.test", "path": "/admin",
                "url": "https://app.example.test/admin",
                "classification": "same", "anon": obs, "auth": None,
                "session_name": None, "role": None}

    def test_cookie_facts_survive_the_projection(self):
        cookies = [{"name": "PHPSESSID", "samesite": "", "secure": False,
                    "httponly": False}]
        block = crawl_modes.endpoint_evidence(self._row(cookies=cookies))
        self.assertEqual(block["anon"]["cookies"], cookies)

    def test_signals_survive_the_projection(self):
        signals = ["cookie:no-samesite", "cookie:no-httponly"]
        block = crawl_modes.endpoint_evidence(self._row(signals=signals))
        self.assertEqual(block["anon"]["signals"], signals)

    def test_absent_fields_project_as_none_not_missing(self):
        # A capture that predates the field must still produce the key, or a
        # consumer cannot tell "no cookies" from "this row is old".
        block = crawl_modes.endpoint_evidence(self._row())
        self.assertIsNone(block["anon"]["cookies"])
        self.assertIsNone(block["anon"]["signals"])

    def test_whitelist_stays_closed(self):
        # Raw bodies and cookie values must never ride along just because a
        # capture happens to carry them.
        block = crawl_modes.endpoint_evidence(
            self._row(body="secret", set_cookie="PHPSESSID=abc"))
        self.assertNotIn("body", block["anon"])
        self.assertNotIn("set_cookie", block["anon"])
        self.assertEqual(set(block["anon"]),
                         {"status", "final_url", "location", "title",
                          "content_type", "length", "body_stats", "headers",
                          "formats", "json_keys", "quoted_formats", "forms",
                          "params", "hints", "error", "error_detail", "cookies",
                          # `pii` is the LABEL list from detect_pii (account /
                          # ssn / card shapes), never a value — the production
                          # whitelist already admits it.
                          "signals", "post_actions", "pii"})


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

    def test_navigation_and_absence_statuses_are_not_positive_evidence(self):
        # A login redirect proves the page is NOT public; 404/410 prove it is
        # not there. Promoting any of them let a redirect corroborate an
        # "exposed" claim (P2). The raw status stays in the response block.
        for code in (301, 302, 303, 307, 308, 404, 410):
            raw = json.dumps({"response": {"anon": {"status": code,
                                                     "headers": {}}}})
            self.assertEqual(pe._response_tokens(self._finding(raw)), {},
                             f"status {code} was promoted")
        denied = json.dumps({"response": {"anon": {"status": 403,
                                                    "headers": {}}}})
        tokens = pe._response_tokens(self._finding(denied))
        self.assertEqual(tokens["status:403"], (1.0, "status"))
        self.assertEqual(tokens["status:4xx"], (1.0, "status"))

    def test_login_redirect_cannot_floor_an_exposure_playbook(self):
        pb = pe.Playbook.model_validate({
            "id": "t-exposed-admin", "category": "INFO",
            "trigger": {"indicator": "exposed /admin panel"},
            "technique": "test", "confidence": "low", "severity": "info",
            "source": "test", "steps": [
                "GET /admin; the exposed panel returns HTTP 200 without a login."]})
        raw = json.dumps({"response": {"anon": {
            "status": 302, "location": "/login.php",
            "headers": {"Location": "/login.php"}}}})
        score, matched = pe.match_score(pb, self._finding(raw))
        self.assertLess(score, pe.SUGGEST_THRESHOLD)
        self.assertFalse([m for m in matched if "status" in m])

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

        def fake_python(host, project, auth=True, deadline=None):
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

        def fake_python(host, project, auth=True, deadline=None):
            calls.append(auth)
            return [(host, f"https://{host}/only")]

        with runtime.run_context(self.project), \
                patch.object(crawler, "_external", lambda *a, **k: None), \
                patch.object(crawler, "_python", fake_python):
            crawler.run(self.project, self.root)
        self.assertEqual(calls, [False])


if __name__ == "__main__":
    unittest.main()
