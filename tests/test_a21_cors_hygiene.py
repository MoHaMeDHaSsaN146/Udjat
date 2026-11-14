"""A-21: live-target CORS companion + cookie/CSP/HSTS hygiene checks.

Acceptance under test: the fixture-only policy_suite CORS oracle gets a
live-target companion (4 bounded requests, canary origin as header value
only, confirmed only on credentialed reflection), and the registry-absence
half lands as a runnable hygiene check (cookie attribute presence + CSP
oracle + HSTS note; cookie values never recorded), reachable through the
scan-time coverage bridge.
"""

import json
import unittest
import urllib.error
from unittest.mock import patch

from app import checks, db, playbook_engine, scan
from test_regressions import ProjectCase

CANARY = checks.CORS_CANARY_ORIGIN


class _CorsHTTP:
    def __init__(self, mode="clean"):
        self.mode = mode
        self.calls = []

    def __call__(self, method, url, **kwargs):
        origin = (kwargs.get("headers") or {}).get("Origin", "")
        self.calls.append((method, origin))
        capture = kwargs.get("capture")
        if capture is not None:
            capture.append(checks.HTTPExchange(f"{method} {url}", "HTTP 200\n\n"))
        if self.mode == "fail" and not origin:
            raise urllib.error.URLError("boom")
        hdrs: dict[str, str] = {}
        if self.mode == "cred" and origin == CANARY:
            hdrs = {"access-control-allow-origin": origin,
                    "access-control-allow-credentials": "true"}
        elif self.mode == "nullcred" and origin == "null":
            hdrs = {"access-control-allow-origin": "null",
                    "access-control-allow-credentials": "true"}
        elif self.mode == "reflect" and origin == CANARY:
            hdrs = {"access-control-allow-origin": origin}
        return 200, hdrs, ""


class CorsLiveProbeTests(ProjectCase):
    def _finding(self):
        return {"hostname": "example.test", "endpoint_path": "/api/data",
                "category": "CONFIG", "kind": "cors_policy",
                "value": "CORS * on example.test",
                "raw_json": json.dumps({"url": "https://example.test/api/data",
                                        "acao": "*"}),
                "scan_id": db.create_scan(self.project.db_path)}

    def _run(self, fake, inputs=None):
        inputs = inputs or {"url": "https://example.test/api/data"}
        with patch.object(checks, "_http", side_effect=fake):
            return checks.check_cors_live_probe(self._finding(), inputs,
                                                self.project)

    def test_credentialed_canary_reflection_confirms(self):
        fake = _CorsHTTP(mode="cred")
        result = self._run(fake)
        self.assertEqual(result.verdict, "confirmed")
        self.assertEqual(len(fake.calls), 4)  # bounded: baseline + 3 probes
        self.assertIn("Access-Control-Allow-Credentials: true", result.summary)
        self.assertIn("canary-origin GET=200", result.evidence)

    def test_null_origin_with_credentials_confirms(self):
        fake = _CorsHTTP(mode="nullcred")
        result = self._run(fake)
        self.assertEqual(result.verdict, "confirmed")
        self.assertIn("'null'", result.summary)

    def test_reflection_without_credentials_is_observation_only(self):
        fake = _CorsHTTP(mode="reflect")
        result = self._run(fake)
        self.assertEqual(result.verdict, "not_found")
        self.assertIn("without", result.summary)
        self.assertIn("not", result.summary)

    def test_clean_target_is_not_found(self):
        fake = _CorsHTTP()
        result = self._run(fake)
        self.assertEqual(result.verdict, "not_found")
        self.assertEqual(len(fake.calls), 4)

    def test_baseline_failure_is_inconclusive(self):
        fake = _CorsHTTP(mode="fail")
        result = self._run(fake)
        self.assertEqual(result.verdict, "inconclusive")
        self.assertEqual(len(fake.calls), 1)

    def test_scope_and_registry(self):
        fake = _CorsHTTP()
        result = self._run(fake, inputs={"url": "https://foreign.test/api"})
        self.assertEqual(result.verdict, "error")
        self.assertIn("scope refusal", result.summary)
        self.assertTrue(checks.is_automated("cors-live-probe"))
        fields = {f.name: f for f in checks.needs_input("cors-live-probe")}
        self.assertTrue(fields["url"].required)
        self.assertIsNone(checks._validate_inputs(
            "cors-live-probe", {"url": "https://example.test/api"}))
        ids = {pb.id for pb in playbook_engine.load_playbooks()}
        self.assertIn("cors-live-probe", ids)


class _HygieneHTTP:
    def __init__(self, set_cookie=None, csp=None, hsts=False,
                 redirect_to=None, fail=False, status=200):
        self.set_cookie = set_cookie
        self.csp = csp
        self.hsts = hsts
        self.redirect_to = redirect_to
        self.fail = fail
        self.status = status
        self.calls = []

    def __call__(self, method, url, **kwargs):
        self.calls.append(url)
        capture = kwargs.get("capture")
        if self.fail:
            raise urllib.error.URLError("boom")
        hdrs: dict[str, str] = {}
        code = self.status
        if self.redirect_to and len(self.calls) == 1:
            code = 302
            hdrs["location"] = self.redirect_to
        if len(self.calls) > 1 or not self.redirect_to:
            if self.set_cookie:
                hdrs["set-cookie"] = self.set_cookie
            if self.csp:
                hdrs["content-security-policy"] = self.csp
            if self.hsts:
                hdrs["strict-transport-security"] = "max-age=31536000"
        if capture is not None:
            capture.append(checks.HTTPExchange(f"{method} {url}", f"HTTP {code}\n\n"))
        return code, hdrs, ""


STRICT_CSP = "default-src 'self'; script-src 'self'"


class TransportHygieneTests(ProjectCase):
    def _finding(self):
        return {"hostname": "example.test", "endpoint_path": None,
                "category": "INFO", "kind": "live_host",
                "value": "example.test [200] Login", "raw_json": "{}",
                "scan_id": db.create_scan(self.project.db_path)}

    def _run(self, fake, inputs=None):
        inputs = inputs if inputs is not None else {"url": "https://example.test/"}
        with patch.object(checks, "_http", side_effect=fake):
            return checks.check_transport_hygiene(self._finding(), inputs,
                                                  self.project)

    def test_weak_cookie_attributes_confirm_without_values(self):
        fake = _HygieneHTTP(set_cookie="session=SECRETVALUE; Path=/",
                            csp=STRICT_CSP, hsts=True)
        result = self._run(fake)
        self.assertEqual(result.verdict, "confirmed")
        self.assertIn("'session'", result.summary)
        self.assertIn("HttpOnly", result.summary)
        self.assertIn("Secure", result.summary)
        self.assertNotIn("SECRETVALUE", result.evidence)
        self.assertNotIn("SECRETVALUE", result.summary)

    def test_missing_enforced_csp_confirms(self):
        fake = _HygieneHTTP(set_cookie="session=abc; Path=/; Secure; HttpOnly",
                            hsts=True)
        result = self._run(fake)
        self.assertEqual(result.verdict, "confirmed")
        self.assertIn("CSP", result.summary)

    def test_secure_cookies_and_strict_csp_without_hsts_is_noted(self):
        fake = _HygieneHTTP(set_cookie="session=abc; Path=/; Secure; HttpOnly; SameSite=Lax",
                            csp=STRICT_CSP, hsts=False)
        result = self._run(fake)
        self.assertEqual(result.verdict, "inconclusive")
        self.assertIn("HSTS", result.summary)
        self.assertIn("hsts=missing", result.evidence)

    def test_fully_hygienic_https_page_is_not_found(self):
        fake = _HygieneHTTP(set_cookie="session=abc; Path=/; Secure; HttpOnly; SameSite=Lax",
                            csp=STRICT_CSP, hsts=True)
        result = self._run(fake)
        self.assertEqual(result.verdict, "not_found")
        self.assertEqual(len(fake.calls), 1)

    def test_login_redirect_does_not_attribute_login_hygiene_to_target(self):
        fake = _HygieneHTTP(set_cookie="auth=zzz; Path=/",
                            csp=STRICT_CSP, hsts=True,
                            redirect_to="https://example.test/login")
        result = self._run(fake)
        self.assertEqual(len(fake.calls), 1)
        self.assertEqual(result.verdict, "inconclusive")
        self.assertIn("unavailable", result.summary)

    def test_a_404_error_page_is_not_a_hygiene_verdict(self):
        fake = _HygieneHTTP(status=404)
        result = self._run(fake, inputs={"url": "http://example.test/"})
        self.assertEqual(result.verdict, "inconclusive")
        self.assertIn("error page", result.summary)

    def test_http_cookie_without_secure_not_flagged_alone(self):
        fake = _HygieneHTTP(set_cookie="session=abc; Path=/; HttpOnly; SameSite=Lax",
                            csp=STRICT_CSP)
        result = self._run(fake, inputs={"url": "http://example.test/"})
        self.assertEqual(result.verdict, "not_found")

    def test_blank_url_auto_base_and_unreachable_error(self):
        fake = _HygieneHTTP(set_cookie="s=1", csp=STRICT_CSP, hsts=True)
        with patch.object(checks, "_base_url", return_value="https://example.test"):
            with patch.object(checks, "_http", side_effect=fake):
                result = checks.check_transport_hygiene(
                    self._finding(), {}, self.project)
        self.assertEqual(result.verdict, "confirmed")
        fake2 = _HygieneHTTP()
        with patch.object(checks, "_base_url", return_value=None):
            with patch.object(checks, "_http", side_effect=fake2):
                result = checks.check_transport_hygiene(
                    self._finding(), {}, self.project)
        self.assertEqual(result.verdict, "error")
        self.assertEqual(fake2.calls, [])

    def test_transport_failure_is_inconclusive_and_registry(self):
        fake = _HygieneHTTP(fail=True)
        result = self._run(fake)
        self.assertEqual(result.verdict, "inconclusive")
        self.assertTrue(checks.is_automated("transport-hygiene-check"))
        fields = {f.name: f for f in checks.needs_input("transport-hygiene-check")}
        self.assertFalse(fields["url"].required)
        self.assertIsNone(checks._validate_inputs("transport-hygiene-check", {}))
        ids = {pb.id for pb in playbook_engine.load_playbooks()}
        self.assertIn("transport-hygiene-check", ids)


class CorsHygieneBridgeTests(ProjectCase):
    def _seed(self):
        scan_id = db.create_scan(self.project.db_path)
        host_id = db.upsert_host(self.project.db_path, "example.test",
                                 "example.test", scan_id)
        db.add_finding(self.project.db_path, scan_id, host_id, None, "CONFIG",
                       "cors_policy", "CORS * on example.test",
                       json.dumps({"url": "https://example.test/api",
                                   "acao": "*"}))
        db.add_finding(self.project.db_path, scan_id, host_id, None, "INFO",
                       "live_host", "example.test [200] Home",
                       json.dumps({"url": "https://example.test/",
                                   "status": 200,
                                   "cache_headers": {"cache-control":
                                                     "public, max-age=30"}}))
        return scan_id

    def _seed_no_cache(self):
        scan_id = db.create_scan(self.project.db_path)
        host_id = db.upsert_host(self.project.db_path, "plain.test",
                                 "plain.test", scan_id)
        db.add_finding(self.project.db_path, scan_id, host_id, None, "INFO",
                       "live_host", "plain.test [200] Home",
                       json.dumps({"url": "https://plain.test/",
                                   "status": 200}))
        return scan_id

    def _matches(self):
        return {m["playbook_id"] for m in db.list_matches(self.project.db_path)}

    def test_cors_hygiene_and_cache_reach_their_playbooks(self):
        scan_id = self._seed()
        n = scan._bridge_cors_and_hygiene(self.project, scan_id, playbook_engine)
        self.assertEqual(n, 3)
        self.assertTrue({"cors-live-probe",
                         "transport-hygiene-check",
                         "cache-poisoning-probe"} <= self._matches())

    def test_one_suggestion_per_host_and_rerun_is_stable(self):
        scan_id = self._seed()
        scan._bridge_cors_and_hygiene(self.project, scan_id, playbook_engine)
        scan._bridge_cors_and_hygiene(self.project, scan_id, playbook_engine)
        rows = [m for m in db.list_matches(self.project.db_path)
                if m["playbook_id"] in ("cors-live-probe",
                                        "transport-hygiene-check",
                                        "cache-poisoning-probe")]
        self.assertEqual(len(rows), 3)

    def test_no_cache_header_skips_the_cache_suggestion_only(self):
        scan_id = self._seed_no_cache()
        n = scan._bridge_cors_and_hygiene(self.project, scan_id, playbook_engine)
        self.assertEqual(n, 1)  # transport-hygiene remains generic/relevant
        self.assertEqual(self._matches(), {"transport-hygiene-check"})

    def test_cache_header_in_httpx_header_map_also_counts(self):
        scan_id = db.create_scan(self.project.db_path)
        host_id = db.upsert_host(self.project.db_path, "cdn.test", "cdn.test",
                                 scan_id)
        db.add_finding(self.project.db_path, scan_id, host_id, None, "INFO",
                       "live_host", "cdn.test [200] Home",
                       json.dumps({"url": "https://cdn.test/", "status": 200,
                                   "header": {"CF-Cache-Status": "HIT"}}))
        scan._bridge_cors_and_hygiene(self.project, scan_id, playbook_engine)
        self.assertIn("cache-poisoning-probe", self._matches())

    def test_has_cache_signal_rejects_missing_or_odd_shapes(self):
        from app.collectors import live_hosts
        self.assertFalse(live_hosts.has_cache_signal(None))
        self.assertFalse(live_hosts.has_cache_signal("not json"))
        self.assertFalse(live_hosts.has_cache_signal(json.dumps({"status": 200})))
        self.assertFalse(live_hosts.has_cache_signal(
            json.dumps({"cache_headers": {"cache-control": "  "}})))
        self.assertTrue(live_hosts.has_cache_signal(
            json.dumps({"cache_headers": {"x-cache": "MISS"}})))

    def test_private_cache_control_is_not_a_shared_cache_signal(self):
        # Measured on testaspnet: the host answers `Cache-Control: private` and
        # the bridge still queued a cache-poisoning probe for it. `private` is
        # a promise that no shared cache stores the response, so it cannot be
        # the evidence for a cache-key attack.
        from app.collectors import live_hosts
        for value in ("private", "private, max-age=0", "no-store",
                      "no-cache, private", "PRIVATE"):
            self.assertFalse(live_hosts.has_cache_signal(
                json.dumps({"headers": {"Cache-Control": value}})), value)
        for value in ("public, max-age=60", "s-maxage=30", "max-age=60"):
            self.assertTrue(live_hosts.has_cache_signal(
                json.dumps({"headers": {"Cache-Control": value}})), value)
        # A CDN's own header is evidence regardless of Cache-Control.
        self.assertTrue(live_hosts.has_cache_signal(json.dumps(
            {"headers": {"cache-control": "private", "age": "12"}})))


class LiveHostCacheHeaderTests(ProjectCase):
    def test_python_probe_captures_only_cache_relevant_headers(self):
        from app.collectors import live_hosts

        class Response:
            status = 200
            headers = {"Server": "lab", "Cache-Control": "public, max-age=30",
                       "X-Cache": "MISS", "Set-Cookie": "a=b"}

            def __enter__(self):
                return self

            def __exit__(self, *exc):
                return False

            def read(self, amount=-1):
                return b"<title>Home</title>"

        with patch.object(live_hosts, "target_urlopen",
                          return_value=Response()):
            status, server, title, cache = live_hosts._fetch(
                "http://example.test/")
        self.assertEqual(status, 200)
        self.assertEqual(server, "lab")
        self.assertEqual(title, "Home")
        self.assertEqual(cache, {"cache-control": "public, max-age=30",
                                 "x-cache": "MISS"})


if __name__ == "__main__":
    unittest.main()
