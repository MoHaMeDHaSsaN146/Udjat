"""A-20: generic open-redirect probe + discovered-param bridge.

Acceptance under test: a standalone check probes redirect-shaped
parameters (next/url/return/continue/redirect) with reserved example.org
canary spellings, no-follow, <=8 requests, and confirms only on a
Location header pointing at the canary host; discovered params with those
names reach the playbook through the scan-time param bridge.
"""

import json
import unittest
import urllib.error
import urllib.parse
from unittest.mock import patch

from app import checks, db, playbook_engine, scan
from test_regressions import ProjectCase


class _RedirectHTTP:
    """Fake _http: answers a Location only for the accepted variant."""

    def __init__(self, accept=None, fail=False):
        self.accept = accept
        self.fail = fail
        self.calls = []
        self.follow_flags = []

    def __call__(self, method, url, **kwargs):
        self.calls.append(url)
        self.follow_flags.append(kwargs.get("follow_redirects", True))
        capture = kwargs.get("capture")
        if self.fail:
            raise urllib.error.URLError("connection refused")
        value = urllib.parse.parse_qs(
            urllib.parse.urlsplit(url).query).get("next", [""])[0]
        loc = ""
        if self.accept == "absolute" and value.startswith("https://example.org/"):
            loc = value
        elif self.accept == "protocol-relative" and value.startswith("//example.org/"):
            loc = value
        elif self.accept == "backslash" and "\\example.org" in value:
            loc = "//example.org/"
        elif self.accept == "multi-slash" and value.startswith("////example.org/"):
            loc = "//example.org/"
        elif self.accept == "scheme-no-slash" and value.startswith("https:example.org/"):
            loc = value
        elif self.accept == "encoded-slash" and value.startswith("%2f%2fexample.org/"):
            loc = "//example.org/"
        elif self.accept == "userinfo" and "@example.org/" in value:
            loc = value
        elif self.accept == "unicode-dot" and "//example\u3002org/" in value:
            loc = "//example.org/"
        code = 302 if loc else 200
        if capture is not None:
            capture.append(checks.HTTPExchange(f"{method} {url}", f"HTTP {code}\n\n"))
        return code, ({"location": loc} if loc else {}), ""


class OpenRedirectProbeTests(ProjectCase):
    def _finding(self):
        return {"hostname": "example.test", "endpoint_path": "/account",
                "category": "INPVAL", "kind": "discovered_param",
                "value": "example.test/account ? next", "raw_json": "{}",
                "scan_id": db.create_scan(self.project.db_path)}

    def _run(self, fake, inputs=None):
        inputs = inputs or {"url": "http://example.test/account?next=/home",
                            "param": "next"}
        with patch.object(checks, "_http", side_effect=fake):
            return checks.check_open_redirect(self._finding(), inputs,
                                              self.project)

    def test_confirmed_on_canary_location_and_stops_at_first_hit(self):
        fake = _RedirectHTTP(accept="absolute")
        result = self._run(fake)
        self.assertEqual(result.verdict, "confirmed")
        self.assertEqual(len(fake.calls), 1)  # stop at confirmation
        self.assertIn("open redirect", result.summary)
        self.assertIn("never contacted", result.summary)
        self.assertTrue(all(not f for f in fake.follow_flags))  # no-follow
        self.assertIsNotNone(result.request_line)

    def test_second_variant_can_confirm(self):
        fake = _RedirectHTTP(accept="protocol-relative")
        result = self._run(fake)
        self.assertEqual(result.verdict, "confirmed")
        self.assertEqual(len(fake.calls), 2)
        self.assertIn("protocol-relative", result.summary)

    def test_all_variants_miss_is_not_found_and_bounded(self):
        fake = _RedirectHTTP()
        result = self._run(fake)
        self.assertEqual(result.verdict, "not_found")
        self.assertEqual(len(fake.calls), 8)  # <=8 request budget
        self.assertIn("no open redirect indicated", result.summary)
        for url in fake.calls:
            self.assertNotIn("example.org", urllib.parse.urlsplit(url).netloc)

    def test_full_transport_failure_is_inconclusive(self):
        fake = _RedirectHTTP(fail=True)
        result = self._run(fake)
        self.assertEqual(result.verdict, "inconclusive")
        self.assertEqual(len(fake.calls), 8)

    def test_every_bypass_shape_can_confirm(self):
        expected_calls = {"absolute": 1, "protocol-relative": 2, "backslash": 3,
                          "multi-slash": 4, "scheme-no-slash": 5,
                          "encoded-slash": 6, "userinfo": 7, "unicode-dot": 8}
        for label, calls in expected_calls.items():
            with self.subTest(label=label):
                fake = _RedirectHTTP(accept=label)
                result = self._run(fake)
                self.assertEqual(result.verdict, "confirmed",
                                 (label, result.summary, result.evidence))
                self.assertIn(label, result.summary)
                self.assertEqual(len(fake.calls), calls)

    def test_scope_and_required_fields(self):
        fake = _RedirectHTTP()
        result = self._run(fake, inputs={"url": "http://foreign.test/",
                                         "param": "next"})
        self.assertEqual(result.verdict, "error")
        self.assertIn("scope refusal", result.summary)
        result = self._run(fake, inputs={"url": "http://example.test/x", "param": ""})
        self.assertEqual(result.verdict, "error")
        self.assertEqual(fake.calls, [])

    def test_registry_whitelist_playbook_and_prefill(self):
        self.assertTrue(checks.is_automated("open-redirect-probe"))
        fields = {f.name: f for f in checks.needs_input("open-redirect-probe")}
        self.assertTrue(fields["url"].required)
        self.assertTrue(fields["param"].required)
        self.assertIsNone(checks._validate_inputs(
            "open-redirect-probe",
            {"url": "http://example.test/a?next=x", "param": "next"}))
        ids = {pb.id for pb in playbook_engine.load_playbooks()}
        self.assertIn("open-redirect-probe", ids)
        finding = {"hostname": "example.test", "endpoint_path": "/account",
                   "raw_json": json.dumps({"host": "example.test",
                                           "path": "/account",
                                           "param": "next"})}
        filled = {f.name: f for f in checks.prefill_fields(
            finding, checks.needs_input("open-redirect-probe"))}
        self.assertEqual(filled["url"].default,
                         "https://example.test/account?next=")
        self.assertEqual(filled["param"].default, "next")


class RedirectParamBridgeTests(ProjectCase):
    def _persist_param(self, scan_id, host_id, host, path, param):
        return db.add_finding(
            self.project.db_path, scan_id, host_id, None, "INFO",
            "discovered_param", f"{host}{path} ? {param}",
            json.dumps({"host": host, "path": path, "param": param,
                        "source": "param_discovery"}))

    def _seed(self, param):
        scan_id = db.create_scan(self.project.db_path)
        host_id = db.upsert_host(self.project.db_path, "example.test",
                                 "example.test", scan_id)
        fid = self._persist_param(scan_id, host_id, "example.test",
                                  "/account", param)
        return scan_id, fid

    def _matches(self):
        return [m for m in db.list_matches(self.project.db_path)
                if m["playbook_id"] == "open-redirect-probe"]

    def test_family_params_get_a_suggestion_and_others_do_not(self):
        scan_id, fid = self._seed("next")
        self._seed("q")
        n = scan._bridge_redirect_params(self.project, scan_id, playbook_engine)
        self.assertEqual(n, 1)
        rows = self._matches()
        self.assertEqual(len(rows), 1)
        self.assertEqual(rows[0]["finding_id"], fid)
        self.assertEqual(rows[0]["status"], "suggested")
        self.assertIn("param bridge", rows[0]["result"])
        self.assertIn("'next'", rows[0]["result"])

    def test_rerun_does_not_duplicate_matches(self):
        scan_id, _ = self._seed("redirect")
        scan._bridge_redirect_params(self.project, scan_id, playbook_engine)
        scan._bridge_redirect_params(self.project, scan_id, playbook_engine)
        self.assertEqual(len(self._matches()), 1)

    def test_bridge_ignores_other_scans_findings(self):
        scan_a, _ = self._seed("next")
        scan_b = db.create_scan(self.project.db_path)
        n = scan._bridge_redirect_params(self.project, scan_b, playbook_engine)
        self.assertEqual(n, 0)
        self.assertEqual(self._matches(), [])


class InjectionParamBridgeTests(ProjectCase):
    """A discovered value-shaped parameter must reach the SQLi playbook.

    Measured 2026-11-03 on PracticeC: `q` on /rest/products/search was a
    discovered parameter and was injectable, but no sqlmap suggestion was ever
    created — the playbook was only reachable through a fuzzer hit.
    """

    def _persist_param(self, scan_id, host_id, host, path, param):
        return db.add_finding(
            self.project.db_path, scan_id, host_id, None, "INFO",
            "discovered_param", f"{host}{path} ? {param}",
            json.dumps({"host": host, "path": path, "param": param,
                        "source": "param_discovery"}))

    def _seed(self, param):
        scan_id = db.create_scan(self.project.db_path)
        host_id = db.upsert_host(self.project.db_path, "example.test",
                                 "example.test", scan_id)
        fid = self._persist_param(scan_id, host_id, "example.test",
                                  "/rest/products/search", param)
        return scan_id, fid

    def _matches(self):
        return [m for m in db.list_matches(self.project.db_path)
                if m["playbook_id"] == "sqlmap-injection-probe"]

    def test_a_value_shaped_param_gets_a_suggestion(self):
        scan_id, fid = self._seed("q")
        n = scan._bridge_injection_params(self.project, scan_id, playbook_engine)
        self.assertEqual(n, 1)
        rows = self._matches()
        self.assertEqual(len(rows), 1)
        self.assertEqual(rows[0]["finding_id"], fid)
        self.assertIn("param bridge", rows[0]["result"])

    def test_a_synthetic_param_does_not(self):
        scan_id, _ = self._seed("v")
        n = scan._bridge_injection_params(self.project, scan_id, playbook_engine)
        self.assertEqual(n, 0)
        self.assertEqual(self._matches(), [])

    def test_rerun_does_not_duplicate(self):
        scan_id, _ = self._seed("id")
        scan._bridge_injection_params(self.project, scan_id, playbook_engine)
        scan._bridge_injection_params(self.project, scan_id, playbook_engine)
        self.assertEqual(len(self._matches()), 1)




class GenericPromotionTests(ProjectCase):
    """A parameter the name lists never heard of can still be promoted.

    The allowlists can only name spellings someone thought of. PracticeB's
    ``/sqli_1.php?title=`` is a real injection whose parameter is called
    ``title``, so promotion must also follow observed evidence: the route's own
    declared class, a collector's injection/database-error finding on that
    route, or a Location header the route already answered with.
    """

    def _param(self, scan_id, host_id, path, param):
        return db.add_finding(
            self.project.db_path, scan_id, host_id, None, "INFO",
            "discovered_param", f"example.test{path} ? {param}",
            json.dumps({"host": "example.test", "path": path, "param": param,
                        "source": "param_discovery"}))

    def _seed(self, path, param):
        scan_id = db.create_scan(self.project.db_path)
        host_id = db.upsert_host(self.project.db_path, "example.test",
                                 "example.test", scan_id)
        fid = self._param(scan_id, host_id, path, param)
        return scan_id, host_id, fid

    def _ids(self, playbook_id):
        return [m for m in db.list_matches(self.project.db_path)
                if m["playbook_id"] == playbook_id]

    def test_unexpected_name_on_a_sqli_route_is_promoted(self):
        scan_id, _host_id, fid = self._seed("/sqli_1.php", "title")
        n = scan._bridge_injection_params(self.project, scan_id, playbook_engine)
        self.assertEqual(n, 1)
        rows = self._ids("sqlmap-injection-probe")
        self.assertEqual(rows[0]["finding_id"], fid)
        self.assertIn("injection class", rows[0]["result"])

    def test_a_recorded_database_error_promotes_any_name_on_that_route(self):
        scan_id, host_id, _fid = self._seed("/product", "title")
        db.add_finding(self.project.db_path, scan_id, host_id, None, "ERR",
                       "error_signature_get", "example.test/product?title=x",
                       json.dumps({"host": "example.test", "path": "/product"}))
        n = scan._bridge_injection_params(self.project, scan_id, playbook_engine)
        self.assertEqual(n, 1)
        self.assertIn("database-error",
                      self._ids("sqlmap-injection-probe")[0]["result"])

    def test_a_plain_route_without_evidence_is_not_promoted(self):
        scan_id, _host_id, _fid = self._seed("/about", "title")
        n = scan._bridge_injection_params(self.project, scan_id, playbook_engine)
        self.assertEqual(n, 0)
        self.assertEqual(self._ids("sqlmap-injection-probe"), [])

    def test_known_family_names_keep_working(self):
        scan_id, _host_id, _fid = self._seed("/rest/products/search", "q")
        n = scan._bridge_injection_params(self.project, scan_id, playbook_engine)
        self.assertEqual(n, 1)
        self.assertIn("value-shaped",
                      self._ids("sqlmap-injection-probe")[0]["result"])

    def test_a_param_on_a_redirect_route_is_promoted(self):
        scan_id, _host_id, fid = self._seed("/redir_1.php", "x")
        n = scan._bridge_redirect_params(self.project, scan_id, playbook_engine)
        self.assertEqual(n, 1)
        rows = self._ids("open-redirect-probe")
        self.assertEqual(rows[0]["finding_id"], fid)
        self.assertIn("redirect class", rows[0]["result"])

    def test_a_stored_location_promotes_that_routes_parameters(self):
        scan_id, host_id, _fid = self._seed("/go", "x")
        db.add_finding(
            self.project.db_path, scan_id, host_id, None, "INFO", "endpoint",
            "example.test/go", json.dumps({"path": "/go",
                                          "response": {"status": 302,
                                                       "location": "/login.php"}}))
        n = scan._bridge_redirect_params(self.project, scan_id, playbook_engine)
        self.assertGreaterEqual(n, 1)
        self.assertIn("Location header",
                      self._ids("open-redirect-probe")[0]["result"])

    def test_a_plain_route_is_not_promoted_for_redirect(self):
        scan_id, _host_id, _fid = self._seed("/about", "x")
        n = scan._bridge_redirect_params(self.project, scan_id, playbook_engine)
        self.assertEqual(n, 0)
        self.assertEqual(self._ids("open-redirect-probe"), [])


if __name__ == "__main__":
    unittest.main()
