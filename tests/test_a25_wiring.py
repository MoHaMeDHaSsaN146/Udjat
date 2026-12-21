"""A-25: stranded playbooks wired + applies_to declarations.

Acceptance under test: shellshock-cgi-probe, heartbleed-weak-ssl and
iis-shortname-enum declare applies_to (kind / tech) without breaking the
seed matcher; iis-shortname-enum and graphql-introspection-exposure have
bounded detection checks so Approve never dead-ends in manual_required
(GraphQL: 1 POST + 1 GET introspection, no pagination follow-up; IIS:
exactly 3 tilde requests, detection-only differential verdict).
"""

import json
import unittest
import urllib.error
import urllib.parse
from unittest.mock import patch

from app import checks, db, playbook_engine
from app.collectors import graphql_detect
from test_regressions import ProjectCase


def _lib():
    return {pb.id: pb for pb in playbook_engine.load_playbooks()}


class A25AppliesToTests(ProjectCase):
    """Declarations on the three committee-named playbooks."""

    def test_shipped_declarations(self):
        lib = _lib()
        shell = lib["shellshock-cgi-probe"].applies_to
        self.assertEqual(shell.kind, ["endpoint"])
        self.assertEqual(shell.tech, [])
        heart = lib["heartbleed-weak-ssl"].applies_to
        self.assertEqual(heart.kind, ["live_host"])
        self.assertEqual(heart.tech, [])
        iis = lib["iis-shortname-enum"].applies_to
        self.assertEqual(iis.tech, ["iis"])
        self.assertEqual(iis.kind, [])

    def test_iis_fires_on_a_real_tech_finding(self):
        pb = _lib()["iis-shortname-enum"]
        finding = {"hostname": "example.test", "kind": "tech",
                   "value": "Microsoft-IIS 10.0", "category": "INFO",
                   "endpoint_path": None,
                   "raw_json": json.dumps({"software": "Microsoft-IIS"}),
                   "tech_stack": ["Microsoft-IIS 10.0"]}
        score, matched = playbook_engine.match_score(pb, finding)
        self.assertGreaterEqual(score, playbook_engine.SUGGEST_THRESHOLD)
        self.assertTrue(any(m.startswith("iis") for m in matched), matched)

    def test_iis_without_tech_data_fails_closed(self):
        pb = _lib()["iis-shortname-enum"]
        finding = {"hostname": "example.test", "kind": "tech",
                   "value": "Microsoft-IIS 10.0", "category": "INFO",
                   "endpoint_path": None, "raw_json": "{}"}
        self.assertEqual(playbook_engine.match_score(pb, finding)[0], 0.0)
        finding["tech_stack"] = ["nginx"]
        self.assertEqual(playbook_engine.match_score(pb, finding)[0], 0.0)

    def test_kind_gates_keep_seeds_green_and_block_others(self):
        lib = _lib()
        seed = lib["heartbleed-weak-ssl"]
        ok = {"hostname": "example.test", "kind": "live_host",
              "value": "webhost serves HTTPS on 443 CVE-2014-0160", "category": "INFO",
              "endpoint_path": None, "raw_json": "{}"}
        score, _ = playbook_engine.match_score(seed, ok)
        self.assertGreaterEqual(score, playbook_engine.SUGGEST_THRESHOLD)
        wrong = dict(ok, kind="endpoint")
        self.assertEqual(playbook_engine.match_score(seed, wrong)[0], 0.0)
        cgi = lib["shellshock-cgi-probe"]
        ep = dict(ok, kind="endpoint", value="host/cgi-bin/run",
                  endpoint_path="/cgi-bin/run",
                  raw_json=json.dumps({"request_headers": {"User-Agent": "x"}}))
        score, _ = playbook_engine.match_score(cgi, ep)
        self.assertGreaterEqual(score, playbook_engine.SUGGEST_THRESHOLD)
        self.assertEqual(
            playbook_engine.match_score(cgi, dict(ep, kind="live_host"))[0], 0.0)


class _GraphqlHTTP:
    """Fake _http: 200+schema, 200+errors, or transport failure."""

    def __init__(self, mode="vulnerable"):
        self.mode = mode
        self.calls = []

    def __call__(self, method, url, **kwargs):
        self.calls.append((method, url))
        capture = kwargs.get("capture")
        if capture is not None:
            capture.append(checks.HTTPExchange(
                f"{method} {url}", "HTTP 200\n\n{}"))
        if self.mode == "fail":
            raise urllib.error.URLError("connection refused")
        if self.mode == "vulnerable":
            return 200, {}, json.dumps({"data": {"__schema": {"types": [
                {"name": "Query"}, {"name": "User"}]}}})
        return 200, {}, json.dumps({"errors": [{"message": "introspection disabled"}]})


class GraphqlProbeTests(ProjectCase):
    """A-25 check: bounded GraphQL introspection detection."""

    def _finding(self):
        return {"hostname": "example.test", "endpoint_path": "/graphql",
                "category": "CONFIG", "kind": "graphql",
                "value": "GraphQL endpoint http://example.test/graphql "
                         "(typename probe answered 200; introspection not tested)",
                "raw_json": "{}", "scan_id": db.create_scan(self.project.db_path)}

    def _run(self, fake, inputs=None):
        inputs = inputs or {"url": "http://example.test/graphql"}
        with patch.object(checks, "_http", side_effect=fake):
            return checks.check_graphql_introspection(
                self._finding(), inputs, self.project)

    def test_confirmed_on_one_bounded_post(self):
        fake = _GraphqlHTTP()
        result = self._run(fake)
        self.assertEqual(result.verdict, "confirmed")
        self.assertEqual([m for m, _ in fake.calls], ["POST"])  # stops at POST
        self.assertIn("2 schema type(s)", result.summary)
        self.assertIn("no pagination follow-up", result.summary)
        self.assertIn("POST returned 2 type(s)", result.evidence)
        self.assertIsNotNone(result.request_line)

    def test_200_without_schema_is_not_found_after_both_attempts(self):
        fake = _GraphqlHTTP(mode="disabled")
        result = self._run(fake)
        self.assertEqual(result.verdict, "not_found")
        self.assertEqual([m for m, _ in fake.calls], ["POST", "GET"])
        self.assertIn("no pagination follow-up", result.summary)

    def test_both_transport_failures_are_inconclusive(self):
        fake = _GraphqlHTTP(mode="fail")
        result = self._run(fake)
        self.assertEqual(result.verdict, "inconclusive")
        self.assertEqual(len(fake.calls), 2)

    def test_url_required_and_scope_enforced(self):
        fake = _GraphqlHTTP()
        result = self._run(fake, inputs={"url": ""})
        self.assertEqual(result.verdict, "error")
        self.assertEqual(fake.calls, [])
        result = self._run(fake, inputs={"url": "http://foreign.test/graphql"})
        self.assertEqual(result.verdict, "error")
        self.assertIn("scope refusal", result.summary)
        self.assertEqual(fake.calls, [])

    def test_registry_whitelist_and_playbook(self):
        self.assertTrue(checks.is_automated("graphql-introspection-exposure"))
        fields = {f.name: f for f in checks.needs_input(
            "graphql-introspection-exposure")}
        self.assertTrue(fields["url"].required)
        self.assertIsNone(checks._validate_inputs(
            "graphql-introspection-exposure",
            {"url": "http://example.test/graphql"}))
        self.assertIn("required", checks._validate_inputs(
            "graphql-introspection-exposure", {}) or "")


class _IisHTTP:
    """Fake _http: baseline missing-file 404 vs tilde-path statuses."""

    def __init__(self, tilde_code=None):
        self.tilde_code = tilde_code
        self.calls = []

    def __call__(self, method, url, **kwargs):
        self.calls.append(url)
        capture = kwargs.get("capture")
        path = urllib.parse.urlsplit(url).path
        tilde = "~1" in path
        code = (self.tilde_code or 404) if tilde else 404
        if capture is not None:
            capture.append(checks.HTTPExchange(f"{method} {url}",
                                               f"HTTP {code}\n\n"))
        return code, {}, f"code {code}"


class IisProbeTests(ProjectCase):
    """A-25 check: exactly 3 bounded tilde probes, never confirmed."""

    def _finding(self):
        return {"hostname": "example.test", "endpoint_path": None,
                "category": "INFO", "kind": "tech",
                "value": "Microsoft-IIS 10.0", "raw_json": "{}",
                "scan_id": db.create_scan(self.project.db_path)}

    def _run(self, fake, inputs=None):
        inputs = inputs or {"url": "https://example.test"}
        with patch.object(checks, "_http", side_effect=fake):
            return checks.check_iis_shortname(
                self._finding(), inputs, self.project)

    def test_differential_is_inconclusive_and_bounded(self):
        fake = _IisHTTP(tilde_code=200)
        result = self._run(fake)
        self.assertEqual(result.verdict, "inconclusive")
        self.assertEqual(len(fake.calls), 3)
        tilde_urls = [u for u in fake.calls if "~1" in u]
        self.assertEqual(len(tilde_urls), 2)
        self.assertTrue(all(u.startswith("https://example.test/")
                            for u in tilde_urls))
        self.assertIn("confirm the differential twice", result.summary)
        self.assertIn("baseline=404", result.evidence)

    def test_identical_statuses_are_not_found(self):
        fake = _IisHTTP()
        result = self._run(fake)
        self.assertEqual(result.verdict, "not_found")
        self.assertEqual(len(fake.calls), 3)
        self.assertIn("3 requests", result.summary)
        self.assertIn("baseline=404; /a*~1*/.aspx -> 404", result.evidence)

    def test_blank_url_falls_back_to_base_detection(self):
        fake = _IisHTTP()
        with patch.object(checks, "_base_url", return_value="https://example.test"):
            with patch.object(checks, "_http", side_effect=fake):
                result = checks.check_iis_shortname(
                    self._finding(), {"url": ""}, self.project)
        self.assertEqual(result.verdict, "not_found")
        self.assertEqual(len(fake.calls), 3)

    def test_unreachable_base_is_an_error(self):
        fake = _IisHTTP()
        with patch.object(checks, "_base_url", return_value=None):
            with patch.object(checks, "_http", side_effect=fake):
                result = checks.check_iis_shortname(
                    self._finding(), {}, self.project)
        self.assertEqual(result.verdict, "error")
        self.assertIn("no reachable base URL", result.summary)
        self.assertEqual(fake.calls, [])

    def test_registry_whitelist_and_playbook(self):
        self.assertTrue(checks.is_automated("iis-shortname-enum"))
        fields = {f.name: f for f in checks.needs_input("iis-shortname-enum")}
        self.assertFalse(fields["url"].required)  # blank = auto-detect
        self.assertIsNone(checks._validate_inputs("iis-shortname-enum", {}))
        self.assertIsNone(checks._validate_inputs(
            "iis-shortname-enum", {"url": "https://example.test"}))

    def test_graphql_playbook_keeps_firing_for_lab_suggestion(self):
        lib = _lib()
        finding = {"hostname": "example.test", "kind": "graphql",
                   "value": "GraphQL endpoint http://example.test/graphql "
                            "(typename probe answered 200; introspection not tested)",
                   "category": "CONFIG", "endpoint_path": None,
                   "raw_json": "{}"}
        score, _ = playbook_engine.match_score(
            lib["graphql-introspection-exposure"], finding)
        self.assertGreaterEqual(score, playbook_engine.SUGGEST_THRESHOLD)


class GraphqlDetectLabelTests(ProjectCase):
    """graphql_detect proves an endpoint with {__typename}, not introspection."""

    def test_finding_label_does_not_claim_introspection(self):
        body = '{"data":{"__typename":"Query"}}'
        with patch.object(graphql_detect, "_alive_targets",
                          return_value=["example.test"]), \
             patch.object(graphql_detect, "_base_for",
                          return_value="https://example.test"), \
             patch.object(graphql_detect, "_post_json",
                          return_value=(200, body)):
            findings = graphql_detect.run(self.project, self.root)
        self.assertEqual(len(findings), 1)
        value = findings[0].value
        self.assertEqual(
            value,
            "GraphQL endpoint https://example.test/graphql "
            "(typename probe answered 200; introspection not tested)")
        self.assertNotIn("introspection answered", value)
        # The endpoint finding still feeds the approval-gated introspection card.
        score, _ = playbook_engine.match_score(
            _lib()["graphql-introspection-exposure"],
            {"hostname": "example.test", "kind": "graphql", "value": value,
             "category": "CONFIG", "endpoint_path": None,
             "raw_json": findings[0].raw_json or "{}"})
        self.assertGreaterEqual(score, playbook_engine.SUGGEST_THRESHOLD)


if __name__ == "__main__":
    unittest.main()
