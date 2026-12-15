"""Regression tests for the 2026-12-13/14 defect audit (fixed 2026-12-15).

Every class here pins one confirmed finding from
``agent work/Buffy/issue-audit-2026-12-15.md``.
"""

from __future__ import annotations

import json
import os
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest import mock

from app import budget_io, crawl_modes, evidence_class, runtime
from app.collectors import (_jsparse, browser_discovery, content_discovery,
                            js_analysis, tech_fingerprint)


class DnsBucketTests(unittest.TestCase):
    """K1: the DNS budget bucket is per project, not per resolver."""

    def test_two_projects_get_separate_buckets(self):
        token = runtime.current.set({"project": SimpleNamespace(name="alpha")})
        try:
            self.assertEqual(budget_io.dns_bucket("1.1.1.1"), "dns:alpha:1.1.1.1")
        finally:
            runtime.current.reset(token)
        token = runtime.current.set({"project": SimpleNamespace(name="beta")})
        try:
            self.assertEqual(budget_io.dns_bucket("1.1.1.1"), "dns:beta:1.1.1.1")
        finally:
            runtime.current.reset(token)

    def test_outside_a_run_context_the_old_key_is_kept(self):
        self.assertEqual(budget_io.dns_bucket("127.0.0.1"), "dns:127.0.0.1")


class MarkOutcomeTests(unittest.TestCase):
    """S3: one blocked tool repeated the same partial line for every host."""

    def test_identical_messages_are_recorded_once(self):
        state: list = []
        token = runtime.outcome.set(state)
        try:
            runtime.mark_outcome("partial", "wafw00f blocked")
            runtime.mark_outcome("partial", "wafw00f blocked")
            runtime.mark_outcome("partial", "other reason")
            self.assertEqual(state, [("partial", "wafw00f blocked"),
                                     ("partial", "other reason")])
        finally:
            runtime.outcome.reset(token)


class ContentDiscoveryLimitsTests(unittest.TestCase):
    """C1: hardcoded 10 hosts / 20 req/s ignored the project budget."""

    def _limits(self, rate, env=None):
        env = env or {}
        with mock.patch("app.target_budget.get",
                        return_value={"rate": rate, "burst": 2, "inflight": 2}), \
                mock.patch.dict(os.environ, env, clear=False):
            return content_discovery._limits(object())

    def test_rate_follows_the_saved_project_budget(self):
        self.assertEqual(self._limits(1.0), (content_discovery.MAX_HOSTS, 1))

    def test_default_budget_rate_is_two_not_twenty(self):
        self.assertEqual(self._limits(2.0)[1], 2)

    def test_fractional_budget_rate_never_drops_to_zero(self):
        self.assertEqual(self._limits(0.25)[1], 1)

    def test_host_cap_comes_from_the_environment(self):
        self.assertEqual(self._limits(1.0, {"UDJAT_CONTENT_MAX_HOSTS": "25"})[0], 25)

    def test_invalid_host_cap_falls_back(self):
        self.assertEqual(self._limits(1.0, {"UDJAT_CONTENT_MAX_HOSTS": "abc"})[0],
                         content_discovery.MAX_HOSTS)

    def test_host_cap_is_bounded(self):
        self.assertEqual(self._limits(1.0, {"UDJAT_CONTENT_MAX_HOSTS": "99999"})[0],
                         content_discovery.HOST_CAP_LIMIT)

    def test_feroxbuster_command_carries_the_derived_rate(self):
        with mock.patch.object(content_discovery._shell, "which",
                               side_effect=lambda b: b == "feroxbuster"):
            spec = content_discovery._engine("https://example.test", Path("/tmp/o"),
                                             Path("/tmp/w"), 1)
        cmd = spec[0]
        self.assertEqual(cmd[cmd.index("--rate-limit") + 1], "1")


class PiiWindowTests(unittest.TestCase):
    """B1: the 80-character window matched digits in help-centre prose."""

    def test_adjacent_account_number_is_found(self):
        hits = crawl_modes.detect_pii(
            b"<p>Account number: 1234567890</p>", content_type="text/html")
        self.assertEqual([h["kind"] for h in hits], ["account"])
        self.assertEqual(hits[0]["masked"], "******7890")

    def test_markup_between_label_and_value_is_allowed(self):
        hits = crawl_modes.detect_pii(
            b"<b>Account Number</b>: 1234567890", content_type="text/html")
        self.assertEqual(len(hits), 1)

    def test_distant_number_after_the_label_is_not_pii(self):
        body = (b"<p>Open your account. Read the steps below to finish.</p>"
                b"<p>Reference 1234567890 appears later.</p>")
        self.assertEqual(crawl_modes.detect_pii(body, content_type="text/html"), [])

    def test_stylesheet_is_never_parsed(self):
        body = b".account{padding:0}.card-number-1234567890123456{color:red}"
        self.assertEqual(crawl_modes.detect_pii(body, content_type="text/css"), [])

    def test_card_and_ssn_shapes_still_match(self):
        card = crawl_modes.detect_pii(b"Card number: 4111111111111111",
                                      content_type="text/html")
        self.assertEqual([h["kind"] for h in card], ["card"])
        ssn = crawl_modes.detect_pii(b"SSN: 123-45-6789", content_type="text/html")
        self.assertEqual([h["kind"] for h in ssn], ["ssn"])

    def test_without_content_type_the_old_call_shape_still_works(self):
        hits = crawl_modes.detect_pii(b"Account number: 1234567890")
        self.assertEqual(len(hits), 1)


class FrameworkSinkTests(unittest.TestCase):
    """A4: framework escape hatches were missing from the sink vocabulary."""

    def test_angular_bypass_security_trust(self):
        self.assertIn("angular-bypass-security-trust",
                      js_analysis.sink_hits("x.bypassSecurityTrustHtml(v)"))
        self.assertIn("angular-bypass-security-trust",
                      js_analysis.sink_hits("s.bypassSecurityTrustResourceUrl(u)"))

    def test_react_vue_svelte_srcdoc(self):
        self.assertIn("react-dangerously-set-inner-html",
                      js_analysis.sink_hits("<div dangerouslySetInnerHTML={{__html: x}}/>"))
        self.assertIn("vue-v-html",
                      js_analysis.sink_hits('<div v-html="raw"></div>'))
        self.assertIn("svelte-raw-html",
                      js_analysis.sink_hits("{@html content}"))
        self.assertIn("srcdoc", js_analysis.sink_hits("frame.srcdoc = html"))

    def test_plain_text_is_still_empty(self):
        self.assertEqual(js_analysis.sink_hits("<p>v-html is a word here</p>"), {})


class VendorTagTests(unittest.TestCase):
    """A3: a sink row carried no vendor/library verdict."""

    def test_library_banners_are_recognised(self):
        self.assertEqual(js_analysis.vendor_of(
            "https://h/a.js", "/*! Lottie v5 */ var anim = 1"), "lottie")
        self.assertEqual(js_analysis.vendor_of(
            "https://h/charting_library/charting_library.js", ""), "tradingview")
        self.assertEqual(js_analysis.vendor_of(
            "https://h/jquery.min.js", ""), "jquery")

    def test_application_code_has_no_vendor(self):
        self.assertEqual(js_analysis.vendor_of(
            "https://h/app.js", "function render(el){ el.innerHTML = x }"), "")


class BodyHashTests(unittest.TestCase):
    """A7: duplicate bundle bodies produced duplicate findings."""

    def test_whitespace_only_difference_hashes_equal(self):
        self.assertEqual(js_analysis._body_hash("function a(){ return 1; }"),
                         js_analysis._body_hash("function a(){\n  return 1;\n}"))

    def test_different_bodies_differ(self):
        self.assertNotEqual(js_analysis._body_hash("var a = 1;"),
                            js_analysis._body_hash("var a = 2;"))


class GraphqlOperationTests(unittest.TestCase):
    """A2/D3: no operation inventory and no interpolation flag."""

    def test_query_and_mutation_are_extracted_once(self):
        body = ('const Q = gql`query GetUser($id: ID!) { user(id: $id) { id } }`;'
                'const Q2 = gql`query GetUser($id: ID!) { user(id: $id) { id } }`;'
                'const M = gql`mutation UpdateEmail($e: String!) '
                '{ updateEmail(email: $e) { ok } }`;')
        ops = js_analysis.graphql_operations(body)
        self.assertEqual([(o["kind"], o["name"]) for o in ops],
                         [("query", "GetUser"), ("mutation", "UpdateEmail")])
        self.assertFalse(ops[0]["interpolated"])

    def test_template_interpolation_is_flagged(self):
        body = 'const q = `query referrerDetail { r(referralId: "${r}") { id } }`;'
        ops = js_analysis.graphql_operations(body)
        self.assertEqual(len(ops), 1)
        self.assertTrue(ops[0]["interpolated"])

    def test_plain_javascript_is_ignored(self):
        self.assertEqual(js_analysis.graphql_operations(
            "const query = { a: 1 }; querySelect(x);"), [])


class SecretContextTests(unittest.TestCase):
    """B3: a js_secret row did not show the surrounding source text."""

    def test_context_is_present_and_value_is_masked(self):
        key = "AKIAQRS9876543210LMN"
        found = _jsparse.extract_secrets(f'var cfg = {{ key: "{key}" }};')
        self.assertEqual(len(found), 1)
        self.assertIn("var cfg", found[0].context)
        self.assertNotIn(key, found[0].context)
        self.assertEqual(found[0].preview, "AKIA…MN")

    def test_other_secret_constructors_keep_working(self):
        secret = _jsparse.Secret("label", "prev")
        self.assertEqual(secret.context, "")


class EvidenceClassTests(unittest.TestCase):
    """New inventory kinds must classify as static, never as a claim."""

    def test_graphql_operation_and_client_storage_are_static(self):
        for kind in ("graphql_operation", "client_storage"):
            row = {"kind": kind, "value": "x", "raw_json": "{}"}
            self.assertEqual(evidence_class.classify(row), evidence_class.STATIC)


class StorageInventoryTests(unittest.TestCase):
    """A5: no client-side storage inventory reached the database."""

    def test_token_shaped_key_becomes_a_finding_without_its_value(self):
        items = [{"area": "localStorage", "key": "token", "length": 512,
                  "shapes": ["token-key"]}]
        out = browser_discovery.parse_storage(items, "app.example.test")
        self.assertEqual(len(out), 1)
        self.assertEqual(out[0].kind, "client_storage")
        self.assertIn("token-key", out[0].value)
        self.assertNotIn("eyJ", out[0].raw_json)

    def test_plain_preference_is_not_a_finding(self):
        items = [{"area": "localStorage", "key": "theme", "length": 4,
                  "shapes": []}]
        self.assertEqual(
            browser_discovery.parse_storage(items, "app.example.test"), [])

    def test_garbage_input_is_ignored(self):
        self.assertEqual(browser_discovery.parse_storage(None, "h"), [])
        self.assertEqual(browser_discovery.parse_storage(["x", 3], "h"), [])


class WhatwebBudgetTests(unittest.TestCase):
    """P2: one whatweb call over 20 hosts held a scan for 4-6 minutes."""

    @staticmethod
    def _ok(cmd, timeout=None, **kwargs):
        return SimpleNamespace(returncode=0, stdout="", stderr="",
                               timed_out=False, missing_binary=None)

    def test_hosts_are_scanned_in_batches(self):
        with tempfile.TemporaryDirectory() as tmp:
            calls = []

            def fake(cmd, timeout=None, **kwargs):
                calls.append(list(cmd))
                path = Path(next(a for a in cmd
                                 if a.startswith("--log-json=")).split("=", 1)[1])
                entries = [{
                    "target": f"https://{host}/",
                    "plugins": {"JQuery": {"version": ["3.5.1"]}}}
                    for host in cmd if host.endswith(".test")]
                path.write_text(json.dumps(entries), encoding="utf-8")
                return self._ok(cmd)

            with mock.patch.object(tech_fingerprint, "WHATWEB_BATCH", 5), \
                    mock.patch.object(tech_fingerprint._shell, "run",
                                      side_effect=fake):
                out = tech_fingerprint._via_whatweb(
                    [f"h{i}.test" for i in range(12)], Path(tmp))
            self.assertEqual(len(calls), 3)
            self.assertEqual([len([a for a in c if a.endswith(".test")])
                              for c in calls], [5, 5, 2])
            self.assertEqual(sorted(out), sorted(f"h{i}.test" for i in range(12)))
            self.assertEqual(out["h0.test"], ["JQuery 3.5.1"])

    def test_missing_binary_returns_none(self):
        with tempfile.TemporaryDirectory() as tmp:
            missing = SimpleNamespace(returncode=127, stdout="", stderr="",
                                      timed_out=False, missing_binary="whatweb")
            with mock.patch.object(tech_fingerprint._shell, "run",
                                   return_value=missing):
                self.assertIsNone(tech_fingerprint._via_whatweb(
                    ["h.test"], Path(tmp)))

    def test_partial_json_from_a_timed_out_batch_is_still_parsed(self):
        with tempfile.TemporaryDirectory() as tmp:

            def fake(cmd, timeout=None, **kwargs):
                path = Path(next(a for a in cmd
                                 if a.startswith("--log-json=")).split("=", 1)[1])
                path.write_text(json.dumps([{
                    "target": "https://h.test/",
                    "plugins": {"JQuery": {"version": ["3.5.1"]}}}]),
                    encoding="utf-8")
                return SimpleNamespace(returncode=124, stdout="", stderr="",
                                       timed_out=True, missing_binary=None)

            with mock.patch.object(tech_fingerprint._shell, "run", side_effect=fake):
                out = tech_fingerprint._via_whatweb(["h.test"], Path(tmp))
            self.assertEqual(out, {"h.test": ["JQuery 3.5.1"]})

    def test_wall_clock_budget_stops_and_logs_remaining_hosts(self):
        with tempfile.TemporaryDirectory() as tmp:
            with mock.patch.object(tech_fingerprint.time, "monotonic",
                                   side_effect=[0.0, 0.0, 9.0]), \
                    mock.patch.object(tech_fingerprint, "WHATWEB_BATCH", 5), \
                    mock.patch.object(tech_fingerprint, "WHATWEB_SECONDS", 10), \
                    mock.patch.object(tech_fingerprint._shell, "run",
                                      side_effect=self._ok) as run, \
                    self.assertLogs(tech_fingerprint.log, level="WARNING") as logs:
                tech_fingerprint._via_whatweb(
                    [f"h{i}.test" for i in range(12)], Path(tmp))
            self.assertEqual(run.call_count, 1)
            self.assertTrue(any("skipped" in line for line in logs.output))

    def test_parse_whatweb_json_handles_garbage(self):
        self.assertEqual(tech_fingerprint.parse_whatweb_json("{{bad"), {})
        self.assertEqual(tech_fingerprint.parse_whatweb_json(""), {})


if __name__ == "__main__":
    unittest.main()
