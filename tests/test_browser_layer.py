"""Config, guard, instrumentation and the confirmation rule.

These tests never launch Chromium: they pin the contracts that make the browser
layer safe and honest, and they must stay fast enough to run on every change.
The live sink fixtures are covered separately in test_browser_live.py.
"""

from __future__ import annotations

import tempfile
import unittest
from pathlib import Path

import yaml

from app.browser.config import (
    DEFAULT_DETECTORS,
    DEFAULT_SINKS,
    ConfigError,
    Instrumentation,
    load_config,
)
from app.browser.detectors.base import Candidate, Detector, Finding, Probe
from app.browser.detectors.csti import DETECTOR as CSTI
from app.browser.detectors.js_versions import load_cve_db, matching_cves, source_versions
from app.browser.detectors.link_manipulation import DETECTOR as LINK_MANIPULATION
from app.browser.detectors.link_manipulation import points_at_payload
from app.browser.guard import BlockedRequest, NetworkGuard
from app.browser.instrumentation import (
    build_init_script,
    new_token,
    prototype_property,
)
from app.browser.manager import Observation
from app.browser.runner import Runner

BASE_CONFIG = {
    "version": 1,
    "allowlist": ["shop.test"],
    "methods": ["GET", "HEAD"],
    "pacing": {"delay_ms": 0, "max_rps": 20, "max_pages": 10},
    "timeouts": {"navigation_ms": 5000, "settle_ms": 0},
    "runs": {"confirmations": 3, "parallel_pages": 1},
    "detectors": dict(DEFAULT_DETECTORS),
    "instrumentation": {"sinks": dict.fromkeys(DEFAULT_SINKS, True)},
    "browser": {"headless": True, "downloads": False},
    "logging": {"level": "ERROR", "dir": "data/test-browser"},
    "report": {"dir": "data/test-browser"},
    "cve_db": "app/browser/cve-db.yaml",
}


class _ConfigCase(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self._tmp.cleanup)
        self.path = Path(self._tmp.name) / "browser.yaml"

    def write(self, **changes) -> Path:
        data = {**BASE_CONFIG, **changes}
        self.path.write_text(yaml.safe_dump(data), encoding="utf-8")
        return self.path

    def load(self, **changes):
        return load_config(self.write(**changes))


class ConfigTests(_ConfigCase):
    def test_empty_allowlist_is_a_hard_error(self):
        with self.assertRaises(ConfigError) as ctx:
            self.load(allowlist=[])
        self.assertIn("allowlist is empty", str(ctx.exception))

    def test_allow_host_can_extend_but_not_replace_the_file(self):
        cfg = load_config(self.write(allowlist=[]), allow_hosts=["127.0.0.1"])
        self.assertEqual(cfg.allowlist, ("127.0.0.1",))

    def test_non_safe_method_needs_explicit_run_flag(self):
        with self.assertRaises(ConfigError):
            self.load(methods=["GET", "POST"])
        cfg = load_config(self.write(methods=["GET", "POST"]), allow_methods=["POST"])
        self.assertIn("POST", cfg.methods)

    def test_unknown_key_is_rejected_not_ignored(self):
        with self.assertRaises(ConfigError):
            self.load(extra={"silently": "ignored"})
        with self.assertRaises(ConfigError):
            self.load(detectors={"dom_xss": True, "typo_detector": True})

    def test_overrides_change_one_value(self):
        cfg = load_config(self.write(), overrides=["pacing.delay_ms=5", "runs.confirmations=2"])
        self.assertEqual(cfg.pacing.delay_ms, 5)
        self.assertEqual(cfg.runs.confirmations, 2)

    def test_missing_config_is_an_error(self):
        with self.assertRaises(ConfigError):
            load_config(Path(self._tmp.name) / "absent.yaml")

    def test_downloads_must_stay_disabled(self):
        with self.assertRaises(ConfigError):
            self.load(browser={"headless": True, "downloads": True})


class GuardTests(_ConfigCase):
    class _Route:
        def __init__(self):
            self.aborted = False
            self.continued = False

        def abort(self):
            self.aborted = True

        def continue_(self):
            self.continued = True

    class _Request:
        def __init__(self, url, method="GET", resource_type="document"):
            self.url = url
            self.method = method
            self.resource_type = resource_type

    def guard(self, **changes):
        return NetworkGuard(self.load(**changes))

    def test_exact_host_allowed_and_unknown_blocked(self):
        g = self.guard()
        self.assertTrue(g.decide("https://shop.test/catalog", "GET")[0])
        allowed, reason = g.decide("https://elsewhere.test/", "GET")
        self.assertFalse(allowed)
        self.assertIn("allowlist", reason)

    def test_wildcard_matches_apex_and_subdomain(self):
        g = self.guard(allowlist=["*.example.test"])
        self.assertTrue(g.decide("https://example.test/", "GET")[0])
        self.assertTrue(g.decide("https://a.b.example.test/", "GET")[0])
        self.assertFalse(g.decide("https://notexample.test/", "GET")[0])

    def test_non_http_schemes_are_blocked(self):
        g = self.guard(allowlist=["shop.test"])
        self.assertFalse(g.decide("file:///etc/passwd", "GET")[0])
        self.assertFalse(g.decide("javascript:alert(1)", "GET")[0])

    def test_disallowed_method_blocked_even_on_allowed_host(self):
        g = self.guard()
        self.assertFalse(g.decide("https://shop.test/x", "POST")[0])

    def test_route_records_and_aborts(self):
        g = self.guard()
        route = self._Route()
        g.route(route, self._Request("https://evil.test/x", "GET", "image"))
        self.assertTrue(route.aborted)
        self.assertEqual(len(g.blocked), 1)
        self.assertIsInstance(g.blocked[0], BlockedRequest)
        self.assertEqual(g.blocked[0].resource_type, "image")

    def test_429_sets_stop_reason(self):
        g = self.guard()

        class _Response:
            status = 429
            url = "https://shop.test/catalog"

        g.observe_response(_Response())
        self.assertIn("429", g.stop_reason)


    def test_403_on_a_static_asset_does_not_stop_the_run(self):
        g = self.guard()

        class _Request:
            resource_type = "image"

        class _Response:
            status = 403
            url = "https://shop.test/img/badge.png"
            request = _Request()

        g.observe_response(_Response())
        # B-3: one blocked image must not abort the whole verification.
        self.assertEqual(g.stop_reason, "")

    def test_403_on_probe_traffic_still_stops_the_run(self):
        g = self.guard()

        class _Request:
            resource_type = "document"

        class _Response:
            status = 403
            url = "https://shop.test/catalog"
            request = _Request()

        g.observe_response(_Response())
        self.assertIn("403", g.stop_reason)

    def test_429_on_a_static_asset_still_stops_the_run(self):
        g = self.guard()

        class _Request:
            resource_type = "font"

        class _Response:
            status = 429
            url = "https://shop.test/fonts/x.woff2"
            request = _Request()

        g.observe_response(_Response())
        # Throttling is server-wide: any resource carrying it ends the run.
        self.assertIn("429", g.stop_reason)

    def test_unknown_resource_type_is_treated_as_probe_traffic(self):
        g = self.guard()

        class _Response:
            status = 403
            url = "https://shop.test/x"

        g.observe_response(_Response())
        self.assertIn("403", g.stop_reason)


class InstrumentationTests(unittest.TestCase):
    def test_all_hooks_present_by_default(self):
        script = build_init_script(Instrumentation(), "tok123")
        for needle in ("innerHTML", "outerHTML", "insertAdjacentHTML",
                       "writeln", "eval", "Function", "setTimeout",
                       "Object.prototype", "Location.prototype",
                       "setAttribute", "textContent", "input.value", "anchor.href"):
            self.assertIn(needle, script)
        self.assertIn("tok123", script)
        self.assertIn(prototype_property("tok123"), script)

    def test_disabling_a_sink_removes_its_hook(self):
        sinks = dict.fromkeys(DEFAULT_SINKS, True)
        sinks["innerHTML"] = False
        script = build_init_script(Instrumentation(sinks=sinks), "tok")
        self.assertNotIn("push('innerHTML'", script)
        self.assertIn("push('outerHTML'", script)

    def test_token_is_unique_per_probe(self):
        self.assertNotEqual(new_token("x"), new_token("x"))

    def test_prototype_property_is_identifier_safe(self):
        prop = prototype_property("udjat-abc.123")
        self.assertTrue(prop.isidentifier())


class JsVersionTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        from app.config import ROOT

        cls.db = load_cve_db(ROOT / "app" / "browser" / "cve-db.yaml")

    def test_angular_1_7_7_is_affected_by_cve_2020_7676(self):
        hits = matching_cves("1.7.7", self.db["angular"])
        self.assertIn("CVE-2020-7676", [h.cve for h in hits])

    def test_angular_1_8_0_is_not_flagged(self):
        self.assertEqual(matching_cves("1.8.0", self.db["angular"]), [])

    def test_source_version_is_extracted_from_a_filename(self):
        found = source_versions(["https://x.test/js/jquery-1.12.4.min.js"])
        self.assertEqual(found.get("jquery"), "1.12.4")

    def test_unversioned_script_is_ignored(self):
        self.assertEqual(source_versions(["https://x.test/js/app.js"]), {})


class PrecisionTests(unittest.TestCase):
    """The evidence rules that keep a match from becoming a false positive."""

    def test_canary_inside_a_same_origin_query_is_not_the_destination(self):
        token = "linkmanabc123"
        self.assertFalse(points_at_payload(
            f"/catalog?category=Books&searchTerm=https://{token}.udjat.invalid/link", token))
        self.assertFalse(points_at_payload(f"https://shop.test/x?u=https://{token}.udjat.invalid/", token))
        self.assertTrue(points_at_payload(f"https://{token}.udjat.invalid/link", token))
        self.assertTrue(points_at_payload(f"https://a.{token}.udjat.invalid/link", token))

    def test_link_write_to_a_same_origin_href_is_a_note_not_a_finding(self):
        token = "linkmanabc123"
        probe = Probe(detector=LINK_MANIPULATION.name, candidate_url="https://shop.test/catalog",
                      url="https://shop.test/catalog?q=x", token=token, param="q",
                      payload=f"https://{token}.udjat.invalid/link")
        obs = Observation(probe_url=probe.url, ok=True, snapshot={
            "text": "", "html": "",
            "events": [{"sink": "setAttribute[href]", "kind": "dom",
                        "detail": f"/catalog?searchTerm=https://{token}.udjat.invalid/link",
                        "stack": "at ga"}],
        })
        self.assertIsNone(LINK_MANIPULATION.evaluate(probe, obs))
        self.assertIn("own origin", LINK_MANIPULATION.inconclusive(probe, obs))

    def test_link_write_to_the_canary_host_is_a_finding(self):
        token = "linkmanabc123"
        probe = Probe(detector=LINK_MANIPULATION.name, candidate_url="https://shop.test/catalog",
                      url="https://shop.test/catalog?q=x", token=token, param="q",
                      payload=f"https://{token}.udjat.invalid/link")
        obs = Observation(probe_url=probe.url, ok=True, snapshot={
            "text": "", "html": "",
            "events": [{"sink": "anchor.href", "kind": "dom",
                        "detail": f"https://{token}.udjat.invalid/link", "stack": "at x"}],
        })
        found = LINK_MANIPULATION.evaluate(probe, obs)
        self.assertIsNotNone(found)
        self.assertEqual(found.param, "q")

    def test_payload_keeps_quotes_and_angles_literal(self):
        candidate = Candidate(url="https://shop.test/blog", params=("q",))
        url = candidate.with_param("q", "'\"><svg/onload=x>")
        self.assertIn("q='\"><svg/onload=x>", url)
        self.assertNotIn("%27", url)
        structural = candidate.with_param("q", "a&b#c%d+e f")
        self.assertIn("a%26b%23c%25d%2Be%20f", structural)

    def test_fragment_route_injects_inside_hash(self):
        """Juice Shop's DOM page is ``/#/search?q=``, not the JSON API."""
        candidate = Candidate(url="https://shop.test/#/search?q=", params=("q",))
        self.assertEqual(candidate.with_param("q", "abc"),
                         "https://shop.test/#/search?q=abc")
        candidate = Candidate(url="https://shop.test/#/search", params=("q",))
        self.assertEqual(candidate.with_param("q", "abc"),
                         "https://shop.test/#/search?q=abc")

    def test_fragment_probe_keeps_a_valid_query_seed(self):
        from app.browser.detectors.dom_xss import DETECTOR as DOM_XSS

        candidate = Candidate("https://shop.test/page?lang=English",
                              params=("lang",))
        probes = [p for p in DOM_XSS.probes(candidate)
                  if p.extra.get("vector") == "fragment-markup"]
        self.assertEqual(len(probes), 2)
        self.assertTrue(all(p.url.startswith(
            "https://shop.test/page?lang=English#") for p in probes))
        self.assertTrue(all(p.token in p.url for p in probes))
        self.assertTrue(all(p.extra.get("client_fragment") for p in probes))

    def test_fragment_probe_needs_a_seed_value(self):
        from app.browser.detectors.dom_xss import DETECTOR as DOM_XSS

        candidate = Candidate("https://shop.test/page", params=("lang",))
        probes = [p for p in DOM_XSS.probes(candidate)
                  if p.extra.get("vector") == "fragment-markup"]
        self.assertEqual(probes, [])

    def test_fragment_probe_with_a_write_sink_is_high_confidence(self):
        from app.browser.detectors.dom_xss import DETECTOR as DOM_XSS

        candidate = Candidate("https://shop.test/page?lang=English",
                              params=("lang",))
        probe = next(p for p in DOM_XSS.probes(candidate)
                     if p.extra.get("vector") == "fragment-markup")
        obs = Observation(probe_url=probe.url, ok=True, snapshot={
            "text": "", "html": "",
            "hits": [{"kind": "dom_xss", "token": probe.token, "url": probe.url}],
            "events": [{"sink": "write", "kind": "dom",
                        "detail": probe.token, "stack": "at write"}],
        })
        found = DOM_XSS.evaluate(probe, obs)
        self.assertIsNotNone(found)
        self.assertEqual(found.confidence, "high")

    def test_fragment_execution_is_a_medium_dom_finding(self):
        """The fragment never reaches the server, so execution is DOM-side even
        when a framework binding hides the exact sink from instrumentation."""
        from app.browser.detectors.dom_xss import DETECTOR as DOM_XSS

        probe = DOM_XSS.probes(
            Candidate(url="https://shop.test/#/search?q=", params=("q",))
        )[0]
        obs = Observation(probe_url=probe.url, ok=True, snapshot={
            "text": "", "html": "",
            "hits": [{"kind": "dom_xss", "token": probe.token, "url": probe.url}],
            "events": [],
        })
        found = DOM_XSS.evaluate(probe, obs)
        self.assertIsNotNone(found)
        self.assertEqual(found.confidence, "medium")
        self.assertIn("fragment", found.sink)

    def test_dom_xss_needs_a_page_side_markup_sink(self):
        """Execution alone is not enough: server-rendered markup that runs is
        reflected XSS, and calling it DOM XSS would be a misclassification."""
        from app.browser.detectors.dom_xss import DETECTOR as DOM_XSS

        probe = DOM_XSS.probes(Candidate(url="https://shop.test/blog", params=("q",)))[0]
        obs = Observation(probe_url=probe.url, ok=True, snapshot={
            "text": "", "html": "",
            "hits": [{"kind": "dom_xss", "token": probe.token, "url": probe.url}],
            "events": [],
        })
        self.assertIsNone(DOM_XSS.evaluate(probe, obs))
        self.assertIn("server-rendered reflection", DOM_XSS.inconclusive(probe, obs))

    def test_csti_accepts_an_interpolated_attribute(self):
        """The server only sees {{1337*7}}; 9359 can only come from evaluation."""
        token = "cstiabc123"
        probe = CSTI.probes(Candidate(url="https://shop.test/catalog", params=("q",)))[0]
        probe = Probe(detector=probe.detector, candidate_url=probe.candidate_url, url=probe.url,
                      token=token, param="q", payload=probe.payload)
        obs = Observation(probe_url=probe.url, ok=True, snapshot={
            "text": "", "html": f'<input value="9359{token}">',
            "events": [], "hits": [],
        })
        found = CSTI.evaluate(probe, obs)
        self.assertIsNotNone(found)
        self.assertIn("live DOM attribute", found.sink)

    def test_csti_rejects_plain_reflection(self):
        probe = CSTI.probes(Candidate(url="https://shop.test/catalog", params=("q",)))[0]
        token = "cstiabc123"
        obs = Observation(probe_url=probe.url, ok=True, snapshot={
            "text": f"{{{{1337*7}}}}{token}", "html": f"{{{{1337*7}}}}{token}",
            "events": [], "hits": [],
        })
        self.assertIsNone(CSTI.evaluate(probe, obs))


class _AlwaysDetector(Detector):
    name = "always"
    needs_params = True

    def __init__(self, mode="always"):
        self.mode = mode
        self.calls = 0

    def probes(self, candidate: Candidate) -> list[Probe]:
        return [Probe(detector=self.name, candidate_url=candidate.url,
                      url=candidate.url + "?q=probe", token="tok", param="q")]

    def evaluate(self, probe: Probe, obs: Observation) -> Finding | None:
        self.calls += 1
        if self.mode == "never":
            return None
        if self.mode == "once" and self.calls > 1:
            return None
        return Finding(
            detector=self.name, category="CLIENT", url=probe.candidate_url,
            param=probe.param, source="URL parameter q", sink="test sink",
            evidence=("canary tok reached test sink",),
        )

    def inconclusive(self, probe: Probe, obs: Observation) -> str:
        return "no canary at sink" if self.mode == "never" else ""


class _FakeManager:
    def __init__(self, config, guard, cookies=None):
        self.guard = guard
        self.cookies = cookies or []

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        return False

    def observe(self, url, token, action=""):
        return Observation(probe_url=url, ok=True,
                           snapshot={"events": [], "hits": [], "text": "",
                                     "html": "", "token": token})


class _StopManager(_FakeManager):
    def observe(self, url, token, action=""):
        self.guard.stop_reason = "HTTP 429 at https://shop.test/x"
        return super().observe(url, token, action)


class RunnerTests(_ConfigCase):
    def runner(self, detector, manager_factory=_FakeManager, **overrides):
        dotted = [f"{key}={value}" for key, value in overrides.items()]
        cfg = load_config(self.write(), overrides=dotted)
        return Runner(config=cfg, guard=NetworkGuard(cfg), detectors=[detector],
                      manager_factory=manager_factory)

    def candidate(self):
        return Candidate(url="https://shop.test/catalog", params=("q",), source="test")

    def test_three_of_three_is_a_finding(self):
        result = self.runner(_AlwaysDetector()).run([self.candidate()])
        self.assertEqual(result["stats"]["findings"], 1)
        self.assertEqual(result["findings"][0]["runs_ok"], 3)
        self.assertEqual(result["findings"][0]["runs_total"], 3)

    def test_one_of_three_is_never_presented_as_a_finding(self):
        result = self.runner(_AlwaysDetector("once")).run([self.candidate()])
        self.assertEqual(result["stats"]["findings"], 0)
        self.assertEqual(result["stats"]["unconfirmed"], 1)
        self.assertEqual(result["unconfirmed"][0]["runs_ok"], 1)
        self.assertEqual(result["unconfirmed"][0]["runs_total"], 3)

    def test_silence_produces_a_note_not_a_finding(self):
        result = self.runner(_AlwaysDetector("never")).run([self.candidate()])
        self.assertEqual(result["stats"]["findings"], 0)
        self.assertEqual(result["stats"]["notes"], 1)
        self.assertIn("no canary", result["notes"][0]["note"])

    def test_429_stops_the_run(self):
        result = self.runner(_AlwaysDetector(), manager_factory=_StopManager).run(
            [self.candidate()])
        self.assertIn("429", result["stopped"])
        self.assertEqual(result["stats"]["pages"], 1)

    def test_page_budget_stops_before_confirmation(self):
        cfg = load_config(self.write(pacing={"delay_ms": 0, "max_rps": 20, "max_pages": 1}))
        runner = Runner(config=cfg, guard=NetworkGuard(cfg),
                        detectors=[_AlwaysDetector()], manager_factory=_FakeManager)
        result = runner.run([self.candidate()])
        self.assertIn("page budget", result["stopped"])
        self.assertEqual(result["stats"]["pages"], 1)


if __name__ == "__main__":
    unittest.main()
