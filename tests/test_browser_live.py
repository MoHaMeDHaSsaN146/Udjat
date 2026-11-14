"""Live instrumented observations against the local sink fixtures.

Skips (does not fail) when Playwright/Chromium is unavailable, so the rest of
the suite stays runnable on a machine without a browser.  Run
``python -m playwright install chromium`` to enable it.
"""

from __future__ import annotations

import os
import tempfile
import unittest
from pathlib import Path

import yaml

from app.browser.config import DEFAULT_SINKS, load_config
from app.browser.detectors import Candidate
from app.browser.detectors.csti import DETECTOR as CSTI
from app.browser.detectors.dom_data_manipulation import DETECTOR as DOM_DATA
from app.browser.detectors.dom_manipulation import DETECTOR as DOM_MANIPULATION
from app.browser.detectors.dom_redirect import DETECTOR as DOM_REDIRECT
from app.browser.detectors.link_manipulation import DETECTOR as LINK_MANIPULATION
from app.browser.detectors.dom_xss import DETECTOR as DOM_XSS
from app.browser.detectors.js_versions import build_detector
from app.browser.detectors.prototype_pollution import DETECTOR as PROTOTYPE
from app.browser.guard import NetworkGuard
from app.browser.manager import BrowserManager


def _import_lab():
    """Import labs/browser-lab/server.py without turning labs into a package."""
    import importlib.util

    root = Path(__file__).resolve().parents[1]
    path = root / "labs" / "browser-lab" / "server.py"
    spec = importlib.util.spec_from_file_location("udjat_browser_lab", path)
    module = importlib.util.module_from_spec(spec)
    assert spec.loader is not None
    spec.loader.exec_module(module)
    return module


def _playwright_ready() -> bool:
    try:
        from playwright.sync_api import sync_playwright

        with sync_playwright() as p:
            browser = p.chromium.launch(headless=True)
            browser.close()
        return True
    except Exception:
        return False


# The browser is optional. UDJAT_NO_BROWSER=1 keeps this module importable on a
# machine where Chromium must not be launched (CI, or the Windows authoring box).
READY = os.environ.get("UDJAT_NO_BROWSER") != "1" and _playwright_ready()


@unittest.skipUnless(READY, "Playwright Chromium is not installed")
class LiveSinkTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        lab = _import_lab()
        cls.server, cls.thread, cls.base = lab.serve(0)
        cls._tmp = tempfile.TemporaryDirectory()
        cfg_path = Path(cls._tmp.name) / "browser.yaml"
        cfg_path.write_text(yaml.safe_dump({
            "version": 1,
            "allowlist": ["127.0.0.1"],
            "methods": ["GET", "HEAD"],
            "pacing": {"delay_ms": 0, "max_rps": 20, "max_pages": 100},
            "timeouts": {"navigation_ms": 8000, "settle_ms": 300},
            "runs": {"confirmations": 1, "parallel_pages": 1},
            "detectors": {"dom_xss": True, "csti": True, "prototype_pollution": True,
                          "dom_redirect": True, "dom_manipulation": True,
                          "dom_data_manipulation": True, "link_manipulation": True,
                          "js_versions": True},
            "instrumentation": {"sinks": dict.fromkeys(DEFAULT_SINKS, True)},
            "browser": {"headless": True, "downloads": False},
            "logging": {"level": "ERROR", "dir": cls._tmp.name},
            "report": {"dir": cls._tmp.name},
            "cve_db": "app/browser/cve-db.yaml",
        }), encoding="utf-8")
        cls.config = load_config(cfg_path)
        cls.guard = NetworkGuard(cls.config)
        cls.manager = BrowserManager(cls.config, cls.guard).__enter__()

    @classmethod
    def tearDownClass(cls) -> None:
        cls.manager.__exit__(None, None, None)
        cls.server.shutdown()
        cls.server.server_close()
        cls._tmp.cleanup()

    # -- helpers ---------------------------------------------------------
    def candidate(self, path: str, params=("q",)):
        return Candidate(url=self.base + path, params=tuple(params), source="fixture")

    def run_detector(self, detector, candidate):
        findings = []
        notes = []
        for probe in detector.probes(candidate):
            obs = self.manager.observe(probe.url, probe.token, probe.action)
            found = detector.evaluate_many(probe, obs)
            findings.extend(found)
            if not found:
                notes.append(detector.inconclusive(probe, obs))
        return findings, notes

    # -- one test per sink ----------------------------------------------
    def test_dom_xss_fixture_executes_canary(self):
        findings, _ = self.run_detector(DOM_XSS, self.candidate("/dom_xss"))
        self.assertTrue(findings, "no DOM XSS finding on the vulnerable fixture")
        self.assertEqual(findings[0].sink, "DOM HTML sink followed by script execution")

    def test_clean_fixture_is_silent(self):
        findings, _ = self.run_detector(DOM_XSS, self.candidate("/clean"))
        self.assertEqual(findings, [])

    def test_server_side_reflection_is_not_reported_as_dom_xss(self):
        findings, notes = self.run_detector(DOM_XSS, self.candidate("/reflected"))
        self.assertEqual(findings, [])
        self.assertTrue(any("server-rendered reflection" in n for n in notes), notes)

    def test_csti_fixture_evaluates_arithmetic(self):
        findings, _ = self.run_detector(CSTI, self.candidate("/csti"))
        self.assertTrue(findings)
        self.assertIn("9359", findings[0].evidence[0])

    def test_prototype_pollution_fixture(self):
        findings, _ = self.run_detector(PROTOTYPE, self.candidate("/proto"))
        self.assertTrue(findings)
        self.assertIn("Object.prototype", findings[0].sink)

    def test_dom_redirect_fixture_is_blocked_by_guard(self):
        findings, _ = self.run_detector(DOM_REDIRECT, self.candidate("/redirect"))
        self.assertTrue(findings)
        self.assertIn("navigation to an attacker-controlled origin", findings[0].sink)

    def test_link_manipulation_fixture_clicks_and_executes(self):
        findings, _ = self.run_detector(DOM_MANIPULATION, self.candidate("/links"))
        self.assertTrue(findings)
        self.assertIn("javascript: URL", findings[0].sink)

    def test_dom_data_manipulation_fixture(self):
        findings, _ = self.run_detector(DOM_DATA, self.candidate("/data_manip"))
        self.assertTrue(findings)
        self.assertIn("input.value", findings[0].sink)

    def test_link_manipulation_fixture(self):
        findings, _ = self.run_detector(LINK_MANIPULATION, self.candidate("/link_manip"))
        self.assertTrue(findings)
        self.assertIn("anchor.href", findings[0].sink)

    def test_same_origin_href_is_not_link_manipulation(self):
        """A canary that only rides inside this page's own query string is not
        a link to the attacker; the destination host decides."""
        findings, notes = self.run_detector(LINK_MANIPULATION,
                                            self.candidate("/same_origin_href"))
        self.assertEqual(findings, [])
        self.assertTrue(any("own origin" in n for n in notes), notes)

    def test_click_only_redirect_is_reached_by_the_click_action(self):
        findings, _ = self.run_detector(DOM_REDIRECT, self.candidate("/click_redirect", ("back",)))
        self.assertTrue(findings)
        self.assertIn("clicking an inert location-handler anchor", " ".join(findings[0].evidence))

    def test_javascript_url_consumed_by_a_location_handler_is_dom_xss(self):
        findings, _ = self.run_detector(DOM_XSS, self.candidate("/click_redirect", ("back",)))
        js = [f for f in findings if "javascript: URL" in f.sink]
        self.assertTrue(js, [f.sink for f in findings])
        self.assertIn("location handler", js[0].sink)

    def test_click_target_must_carry_the_canary_in_its_attribute(self):
        """The page's own query string makes every resolved href contain the
        canary.  A click must not be attributed to an anchor whose href
        attribute is inert."""
        findings, _ = self.run_detector(DOM_MANIPULATION,
                                        self.candidate("/click_redirect", ("back",)))
        self.assertEqual(findings, [])

    def test_csp_blocks_execution_and_no_finding_is_claimed(self):
        findings, notes = self.run_detector(DOM_XSS, self.candidate("/csp"))
        self.assertEqual(findings, [])

    def test_runtime_library_inventory_finds_known_cve(self):
        detector = build_detector(self.config.cve_path())
        findings, _ = self.run_detector(detector, self.candidate("/libs", params=()))
        self.assertTrue(findings)
        evidence = " ".join(findings[0].evidence)
        self.assertIn("CVE-2019-11358", evidence)
        self.assertEqual(findings[0].confidence, "high")
        self.assertIn("runtime", evidence)

    def test_ten_consecutive_runs_are_stable(self):
        detector = DOM_XSS
        candidate = self.candidate("/dom_xss")
        probe = detector.probes(candidate)[0]
        hits = 0
        for _ in range(10):
            obs = self.manager.observe(probe.url, probe.token)
            hits += bool(detector.evaluate_many(probe, obs))
        self.assertEqual(hits, 10)


if __name__ == "__main__":
    unittest.main()
