"""A version we cannot order must not look like a library with no CVEs.

The detector matched a version against a PEP 440 range and turned
``InvalidVersion`` into an empty list. The finding then disappeared, so the
report said nothing at all — indistinguishable from "checked, clean".

Measured before writing this (``packaging`` 25.x): ``3.6.0.1``, ``1.2.3+build``
and ``2.0.0-rc.1`` are all **valid** PEP 440, so the audit that listed them as
the failure cases was wrong. What is really refused is a vendor suffix
(``3.6.0-custom``) or a filename flavour inside the version string
(``3.6.0.min``). The first is now reported; the second is recovered.
"""

import unittest

from app.browser.detectors.base import Probe
from app.browser.detectors.js_versions import (
    JsVersionsDetector,
    load_cve_db,
    matching_cves,
    parse_version,
)
from app.browser.manager import Observation


def _db():
    from app.config import ROOT

    return load_cve_db(ROOT / "app" / "browser" / "cve-db.yaml")


def _probe():
    return Probe(detector="js_versions", candidate_url="https://shop.test/",
                 url="https://shop.test/", token="",
                 note="inventory only: no parameter is touched")


def _obs(runtime, scripts=None):
    return Observation(probe_url="https://shop.test/", ok=True,
                       snapshot={"runtime": runtime, "scripts": scripts or []})


class ParseVersionTests(unittest.TestCase):
    def test_the_strings_the_audit_called_invalid_are_valid(self):
        # Pinned as a correction: these never needed normalising.
        for raw, expected in (("3.6.0.1", "3.6.0.1"),
                              ("1.2.3+build", "1.2.3+build"),
                              ("2.0.0-rc.1", "2.0.0rc1")):
            self.assertEqual(str(parse_version(raw)), expected, raw)

    def test_a_filename_flavour_inside_the_version_is_stripped(self):
        self.assertEqual(str(parse_version("3.6.0.min")), "3.6.0")
        self.assertEqual(str(parse_version("1.12.4-slim")), "1.12.4")

    def test_a_vendor_suffix_is_not_guessed(self):
        self.assertIsNone(parse_version("3.6.0-custom"))
        self.assertIsNone(parse_version("banana"))

    def test_a_flavoured_version_still_reaches_its_cve(self):
        hits = matching_cves("3.4.0.min", _db()["jquery"])
        self.assertIn("CVE-2020-11022", [h.cve for h in hits])


class UncomparableVersionIsReportedTests(unittest.TestCase):
    def setUp(self):
        self.detector = JsVersionsDetector(_db())
        self.probe = _probe()

    def test_an_unparsable_runtime_version_is_a_finding_not_silence(self):
        findings = self.detector.evaluate_many(
            self.probe, _obs({"jquery": "3.6.0-custom"}))
        self.assertEqual(len(findings), 1)
        found = findings[0]
        self.assertIn("not comparable", found.sink)
        self.assertEqual(found.confidence, "low")
        joined = " ".join(found.evidence)
        self.assertIn("no CVE verdict was produced", joined)
        self.assertIn("3.6.0-custom", joined)

    def test_a_comparable_version_without_a_hit_stays_quiet(self):
        # The correction must not turn "no known CVE" into noise.
        findings = self.detector.evaluate_many(
            self.probe, _obs({"jquery": "3.5.1"}))
        self.assertEqual(findings, [])
        self.assertIn("no CVE range matched",
                      self.detector.inconclusive(self.probe, _obs({"jquery": "3.5.1"})))


if __name__ == "__main__":
    unittest.main()
