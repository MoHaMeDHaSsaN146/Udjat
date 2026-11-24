"""SSTI must not be confirmed by a number that was already on the page.

The check evaluated `"49" in body and probe not in body`. The baseline request
exists, but its body was only used to prove the marker is reflected — never to
prove that 49 was absent. So any page carrying 49 in a price, an id or a date
confirmed template injection on the first probe, and the report said so with a
`sent=2/5` evidence line that looked deliberate.

The baseline is now the control: a probe confirms only when it produced MORE
occurrences of the marker than the untouched response did.
"""

import unittest
import urllib.parse
from unittest.mock import patch

from app import checks
from test_regressions import ProjectCase


class _FakeHTTP:
    """Baseline vs probe bodies, keyed by the value that was injected."""

    def __init__(self, baseline: str, probe_bodies: dict[str, str] | None = None,
                 default_probe: str = "echoed"):
        self.baseline = baseline
        self.probe_bodies = probe_bodies or {}
        self.default_probe = default_probe
        self.values: list[str] = []

    def __call__(self, method, url, **kwargs):
        query = urllib.parse.parse_qs(urllib.parse.urlsplit(url).query)
        value = (query.get("ip") or [""])[0]
        self.values.append(value)
        if value == "UdjatProbe7":
            return 200, {}, self.baseline
        return 200, {}, self.probe_bodies.get(value, self.default_probe)


class SstiVerdictTests(ProjectCase):
    def _run(self, fake):
        finding = {"id": 1, "hostname": "example.test", "kind": "discovered_param",
                   "value": "example.test/search ? ip", "raw_json": "{}",
                   "category": "INFO"}
        inputs = {"url": "http://example.test/search?ip=x", "param": "ip",
                  "method": "GET"}
        with patch.object(checks, "_http", side_effect=fake):
            return checks.check_ssti_probe(finding, inputs, self.project)

    def test_a_page_that_already_contains_49_is_not_ssti(self):
        # A price list with 49 in it, and an input the app strips entirely
        # (a sanitiser, a WAF, a whitelist). The probe literal never comes back,
        # so the only thing left to decide on is the ambient 49 — which is
        # exactly what the old rule confirmed on.
        fake = _FakeHTTP("Price: 49 USD — you searched UdjatProbe7",
                         default_probe="Price: 49 USD")
        result = self._run(fake)
        self.assertEqual(result.verdict, "not_found")
        self.assertNotIn("confirmed", result.summary)

    def test_a_page_with_49_that_echoes_each_probe_is_not_ssti(self):
        probes = {p[0]: f"Price: 49 USD — you sent {p[0]}"
                  for p in checks.SSTI_PROBES}
        result = self._run(_FakeHTTP(
            "Price: 49 USD — you searched UdjatProbe7", probes))
        self.assertEqual(result.verdict, "not_found")

    def test_real_evaluation_is_still_confirmed(self):
        # Baseline has no 49; the probe answers 49 instead of the literal.
        fake = _FakeHTTP("Search results for UdjatProbe7", {"{{7*7}}": "result: 49"})
        result = self._run(fake)
        self.assertEqual(result.verdict, "confirmed")
        self.assertIn("evaluated 49", result.summary)

    def test_one_extra_marker_over_the_baseline_confirms(self):
        # The page carries 49 once; evaluation adds a second occurrence.
        fake = _FakeHTTP("Price 49 — search UdjatProbe7", {"{{7*7}}": "Price 49 -> 49"})
        result = self._run(fake)
        self.assertEqual(result.verdict, "confirmed")
        self.assertIn("baseline=1", result.evidence)

    def test_an_unreflected_marker_short_circuits(self):
        fake = _FakeHTTP("nothing to see")
        result = self._run(fake)
        self.assertEqual(result.verdict, "not_found")
        self.assertIn("not reflected", result.summary)

    def test_a_spring_el_page_is_confirmed_with_its_engine(self):
        # Only *{7*7} is evaluated; the Jinja/Freemarker payloads stay literal.
        fake = _FakeHTTP("Search results for UdjatProbe7",
                         {"*{7*7}": "result: 49"})
        result = self._run(fake)
        self.assertEqual(result.verdict, "confirmed")
        self.assertIn("Spring EL", result.evidence)

    def test_jinja_string_repetition_is_its_own_marker(self):
        # 7777777 is not a number a page carries by accident, and it proves
        # Jinja2 rather than Twig (which coerces 7*'7' to 49).
        fake = _FakeHTTP("Search results for UdjatProbe7",
                         {"{{7*'7'}}": "result: 7777777"})
        result = self._run(fake)
        self.assertEqual(result.verdict, "confirmed")
        self.assertIn("string repetition", result.evidence)

    def test_the_probe_table_covers_every_engine_family(self):
        engines = " ".join(p[2] for p in checks.SSTI_PROBES)
        for family in ("Jinja2", "Twig", "FreeMarker", "Spring", "Thymeleaf",
                       "ERB", "Smarty"):
            self.assertIn(family, engines)
        self.assertEqual(checks.SSTI_MAX_REQUESTS,
                         1 + len(checks.SSTI_PROBES))


if __name__ == "__main__":
    unittest.main()
