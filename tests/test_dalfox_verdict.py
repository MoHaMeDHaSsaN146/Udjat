"""A tool verdict is a count, not an English sentence.

`decide()` recognised a negative dalfox run by phrases: "not vulnerable", "no
xss", "0 poc", "found 0 xss". v3 prints "XSS found 0 XSS"; a later build that
rewords the line (or localises it) while still printing the number would fall
through to `inconclusive` — safe, but the answer was in the output.

The number is now read first. The phrase list stays as a fallback so older
builds keep working.
"""

import unittest
from unittest.mock import patch

from app import checks, db
from app.collectors import _shell
from test_regressions import ProjectCase


class DalfoxVerdictTests(ProjectCase):
    def _run(self, stdout: str):
        finding = {"id": 1, "hostname": "example.test", "kind": "discovered_param",
                   "value": "example.test/search ? q", "raw_json": "{}",
                   "category": "INFO"}
        inputs = {"url": "http://example.test/search?q=x", "param": "q",
                  "cookie": "sid=1"}
        with patch.object(_shell, "run",
                          return_value=_shell.ShellResult(0, stdout, "", False)), \
                patch.object(checks, "fetch_form_state", return_value=({}, {})):
            return checks.check_dalfox_xss(finding, inputs, self.project)

    def test_a_reworded_zero_still_reads_as_not_found(self):
        # No phrase from the old list, but the count is unambiguous.
        result = self._run("scan complete — payloads tested: 80, findings: 0 XSS")
        self.assertEqual(result.verdict, "not_found")
        self.assertIn("0 findings", result.summary)

    def test_a_verified_finding_still_confirms(self):
        result = self._run("[V] payload reflected and executed at /search?q=<svg>")
        self.assertEqual(result.verdict, "confirmed")

    def test_a_non_zero_count_is_not_read_as_zero(self):
        # 10 must not be mistaken for 0 by a substring match.
        result = self._run("scan complete — 10 XSS")
        self.assertEqual(result.verdict, "inconclusive")

    def test_the_old_phrase_fallback_is_kept(self):
        result = self._run("no xss found in this run")
        self.assertEqual(result.verdict, "not_found")

    def test_a_reflection_without_verification_is_inconclusive(self):
        # The exact shape PracticeD produced on 2026-11-15.
        out = ("10:31AM INF found reflected 1 params\n"
               "  field1 valid_specials=\"/\\'{`<>\"();=|}[.:]+,$-\" invalid_specials=\"\"\n"
               "10:31AM WRN XSS found 0 XSS\n")
        result = self._run(out)
        self.assertEqual(result.verdict, "inconclusive", result.summary)
        self.assertIn("reflected", result.summary)
        self.assertIn("reflected_params=1", result.evidence)

    def test_zero_xss_without_a_reflection_stays_not_found(self):
        result = self._run("10:31AM WRN XSS found 0 XSS\n")
        self.assertEqual(result.verdict, "not_found", result.summary)


class DalfoxWafPacingTests(ProjectCase):
    """A known WAF turns on dalfox's adaptive pacing without a re-probe."""

    def _run(self, with_waf: bool):
        scan_id = db.create_scan(self.project.db_path)
        host_id = db.upsert_host(self.project.db_path, "example.test",
                                 "example.test", scan_id, is_root=True,
                                 status="alive")
        if with_waf:
            db.add_finding(self.project.db_path, scan_id, host_id, None,
                           "CONFIG", "waf", "Cloudflare", "{}")
        finding = {"id": 1, "hostname": "example.test",
                   "kind": "discovered_param",
                   "value": "example.test/search ? q", "raw_json": "{}",
                   "category": "INFO"}
        inputs = {"url": "http://example.test/search?q=x", "param": "q"}
        seen = {}

        def fake_run(cmd, **kwargs):
            seen["cmd"] = list(cmd)
            return _shell.ShellResult(0, "XSS found 0 XSS", "", False)

        with patch.object(_shell, "run", side_effect=fake_run), \
                patch.object(checks, "fetch_form_state", return_value=({}, {})):
            result = checks.check_dalfox_xss(finding, inputs, self.project)
        return seen["cmd"], result

    def test_known_waf_adds_adaptive_pacing(self):
        cmd, result = self._run(with_waf=True)
        self.assertIn("--waf-evasion", cmd)
        self.assertIn("--rate-limit", cmd)
        self.assertIn("waf-evasion=on (Cloudflare)", result.evidence)

    def test_no_waf_keeps_the_bounded_default_shape(self):
        cmd, result = self._run(with_waf=False)
        self.assertNotIn("--waf-evasion", cmd)
        self.assertNotIn("--rate-limit", cmd)
        self.assertNotIn("waf-evasion=on", result.evidence)


if __name__ == "__main__":
    unittest.main()
