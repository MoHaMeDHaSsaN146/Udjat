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

from app import checks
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


if __name__ == "__main__":
    unittest.main()
