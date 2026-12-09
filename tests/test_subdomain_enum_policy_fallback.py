"""A policy-refused subfinder must fall through to the free passive source.

Exit 126 is `_shell`'s refusal code (adapter contract disabled, or the budget
has no enforceable transport for that binary).  The tool never queried a
source, so the honest answer is "did not run" (None), not "ran and found
nothing" ([]).  The second reading skipped the crt.sh fallback and collapsed a
whole engagement to one hostname.
"""
from __future__ import annotations

import unittest
from pathlib import Path
from unittest import mock

from app.collectors import _shell, subdomain_enum

BLOCKED = ("BUDGET BLOCKED: adapter has no enforceable shared per-request "
           "transport; coverage incomplete")


def _result(returncode: int, stdout: str = "", stderr: str = "",
            missing_binary: str | None = None) -> _shell.ShellResult:
    return _shell.ShellResult(returncode, stdout, stderr,
                              missing_binary=missing_binary)


class PolicyRefusalTests(unittest.TestCase):
    def setUp(self):
        # ShellResult.__post_init__ reports coverage; keep this unit about the
        # return value, not about an ambient runtime context.
        patcher = mock.patch("app.runtime.mark_outcome")
        patcher.start()
        self.addCleanup(patcher.stop)

    def _via_subfinder(self, res):
        with mock.patch.object(subdomain_enum._shell, "run_streaming",
                               return_value=res):
            return subdomain_enum._via_subfinder("example.test", Path("."))

    def test_budget_refusal_falls_back(self):
        self.assertIsNone(self._via_subfinder(_result(126, "", BLOCKED)))

    def test_adapter_contract_refusal_falls_back(self):
        self.assertIsNone(self._via_subfinder(
            _result(126, "", "ADAPTER CONTRACT: httpx disabled")))

    def test_missing_binary_still_falls_back(self):
        self.assertIsNone(self._via_subfinder(
            _result(1, "", "not found", missing_binary="subfinder")))

    def test_a_real_empty_run_does_not_fall_back(self):
        """Negative control: exit 0 with no output means subfinder ran and the
        passive sources genuinely hold nothing for this domain."""
        self.assertEqual(self._via_subfinder(_result(0, "", "")), [])

    def test_names_survive_a_normal_run(self):
        self.assertEqual(
            self._via_subfinder(_result(0, "a.example.test\nb.example.test\n")),
            ["a.example.test", "b.example.test"])

    def test_off_domain_names_are_still_dropped(self):
        """Hard Rule 6 is unaffected by the refusal fix."""
        self.assertEqual(self._via_subfinder(_result(0, "evil.other.test\n")), [])


if __name__ == "__main__":
    unittest.main()
