"""Regression tests for the 2026-12-15 _shell.py fixes.

K3: wafw00f takes its custom headers as a FILE (-H HEADERS); the profile is
written to a 0600 temp file and deleted when the child exits.
S2: a timeout must kill the whole process group, or a grandchild holding the
pipes keeps subprocess.run blocked after the child is killed.
"""

from __future__ import annotations

import os
import stat
import time
import unittest
from unittest.mock import patch

from app import headers
from app.collectors import _shell
from test_regressions import ProjectCase


class Wafw00fHeaderFileTests(ProjectCase):
    def setUp(self):
        super().setUp()
        self.store = self.root / "header_profiles.json"
        patcher = patch.dict(os.environ, {headers.STORE_ENV: str(self.store)})
        patcher.start()
        self.addCleanup(patcher.stop)
        profile = headers.create("Intigriti",
                                 {"X-Intigriti-Username": "anubis_x"})
        headers.set_project_profile(self.project, profile["id"])

    def test_wafw00f_gets_a_0600_header_file_that_is_removed_after_run(self):
        seen = {}

        class _Proc:
            returncode = 0
            pid = 4242

            def communicate(self, input=None, timeout=None):
                return "", ""

            def kill(self):
                pass

        def fake_popen(cmd, **kwargs):
            seen["cmd"] = list(cmd)
            if os.path.exists(seen["cmd"][-1]):
                seen["mode"] = stat.S_IMODE(os.stat(seen["cmd"][-1]).st_mode)
                with open(seen["cmd"][-1], encoding="utf-8") as handle:
                    seen["body"] = handle.read()
            return _Proc()

        with patch.object(_shell, "_run_ctx",
                          return_value={"project": self.project}), \
                patch.object(_shell, "which", return_value="/usr/bin/wafw00f"), \
                patch.object(_shell, "budget_blocked", return_value=False), \
                patch.object(_shell.subprocess, "Popen", side_effect=fake_popen):
            result = _shell.run(["wafw00f", "https://example.test", "-f", "json"])

        self.assertEqual(result.returncode, 0)
        self.assertEqual(seen["cmd"][-2], "-H")
        path = seen["cmd"][-1]
        self.assertEqual(seen["mode"], 0o600)
        self.assertIn("X-Intigriti-Username: anubis_x", seen["body"])
        self.assertFalse(os.path.exists(path), "header file must be removed")

    def test_wafw00f_is_not_reported_as_unable_to_carry_the_header(self):
        with patch.object(_shell, "_run_ctx",
                          return_value={"project": self.project}):
            cmd, warning, level = _shell._project_header_flags(
                ["wafw00f", "https://example.test"])
        try:
            self.assertIsNone(warning)
            self.assertIsNone(level)
            self.assertEqual(cmd[-2], "-H")
            self.assertTrue(os.path.exists(cmd[-1]))
        finally:
            _shell._cleanup_header_files(cmd)
        self.assertFalse(os.path.exists(cmd[-1]))


class GroupTimeoutTests(unittest.TestCase):
    @unittest.skipIf(os.name != "posix", "process groups need POSIX")
    def test_run_timeout_kills_grandchildren_and_returns(self):
        with patch.object(_shell, "budget_blocked", return_value=False), \
                patch.object(_shell, "which", return_value="/bin/sh"):
            started = time.monotonic()
            res = _shell.run(["sh", "-c", "sleep 30 & sleep 30"], timeout=1)
            elapsed = time.monotonic() - started
        self.assertTrue(res.timed_out)
        self.assertEqual(res.returncode, 124)
        self.assertLess(elapsed, 15.0)

    @unittest.skipIf(os.name != "posix", "process groups need POSIX")
    def test_run_streaming_timeout_kills_grandchildren_and_returns(self):
        with patch.object(_shell, "budget_blocked", return_value=False), \
                patch.object(_shell, "which", return_value="/bin/sh"):
            started = time.monotonic()
            res = _shell.run_streaming(
                ["sh", "-c", "echo hi; sleep 30 & sleep 30"], timeout=1)
            elapsed = time.monotonic() - started
        self.assertTrue(res.timed_out)
        self.assertLess(elapsed, 15.0)


if __name__ == "__main__":
    unittest.main()
