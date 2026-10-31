"""httpx/hakrawler transport profiles: the gate must be passable, not padded.

Measured 2026-10-31: `live_hosts` built an httpx argv with no `-http-proxy`, so
the shell gate refused it by construction (126) and every scan stayed `partial`
for a reason no operator could fix from the UI. hakrawler had no profile at all,
so its env-proxy transport could never be recognised either.
"""

import unittest
from unittest.mock import patch

from app.collectors import _shell, live_hosts
from app.collectors._shell import ShellResult
from test_regressions import ProjectCase

GW = "http://127.0.0.1:8899"
HCMD = ["hakrawler", "-d", "2", "-dr", "-t", "2"]
HENV = {"HTTP_PROXY": GW, "HTTPS_PROXY": GW, "http_proxy": GW, "https_proxy": GW}
TCMD = ["httpx", "-l", "in.txt", "-silent", "-json", "-td",
        "-http-proxy", GW, "-rl", "5"]


class TransportProfileTests(ProjectCase):
    # -- hakrawler: transport is the environment, not a flag ---------------
    def test_hakrawler_loopback_env_passes_the_transport_half(self):
        with patch.object(_shell.adapters, "live_verified", return_value=True):
            self.assertFalse(_shell.budget_blocked(HCMD, HENV))

    def test_hakrawler_foreign_env_is_not_a_metered_transport(self):
        env = dict(HENV, HTTP_PROXY="http://10.1.2.3:3128")
        with patch.object(_shell.adapters, "live_verified", return_value=True):
            self.assertTrue(_shell.budget_blocked(HCMD, env))

    def test_hakrawler_without_env_is_blocked(self):
        with patch.object(_shell.adapters, "live_verified", return_value=True):
            self.assertTrue(_shell.budget_blocked(HCMD, {}))
            self.assertTrue(_shell.budget_blocked(HCMD, None))

    def test_hakrawler_unbounded_shape_is_blocked(self):
        cmd = ["hakrawler", "-d", "9"]                       # no -dr, no -t
        with patch.object(_shell.adapters, "live_verified", return_value=True):
            self.assertTrue(_shell.budget_blocked(cmd, HENV))

    # -- httpx: flag-shaped transport -------------------------------------
    def test_httpx_profile_shape_passes_with_acceptance(self):
        with patch.object(_shell.adapters, "live_verified", return_value=True):
            self.assertFalse(_shell.budget_blocked(TCMD))

    def test_httpx_profile_shape_still_needs_live_acceptance(self):
        with patch.object(_shell.adapters, "live_verified", return_value=False):
            self.assertTrue(_shell.budget_blocked(TCMD))

    def test_httpx_without_gateway_is_blocked(self):
        cmd = ["httpx", "-l", "in.txt", "-silent", "-json", "-td"]
        with patch.object(_shell.adapters, "live_verified", return_value=True):
            self.assertTrue(_shell.budget_blocked(cmd))

    def test_httpx_foreign_gateway_is_blocked(self):
        cmd = [c if c != GW else "http://192.168.1.9:8899" for c in TCMD]
        with patch.object(_shell.adapters, "live_verified", return_value=True):
            self.assertTrue(_shell.budget_blocked(cmd))

    # -- the collector must build the admitted shape ----------------------
    def test_live_hosts_passes_the_gateway_into_httpx(self):
        workdir = self.root / "wd"
        workdir.mkdir()
        seen = {}

        def fake_run(cmd, **kw):
            seen["cmd"] = list(cmd)
            return ShellResult(1, "", "boom", None)

        with patch.object(_shell, "run", side_effect=fake_run):
            live_hosts._via_httpx(["example.test"], workdir, GW)
        cmd = seen["cmd"]
        self.assertIn("-http-proxy", cmd)
        self.assertEqual(cmd[cmd.index("-http-proxy") + 1], GW)
        self.assertIn("-rl", cmd)
        with patch.object(_shell.adapters, "live_verified", return_value=True):
            self.assertFalse(_shell.budget_blocked(cmd))

    def test_live_hosts_without_gateway_sends_no_proxy(self):
        workdir = self.root / "wd2"
        workdir.mkdir()
        seen = {}

        def fake_run(cmd, **kw):
            seen["cmd"] = list(cmd)
            return ShellResult(1, "", "boom", None)

        with patch.object(_shell, "run", side_effect=fake_run):
            live_hosts._via_httpx(["example.test"], workdir, None)
        self.assertNotIn("-http-proxy", seen["cmd"])


if __name__ == "__main__":
    unittest.main()
