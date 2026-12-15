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

    def test_httpx_profile_shape_is_transport_admitted(self):
        # httpx observes read-only facts; the loopback gateway is its whole
        # admission proof, matching the crawler class.
        with patch.object(_shell.adapters, "live_verified", return_value=False):
            self.assertFalse(_shell.budget_blocked(TCMD))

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


class WhatwebTransportTests(ProjectCase):
    """whatweb takes host:port, so the gate strips the gateway's scheme.

    Measured 2026-12-05: `whatweb --proxy http://127.0.0.1:8787` exits 0 and
    writes an empty JSON file (no request reached the proxy), while the same
    proxy as `127.0.0.1:8787` installs and is used. The URL form must
    therefore stay refused, not be quietly accepted.
    """

    WHATWEB = ["whatweb", "--log-json=/tmp/ww.json", "--no-errors", "-q",
               "http://example.test/"]

    def test_whatweb_is_admitted_by_a_hostport_gateway(self):
        self.assertTrue(_shell.budget_blocked(self.WHATWEB))
        self.assertFalse(_shell.budget_blocked(
            self.WHATWEB + ["--proxy", "127.0.0.1:8899"]))
        self.assertTrue(_shell.budget_blocked(
            self.WHATWEB + ["--proxy", "http://127.0.0.1:8899"]))
        self.assertTrue(_shell.budget_blocked(
            self.WHATWEB + ["--proxy", "10.1.2.3:8080"]))

    def test_the_spine_injects_the_gateway_without_its_scheme(self):
        from types import SimpleNamespace
        from app import runtime

        seen = {}

        class _Proc:
            returncode = 0
            pid = 4242

            def communicate(self, input=None, timeout=None):
                return "[]", ""

            def kill(self):
                pass

        def fake_popen(argv, **kwargs):
            seen["argv"] = list(argv)
            return _Proc()

        token = runtime.current.set({"gateway_proxy": GW})
        try:
            with patch.object(_shell, "which", return_value="/usr/bin/whatweb"), \
                    patch.object(_shell.subprocess, "Popen", side_effect=fake_popen):
                result = _shell.run(list(self.WHATWEB))
        finally:
            runtime.current.reset(token)
        self.assertIsNone(result.missing_binary)
        argv = seen["argv"]
        self.assertIn("--proxy", argv)
        self.assertEqual(argv[argv.index("--proxy") + 1], "127.0.0.1:8899")


class MeteredDetectionTransportTests(ProjectCase):
    """A verdict tool with a proxy transport owes traffic, not a note."""

    SQLMAP = ["sqlmap", "-u", "http://example.test/s?id=1", "-p", "id",
              "--batch", "--level=3", "--risk=2", "--threads=1"]

    def test_sqlmap_is_admitted_by_its_loopback_gateway(self):
        self.assertTrue(_shell.budget_blocked(self.SQLMAP))
        self.assertFalse(_shell.budget_blocked(self.SQLMAP + ["--proxy", GW]))
        self.assertTrue(_shell.budget_blocked(
            self.SQLMAP + ["--proxy", "http://10.1.2.3:8080"]))

    def test_sqlmap_depth_is_a_range_not_one_hardcoded_shape(self):
        base = [t for t in self.SQLMAP
                if not t.startswith(("--level=", "--risk="))]
        for level, risk, admitted in ((1, 1, True), (5, 2, True),
                                      (6, 2, False), (3, 3, False)):
            cmd = base + [f"--level={level}", f"--risk={risk}", "--proxy", GW]
            self.assertEqual(not _shell.budget_blocked(cmd), admitted,
                             (level, risk))

    def test_ffuf_is_admitted_by_its_loopback_gateway(self):
        cmd = ["ffuf", "-u", "http://example.test/FUZZ", "-w", "w.txt:FUZZ",
               "-rate", "20", "-mc", "200", "-o", "out.json"]
        self.assertTrue(_shell.budget_blocked(cmd))
        self.assertFalse(_shell.budget_blocked(cmd + ["-x", GW]))
        self.assertTrue(_shell.budget_blocked(
            cmd + ["-x", "http://10.1.2.3:8080"]))
        self.assertTrue(_shell.budget_blocked(
            cmd + ["-x", GW, "-replay-proxy", GW]))

    def test_the_shell_injects_the_declared_gateway_without_a_tool_branch(self):
        from types import SimpleNamespace
        from app import runtime

        cmd = list(self.SQLMAP)
        seen = {}

        class _Proc:
            returncode = 0
            pid = 4242

            def communicate(self, input=None, timeout=None):
                return "", ""

            def kill(self):
                pass

        def fake_popen(argv, **kwargs):
            seen["argv"] = list(argv)
            return _Proc()

        token = runtime.current.set({"gateway_proxy": GW})
        try:
            with patch.object(_shell, "which", return_value="/usr/bin/sqlmap"), \
                    patch.object(_shell.subprocess, "Popen", side_effect=fake_popen):
                result = _shell.run(cmd)
        finally:
            runtime.current.reset(token)
        self.assertIsNone(result.missing_binary)
        argv = seen["argv"]
        self.assertIn("--proxy", argv)
        self.assertEqual(argv[argv.index("--proxy") + 1], GW)


if __name__ == "__main__":
    unittest.main()
