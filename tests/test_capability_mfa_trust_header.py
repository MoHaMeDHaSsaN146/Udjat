"""The MFA trust-header branch, proved against the real loopback lab.

Two of these tests start ``labs/mfa-idp/app.py`` on a real socket and drive the
real capability module through ``urllib``: no fake opener, no mocked response.
The third uses the fixture transport to prove the critical-check gate sends
nothing but the two baselines.
"""
from __future__ import annotations

import importlib.util
import unittest
import urllib.request
from pathlib import Path

from app.capabilities import mfa_trust_header_probe
from app.capabilities.base import Context

from capability_support import Fixture, Response

ROOT = Path(__file__).resolve().parents[1]
LAB = ROOT / "labs" / "mfa-idp" / "app.py"


def _load_lab():
    spec = importlib.util.spec_from_file_location("mfa_idp_lab", LAB)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


class MfaTrustHeaderGateTests(unittest.TestCase):
    def test_without_critical_permission_only_the_baselines_are_sent(self):
        fixture = Fixture({
            ("GET", "/dashboard"): Response(403, body=b"<h1>Sign in</h1>"),
        })
        context = Context(
            "http://app.test",
            profile={"routes": {"post_mfa": "/dashboard"}},
            headers={"Cookie": "sid=pre"}, opener=fixture,
            allow_critical=False)
        results = mfa_trust_header_probe.run(context)
        self.assertEqual([item.verdict for item in results], ["dossier"])
        self.assertEqual(len(fixture.calls), 2)   # anonymous + pre-OTP only
        dossier = results[0].raw["dossier"]
        self.assertTrue(dossier.startswith(
            "MANUAL VERIFICATION REQUIRED — DO NOT AUTO-RUN"))
        self.assertIn("X-Forwarded-For: 127.0.0.1", dossier)
        self.assertIn("X-MFA: true", dossier)

    def test_a_pre_otp_session_that_already_works_is_the_step_skip_branch(self):
        fixture = Fixture({
            ("GET", "/dashboard"): lambda req, parts: (
                Response(403, body=b"login") if "Cookie" not in
                {k for k, _v in req.header_items()} else
                Response(200, body=b"<h1>Dashboard</h1>logout")),
        })
        context = Context(
            "http://app.test", profile={"routes": {"post_mfa": "/dashboard"}},
            headers={"Cookie": "sid=pre"}, opener=fixture,
            allow_critical=True)
        results = mfa_trust_header_probe.run(context)
        self.assertEqual(results[0].verdict, "candidate")
        self.assertEqual(results[0].raw.get("branch"), "step-skip")


class MfaLabEndToEndTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.lab = _load_lab()
        cls.server, cls.thread, cls.port = cls.lab.serve(0)
        cls.base = f"http://127.0.0.1:{cls.port}"

    @classmethod
    def tearDownClass(cls):
        cls.server.shutdown()
        cls.server.server_close()

    def _cookie(self) -> str:
        with urllib.request.urlopen(self.base + "/login", timeout=5) as resp:
            raw = resp.headers.get("Set-Cookie") or ""
        return raw.split(";")[0]

    def _run(self, route: str):
        context = Context(
            self.base, profile={"routes": {"post_mfa": route}},
            headers={"Cookie": self._cookie()},
            opener=urllib.request.urlopen, allow_critical=True,
            max_requests=20)
        return mfa_trust_header_probe.run(context), context

    def test_the_trusting_route_is_a_candidate(self):
        results, context = self._run("/dashboard")
        self.assertEqual(results[0].verdict, "candidate", results[0].evidence)
        self.assertEqual(results[0].raw["header"], "X-Forwarded-For")
        self.assertTrue(results[0].critical)
        self.assertEqual(results[0].raw["branch"], "trust-header")
        self.assertGreater(context.requests, 2)

    def test_the_strict_route_is_negative(self):
        results, _ = self._run("/dashboard-strict")
        self.assertEqual(results[0].verdict, "negative", results[0].evidence)
        self.assertIn("stayed denied", results[0].evidence)

    def test_a_post_otp_session_reaches_both_routes(self):
        # Control: the lab's dashboard is not simply public.
        cookie = self._cookie()
        request = urllib.request.Request(self.base + "/otp",
                                        headers={"Cookie": cookie})
        with urllib.request.urlopen(request, timeout=5) as resp:
            self.assertEqual(resp.status, 200)
        for route in ("/dashboard", "/dashboard-strict"):
            request = urllib.request.Request(self.base + route,
                                            headers={"Cookie": cookie})
            with urllib.request.urlopen(request, timeout=5) as resp:
                self.assertEqual(resp.status, 200)


if __name__ == "__main__":
    unittest.main()
