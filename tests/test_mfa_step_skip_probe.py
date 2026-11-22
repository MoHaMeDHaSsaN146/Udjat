"""MFA step skip: pre-OTP session served, still denied, and an open route."""
from __future__ import annotations

import unittest
import urllib.request

from app.capabilities import mfa_step_skip_probe as module
from app.capabilities.base import Context
from tests import _bypass_fixture


class MfaStepSkipTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.server, cls.base = _bypass_fixture.start()

    @classmethod
    def tearDownClass(cls):
        cls.server.shutdown()
        cls.server.server_close()

    def context(self, path="/mfa/panel", headers=None):
        return Context(self.base,
                       profile={"routes": {"post_mfa": path}},
                       headers=headers if headers is not None
                       else {"Cookie": "preauth=1"},
                       opener=urllib.request.urlopen)

    def test_a_pre_otp_session_that_reaches_the_page_is_a_candidate(self):
        result = module.run(self.context())[0]
        self.assertEqual(result.verdict, "candidate", result.evidence)
        self.assertIn("anonymous=403", result.evidence)
        self.assertIn("pre-otp=200", result.evidence)

    def test_a_route_that_still_denies_is_negative(self):
        result = module.run(self.context("/mfa/hardened"))[0]
        self.assertEqual(result.verdict, "negative", result.evidence)

    def test_a_public_route_is_inconclusive(self):
        result = module.run(self.context("/mfa/open"))[0]
        self.assertEqual(result.verdict, "inconclusive", result.evidence)

    def test_no_supplied_session_is_blocked(self):
        result = module.run(self.context(headers={}))[0]
        self.assertEqual(result.verdict, "blocked")
        self.assertIn("pre-OTP", result.title)


if __name__ == "__main__":
    unittest.main()
