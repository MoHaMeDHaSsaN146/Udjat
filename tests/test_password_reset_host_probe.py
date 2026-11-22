"""Reset host: dossier, a link built from X-Forwarded-Host, and a fixed link."""
from __future__ import annotations

import unittest
import urllib.request

from app.capabilities import password_reset_host_probe as module
from app.capabilities.base import Context
from tests import _bypass_fixture


class PasswordResetHostTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.server, cls.base = _bypass_fixture.start()

    @classmethod
    def tearDownClass(cls):
        cls.server.shutdown()
        cls.server.server_close()

    def context(self, path="/reset/host", allow=False):
        profile = {"routes": {"reset": path},
                   "objects": {"test_email": "probe@udjat.invalid"}}
        return Context(self.base, profile=profile, allow_state_change=allow,
                       opener=urllib.request.urlopen)

    def test_without_approval_it_is_a_dossier(self):
        ctx = self.context()
        result = module.run(ctx)[0]
        self.assertEqual(result.verdict, "dossier")
        self.assertEqual(ctx.requests, 0)

    def test_a_header_derived_link_is_a_candidate(self):
        result = module.run(self.context(allow=True))[0]
        self.assertEqual(result.verdict, "candidate", result.evidence)

    def test_a_fixed_link_is_negative(self):
        result = module.run(self.context("/reset/plain", allow=True))[0]
        self.assertEqual(result.verdict, "negative", result.evidence)

    def test_no_test_address_is_blocked(self):
        ctx = Context(self.base, profile={"routes": {"reset": "/reset/host"}},
                      allow_state_change=True, opener=urllib.request.urlopen)
        self.assertEqual(module.run(ctx)[0].verdict, "blocked")


if __name__ == "__main__":
    unittest.main()
