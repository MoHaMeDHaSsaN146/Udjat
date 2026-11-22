"""Weak password policy: dossier, an accepted weak password, a policy message."""
from __future__ import annotations

import unittest
import urllib.request

from app.capabilities import weak_password_policy_probe as module
from app.capabilities.base import Context
from tests import _bypass_fixture


class WeakPasswordPolicyTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.server, cls.base = _bypass_fixture.start()

    @classmethod
    def tearDownClass(cls):
        cls.server.shutdown()
        cls.server.server_close()

    def context(self, path="/register", allow=False):
        profile = {"routes": {"register": path},
                   "objects": {"test_username": "udjat-probe"}}
        return Context(self.base, profile=profile, allow_state_change=allow,
                       opener=urllib.request.urlopen)

    def test_without_approval_it_is_a_dossier(self):
        ctx = self.context()
        result = module.run(ctx)[0]
        self.assertEqual(result.verdict, "dossier")
        self.assertEqual(ctx.requests, 0)

    def test_an_accepted_weak_password_is_a_candidate(self):
        result = module.run(self.context(allow=True))[0]
        self.assertEqual(result.verdict, "candidate", result.evidence)

    def test_a_policy_message_is_negative(self):
        result = module.run(self.context("/register/hardened", allow=True))[0]
        self.assertEqual(result.verdict, "negative", result.evidence)

    def test_no_registration_route_is_blocked(self):
        ctx = Context(self.base, profile={"objects": {"test_username": "x"}},
                      allow_state_change=True, opener=urllib.request.urlopen)
        self.assertEqual(module.run(ctx)[0].verdict, "blocked")


if __name__ == "__main__":
    unittest.main()
