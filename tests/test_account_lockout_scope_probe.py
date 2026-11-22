"""Lockout scope: dossier, an account that keeps answering, a real lockout."""
from __future__ import annotations

import unittest
import urllib.request

from app.capabilities import account_lockout_scope_probe as module
from app.capabilities.base import Context
from tests import _bypass_fixture


class AccountLockoutScopeTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.server, cls.base = _bypass_fixture.start()

    @classmethod
    def tearDownClass(cls):
        cls.server.shutdown()
        cls.server.server_close()

    def setUp(self):
        _bypass_fixture.Handler._throttle.clear()

    def context(self, path="/login/open", allow=False):
        profile = {"routes": {"login": path},
                   "objects": {"test_username": "anna"}}
        return Context(self.base, profile=profile, allow_state_change=allow,
                       opener=urllib.request.urlopen)

    def test_without_approval_it_is_a_dossier(self):
        ctx = self.context()
        result = module.run(ctx)[0]
        self.assertEqual(result.verdict, "dossier")
        self.assertEqual(ctx.requests, 0)

    def test_an_account_that_keeps_answering_is_a_candidate(self):
        result = module.run(self.context(allow=True))[0]
        self.assertEqual(result.verdict, "candidate", result.evidence)
        self.assertEqual(result.raw["attempts"], 3)

    def test_a_lockout_marker_is_negative(self):
        result = module.run(self.context("/login/throttle", allow=True))[0]
        self.assertEqual(result.verdict, "negative", result.evidence)

    def test_no_test_account_is_blocked(self):
        ctx = Context(self.base, profile={"routes": {"login": "/login/open"}},
                      allow_state_change=True, opener=urllib.request.urlopen)
        self.assertEqual(module.run(ctx)[0].verdict, "blocked")


if __name__ == "__main__":
    unittest.main()
