"""Credential stuffing: dossier without approval, uniform answers, a throttle."""
from __future__ import annotations

import unittest
import urllib.request

from app.capabilities import credential_stuffing_probe as module
from app.capabilities.base import Context
from tests import _bypass_fixture


class CredentialStuffingTests(unittest.TestCase):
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
                   "settings": {"stuffing_usernames": ["anna", "bob", "cara"]}}
        return Context(self.base, profile=profile, allow_state_change=allow,
                       opener=urllib.request.urlopen)

    def test_without_approval_it_is_a_dossier_and_sends_nothing(self):
        ctx = self.context()
        result = module.run(ctx)[0]
        self.assertEqual(result.verdict, "dossier")
        self.assertEqual(ctx.requests, 0)

    def test_uniform_rejections_are_a_candidate(self):
        result = module.run(self.context(allow=True))[0]
        self.assertEqual(result.verdict, "candidate", result.evidence)
        self.assertEqual(result.raw["attempts"], 3)

    def test_a_throttle_stops_the_run(self):
        result = module.run(self.context("/login/throttle", allow=True))[0]
        self.assertEqual(result.verdict, "negative", result.evidence)
        self.assertLessEqual(result.raw["attempts"], 3)

    def test_fewer_than_two_usernames_is_blocked(self):
        profile = {"routes": {"login": "/login/open"},
                   "settings": {"stuffing_usernames": ["solo"]}}
        ctx = Context(self.base, profile=profile, allow_state_change=True,
                      opener=urllib.request.urlopen)
        self.assertEqual(module.run(ctx)[0].verdict, "blocked")


if __name__ == "__main__":
    unittest.main()
