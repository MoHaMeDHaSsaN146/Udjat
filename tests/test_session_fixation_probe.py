"""Session fixation: dossier, an identifier that survives login, and rotation."""
from __future__ import annotations

import unittest
import urllib.request

from app.capabilities import session_fixation_probe as module
from app.capabilities.base import Context
from tests import _bypass_fixture


class SessionFixationTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.server, cls.base = _bypass_fixture.start()

    @classmethod
    def tearDownClass(cls):
        cls.server.shutdown()
        cls.server.server_close()

    def context(self, path="/login/fixation", allow=False):
        profile = {"routes": {"login": path},
                   "objects": {"test_username": "anna",
                               "test_password": "udjat-pass"}}
        return Context(self.base, profile=profile, allow_state_change=allow,
                       opener=urllib.request.urlopen)

    def test_without_approval_it_is_a_dossier(self):
        ctx = self.context()
        result = module.run(ctx)[0]
        self.assertEqual(result.verdict, "dossier")
        self.assertEqual(ctx.requests, 0)

    def test_an_identifier_that_survives_is_a_candidate(self):
        result = module.run(self.context(allow=True))[0]
        self.assertEqual(result.verdict, "candidate", result.evidence)
        self.assertFalse(result.raw["rotated"])

    def test_a_rotated_identifier_is_negative(self):
        result = module.run(self.context("/login/rotate", allow=True))[0]
        self.assertEqual(result.verdict, "negative", result.evidence)
        self.assertTrue(result.raw["rotated"])

    def test_no_account_is_blocked(self):
        ctx = Context(self.base,
                      profile={"routes": {"login": "/login/fixation"}},
                      allow_state_change=True,
                      opener=urllib.request.urlopen)
        self.assertEqual(module.run(ctx)[0].verdict, "blocked")


if __name__ == "__main__":
    unittest.main()
