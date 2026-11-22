"""Default credentials: dossier without approval, one pass with it, a denying twin."""
from __future__ import annotations

import unittest
import urllib.request

from app.capabilities import default_credentials_probe as module
from app.capabilities.base import Context
from tests import _bypass_fixture


class DefaultCredentialsTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.server, cls.base = _bypass_fixture.start()

    @classmethod
    def tearDownClass(cls):
        cls.server.shutdown()
        cls.server.server_close()

    def context(self, path="/login", allow=False, pairs=None):
        profile = {"routes": {"login": path},
                   "settings": {"default_credentials":
                                pairs or ["admin:admin", "guest:guest"]}}
        return Context(self.base, profile=profile, allow_state_change=allow,
                       opener=urllib.request.urlopen)

    def test_without_approval_it_is_a_dossier_and_sends_nothing(self):
        ctx = self.context()
        result = module.run(ctx)[0]
        self.assertEqual(result.verdict, "dossier")
        self.assertEqual(ctx.requests, 0)
        self.assertIn("MANUAL VERIFICATION REQUIRED", result.raw["dossier"])

    def test_with_approval_a_declared_pair_is_reported(self):
        result = module.run(self.context(allow=True))[0]
        self.assertEqual(result.verdict, "candidate", result.evidence)
        self.assertIn("accepted_username", result.raw)

    def test_a_hardened_login_is_negative(self):
        result = module.run(self.context(path="/login/hardened",
                                         allow=True))[0]
        self.assertEqual(result.verdict, "negative", result.evidence)
        self.assertEqual(result.raw["attempts"], 2)

    def test_no_declared_pairs_is_blocked(self):
        profile = {"routes": {"login": "/login"}, "settings": {}}
        ctx = Context(self.base, profile=profile, allow_state_change=True,
                      opener=urllib.request.urlopen)
        result = module.run(ctx)[0]
        self.assertEqual(result.verdict, "blocked")
        self.assertIn("default_credentials", result.evidence)


if __name__ == "__main__":
    unittest.main()
