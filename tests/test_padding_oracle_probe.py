"""Padding oracle: dossier, a distinct padding error, and a generic rejection."""
from __future__ import annotations

import base64
import unittest
import urllib.request

from app.capabilities import padding_oracle_probe as module
from app.capabilities.base import Context
from tests import _bypass_fixture

CIPHER = base64.b64encode(b"udjat-block-0123456789").decode()


class PaddingOracleTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.server, cls.base = _bypass_fixture.start()

    @classmethod
    def tearDownClass(cls):
        cls.server.shutdown()
        cls.server.server_close()

    def context(self, path="/crypto/decrypt", allow=False):
        profile = {"routes": {"decrypt": path},
                   "objects": {"ciphertext": CIPHER}}
        return Context(self.base, profile=profile, allow_state_change=allow,
                       opener=urllib.request.urlopen)

    def test_without_approval_it_is_a_dossier(self):
        ctx = self.context()
        result = module.run(ctx)[0]
        self.assertEqual(result.verdict, "dossier")
        self.assertEqual(ctx.requests, 0)

    def test_a_distinct_padding_error_is_a_candidate(self):
        result = module.run(self.context(allow=True))[0]
        self.assertEqual(result.verdict, "candidate", result.evidence)

    def test_a_generic_error_is_negative(self):
        result = module.run(self.context("/crypto/generic", allow=True))[0]
        self.assertEqual(result.verdict, "negative", result.evidence)

    def test_no_ciphertext_is_blocked(self):
        ctx = Context(self.base,
                      profile={"routes": {"decrypt": "/crypto/decrypt"}},
                      allow_state_change=True,
                      opener=urllib.request.urlopen)
        self.assertEqual(module.run(ctx)[0].verdict, "blocked")


if __name__ == "__main__":
    unittest.main()
