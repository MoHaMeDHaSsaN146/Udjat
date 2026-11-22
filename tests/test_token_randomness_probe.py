"""Token randomness: a counter, a repeated value, and random samples."""
from __future__ import annotations

import unittest
import urllib.request

from app.capabilities import token_randomness_probe as module
from app.capabilities.base import Context
from tests import _bypass_fixture


class TokenRandomnessTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.server, cls.base = _bypass_fixture.start()

    @classmethod
    def tearDownClass(cls):
        cls.server.shutdown()
        cls.server.server_close()

    def context(self, path="/token/weak"):
        return Context(self.base, profile={"routes": {"token": path}},
                       opener=urllib.request.urlopen)

    def test_a_counter_is_a_candidate(self):
        result = module.run(self.context())[0]
        self.assertEqual(result.verdict, "candidate", result.evidence)
        self.assertIn("increment", result.title)

    def test_a_repeated_value_is_a_candidate(self):
        result = module.run(self.context("/token/repeat"))[0]
        self.assertEqual(result.verdict, "candidate", result.evidence)
        self.assertIn("repeats", result.title)

    def test_random_samples_are_negative(self):
        result = module.run(self.context("/token/strong"))[0]
        self.assertEqual(result.verdict, "negative", result.evidence)

    def test_no_declared_route_is_blocked(self):
        result = module.run(Context(self.base,
                                    opener=urllib.request.urlopen))[0]
        self.assertEqual(result.verdict, "blocked")


if __name__ == "__main__":
    unittest.main()
