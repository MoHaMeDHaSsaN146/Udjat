"""Response splitting: a second status line in one response, and an encoding twin."""
from __future__ import annotations

import unittest
import urllib.request

from app.capabilities import response_splitting_probe as module
from app.capabilities.base import Context
from tests import _bypass_fixture


class ResponseSplittingTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.server, cls.base = _bypass_fixture.start()

    @classmethod
    def tearDownClass(cls):
        cls.server.shutdown()
        cls.server.server_close()

    def context(self, path="/split/vulnerable", param="next"):
        return Context(self.base,
                       profile={"routes": {"split": {"path": path,
                                                     "param": param}}},
                       opener=urllib.request.urlopen)

    def test_an_injected_status_line_is_a_candidate(self):
        result = module.run(self.context())[0]
        self.assertEqual(result.verdict, "candidate", result.evidence)
        self.assertIn("second status line", result.title)

    def test_an_encoding_twin_is_negative(self):
        result = module.run(self.context("/split/hardened"))[0]
        self.assertEqual(result.verdict, "negative", result.evidence)

    def test_no_parameter_is_blocked(self):
        ctx = Context(self.base, opener=urllib.request.urlopen)
        self.assertEqual(module.run(ctx)[0].verdict, "blocked")

    def test_an_unreachable_host_is_blocked(self):
        ctx = Context("http://127.0.0.1:1",
                      profile={"routes": {"split": {"path": "/x",
                                                    "param": "q"}}},
                      opener=urllib.request.urlopen, timeout=1)
        self.assertEqual(module.run(ctx)[0].verdict, "blocked")


if __name__ == "__main__":
    unittest.main()
