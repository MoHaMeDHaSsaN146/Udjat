"""CRLF reflection: canary-only header, a header that always fires, a hardened twin."""
from __future__ import annotations

import unittest
import urllib.request

from app.capabilities import crlf_reflection_probe as module
from app.capabilities.base import Context
from tests import _bypass_fixture


class CrlfReflectionTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.server, cls.base = _bypass_fixture.start()

    @classmethod
    def tearDownClass(cls):
        cls.server.shutdown()
        cls.server.server_close()

    def context(self, path="/crlf/echo", param="q"):
        profile = {"routes": {"crlf": {"path": path, "param": param}}}
        return Context(self.base, profile=profile, opener=urllib.request.urlopen)

    def test_a_canary_only_header_is_a_candidate(self):
        results = module.run(self.context())
        self.assertEqual(results[0].verdict, "candidate", results[0].evidence)
        self.assertIn("injected=200/canary", results[0].evidence)
        self.assertIn("control", results[0].evidence)

    def test_a_hardened_route_is_negative(self):
        results = module.run(self.context("/crlf/hardened"))
        self.assertEqual(results[0].verdict, "negative", results[0].evidence)

    def test_a_header_that_always_fires_is_inconclusive(self):
        results = module.run(self.context("/crlf/any"))
        self.assertEqual(results[0].verdict, "inconclusive", results[0].evidence)
        self.assertIn("without the CRLF", results[0].title)

    def test_no_declared_parameter_is_blocked(self):
        ctx = Context(self.base, opener=urllib.request.urlopen)
        results = module.run(ctx)
        self.assertEqual(results[0].verdict, "blocked")
        self.assertIn("profile.routes.crlf", results[0].evidence)

    def test_an_unreachable_host_is_blocked(self):
        ctx = Context("http://127.0.0.1:1",
                      profile={"routes": {"crlf": {"path": "/x", "param": "q"}}},
                      opener=urllib.request.urlopen, timeout=1)
        results = module.run(ctx)
        self.assertEqual(results[0].verdict, "blocked")


if __name__ == "__main__":
    unittest.main()
