"""Host header: forwarded/host reflection, a fixed-host twin and a control header."""
from __future__ import annotations

import unittest
import urllib.request

from app.capabilities import host_header_probe as module
from app.capabilities.base import Context
from tests import _bypass_fixture


class HostHeaderTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.server, cls.base = _bypass_fixture.start()

    @classmethod
    def tearDownClass(cls):
        cls.server.shutdown()
        cls.server.server_close()

    def context(self, path="/host/echo"):
        return Context(self.base, profile={"routes": {"host_header": path}},
                       opener=urllib.request.urlopen)

    def test_a_forwarded_host_reaches_the_link(self):
        results = module.run(self.context("/host/xfh"))
        self.assertEqual(results[0].verdict, "candidate", results[0].evidence)
        self.assertIn("x-forwarded-host", results[0].evidence)

    def test_the_host_override_reaches_the_link(self):
        results = module.run(self.context("/host/echo"))
        self.assertEqual(results[0].verdict, "candidate", results[0].evidence)
        self.assertIn("control=200/clean", results[0].evidence)

    def test_a_fixed_host_page_is_negative(self):
        results = module.run(self.context("/host/hardened"))
        self.assertEqual(results[0].verdict, "negative", results[0].evidence)

    def test_a_page_that_reflects_any_header_is_inconclusive(self):
        results = module.run(self.context("/host/any"))
        self.assertEqual(results[0].verdict, "inconclusive", results[0].evidence)


if __name__ == "__main__":
    unittest.main()
