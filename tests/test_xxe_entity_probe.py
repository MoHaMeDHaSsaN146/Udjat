"""Internal entity: expanded, DOCTYPE refused, and a route that echoes the body."""
from __future__ import annotations

import unittest
import urllib.request

from app.capabilities import xxe_entity_probe as module
from app.capabilities.base import Context
from tests import _bypass_fixture


class XxeEntityTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.server, cls.base = _bypass_fixture.start()

    @classmethod
    def tearDownClass(cls):
        cls.server.shutdown()
        cls.server.server_close()

    def context(self, path="/xxe/xml"):
        return Context(self.base, profile={"routes": {"xxe": path}},
                       opener=urllib.request.urlopen)

    def test_an_expanded_internal_entity_is_a_candidate(self):
        results = module.run(self.context())
        self.assertEqual(results[0].verdict, "candidate", results[0].evidence)
        self.assertIn("entity=200/expanded", results[0].evidence)
        self.assertIn("plain=200/no-marker", results[0].evidence)

    def test_a_parser_that_refuses_the_doctype_is_negative(self):
        results = module.run(self.context("/xxe/hardened"))
        self.assertEqual(results[0].verdict, "negative", results[0].evidence)
        self.assertIn("refused", results[0].title)

    def test_an_echoing_route_is_inconclusive(self):
        results = module.run(self.context("/xxe/any"))
        self.assertEqual(results[0].verdict, "inconclusive", results[0].evidence)

    def test_no_declared_route_is_blocked(self):
        results = module.run(Context(self.base, opener=urllib.request.urlopen))
        self.assertEqual(results[0].verdict, "blocked")


if __name__ == "__main__":
    unittest.main()
