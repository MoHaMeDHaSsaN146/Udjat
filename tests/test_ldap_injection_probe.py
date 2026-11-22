"""LDAP filter break: error signal, widened count, hardened and always-error twins."""
from __future__ import annotations

import unittest
import urllib.request

from app.capabilities import ldap_injection_probe as module
from app.capabilities.base import Context
from tests import _bypass_fixture


class LdapInjectionTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.server, cls.base = _bypass_fixture.start()

    @classmethod
    def tearDownClass(cls):
        cls.server.shutdown()
        cls.server.server_close()

    def context(self, path="/ldap/search", param="q"):
        return Context(self.base,
                       profile={"routes": {"ldap": {"path": path,
                                                    "param": param}}},
                       opener=urllib.request.urlopen)

    def test_a_filter_break_raises_a_directory_error(self):
        results = module.run(self.context())
        self.assertEqual(results[0].verdict, "candidate", results[0].evidence)
        self.assertIn("injected=500", results[0].evidence)
        self.assertIn("baseline=200", results[0].evidence)

    def test_a_route_that_never_parses_filters_is_negative(self):
        results = module.run(self.context("/ldap/hardened"))
        self.assertEqual(results[0].verdict, "negative", results[0].evidence)

    def test_an_error_on_every_input_is_inconclusive(self):
        results = module.run(self.context("/ldap/any"))
        self.assertEqual(results[0].verdict, "inconclusive", results[0].evidence)
        self.assertIn("control", results[0].title)

    def test_no_declared_parameter_is_blocked(self):
        results = module.run(Context(self.base, opener=urllib.request.urlopen))
        self.assertEqual(results[0].verdict, "blocked")
        self.assertIn("profile.routes.ldap", results[0].evidence)


if __name__ == "__main__":
    unittest.main()
