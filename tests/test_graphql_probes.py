"""GraphQL batching and three-alias amplification: accepted twins and controls."""
from __future__ import annotations

import unittest
import urllib.request

from app.capabilities import graphql_alias_probe as alias_module
from app.capabilities import graphql_batching_probe as batch_module
from app.capabilities.base import Context
from tests import _bypass_fixture


class GraphQLProbeTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.server, cls.base = _bypass_fixture.start()

    @classmethod
    def tearDownClass(cls):
        cls.server.shutdown()
        cls.server.server_close()

    def context(self, path="/graphql"):
        profile = {"routes": {"graphql": path}}
        return Context(self.base, profile=profile, opener=urllib.request.urlopen)

    # -- batching ------------------------------------------------------
    def test_a_batched_array_is_a_candidate(self):
        results = batch_module.run(self.context())
        self.assertEqual(results[0].verdict, "candidate", results[0].evidence)
        self.assertIn("entries=2", results[0].evidence)

    def test_a_hardened_batch_is_negative(self):
        results = batch_module.run(self.context("/graphql/hardened"))
        self.assertEqual(results[0].verdict, "negative", results[0].evidence)

    def test_a_batch_only_route_is_negative(self):
        results = batch_module.run(self.context("/graphql/batch-hardened"))
        self.assertEqual(results[0].verdict, "negative", results[0].evidence)

    def test_a_gate_is_blocked(self):
        results = batch_module.run(self.context("/graphql/gate"))
        self.assertEqual(results[0].verdict, "blocked", results[0].evidence)

    def test_no_declared_route_is_blocked(self):
        results = batch_module.run(Context(self.base,
                                           opener=urllib.request.urlopen))
        self.assertEqual(results[0].verdict, "blocked")
        self.assertIn("profile.routes.graphql", results[0].evidence)

    # -- aliases -------------------------------------------------------
    def test_three_aliases_is_a_candidate(self):
        results = alias_module.run(self.context("/graphql/alias"))
        self.assertEqual(results[0].verdict, "candidate", results[0].evidence)
        self.assertIn("three aliases", results[0].evidence)
        self.assertGreaterEqual(results[0].raw["amplified_bytes"],
                                results[0].raw["base_bytes"] * 1.5)

    def test_collapsed_aliases_are_negative(self):
        results = alias_module.run(self.context("/graphql/alias-hardened"))
        self.assertEqual(results[0].verdict, "negative", results[0].evidence)

    def test_an_alias_gate_is_blocked(self):
        results = alias_module.run(self.context("/graphql/gate"))
        self.assertEqual(results[0].verdict, "blocked", results[0].evidence)

    def test_no_alias_route_is_blocked(self):
        results = alias_module.run(Context(self.base,
                                           opener=urllib.request.urlopen))
        self.assertEqual(results[0].verdict, "blocked")


if __name__ == "__main__":
    unittest.main()
