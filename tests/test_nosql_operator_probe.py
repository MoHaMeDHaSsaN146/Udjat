"""NoSQL operator: widened result set, literal treatment, a count that never tracks."""
from __future__ import annotations

import unittest
import urllib.request

from app.capabilities import nosql_operator_probe as module
from app.capabilities.base import Context
from tests import _bypass_fixture


class NosqlOperatorTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.server, cls.base = _bypass_fixture.start()

    @classmethod
    def tearDownClass(cls):
        cls.server.shutdown()
        cls.server.server_close()

    def context(self, path="/nosql/search", param="q"):
        profile = {"routes": {"nosql": {"path": path, "param": param}}}
        return Context(self.base, profile=profile, opener=urllib.request.urlopen)

    def test_a_widened_result_set_is_a_candidate(self):
        results = module.run(self.context())
        self.assertEqual(results[0].verdict, "candidate", results[0].evidence)
        self.assertGreater(results[0].raw["counts"]["operator"],
                           results[0].raw["counts"]["baseline"])
        self.assertEqual(results[0].raw["counts"]["control"], 0)

    def test_literal_treatment_is_negative(self):
        results = module.run(self.context("/nosql/hardened"))
        self.assertEqual(results[0].verdict, "negative", results[0].evidence)

    def test_a_regex_operator_that_widens_is_a_candidate(self):
        results = module.run(self.context("/nosql/regex"))
        self.assertEqual(results[0].verdict, "candidate", results[0].evidence)
        self.assertGreater(results[0].raw["counts"]["operator_regex"],
                           results[0].raw["counts"]["baseline"])

    def test_a_count_that_never_tracks_the_query_is_inconclusive(self):
        results = module.run(self.context("/nosql/any"))
        self.assertEqual(results[0].verdict, "inconclusive", results[0].evidence)

    def test_no_parameter_is_blocked(self):
        ctx = Context(self.base, opener=urllib.request.urlopen)
        results = module.run(ctx)
        self.assertEqual(results[0].verdict, "blocked")
        self.assertIn("profile.routes.nosql", results[0].evidence)

    def test_an_unreachable_host_is_blocked(self):
        ctx = Context("http://127.0.0.1:1",
                      profile={"routes": {"nosql": {"path": "/x",
                                                    "param": "q"}}},
                      opener=urllib.request.urlopen, timeout=1)
        results = module.run(ctx)
        self.assertEqual(results[0].verdict, "blocked")


if __name__ == "__main__":
    unittest.main()
