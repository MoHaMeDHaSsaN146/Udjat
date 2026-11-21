"""Parser type confusion: coerced spellings, a hardened twin, an unbounded route."""
from __future__ import annotations

import unittest
import urllib.request

from app.capabilities import parser_type_confusion_probe as module
from app.capabilities.base import Context
from tests import _bypass_fixture


class ParserTypeConfusionTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.server, cls.base = _bypass_fixture.start()

    @classmethod
    def tearDownClass(cls):
        cls.server.shutdown()
        cls.server.server_close()

    def context(self, template="/numeric/object/{id}", ident="7"):
        profile = {"routes": {"object_id": template},
                   "objects": {"object_id": ident}}
        return Context(self.base, profile=profile, opener=urllib.request.urlopen)

    def test_coerced_spellings_are_a_candidate(self):
        results = module.run(self.context())
        self.assertEqual(results[0].verdict, "candidate", results[0].evidence)
        self.assertGreaterEqual(len(results[0].raw["coerced_forms"]), 2)
        self.assertEqual(results[0].raw["control_status"], 404)

    def test_a_hardened_route_is_negative(self):
        results = module.run(self.context("/numeric/hardened/{id}"))
        self.assertEqual(results[0].verdict, "negative", results[0].evidence)

    def test_a_route_that_answers_anything_is_blocked(self):
        results = module.run(self.context("/numeric/any/{id}"))
        self.assertEqual(results[0].verdict, "blocked", results[0].evidence)
        self.assertIn("cannot exist", results[0].title)

    def test_a_non_numeric_identifier_is_blocked(self):
        results = module.run(self.context(ident="abc"))
        self.assertEqual(results[0].verdict, "blocked")
        self.assertIn("not numeric", results[0].title)

    def test_no_route_is_blocked(self):
        ctx = Context(self.base, opener=urllib.request.urlopen)
        results = module.run(ctx)
        self.assertEqual(results[0].verdict, "blocked")
        self.assertIn("object_id", results[0].evidence)


if __name__ == "__main__":
    unittest.main()
