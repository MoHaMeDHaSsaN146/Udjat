"""Secret shapes: a served key is redacted, a documented example is not a finding."""
from __future__ import annotations

import unittest
import urllib.request

from app.capabilities import secret_pattern_probe as module
from app.capabilities.base import Context
from tests import _bypass_fixture


class SecretPatternTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.server, cls.base = _bypass_fixture.start()

    @classmethod
    def tearDownClass(cls):
        cls.server.shutdown()
        cls.server.server_close()

    def context(self, path="/secrets/page"):
        return Context(self.base, profile={"routes": {"secrets": path}},
                       opener=urllib.request.urlopen)

    def test_a_served_key_is_a_redacted_candidate(self):
        result = module.run(self.context())[0]
        self.assertEqual(result.verdict, "candidate", result.evidence)
        self.assertIn("aws-access-key=AKIA…", result.evidence)
        self.assertIn("private-key=", result.evidence)
        self.assertNotIn("AKIAZZZZZZZZZZZZZZZZ", result.evidence)

    def test_a_clean_page_is_negative(self):
        result = module.run(self.context("/secrets/hardened"))[0]
        self.assertEqual(result.verdict, "negative", result.evidence)

    def test_a_documented_example_value_is_not_a_finding(self):
        result = module.run(self.context("/secrets/placeholder"))[0]
        self.assertEqual(result.verdict, "negative", result.evidence)

    def test_redaction_keeps_four_characters_and_the_length(self):
        self.assertEqual(module.redact("AKIAABCDEFGHIJKLMNOP"), "AKIA…(20 chars)")


if __name__ == "__main__":
    unittest.main()
