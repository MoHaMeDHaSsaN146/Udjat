"""SAML metadata: signing waived, SHA-1 only, a hardened twin, non-XML."""
from __future__ import annotations

import unittest
import urllib.request

from app.capabilities import saml_metadata_probe as module
from app.capabilities.base import Context
from tests import _bypass_fixture


class SamlMetadataTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.server, cls.base = _bypass_fixture.start()

    @classmethod
    def tearDownClass(cls):
        cls.server.shutdown()
        cls.server.server_close()

    def context(self, path="/saml/metadata"):
        profile = {"routes": {"saml_metadata": path}}
        return Context(self.base, profile=profile, opener=urllib.request.urlopen)

    def test_a_waived_signing_flag_is_a_candidate(self):
        results = module.run(self.context())
        self.assertEqual(results[0].verdict, "candidate", results[0].evidence)
        self.assertIn("AuthnRequestsSigned", results[0].raw["waived_flags"])
        self.assertIn("WantAssertionsSigned", results[0].raw["waived_flags"])
        self.assertFalse(results[0].raw["entity_id_present"] is None)

    def test_sha1_is_a_candidate(self):
        results = module.run(self.context("/saml/metadata-sha1"))
        self.assertEqual(results[0].verdict, "candidate", results[0].evidence)
        self.assertEqual(results[0].raw["weak_methods"], ["rsa-sha1"])
        self.assertEqual(results[0].raw["waived_flags"], [])

    def test_a_hardened_document_is_negative(self):
        results = module.run(self.context("/saml/metadata-hardened"))
        self.assertEqual(results[0].verdict, "negative", results[0].evidence)

    def test_a_non_xml_body_is_blocked(self):
        results = module.run(self.context("/saml/notxml"))
        self.assertEqual(results[0].verdict, "blocked", results[0].evidence)
        self.assertIn("XML", results[0].title)

    def test_no_metadata_route_is_blocked(self):
        ctx = Context(self.base, opener=urllib.request.urlopen)
        results = module.run(ctx)
        self.assertEqual(results[0].verdict, "blocked")
        self.assertIn("saml_metadata", results[0].evidence)


if __name__ == "__main__":
    unittest.main()
