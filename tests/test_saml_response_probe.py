"""SAML assertion review is offline: no request leaves the process."""
from __future__ import annotations

import base64
import unittest
import urllib.request

from app.capabilities import saml_response_probe as module
from app.capabilities.base import Context

UNSIGNED = ("<samlp:Response xmlns:samlp=\"urn:oasis:names:tc:SAML:2.0:protocol\""
            " xmlns:saml=\"urn:oasis:names:tc:SAML:2.0:assertion\">"
            "<saml:Assertion><saml:Conditions>"
            "<saml:AudienceRestriction><saml:Audience>urn:app</saml:Audience>"
            "</saml:AudienceRestriction></saml:Conditions>"
            "<saml:Subject><saml:SubjectConfirmation>"
            "<saml:SubjectConfirmationData Recipient=\"https://app/acs\""
            " InResponseTo=\"req-1\"/>"
            "</saml:SubjectConfirmation></saml:Subject>"
            "</saml:Assertion></samlp:Response>")

BOUND = UNSIGNED.replace(
    "<saml:Assertion>",
    "<saml:Assertion><ds:Signature xmlns:ds=\"http://www.w3.org/2000/09/"
    "xmldsig#\"><ds:SignatureMethod Algorithm=\"rsa-sha256\"/></ds:Signature>"
).replace("<saml:Audience>urn:app</saml:Audience>",
          "<saml:Audience>urn:app</saml:Audience>")

SHA1 = BOUND.replace("rsa-sha256", "rsa-sha1")


def profile(xml: str) -> dict:
    return {"objects": {"saml_response": base64.b64encode(
        xml.encode()).decode()}}


class SamlResponseTests(unittest.TestCase):
    def run_with(self, xml):
        ctx = Context("http://127.0.0.1:9", profile=profile(xml),
                      opener=urllib.request.urlopen)
        return module.run(ctx)[0]

    def test_an_unsigned_assertion_is_a_candidate(self):
        result = self.run_with(UNSIGNED)
        self.assertEqual(result.verdict, "candidate", result.evidence)
        self.assertIn("no signature", result.evidence)

    def test_sha1_is_reported(self):
        result = self.run_with(SHA1)
        self.assertEqual(result.verdict, "candidate", result.evidence)
        self.assertIn("SHA-1", result.evidence)

    def test_a_bound_assertion_is_negative(self):
        result = self.run_with(BOUND)
        self.assertEqual(result.verdict, "negative", result.evidence)
        self.assertTrue(result.raw["offline"])

    def test_a_doctype_is_refused_before_parsing(self):
        result = self.run_with(
            "<!DOCTYPE x [<!ENTITY e SYSTEM \"file:///etc/passwd\">]>"
            "<x>&e;</x>")
        self.assertEqual(result.verdict, "blocked")
        self.assertIn("declaration refused", result.evidence)

    def test_no_assertion_in_the_profile_is_blocked(self):
        ctx = Context("http://127.0.0.1:9", opener=urllib.request.urlopen)
        self.assertEqual(module.run(ctx)[0].verdict, "blocked")


if __name__ == "__main__":
    unittest.main()
