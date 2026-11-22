"""SAML signature wrapping: clean, wrapped, duplicate-ID and DOCTYPE inputs."""
from __future__ import annotations

import base64
import unittest

from app.capabilities import saml_wrap_probe as module
from app.capabilities.base import Context

SIGNED = """<ds:Signature xmlns:ds="http://www.w3.org/2000/09/xmldsig#">
  <ds:SignedInfo><ds:Reference URI="#{id}"/></ds:SignedInfo>
</ds:Signature>"""

CLEAN = f"""<Response xmlns="urn:oasis:names:tc:SAML:2.0:protocol">
  <Assertion ID="a1">{SIGNED.format(id='a1')}</Assertion>
</Response>"""

WRAPPED = f"""<Response xmlns="urn:oasis:names:tc:SAML:2.0:protocol">
  <Assertion ID="a1">{SIGNED.format(id='a1')}</Assertion>
  <Assertion ID="a2"><Subject>admin</Subject></Assertion>
</Response>"""

DUPLICATE = f"""<Response xmlns="urn:oasis:names:tc:SAML:2.0:protocol">
  <Assertion ID="a1">{SIGNED.format(id='a1')}</Assertion>
  <Assertion ID="a1">{SIGNED.format(id='a1')}</Assertion>
</Response>"""

MISMATCH = f"""<Response xmlns="urn:oasis:names:tc:SAML:2.0:protocol">
  <Assertion ID="a1">{SIGNED.format(id='other')}</Assertion>
</Response>"""


def _ctx(xml: str):
    blob = base64.b64encode(xml.encode()).decode()
    return Context("http://target.test/",
                   profile={"objects": {"saml_response": blob}})


class SamlWrapTests(unittest.TestCase):
    def test_clean_single_assertion_is_negative(self):
        result = module.run(_ctx(CLEAN))[0]
        self.assertEqual(result.verdict, "negative", result.as_dict())

    def test_two_assertions_one_signature_is_candidate(self):
        result = module.run(_ctx(WRAPPED))[0]
        self.assertEqual(result.verdict, "candidate", result.as_dict())
        self.assertIn("signature wrapping surface", result.evidence)
        self.assertIn("no signature of its own", result.evidence)

    def test_duplicate_ids_are_candidate(self):
        result = module.run(_ctx(DUPLICATE))[0]
        self.assertEqual(result.verdict, "candidate")
        self.assertIn("duplicate assertion ID", result.evidence)

    def test_reference_mismatch_is_candidate(self):
        result = module.run(_ctx(MISMATCH))[0]
        self.assertEqual(result.verdict, "candidate")
        self.assertIn("no signature reference resolves", result.evidence)

    def test_doctype_is_refused(self):
        xml = '<!DOCTYPE foo [<!ENTITY x SYSTEM "file:///etc/passwd">]><Response/>'
        result = module.run(_ctx(xml))[0]
        self.assertEqual(result.verdict, "blocked")
        self.assertIn("declaration refused", result.evidence)

    def test_missing_blob_is_blocked(self):
        result = module.run(Context("http://target.test/"))[0]
        self.assertEqual(result.verdict, "blocked")
        self.assertIn("No captured SAML response", result.title)


if __name__ == "__main__":
    unittest.main()
