"""TLS hygiene: protocol/cipher grading is pure; a plaintext base is blocked."""
from __future__ import annotations

import unittest
import urllib.request

from app.capabilities import tls_hygiene_probe as module
from app.capabilities.base import Context


class TlsHygieneTests(unittest.TestCase):
    def test_a_current_protocol_with_a_trusted_chain_has_no_problem(self):
        self.assertEqual(module.grade("TLSv1.3", "TLS_AES_256_GCM_SHA384",
                                      trusted=True), [])

    def test_tls_1_1_is_obsolete(self):
        problems = module.grade("TLSv1.1", "ECDHE-RSA-AES128-GCM-SHA256",
                                trusted=True)
        self.assertIn("obsolete protocol TLSv1.1", problems)

    def test_rc4_and_an_untrusted_chain_are_reported(self):
        problems = module.grade("TLSv1.2", "RC4-SHA", trusted=False)
        self.assertTrue(any("weak cipher" in item for item in problems))
        self.assertTrue(any("not trusted" in item for item in problems))

    def test_a_plaintext_base_is_blocked_without_a_handshake(self):
        ctx = Context("http://127.0.0.1:9", opener=urllib.request.urlopen)
        results = module.run(ctx)
        self.assertEqual(results[0].verdict, "blocked")
        self.assertIn("not TLS", results[0].title)

    def test_an_unreachable_tls_port_is_blocked(self):
        ctx = Context("https://127.0.0.1:1", opener=urllib.request.urlopen,
                      timeout=1)
        results = module.run(ctx)
        self.assertEqual(results[0].verdict, "blocked")
        self.assertIn("handshake", results[0].title.lower())


if __name__ == "__main__":
    unittest.main()
