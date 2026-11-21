"""JWT claim review: alg=none, an external key URL, kid metacharacters, a clean token."""
from __future__ import annotations

import base64
import json
import time
import unittest

from app.capabilities import jwt_claims_probe as module
from app.capabilities.base import Context


def _segment(node: dict) -> str:
    raw = json.dumps(node, separators=(",", ":")).encode()
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode()


def _token(header: dict, claims: dict) -> str:
    return f"{_segment(header)}.{_segment(claims)}.c2ln"


class JwtClaimsTests(unittest.TestCase):
    def context(self, token: str, base="http://127.0.0.1:9"):
        return Context(base, profile={"objects": {"token": token}},
                       opener=lambda req, timeout=10: None)

    def test_an_unsigned_algorithm_is_a_candidate(self):
        token = _token({"alg": "none", "typ": "JWT"},
                       {"sub": "u", "exp": int(time.time()) + 600})
        result = module.run(self.context(token))[0]
        self.assertEqual(result.verdict, "candidate", result.evidence)
        self.assertIn("alg-none", result.raw["risk_codes"])
        self.assertNotIn(token, result.evidence)

    def test_an_external_key_url_is_a_candidate(self):
        token = _token({"alg": "RS256", "jku": "https://keys.other.test/x"},
                       {"sub": "u", "exp": int(time.time()) + 600,
                        "aud": "app"})
        result = module.run(self.context(token))[0]
        self.assertEqual(result.verdict, "candidate", result.evidence)
        self.assertIn("external-jku", result.raw["risk_codes"])

    def test_kid_metacharacters_are_a_candidate(self):
        token = _token({"alg": "HS256", "kid": "../../etc/passwd"},
                       {"sub": "u", "exp": int(time.time()) + 600,
                        "aud": "app"})
        result = module.run(self.context(token))[0]
        self.assertEqual(result.verdict, "candidate", result.evidence)
        self.assertIn("kid-meta", result.raw["risk_codes"])

    def test_a_clean_token_is_negative(self):
        now = int(time.time())
        token = _token({"alg": "HS256", "kid": "key-1", "typ": "JWT"},
                       {"sub": "u", "iat": now, "exp": now + 3600,
                        "aud": "app"})
        result = module.run(self.context(token))[0]
        self.assertEqual(result.verdict, "negative", result.evidence)
        self.assertEqual(result.raw["risk_codes"], [])

    def test_no_token_is_blocked(self):
        ctx = Context("http://127.0.0.1:9", opener=lambda req, timeout=10: None)
        result = module.run(ctx)[0]
        self.assertEqual(result.verdict, "blocked")
        self.assertIn("profile.objects.token", result.evidence)

    def test_an_opaque_token_is_blocked(self):
        result = module.run(self.context("not-a-jws"))[0]
        self.assertEqual(result.verdict, "blocked")
        self.assertIn("three-part", result.title)


if __name__ == "__main__":
    unittest.main()
