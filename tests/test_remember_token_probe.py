"""Five tokens: reversible pair, username, opaque, JWT, and none.

Nothing is sent — the fixture is the token itself.  The pair case must not echo
the secret into the evidence, which is why the module stores only the part
before the separator.
"""
from __future__ import annotations

import base64
import json
import unittest

from app.capabilities import remember_token_probe as module
from app.capabilities.base import Context


def _b64(value: str) -> str:
    return base64.b64encode(value.encode()).decode()


def _jwt(payload: dict) -> str:
    head = base64.urlsafe_b64encode(b'{"alg":"HS256"}').decode().rstrip("=")
    body = base64.urlsafe_b64encode(json.dumps(payload).encode()).decode().rstrip("=")
    return f"{head}.{body}.signature"


class RememberTokenTests(unittest.TestCase):
    def verdict(self, token, username=""):
        ctx = Context("http://example.test",
                      profile={"objects": {"remember_token": token},
                               "fields": {"username": username}})
        results = module.run(ctx)
        self.assertEqual(len(results), 1)
        return results[0]

    def test_a_user_value_pair_is_a_candidate(self):
        result = self.verdict(_b64("alice:secret"))
        self.assertEqual(result.verdict, "candidate", result.evidence)
        self.assertNotIn("secret", result.evidence)

    def test_a_username_only_token_is_a_candidate(self):
        result = self.verdict(_b64("alice"), username="alice")
        self.assertEqual(result.verdict, "candidate", result.evidence)
        self.assertIn("username", result.title)

    def test_an_opaque_token_is_negative(self):
        result = self.verdict("9f2c7a1b4e8d0356a1c9f4e2b7d8a3c6")
        self.assertEqual(result.verdict, "negative", result.evidence)
        self.assertIn("opaque", result.title)

    def test_a_jwt_with_identity_is_a_candidate(self):
        result = self.verdict(_jwt({"sub": "alice", "role": "user"}))
        self.assertEqual(result.verdict, "candidate", result.evidence)
        self.assertIn("identity", result.title)

    def test_no_token_is_blocked(self):
        ctx = Context("http://example.test", profile={})
        results = module.run(ctx)
        self.assertEqual(results[0].verdict, "blocked")


if __name__ == "__main__":
    unittest.main()
