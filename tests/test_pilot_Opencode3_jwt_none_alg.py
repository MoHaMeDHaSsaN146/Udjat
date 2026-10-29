"""Pilot batch 3 unit tests: JWT alg none (mocked HTTP only)."""
import base64
import json
import unittest
from unittest.mock import patch

from app import checks
from app.checks_pilot_batch3.Opencode3_jwt_none_alg import check_jwt_none_alg

TOKEN = "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiJ1ZGphdCJ9.signature"


class JwtNonePilotTests(unittest.TestCase):
    def _run(self, fake):
        calls = []

        def wrapped(method, url, **kw):
            calls.append((url, kw.get("headers") or {}))
            return fake(method, url, **kw)

        with patch.object(checks, "_http", side_effect=wrapped):
            result = check_jwt_none_alg(
                {"hostname": "example.test"},
                {"url": "https://example.test", "token": TOKEN}, None)
        return result, calls

    def test_unsigned_token_confirms(self):
        def fake(method, url, **kw):
            auth = (kw.get("headers") or {}).get("Authorization", "")
            if "udjat-invalid" in auth:
                return 401, {}, "denied"
            return 200, {}, "<h1>My Account</h1>"

        result, calls = self._run(fake)
        self.assertEqual(result.verdict, "confirmed")
        self.assertEqual([c[1].get("Authorization") for c in calls][0],
                         "Bearer udjat-invalid-token")
        self.assertTrue(calls[-1][1]["Authorization"].endswith("."))
        self.assertNotIn(TOKEN, result.evidence)
        self.assertNotIn("Bearer", result.evidence)

    def test_signed_none_token_rejected(self):
        def fake(method, url, **kw):
            return 401, {}, "denied"

        result, _ = self._run(fake)
        self.assertEqual(result.verdict, "not_found")

    def test_public_endpoint_is_not_confirmed(self):
        def fake(method, url, **kw):
            return 200, {}, "My Account"

        result, _ = self._run(fake)
        self.assertEqual(result.verdict, "not_found")

    def test_malformed_token_is_error(self):
        result = check_jwt_none_alg(
            {"hostname": "example.test"},
            {"url": "https://example.test", "token": "not-a-jwt"}, None)
        self.assertEqual(result.verdict, "error")


if __name__ == "__main__":
    unittest.main()
