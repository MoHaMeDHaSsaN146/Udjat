"""JWT alg=none: dossier by default; a matching 2xx for the forged subject confirms."""
from __future__ import annotations

import base64
import json
import unittest

from app.capabilities import jwt_alg_none
from app.capabilities.base import Context
from tests.capability_support import Fixture, Response

BASE = "http://127.0.0.1:9"


def _b64(data):
    return base64.urlsafe_b64encode(
        json.dumps(data, separators=(",", ":")).encode()).rstrip(b"=").decode()


TOKEN = _b64({"alg": "RS256", "typ": "JWT"}) + "." + \
    _b64({"sub": "victim@example.com", "role": "user"}) + ".original-signature"


def context(fixture, allow=False):
    return Context(
        BASE,
        profile={"routes": {"jwt_check": "/api/me"},
                 "objects": {"token": TOKEN}},
        headers={"Authorization": "Bearer owner-token"},
        allow_critical=allow, opener=fixture, max_requests=5,
    )


class JwtAlgNoneTests(unittest.TestCase):
    def test_default_is_a_dossier_with_no_request(self):
        fixture = Fixture({})
        results = jwt_alg_none.run(context(fixture))
        self.assertEqual([r.verdict for r in results], ["dossier"])
        self.assertEqual(fixture.calls, [])
        self.assertTrue(results[0].critical)

    def test_unsigned_token_with_matching_subject_is_confirmed(self):
        def handler(req, _parts):
            auth = req.get_header("Authorization") or ""
            if auth.endswith("original-signature"):
                return Response(200, {"sub": "victim@example.com"})
            return Response(200, {"sub": "victim@example.com"})

        fixture = Fixture({("GET", "/api/me"): handler})
        results = jwt_alg_none.run(context(fixture, allow=True))
        self.assertEqual([r.verdict for r in results], ["confirmed"])
        self.assertEqual(len(fixture.calls), 2)
        forged = fixture.calls[1]["headers"].get("Authorization")
        self.assertTrue(forged.endswith("."))
        self.assertNotIn("original-signature", forged)

    def test_unsigned_token_rejection_is_negative(self):
        def handler(req, _parts):
            auth = req.get_header("Authorization") or ""
            if auth == "Bearer owner-token":
                return Response(200, {"sub": "victim@example.com"})
            return Response(401, {"error": "invalid token"})

        fixture = Fixture({("GET", "/api/me"): handler})
        results = jwt_alg_none.run(context(fixture, allow=True))
        self.assertEqual([r.verdict for r in results], ["negative"])
        self.assertEqual(len(fixture.calls), 2)

    def test_missing_token_sends_nothing(self):
        fixture = Fixture({})
        ctx = Context(BASE, profile={"routes": {"jwt_check": "/api/me"}},
                      allow_critical=True, opener=fixture)
        results = jwt_alg_none.run(ctx)
        self.assertEqual([r.verdict for r in results], ["blocked"])
        self.assertEqual(fixture.calls, [])


if __name__ == "__main__":
    unittest.main()
