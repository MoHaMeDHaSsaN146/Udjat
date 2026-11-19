"""JWT preflight: expired or rejected sessions stop the check with a clear message."""
from __future__ import annotations

import base64
import json
import time
import unittest

from app.capabilities import jwt_alg_none
from app.capabilities.base import Context
from tests.capability_support import Fixture, Response

BASE = "http://127.0.0.1:9"


def _b64(data):
    return base64.urlsafe_b64encode(
        json.dumps(data, separators=(",", ":")).encode()).rstrip(b"=").decode()


def token(exp=None):
    claims = {"sub": "victim@example.com", "role": "user"}
    if exp is not None:
        claims["exp"] = exp
    return _b64({"alg": "RS256", "typ": "JWT"}) + "." + _b64(claims) + ".sig"


def context(fixture, captured):
    return Context(
        BASE,
        profile={"routes": {"jwt_check": "/api/me"},
                 "objects": {"token": captured}},
        headers={"Authorization": "Bearer captured"},
        allow_critical=True, opener=fixture, max_requests=5,
    )


class JwtPreflightTests(unittest.TestCase):
    def test_expired_token_is_blocked_without_a_request(self):
        fixture = Fixture({})
        results = jwt_alg_none.run(
            context(fixture, token(int(time.time()) - 60)))
        self.assertEqual([r.verdict for r in results], ["blocked"])
        self.assertIn("refresh the session", results[0].evidence)
        self.assertEqual(fixture.calls, [])

    def test_rejected_session_stops_before_the_forged_request(self):
        def handler(_req, _parts):
            return Response(401, {"error": "invalid token"})

        fixture = Fixture({("GET", "/api/me"): handler})
        results = jwt_alg_none.run(context(fixture, token()))
        self.assertEqual([r.verdict for r in results], ["blocked"])
        self.assertIn("refresh the session", results[0].evidence)
        self.assertEqual(len(fixture.calls), 1)

    def test_valid_preflight_then_forged_acceptance_still_confirms(self):
        def handler(req, _parts):
            return Response(200, {"sub": "victim@example.com"})

        fixture = Fixture({("GET", "/api/me"): handler})
        results = jwt_alg_none.run(context(fixture, token()))
        self.assertEqual([r.verdict for r in results], ["confirmed"])
        self.assertEqual(len(fixture.calls), 2)

    def test_preflight_transport_error_blocks(self):
        def handler(_req, _parts):
            raise OSError("preflight transport failure")

        fixture = Fixture({("GET", "/api/me"): handler})
        results = jwt_alg_none.run(context(fixture, token()))
        self.assertEqual([r.verdict for r in results], ["blocked"])
        self.assertIn("transport error", results[0].evidence)
        self.assertEqual(len(fixture.calls), 1)


if __name__ == "__main__":
    unittest.main()
