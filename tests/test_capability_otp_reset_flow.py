"""OTP reset: gated by default; a disclosed code is confirmed, not guessed."""
from __future__ import annotations

import unittest

from app.capabilities import otp_reset_flow
from app.capabilities.base import Context
from tests.capability_support import Fixture, Response

BASE = "http://127.0.0.1:9"


def context(fixture, allow=False):
    return Context(
        BASE,
        profile={"routes": {"otp_reset": "/api/auth/forget-password"},
                 "objects": {"test_email": "test@example.com"}},
        allow_state_change=allow, opener=fixture, max_requests=5,
    )


class OtpResetFlowTests(unittest.TestCase):
    def test_default_is_a_dossier_with_no_request(self):
        fixture = Fixture({})
        results = otp_reset_flow.run(context(fixture))
        self.assertEqual([r.verdict for r in results], ["dossier"])
        self.assertEqual(fixture.calls, [])
        self.assertTrue(results[0].critical)

    def test_disclosed_otp_field_is_confirmed_without_storing_the_code(self):
        fixture = Fixture({("POST", "/api/auth/forget-password"):
                           Response(200, {"message": "sent", "otp": "4321"})})
        results = otp_reset_flow.run(context(fixture, allow=True))
        self.assertEqual([r.verdict for r in results], ["confirmed"])
        self.assertEqual(fixture.methods(), ["POST"])
        self.assertNotIn("4321", results[0].evidence)
        self.assertTrue(results[0].raw["otp_field_disclosed"])

    def test_accepted_reset_without_a_disclosed_code_is_a_candidate(self):
        fixture = Fixture({("POST", "/api/auth/forget-password"):
                           Response(200, {"message": "check your email"})})
        results = otp_reset_flow.run(context(fixture, allow=True))
        self.assertEqual([r.verdict for r in results], ["candidate"])
        self.assertEqual(fixture.methods(), ["POST"])

    def test_missing_test_account_is_blocked(self):
        fixture = Fixture({})
        ctx = Context(BASE, profile={"routes": {
            "otp_reset": "/api/auth/forget-password"}},
            allow_state_change=True, opener=fixture)
        results = otp_reset_flow.run(ctx)
        self.assertEqual([r.verdict for r in results], ["blocked"])
        self.assertEqual(fixture.calls, [])


if __name__ == "__main__":
    unittest.main()
