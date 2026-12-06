"""Coupon SQLi: a quote-triggered database error is confirmed, a clean echo is not."""
from __future__ import annotations

import json
import unittest

from app.capabilities import coupon_sqli
from app.capabilities.base import Context
from tests.capability_support import Fixture, Response

BASE = "http://127.0.0.1:9"


def context(fixture, field: str = "coupon_code"):
    return Context(
        BASE,
        profile={"routes": {"coupon": "/api/coupon"},
                 "fields": {"coupon_field": field},
                 "settings": {"benign_value": "UDJAT-NO-SUCH",
                              "quote_value": "UDJAT-NO-SUCH'"}},
        headers={"Authorization": "Bearer owner"},
        opener=fixture, max_requests=5,
    )


class CouponSqliTests(unittest.TestCase):
    def test_quote_triggered_database_error_is_confirmed(self):
        def handler(req, _parts):
            body = req.data.decode()
            if "%27" in body or "'" in body:
                return Response(500, {
                    "error": "syntax error at or near \"'\" (SQLSTATE 42601)"})
            return Response(400, {"error": "coupon not found"})

        fixture = Fixture({("POST", "/api/coupon"): handler})
        results = coupon_sqli.run(context(fixture))
        self.assertEqual([r.verdict for r in results], ["confirmed"])
        self.assertEqual(fixture.methods(), ["POST", "POST"])

    def test_nested_coupon_field_is_sent_as_an_object(self):
        """A dotted profile path becomes {"coupon": {"code": value}}."""
        def handler(req, _parts):
            body = json.loads(req.data or b"{}")
            nested = body.get("coupon")
            if not isinstance(nested, dict):
                return Response(422, {"error": "coupon object required"})
            if "'" in str(nested.get("code") or ""):
                return Response(500, {
                    "error": "SQLSTATE[42000]: malformed nested coupon query"})
            return Response(400, {"error": "invalid coupon"})

        fixture = Fixture({("POST", "/api/coupon"): handler})
        results = coupon_sqli.run(context(fixture, field="coupon.code"))
        self.assertEqual([r.verdict for r in results], ["confirmed"])
        first = json.loads(fixture.calls[0]["body"])
        self.assertEqual(first, {"coupon": {"code": "UDJAT-NO-SUCH"}})
        self.assertEqual(fixture.methods(), ["POST", "POST"])

    def test_clean_rejection_stays_negative(self):
        fixture = Fixture({("POST", "/api/coupon"):
                           Response(400, {"error": "coupon not found"})})
        results = coupon_sqli.run(context(fixture))
        self.assertEqual([r.verdict for r in results], ["negative"])

    def test_server_error_without_a_sql_marker_is_a_candidate(self):
        def handler(req, _parts):
            if "'" in req.data.decode():
                return Response(500, {"error": "internal error"})
            return Response(400, {"error": "coupon not found"})

        fixture = Fixture({("POST", "/api/coupon"): handler})
        results = coupon_sqli.run(context(fixture))
        self.assertEqual([r.verdict for r in results], ["candidate"])

    def test_missing_route_sends_nothing(self):
        fixture = Fixture({})
        ctx = Context(BASE, profile={}, opener=fixture)
        results = coupon_sqli.run(ctx)
        self.assertEqual([r.verdict for r in results], ["blocked"])
        self.assertEqual(fixture.calls, [])

    def test_unsent_probe_is_blocked_not_negative(self):
        """P4: only the baseline was guarded, so a probe that never left the
        box fell through to `negative` — an untested route read as clean.

        max_requests=1 lets the benign baseline through and leaves the quoted
        probe with the synthetic budget-exhausted response (status 0 + error).
        """
        fixture = Fixture({("POST", "/api/coupon"):
                           Response(400, {"error": "coupon not found"})})
        ctx = Context(
            BASE,
            profile={"routes": {"coupon": "/api/coupon"},
                     "fields": {"coupon_field": "coupon_code"},
                     "settings": {"benign_value": "UDJAT-NO-SUCH",
                                  "quote_value": "UDJAT-NO-SUCH'"}},
            headers={"Authorization": "Bearer owner"},
            opener=fixture, max_requests=1,
        )
        results = coupon_sqli.run(ctx)
        self.assertEqual([r.verdict for r in results], ["blocked"])
        self.assertEqual(results[0].title, "Coupon probe could not be sent")
        self.assertIn("budget exhausted", results[0].evidence)


if __name__ == "__main__":
    unittest.main()
