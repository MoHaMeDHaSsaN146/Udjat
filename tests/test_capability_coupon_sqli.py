"""Coupon SQLi: a quote-triggered database error is confirmed, a clean echo is not."""
from __future__ import annotations

import unittest

from app.capabilities import coupon_sqli
from app.capabilities.base import Context
from tests.capability_support import Fixture, Response

BASE = "http://127.0.0.1:9"


def context(fixture):
    return Context(
        BASE,
        profile={"routes": {"coupon": "/api/coupon"},
                 "fields": {"coupon_field": "coupon_code"},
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


if __name__ == "__main__":
    unittest.main()
