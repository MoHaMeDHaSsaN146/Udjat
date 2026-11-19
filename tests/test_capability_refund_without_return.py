"""Refund without return: dossier by default, exact credit delta when allowed."""
from __future__ import annotations

import unittest

from app.capabilities import refund_without_return
from app.capabilities.base import Context
from tests.capability_support import Fixture, Response

BASE = "http://127.0.0.1:9"


def context(fixture, allow=False):
    return Context(
        BASE,
        profile={
            "routes": {"order_create": "/api/orders",
                       "order_update": "/api/orders/{order_id}",
                       "credit_read": "/api/me"},
            "fields": {"status": "status", "credit": "available_credit"},
            "objects": {"product_id": "2"},
            "settings": {"price": 10, "returned_value": "returned"},
        },
        headers={"Authorization": "Bearer owner"},
        allow_state_change=allow, opener=fixture, max_requests=10,
    )


class RefundWithoutReturnTests(unittest.TestCase):
    def test_default_is_a_dossier_with_no_request(self):
        fixture = Fixture({})
        results = refund_without_return.run(context(fixture))
        self.assertEqual([r.verdict for r in results], ["dossier"])
        self.assertEqual(fixture.calls, [])

    def test_status_update_refunds_one_price(self):
        state = {"credit": 90.0}

        def credit(_req, _parts):
            return Response(200, {"available_credit": state["credit"]})

        def create(_req, _parts):
            state["credit"] -= 10.0
            return Response(200, {"id": 8, "credit": state["credit"]})

        def update(_req, _parts):
            state["credit"] += 10.0
            return Response(200, {"id": 8, "status": "returned"})

        fixture = Fixture({
            ("GET", "/api/me"): credit,
            ("POST", "/api/orders"): create,
            ("PUT", "/api/orders/8"): update,
        })
        results = refund_without_return.run(context(fixture, allow=True))
        self.assertEqual([r.verdict for r in results], ["confirmed"])
        self.assertEqual(fixture.methods(),
                         ["GET", "POST", "GET", "PUT", "GET"])
        self.assertEqual(results[0].raw["refund"], 10.0)

    def test_rejected_update_is_blocked(self):
        state = {"credit": 90.0}

        def credit(_req, _parts):
            return Response(200, {"available_credit": state["credit"]})

        def create(_req, _parts):
            state["credit"] -= 10.0
            return Response(200, {"id": 9})

        fixture = Fixture({
            ("GET", "/api/me"): credit,
            ("POST", "/api/orders"): create,
            ("PUT", "/api/orders/9"): Response(403, {"error": "forbidden"}),
        })
        results = refund_without_return.run(context(fixture, allow=True))
        self.assertEqual([r.verdict for r in results], ["blocked"])


if __name__ == "__main__":
    unittest.main()
