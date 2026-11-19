"""Balance inflation: the client quantity, not the product price, drives the refund."""
from __future__ import annotations

import unittest

from app.capabilities import balance_inflation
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
            "fields": {"status": "status", "quantity": "quantity",
                       "credit": "available_credit"},
            "objects": {"product_id": "2"},
            "settings": {"price": 10, "returned_value": "returned",
                         "inflate_quantity": 5000, "threshold": 1000},
        },
        headers={"Authorization": "Bearer owner"},
        allow_state_change=allow, opener=fixture, max_requests=10,
    )


class BalanceInflationTests(unittest.TestCase):
    def test_default_is_a_dossier_with_no_request(self):
        fixture = Fixture({})
        results = balance_inflation.run(context(fixture))
        self.assertEqual([r.verdict for r in results], ["dossier"])
        self.assertEqual(fixture.calls, [])

    def test_inflated_refund_confirms(self):
        state = {"credit": 90.0}

        def credit(_req, _parts):
            return Response(200, {"available_credit": state["credit"]})

        def create(_req, _parts):
            state["credit"] -= 10.0
            return Response(200, {"id": 9})

        def update(_req, _parts):
            state["credit"] += 5000 * 10.0
            return Response(200, {"id": 9, "quantity": 5000,
                                  "status": "returned"})

        fixture = Fixture({
            ("GET", "/api/me"): credit,
            ("POST", "/api/orders"): create,
            ("PUT", "/api/orders/9"): update,
        })
        results = balance_inflation.run(context(fixture, allow=True))
        self.assertEqual([r.verdict for r in results], ["confirmed"])
        self.assertEqual(results[0].raw["refund"], 50000.0)

    def test_small_delta_stays_candidate(self):
        state = {"credit": 90.0}

        def credit(_req, _parts):
            return Response(200, {"available_credit": state["credit"]})

        def create(_req, _parts):
            state["credit"] -= 10.0
            return Response(200, {"id": 10})

        def update(_req, _parts):
            state["credit"] += 10.0
            return Response(200, {"id": 10})

        fixture = Fixture({
            ("GET", "/api/me"): credit,
            ("POST", "/api/orders"): create,
            ("PUT", "/api/orders/10"): update,
        })
        results = balance_inflation.run(context(fixture, allow=True))
        self.assertEqual([r.verdict for r in results], ["candidate"])


if __name__ == "__main__":
    unittest.main()
