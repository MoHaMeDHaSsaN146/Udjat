"""Dynamic price: catalog first, create response second, profile last."""
from __future__ import annotations

import unittest

from app.capabilities import balance_inflation, refund_without_return
from app.capabilities.base import Context
from tests.capability_support import Fixture, Response

BASE = "http://127.0.0.1:9"


def context(fixture, catalog=True, fallback=10):
    routes = {"order_create": "/api/orders",
              "order_update": "/api/orders/{order_id}",
              "credit_read": "/api/me"}
    if catalog:
        routes["product_catalog"] = "/api/products"
    return Context(
        BASE,
        profile={
            "routes": routes,
            "fields": {"status": "status", "quantity": "quantity",
                       "credit": "available_credit"},
            "objects": {"product_id": "2"},
            "settings": {"price": fallback, "returned_value": "returned",
                         "inflate_quantity": 5000, "threshold": 1000},
        },
        headers={"Authorization": "Bearer owner"},
        allow_state_change=True, opener=fixture, max_requests=20,
    )


class DynamicPriceTests(unittest.TestCase):
    def test_catalog_price_wins_over_the_profile_fallback(self):
        state = {"credit": 100.0}

        def credit(_req, _parts):
            return Response(200, {"available_credit": state["credit"]})

        def create(_req, _parts):
            state["credit"] -= 12.5
            return Response(200, {"id": 8})

        def update(_req, _parts):
            state["credit"] += 12.5
            return Response(200, {"id": 8, "status": "returned"})

        fixture = Fixture({
            ("GET", "/api/me"): credit,
            ("GET", "/api/products"): Response(
                200, {"products": [{"id": 2, "price": 12.5}]}),
            ("POST", "/api/orders"): create,
            ("PUT", "/api/orders/8"): update,
        })
        results = refund_without_return.run(context(fixture))
        self.assertEqual([r.verdict for r in results], ["confirmed"])
        self.assertEqual(results[0].raw["price"], 12.5)
        self.assertIn("/api/products",
                      [call["path"] for call in fixture.calls])

    def test_create_response_credit_is_used_when_the_catalog_is_absent(self):
        state = {"credit": 100.0}

        def credit(_req, _parts):
            return Response(200, {"available_credit": state["credit"]})

        def create(_req, _parts):
            state["credit"] -= 12.5
            return Response(200, {"id": 9, "credit": state["credit"]})

        def update(_req, _parts):
            state["credit"] += 12.5
            return Response(200, {"id": 9})

        fixture = Fixture({
            ("GET", "/api/me"): credit,
            ("POST", "/api/orders"): create,
            ("PUT", "/api/orders/9"): update,
        })
        results = refund_without_return.run(context(fixture, catalog=False))
        self.assertEqual([r.verdict for r in results], ["confirmed"])
        self.assertEqual(results[0].raw["price"], 12.5)

    def test_catalog_failure_falls_back_to_the_profile_price(self):
        state = {"credit": 100.0}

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
            ("GET", "/api/products"): Response(404, {"error": "missing"}),
            ("POST", "/api/orders"): create,
            ("PUT", "/api/orders/10"): update,
        })
        results = refund_without_return.run(context(fixture, fallback=10))
        self.assertEqual([r.verdict for r in results], ["confirmed"])
        self.assertEqual(results[0].raw["price"], 10.0)

    def test_balance_inflation_uses_the_catalog_price(self):
        state = {"credit": 100.0}

        def credit(_req, _parts):
            return Response(200, {"available_credit": state["credit"]})

        def create(_req, _parts):
            state["credit"] -= 10.0
            return Response(200, {"id": 11})

        def update(_req, _parts):
            state["credit"] += 5000 * 10.0
            return Response(200, {"id": 11})

        fixture = Fixture({
            ("GET", "/api/me"): credit,
            ("GET", "/api/products"): Response(
                200, {"products": [{"id": 2, "price": 10.0}]}),
            ("POST", "/api/orders"): create,
            ("PUT", "/api/orders/11"): update,
        })
        results = balance_inflation.run(context(fixture))
        self.assertEqual([r.verdict for r in results], ["confirmed"])
        self.assertEqual(results[0].raw["refund"], 50000.0)
        self.assertEqual(results[0].raw["price"], 10.0)


if __name__ == "__main__":
    unittest.main()
