"""Focused checks for the isolated levels3 lab.

The real measurement is done by run_matrix.py against Uvicorn.  These tests
keep the app wiring, seed, profiles and JWT helpers regression-safe without
requiring httpx (not installed in the test venv).
"""
from __future__ import annotations

import json
import tempfile
import unittest
from pathlib import Path

from labs.levels3.labapp.core import create_app, decode_token, token_for


class Levels3LabTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.db = Path(self.tmp.name) / "lab.db"

    def tearDown(self):
        self.tmp.cleanup()

    def test_seed_and_ownership(self):
        app = create_app(1, self.db)
        lab = app.state.lab
        self.assertEqual(lab.user("alice")["tenant"], "tenant-a")
        self.assertEqual(lab.order("ord-a")["owner"], "alice")
        self.assertEqual(lab.order("ord-b")["owner"], "bob")
        self.assertEqual(lab.wallet("alice")["available_credit"], 100.0)

    def test_jwt_round_trip(self):
        token = token_for("alice")
        claims = decode_token(token)
        self.assertEqual(claims["sub"], "alice")
        self.assertEqual(claims["tenant"], "tenant-a")

    def test_level1_routes(self):
        app = create_app(1, self.db)
        routes = {route.path: route for route in app.routes}
        self.assertIn("/api/v1/vehicles/{ident}/location", routes)
        self.assertIn("/api/v1/orders/{ident}", routes)
        self.assertIn("/api/v1/admin/videos/{ident}", routes)
        self.assertIn("OPTIONS", routes["/api/v1/admin/videos/{ident}"].methods)
        self.assertIn("/graphql", routes)
        self.assertIn("/redirect", routes)

    def test_level2_routes(self):
        app = create_app(2, self.db)
        routes = {route.path: route for route in app.routes}
        self.assertIn("/portal/assets/{ident}/telemetry", routes)
        self.assertIn("/api/v2/casefiles", routes)
        self.assertIn("/api/v2/orders/{ident}", routes)
        self.assertIn("/api/Challenges", routes)
        self.assertIn("/login", routes)

    def test_level3_structural_routes_and_methods(self):
        app = create_app(3, self.db)
        route_methods = {}
        for route in app.routes:
            route_methods.setdefault(route.path, set()).update(route.methods)
        self.assertEqual(route_methods["/api/v3/objects/{ident}"], {"GET"})
        self.assertEqual(route_methods["/graphql"], {"POST"})
        self.assertIn("/api/v3/share/{token}", route_methods)
        self.assertIn("/api/v3/receipts/{ident}", route_methods)
        self.assertIn("/api/v3/admin/batch", route_methods)
        self.assertIn("/api/v3/checkout/coupon", route_methods)
        self.assertIn("OPTIONS", route_methods["/api/v3/admin/batch"])

    def test_profiles_cover_every_family(self):
        profiles = Path("labs/levels3/profiles")
        required = {
            "admin_route", "bola_object", "bola_query", "excessive_data",
            "internal_property", "internal_property_update", "order_create",
            "order_update", "credit_read", "otp_reset", "coupon", "ssrf",
            "unauth", "jwt_check",
        }
        for level in (0, 1, 2, 3):
            data = json.loads((profiles / f"level{level}.capabilities.json")
                              .read_text(encoding="utf-8"))
            self.assertEqual(required - set(data["routes"]), set())
            self.assertEqual(data["base_url"].rsplit(":", 1)[-1],
                             {0: "9510", 1: "9511", 2: "9512",
                              3: "9513"}[level])


if __name__ == "__main__":
    unittest.main()
