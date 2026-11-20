"""Level 0 is the hardened twin of level 3.

The matrix expects no finding here, so these tests pin the decisions that make
that true: ownership, the public output contract, the parameterized coupon
lookup, the redirect/import allowlists and the shared route surface.
"""
from __future__ import annotations

import json
import tempfile
import unittest
from pathlib import Path

from labs.levels3.labapp import level0
from labs.levels3.labapp.core import create_app


class Level0PureDecisionTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.db = Path(self.tmp.name) / "lab0.db"
        self.app = create_app(0, self.db)
        self.lab = self.app.state.lab

    def tearDown(self):
        self.tmp.cleanup()

    def test_redirect_allowlist(self):
        self.assertEqual(level0.allowed_redirect("/dashboard"), "/dashboard")
        for bad in ("https://evil.test/", "//evil.test/", "/\\evil.test",
                    "javascript:alert(1)", "", None, "/dashboard?next=evil"):
            self.assertIsNone(level0.allowed_redirect(bad), bad)

    def test_coupon_lookup_is_parameterized(self):
        row = level0.find_coupon(self.lab, "SAVE10")
        self.assertEqual(row["percent_off"], 10.0)
        for quoted in ("SAVE10'", "' OR 1=1 --", "SAVE10' --"):
            self.assertIsNone(level0.find_coupon(self.lab, quoted), quoted)

    def test_ownership(self):
        alice_order = self.lab.order("ord-a")
        self.assertTrue(level0.owns(alice_order, "alice"))
        self.assertFalse(level0.owns(alice_order, "bob"))
        self.assertFalse(level0.owns(None, "alice"))

    def test_public_receipt_carries_no_pii(self):
        receipt = level0.public_receipt(self.lab.order("ord-a"))
        self.assertEqual(set(receipt), {"receipt", "total", "status"})
        self.assertNotIn("alice@lab.test", json.dumps(receipt))

    def test_graphql_vehicle_enforces_ownership(self):
        self.assertIsNone(level0.graphql_vehicle(self.lab, "veh-a", "bob"))
        self.assertIsNone(level0.graphql_vehicle(self.lab, "missing", "alice"))
        mine = level0.graphql_vehicle(self.lab, "veh-a", "alice")
        self.assertEqual(set(mine), {"id", "latitude", "longitude"})

    def test_import_source_allowlist(self):
        self.assertTrue(level0.safe_import_source("http://cdn.lab.test/a"))
        for bad in ("http://127.0.0.1:9599/canary", "file:///etc/passwd",
                    "http://cdn.lab.test.evil.test/a", "", None):
            self.assertFalse(level0.safe_import_source(bad), bad)


class Level0SurfaceTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.db = Path(self.tmp.name) / "lab0.db"

    def tearDown(self):
        self.tmp.cleanup()

    @staticmethod
    def surface(level):
        app = create_app(level, Path(tempfile.mkdtemp()) / "lab.db")
        try:
            out = {}
            for route in app.routes:
                path = str(getattr(route, "path", ""))
                if not (path.startswith(("/api/v3", "/rest", "/graphql",
                                         "/out", "/healthz"))):
                    continue
                out.setdefault(path, set()).update(
                    getattr(route, "methods", ()) or ())
        finally:
            app.state.lab.conn.close()
        return {path: frozenset(methods) for path, methods in out.items()}

    def test_level0_has_the_level3_route_surface(self):
        self.assertEqual(self.surface(0), self.surface(3))

    def test_profile_covers_the_control(self):
        path = (Path("labs/levels3/profiles") / "level0.capabilities.json")
        data = json.loads(path.read_text(encoding="utf-8"))
        self.assertEqual(data["name"], "levels3-level0")
        self.assertTrue(data["base_url"].endswith(":9510"))
        self.assertEqual(data["fields"]["coupon_field"], "coupon.code")
        self.assertEqual(data["fields"]["internal_fields"], ["storage_tier"])


if __name__ == "__main__":
    unittest.main()
