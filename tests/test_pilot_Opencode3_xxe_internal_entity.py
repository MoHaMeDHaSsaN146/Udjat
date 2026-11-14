"""Pilot batch 3 unit tests: internal XXE entity (mocked HTTP only)."""
import re
import unittest
from unittest.mock import patch

from app import checks
from app.checks_pilot_batch3.Opencode3_xxe_internal_entity import (
    check_xxe_internal_entity,
)


class XxePilotTests(unittest.TestCase):
    def _run(self, fake):
        calls = []

        def wrapped(method, url, **kw):
            calls.append((method, url, kw.get("body") or b""))
            return fake(method, url, **kw)

        with patch.object(checks, "_http", side_effect=wrapped):
            result = check_xxe_internal_entity(
                {"hostname": "example.test"},
                {"url": "https://example.test"}, None)
        return result, calls

    def test_expanded_entity_confirms(self):
        def fake(method, url, **kw):
            body = (kw.get("body") or b"").decode()
            marker = re.search(r"udjat-xxe-[0-9a-f]+", body).group(0)
            return 200, {}, f"units: {marker}"

        result, calls = self._run(fake)
        self.assertEqual(result.verdict, "confirmed")
        self.assertEqual(calls[0][0], "POST")
        self.assertTrue(calls[0][1].endswith("/product/stock"))
        self.assertNotIn("SYSTEM", calls[0][2].decode())
        self.assertNotIn("file://", calls[0][2].decode())

    def test_literal_entity_is_not_found(self):
        result, _ = self._run(
            lambda method, url, **kw: (200, {}, "rejected &udjat;"))
        self.assertEqual(result.verdict, "not_found")

    def test_generic_error_is_not_found(self):
        result, _ = self._run(
            lambda method, url, **kw: (400, {}, "bad request"))
        self.assertEqual(result.verdict, "not_found")


if __name__ == "__main__":
    unittest.main()
