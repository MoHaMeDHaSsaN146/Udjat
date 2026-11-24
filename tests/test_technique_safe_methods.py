"""RFC 9110 safe methods: OPTIONS and TRACE are read-only, DELETE is not.

The schema's read_only allowlist decides what a pack may run without the
operator's approval, so widening it to the RFC's safe set needs its own test:
the two methods we now accept parse, and every write method still fails.
"""
from __future__ import annotations

import unittest

from app.techniques.schema import PackError, parse_pack


def _pack(method: str) -> dict:
    return {
        "id": "safe-method-check",
        "title": "Safe method boundary",
        "category": "CONFIG",
        "severity": "low",
        "safety_class": "read_only",
        "preconditions": ["route_reachable"],
        "endpoint_archetype": "method_surface",
        "probe": {"type": "http", "method": method, "mutate": {}},
        "oracle": {"type": "header_delta", "expect": "a header changes",
                   "control": "a read-only sibling route does not change"},
        "controls": ["a single request"],
        "references": ["https://www.rfc-editor.org/rfc/rfc9110.html"],
        "false_positive_notes": "",
        "lab_fixture": None,
        "tier": "draft",
    }


class SafeMethodBoundaryTests(unittest.TestCase):
    def test_options_is_read_only(self):
        pack = parse_pack(_pack("OPTIONS"))
        self.assertEqual(pack.probe["method"], "OPTIONS")

    def test_trace_is_read_only(self):
        pack = parse_pack(_pack("TRACE"))
        self.assertEqual(pack.probe["method"], "TRACE")

    def test_writes_are_still_refused(self):
        for method in ("POST", "PUT", "PATCH", "DELETE"):
            with self.subTest(method=method):
                with self.assertRaises(PackError) as caught:
                    parse_pack(_pack(method))
                self.assertIn("read_only", str(caught.exception))


if __name__ == "__main__":
    unittest.main()
