"""The normalization spellings a WAF and an origin can disagree about."""
from __future__ import annotations

import unittest

from app.capabilities import path_normalization_bypass as module


class VariantTests(unittest.TestCase):
    def variants(self, path="/admin"):
        return dict(module._variants(path))

    def test_a_double_encoded_dot_is_included(self):
        self.assertEqual(self.variants()["double-encoded-dot"], "/%252e/admin")

    def test_a_fullwidth_slash_is_included(self):
        self.assertEqual(self.variants()["fullwidth-slash"], "/admin%ef%bc%8f")

    def test_an_overlong_dot_is_included(self):
        self.assertEqual(self.variants()["overlong-dot"], "/%c0%ae/admin")
        self.assertEqual(self.variants()["null-byte"], "/admin%00")

    def test_the_earlier_shapes_are_still_present(self):
        for name in ("dot-segment", "semicolon", "encoded-dot",
                     "double-slash", "trailing-slash"):
            with self.subTest(name=name):
                self.assertIn(name, self.variants())

    def test_an_allow_listed_prefix_is_walked_back_out_of(self):
        # FortiWeb: the gate trusts /api/... and the origin resolves the dots.
        self.assertEqual(self.variants()["api-prefix-traversal"],
                         "/api/../admin")
        self.assertEqual(self.variants()["static-prefix-traversal"],
                         "/static/../admin")
        self.assertEqual(self.variants()["api-version-traversal"],
                         "/api/v1/../../admin")

    def test_names_are_unique(self):
        names = [name for name, _path in module._variants("/admin")]
        self.assertEqual(len(names), len(set(names)))


if __name__ == "__main__":
    unittest.main()
