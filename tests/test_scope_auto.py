"""Automatic scope selection must not erase explicit deny rules."""
import unittest

from app.scan import auto_scope_lines


class AutoScopeLineTests(unittest.TestCase):
    def test_auto_keeps_curated_denials(self):
        lines = auto_scope_lines(
            "example.test", None, True,
            ["example.test", "!admin.example.test", "!old.example.test"])
        self.assertEqual(lines, [
            "example.test", "!admin.example.test", "!old.example.test"])

    def test_auto_replaces_custom_allows_but_keeps_the_denials(self):
        lines = auto_scope_lines(
            "example.test", None, True,
            ["old.example.test", "!admin.example.test"])
        self.assertEqual(lines, ["example.test", "!admin.example.test"])

    def test_single_host_scan_uses_an_exact_allow_rule(self):
        self.assertEqual(
            auto_scope_lines("example.test", None, False, []),
            ["=example.test"])

    def test_port_qualified_origin_wins_the_allow_rule(self):
        self.assertEqual(
            auto_scope_lines("example.test", "http://example.test:3000",
                             True, []),
            ["http://example.test:3000"])

    def test_a_denial_already_present_is_not_duplicated(self):
        self.assertEqual(
            auto_scope_lines(
                "example.test", "http://example.test:3000", True,
                ["!admin.example.test", "!admin.example.test"]),
            ["http://example.test:3000", "!admin.example.test"])


if __name__ == "__main__":
    unittest.main()