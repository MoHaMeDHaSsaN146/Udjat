"""The scope normalizer refuses ``%00`` by decision, not by accident.

Why this file exists as its own test: on 2026-12-02 the operator approved a
permanent refusal of the NUL byte in scope paths.  A future agent that wants a
NUL-based probe (the pdo_firebird truncation, CVE-2025-14179) must not be able
to delete one line and quietly widen every scope rule; it has to fail here,
read the decision in ``app/scope.py`` and write a dossier instead.

The test is deliberately behavioural — it drives the real normalizer and the
real rule matcher, so a refactor that keeps the comment but loses the check
still fails.
"""
from __future__ import annotations

import re
import unittest
from pathlib import Path

from app import scope

ROOT = Path(__file__).resolve().parents[1]


class NulByteRefusalTests(unittest.TestCase):
    def test_encoded_nul_is_refused(self):
        for path in ("/a%00b", "/%00", "/admin%00/../public", "/x?y=%00"):
            with self.subTest(path=path):
                with self.assertRaises(ValueError):
                    scope.normalized_path(path)

    def test_double_encoded_nul_is_refused(self):
        # Four decode rounds exist precisely so a nested escape cannot walk
        # past the check one layer at a time.
        for path in ("/a%2500b", "/a%252500b", "/a%25252500b"):
            with self.subTest(path=path):
                with self.assertRaises(ValueError):
                    scope.normalized_path(path)

    def test_overlong_utf8_nul_is_refused(self):
        # %c0%80 is the two-byte overlong spelling of NUL; strict decoding
        # rejects it instead of letting it through as two control chars.
        with self.assertRaises(ValueError):
            scope.normalized_path("/a%c0%80b")

    def test_raw_control_character_is_refused(self):
        with self.assertRaises(ValueError):
            scope.normalized_path("/a\x00b")

    def test_encoded_separators_stay_refused(self):
        for path in ("/a%2fb", "/a%5cb", "/a%2Fb", "/a%252fb"):
            with self.subTest(path=path):
                with self.assertRaises(ValueError):
                    scope.normalized_path(path)

    def test_a_rule_cannot_be_matched_through_a_nul(self):
        # The rule layer is where the refusal has to hold: matching is the
        # moment the permission is actually granted.
        rule = scope.parse_rule("example.test/admin")
        with self.assertRaises(ValueError):
            rule.matches("http://example.test/admin%00/../../etc/passwd")
        self.assertTrue(rule.matches("http://example.test/admin"))

    def test_normalized_output_never_carries_a_control_byte(self):
        for path in ("/plain", "/a/b/c", "/caf%C3%A9", "/%E2%9C%93"):
            with self.subTest(path=path):
                out = scope.normalized_path(path)
                self.assertIsInstance(out, str)
                self.assertFalse(any(ord(ch) < 32 or ord(ch) == 127 for ch in out))

    def test_the_decision_is_documented_in_the_code(self):
        # A rationale that can be deleted in silence is not a decision.  This
        # asserts the trade-off text survives next to the refusal.
        source = (ROOT / "app" / "scope.py").read_text(encoding="utf-8")
        body = source[source.index("def normalized_path"):]
        body = body[:body.index("\n\n\n")]
        for phrase in ("DECISION", "%00", "CVE-2025-14179", "dossier"):
            self.assertIn(phrase, body)

    def test_the_refusal_is_not_a_regex_that_can_be_reordered_away(self):
        # Guard the shape of the check itself: the escape list must still name
        # 00 beside the separators, so deleting only "00" is visible here.
        source = (ROOT / "app" / "scope.py").read_text(encoding="utf-8")
        match = re.search(r"r'%\(\?:([^)]*)\)'", source)
        self.assertIsNotNone(match, "the encoded-escape check disappeared")
        self.assertIn("00", match.group(1).split("|"))
        self.assertIn("2f", match.group(1).split("|"))


if __name__ == "__main__":
    unittest.main()
