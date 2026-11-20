"""The fast gate must fail closed on specificity, not pass on missing data."""
from __future__ import annotations

import importlib.util
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
_SPEC = importlib.util.spec_from_file_location("udjat_gate",
                                               ROOT / "scripts" / "gate.py")
gate = importlib.util.module_from_spec(_SPEC)
_SPEC.loader.exec_module(gate)


def payload(rows):
    return {"levels": {"0": {"rows": rows}}}


class GateTests(unittest.TestCase):
    def test_negative_control_rows_pass(self):
        data = payload({"a": {"verdict": "not detected"},
                        "b": {"verdict": "blocked"},
                        "c": {"verdict": "dossier"}})
        self.assertEqual(gate.specificity_failures(data), [])

    def test_confirmed_and_candidate_and_failed_are_failures(self):
        data = payload({"a": {"verdict": "confirmed", "label": "A"},
                        "b": {"verdict": "candidate", "label": "B"},
                        "c": {"verdict": "failed", "label": "C"}})
        verdicts = [item["verdict"] for item in gate.specificity_failures(data)]
        self.assertEqual(verdicts, ["confirmed", "candidate", "failed"])

    def test_a_missing_level_zero_is_a_failure_not_a_silent_pass(self):
        for data in ({}, {"levels": {}}, payload({})):
            failures = gate.specificity_failures(data)
            self.assertEqual([item["verdict"] for item in failures], ["missing"])

    def test_focused_patterns_cover_the_capability_and_control_tests(self):
        joined = " ".join(gate.FOCUSED_PATTERNS)
        self.assertIn("test_capability_", joined)
        self.assertIn("test_active_web", joined)
        self.assertIn("test_levels3_", joined)
        self.assertIn("test_gate_script", joined)


if __name__ == "__main__":
    unittest.main()
