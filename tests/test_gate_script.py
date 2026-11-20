"""The fast gate must include the focused suites it claims to run."""
from __future__ import annotations

import importlib.util
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
_SPEC = importlib.util.spec_from_file_location("udjat_gate",
                                               ROOT / "scripts" / "gate.py")
gate = importlib.util.module_from_spec(_SPEC)
_SPEC.loader.exec_module(gate)


class GateTests(unittest.TestCase):
    def test_focused_patterns_cover_the_capability_and_control_tests(self):
        joined = " ".join(gate.FOCUSED_PATTERNS)
        self.assertIn("test_capability_", joined)
        self.assertIn("test_active_web", joined)
        self.assertIn("test_gate_script", joined)

    def test_the_gate_has_no_matrix_step(self):
        # The level 0-3 pack is not distributed with the program.
        self.assertFalse(hasattr(gate, "MATRIX"))
        self.assertNotIn("--run-matrix", gate.__doc__ or "")


if __name__ == "__main__":
    unittest.main()
