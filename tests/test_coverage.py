"""Tests for the service x technique coverage ledger (Track C).

No network: the ledger is bookkeeping.  The tests prove that every pair
exists, that a strong status needs evidence, that a gap must name a reason,
and that an undeclared pair or a silent downgrade is rejected.
"""

from __future__ import annotations

import ast
import json
import unittest
from pathlib import Path
from unittest import mock

from app.coverage import (
    CoverageCell,
    CoverageError,
    CoverageMatrix,
    build_matrix,
)

SERVICE = "api.example.test:443"
OTHER = "web.example.test"
TECH = "idor-numeric-neighbour"
OTHER_TECH = "graphql-field-authz"


class CoverageMatrixTests(unittest.TestCase):

    def matrix(self) -> CoverageMatrix:
        return CoverageMatrix([SERVICE, OTHER], [TECH, OTHER_TECH])

    def test_every_pair_exists_as_a_named_gap(self):
        matrix = self.matrix()
        self.assertEqual(len(matrix.cells), 4)
        self.assertTrue(all(cell.status == "not_implemented"
                            for cell in matrix.cells))
        summary = matrix.summary()
        self.assertEqual(summary["total"], 4)
        self.assertEqual(summary["evidence_backed"], 0)
        self.assertEqual(summary["gaps"], 4)
        self.assertEqual(summary["completion"], 0.0)
        self.assertEqual(len(matrix.gaps()), 4)

    def test_strong_status_requires_evidence_and_time(self):
        with self.assertRaises(CoverageError):
            CoverageCell(SERVICE, TECH, "bounded_probe", reason="ran")
        with self.assertRaises(CoverageError):
            CoverageCell(SERVICE, TECH, "bounded_probe",
                         evidence_id="run-1")
        cell = CoverageCell(SERVICE, TECH, "bounded_probe",
                            evidence_id="run-1", last_run="2026-11-22")
        self.assertTrue(cell.evidence_backed)

    def test_gap_status_requires_a_reason(self):
        with self.assertRaises(CoverageError):
            CoverageCell(SERVICE, TECH, "not_implemented")
        with self.assertRaises(CoverageError):
            CoverageCell(SERVICE, TECH, "blocked_scope")
        cell = CoverageCell(SERVICE, TECH, "blocked_scope",
                            reason="target outside .scope")
        self.assertFalse(cell.evidence_backed)

    def test_unknown_pair_is_rejected_not_invented(self):
        matrix = self.matrix()
        stray = CoverageCell(SERVICE, "no-such-technique",
                             "not_implemented", reason="typo")
        with self.assertRaises(CoverageError):
            matrix.record(stray)

    def test_silent_downgrade_is_rejected(self):
        matrix = self.matrix()
        strong = CoverageCell(SERVICE, TECH, "automated_finding",
                              evidence_id="finding-7", last_run="2026-11-22")
        matrix.record(strong)
        weak = CoverageCell(SERVICE, TECH, "bounded_probe",
                            evidence_id="probe-7", last_run="2026-11-23")
        with self.assertRaises(CoverageError):
            matrix.record(weak)
        matrix.record(weak, replace=True)
        self.assertEqual(matrix.cell(SERVICE, TECH).status, "bounded_probe")

    def test_summary_and_gaps_order(self):
        matrix = self.matrix()
        matrix.record(CoverageCell(
            SERVICE, TECH, "automated_finding",
            evidence_id="finding-1", last_run="2026-11-22"))
        matrix.record(CoverageCell(
            OTHER, TECH, "manual", reason="operator walkthrough"))
        matrix.record(CoverageCell(
            OTHER, OTHER_TECH, "blocked_gate",
            reason="mutation policy is ask"))
        summary = matrix.summary()
        self.assertEqual(summary["evidence_backed"], 1)
        self.assertEqual(summary["gaps"], 3)
        self.assertEqual(summary["completion"], 0.25)
        statuses = [cell.status for cell in matrix.gaps()]
        self.assertEqual(statuses[0], "not_implemented")
        self.assertEqual(statuses[1], "blocked_gate")
        self.assertEqual(statuses[2], "manual")

    def test_to_dict_round_trip(self):
        matrix = self.matrix()
        matrix.record(CoverageCell(
            SERVICE, TECH, "session_assisted",
            evidence_id="run-2", last_run="2026-11-22T10:00:00Z",
            tool_version="browser/1"))
        rebuilt = CoverageMatrix.from_dict(matrix.to_dict())
        self.assertEqual(rebuilt.to_dict(), matrix.to_dict())
        self.assertEqual(rebuilt.summary(), matrix.summary())

    def test_to_json_is_deterministic(self):
        matrix = self.matrix()
        first = matrix.to_json()
        second = matrix.to_json()
        self.assertEqual(first, second)
        self.assertIn('"total": 4', first)
        json.loads(first)

    def test_secret_shaped_reason_is_rejected(self):
        with self.assertRaises(CoverageError):
            CoverageCell(
                SERVICE, TECH, "not_implemented",
                reason="token=eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxIn0.abc")

    def test_ids_are_lowercase_and_bounded(self):
        with self.assertRaises(CoverageError):
            CoverageCell("API.EXAMPLE.TEST", TECH, "not_implemented",
                         reason="uppercase")
        with self.assertRaises(CoverageError):
            CoverageMatrix([], [TECH])
        with self.assertRaises(CoverageError):
            CoverageMatrix([SERVICE], [])

    def test_cell_cap_is_enforced(self):
        with mock.patch("app.coverage.MAX_CELLS", 2):
            with self.assertRaises(CoverageError):
                CoverageMatrix(["a.test", "b.test"],
                               ["t-one", "t-two"])

    def test_build_matrix_records_supplied_cells(self):
        cell = CoverageCell(SERVICE, TECH, "bounded_probe",
                            evidence_id="run-1", last_run="2026-11-22")
        matrix = build_matrix([SERVICE], [TECH], [cell])
        self.assertEqual(matrix.cell(SERVICE, TECH).status, "bounded_probe")

    def test_no_network_imports(self):
        path = Path(__file__).resolve().parents[1] / "app" / "coverage.py"
        tree = ast.parse(path.read_text(encoding="utf-8"))
        banned = {"socket", "urllib", "http", "requests", "httpx",
                  "aiohttp"}
        imported: set[str] = set()
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                imported.update(alias.name.split(".")[0]
                                for alias in node.names)
            elif isinstance(node, ast.ImportFrom) and node.module:
                imported.add(node.module.split(".")[0])
        self.assertFalse(imported & banned, imported & banned)


if __name__ == "__main__":
    unittest.main()
