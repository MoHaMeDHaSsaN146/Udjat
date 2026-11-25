"""The four-level detector harness must keep every level where it belongs.

Each case in ``tests/lab_app/detector_levels.py`` is one weakness served four
times: the exact shape, a renamed shape, a structural shape, and a hardened
control.  The test asserts the verdict per level, so a detector that starts
matching a *name* (fires on the control, or stops firing once the parameter is
renamed) fails here with the level named in the message.

It also pins the two properties the harness exists for: the control level is
never ``confirmed``/``candidate``, and no level needs an unbounded number of
requests.
"""
from __future__ import annotations

import unittest

from lab_app.detector_levels import CASES, LEVELS, run_all, serve


class DetectorLevelsTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.server, cls.base = serve()
        cls.rows = run_all(cls.base)

    @classmethod
    def tearDownClass(cls):
        cls.server.shutdown()
        cls.server.server_close()

    def test_every_level_reaches_its_expected_verdict(self):
        mismatched = [
            f"{row['id']}/{row['level']}: {row['verdict']} != "
            f"{row['expected']} ({row['evidence'][:120]})"
            for row in self.rows if not row["ok"]
        ]
        self.assertEqual(mismatched, [])

    def test_the_control_level_is_never_positive(self):
        positives = [(row["id"], row["level"], row["verdict"])
                     for row in self.rows
                     if row["level"] == "control"
                     and row["verdict"] in ("confirmed", "candidate")]
        self.assertEqual(positives, [])

    def test_every_case_covers_all_four_levels(self):
        covered = {(row["id"], row["level"]) for row in self.rows}
        for case in CASES:
            for level in LEVELS:
                self.assertIn((case["id"], level), covered)

    def test_no_level_needs_more_than_the_context_budget(self):
        # Context.max_requests defaults to 40; a case that hits the ceiling is
        # reported as ``blocked`` by the module, so a passing row proves the
        # probe stayed inside its own budget.
        over = [row for row in self.rows if row["requests"] > 40]
        self.assertEqual(over, [])


if __name__ == "__main__":
    unittest.main()
