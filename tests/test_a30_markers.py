"""A-30: verdict-marker contracts pinned with the adapter snapshot machinery.

The literals in adapters.MARKER_CONTRACTS must stay present in the checks'
decide() source (silent marker drift fails here), and a snapshot is only
"pinned" while its recorded marker digest matches the current table.
"""

import json
import unittest
from pathlib import Path
from unittest.mock import patch

from app import adapters


CHECKS_SOURCE = (Path(__file__).resolve().parents[1] / "app" / "checks.py"
                 ).read_text(encoding="utf-8")


class MarkerContractTests(unittest.TestCase):
    def test_every_pinned_marker_still_exists_in_checks(self):
        for tool, markers in adapters.MARKER_CONTRACTS.items():
            self.assertTrue(markers, f"{tool} has no markers")
            for marker in markers:
                self.assertIn(marker, CHECKS_SOURCE,
                              f"marker {marker!r} for {tool} is pinned but no "
                              "longer appears in app/checks.py")

    def test_digest_is_stable_and_tool_specific(self):
        self.assertEqual(adapters.marker_digest("sqlmap"),
                         adapters.marker_digest("sqlmap"))
        self.assertNotEqual(adapters.marker_digest("sqlmap"),
                            adapters.marker_digest("dalfox"))
        self.assertEqual(adapters.marker_digest("unknown-tool"), "")


class MarkerPinStatusTests(unittest.TestCase):
    def setUp(self):
        import tempfile

        self.temp = tempfile.TemporaryDirectory()
        self.path = Path(self.temp.name) / "adapter_snapshots.json"
        self.patch = patch.object(adapters, "snapshot_path",
                                  return_value=self.path)
        self.patch.start()
        self.addCleanup(self.patch.stop)
        self.addCleanup(self.temp.cleanup)

    def _seed(self, approved):
        self.path.write_text(json.dumps(
            {"version": 1, "tools": {"sqlmap": {"approved": approved,
                                                "observed": None,
                                                "pending_review": False,
                                                "live_verified": ""}}}),
            encoding="utf-8")

    def test_no_snapshot(self):
        self.assertEqual(adapters.marker_pin_status("sqlmap"), "no-snapshot")

    def test_legacy_snapshot_without_marker_digest_is_unpinned(self):
        self._seed({"version": "1.8", "digest": "abc"})
        self.assertEqual(adapters.marker_pin_status("sqlmap"), "unpinned")

    def test_matching_digest_is_pinned(self):
        self._seed({"version": "1.8", "digest": "abc",
                    "marker_digest": adapters.marker_digest("sqlmap")})
        self.assertEqual(adapters.marker_pin_status("sqlmap"), "pinned")

    def test_changed_markers_are_flagged(self):
        self._seed({"version": "1.8", "digest": "abc",
                    "marker_digest": "stale-digest"})
        self.assertEqual(adapters.marker_pin_status("sqlmap"),
                         "markers-changed")


if __name__ == "__main__":
    unittest.main()
