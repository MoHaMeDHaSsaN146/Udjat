"""SARIF export: valid shape, assessed levels, one rule per kind, redaction."""

from __future__ import annotations

import unittest

from app import report


def _rep(rows: list[dict]) -> dict:
    return {
        "project": "fixture", "target": "example.test",
        "generated_at": "2026-12-05T00:00:00+00:00", "scans": 2,
        "truncated": False, "executed_checks": [],
        "counts": {"hosts": 1, "findings": len(rows), "relationships": 0,
                   "fuzz_jobs": 0},
        "by_category": {"INPVAL": rows}, "uncategorized": [],
        "matches": {}, "suggested": [], "relationships": 0, "fuzz_jobs": [],
        "watchlist_alerts": [], "nvd_attribution": "",
        "lifecycle_counts": {"open": len(rows)}, "retest_findings": [],
    }


class SarifTests(unittest.TestCase):

    def test_shape_rules_and_levels(self):
        rows = [
            {"id": 1, "hostname": "a.example", "category": "INPVAL",
             "kind": "xss", "value": "<script>", "scan_id": 2,
             "state": "open", "cvss_score": "8.1", "cvss_vector": "CVSS:3.1",
             "wstg_id": "WSTG-INPV-01", "endpoint_path": "/q"},
            {"id": 2, "hostname": "b.example", "category": "CONFIG",
             "kind": "headers", "value": "missing", "scan_id": 2,
             "state": "open", "cvss_score": "", "cvss_vector": "",
             "wstg_id": "", "endpoint_path": "/"},
        ]

        sarif = report.to_sarif(_rep(rows))
        run = sarif["runs"][0]

        self.assertEqual(sarif["version"], "2.1.0")
        self.assertEqual(run["tool"]["driver"]["name"], "Udjat")
        self.assertEqual([r["id"] for r in run["tool"]["driver"]["rules"]],
                         ["xss", "headers"])
        self.assertEqual([r["level"] for r in run["results"]],
                         ["error", "warning"])
        self.assertEqual(run["results"][0]["locations"][0]
                         ["physicalLocation"]["artifactLocation"]["uri"],
                         "https://a.example")
        self.assertEqual(run["results"][0]["properties"]["finding_id"], 1)

    def test_secret_in_value_is_redacted(self):
        rows = [{"id": 3, "hostname": "c.example", "category": "SESS",
                 "kind": "leak", "value": "password=SuperSecret123",
                 "scan_id": 1, "state": "open", "cvss_score": "",
                 "cvss_vector": "", "wstg_id": "", "endpoint_path": ""}]

        text = report.to_sarif(_rep(rows))["runs"][0]["results"][0][
            "message"]["text"]

        self.assertNotIn("SuperSecret123", text)


if __name__ == "__main__":
    unittest.main()
