"""The default-plan collector wiring for the read-only bypass modules."""
from __future__ import annotations

import types
import unittest
from pathlib import Path
from unittest import mock

from app.capabilities.base import Result
from app.collectors import bypass_probes as collector


PROJECT = types.SimpleNamespace(
    root_target="127.0.0.1", db_path=Path("unused.db"))
ROWS = [{"method": "GET", "path": "/admin", "hostname": "127.0.0.1",
         "scheme": "http", "port": None}]


class BypassProbesCollectorTests(unittest.TestCase):
    def test_no_routes_returns_nothing(self):
        with mock.patch.object(collector.db, "list_endpoints", return_value=[]), \
                mock.patch.object(collector, "_run_module") as run:
            self.assertEqual(collector.run(PROJECT, Path(".")), [])
            run.assert_not_called()

    def test_confirmed_result_becomes_authz_finding(self):
        result = Result("path_normalization_bypass", "AUTHZ", "confirmed",
                        "Protected route reached", "403 -> 200, control 403",
                        url="http://127.0.0.1/admin/.", status=200,
                        raw={"variant": "dot-segment"})
        with mock.patch.object(collector.db, "list_endpoints",
                               return_value=ROWS), \
                mock.patch.object(collector, "MODULES",
                                  ("path_normalization_bypass",)), \
                mock.patch.object(collector, "_run_module",
                                  return_value=[result]):
            findings = collector.run(PROJECT, Path("."))
        self.assertEqual(len(findings), 1)
        self.assertEqual(findings[0].category, "AUTHZ")
        self.assertEqual(findings[0].kind, "capability_confirmed")
        self.assertEqual(findings[0].hostname, "127.0.0.1")

    def test_negative_result_is_not_recorded(self):
        result = Result("trusted_header_bypass", "AUTHZ", "negative",
                        "No header opened it", "baseline 403")
        with mock.patch.object(collector.db, "list_endpoints",
                               return_value=ROWS), \
                mock.patch.object(collector, "_run_module",
                                  return_value=[result]):
            self.assertEqual(collector.run(PROJECT, Path(".")), [])


if __name__ == "__main__":
    unittest.main()
