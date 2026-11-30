"""Regression tests for the promoted path-tree shadow integration."""
from __future__ import annotations

import json
import os
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from app.collectors import pathways as collector
from app.pathways import loader, shadow
from app.pathways.engine import discover, execute
from app.pathways.model import Oracle, Pathway, PathTree, Step


class PathTreeShadowTests(unittest.TestCase):
    def test_loader_exposes_all_promoted_trees(self):
        trees = loader.all_trees()
        self.assertEqual(len(trees), 90)
        self.assertEqual(len({tree.id for tree in trees}), 90)
        self.assertEqual(len(loader.all_externals()), 10)
        self.assertEqual(len(loader.outside_detectors()), 7)
        for tree in trees:
            tree.lint()

    def test_shadow_report_is_network_free_and_execute_is_blocked(self):
        report = shadow.build_report()
        self.assertEqual(report["mode"], "shadow")
        self.assertEqual(report["trees"], 90)
        self.assertEqual(report["live_requests"], 0)
        self.assertFalse(report["findings_changed"])
        self.assertLessEqual(report["reported"], shadow.MAX_REPORTED)
        for row in report["runs"]:
            if row["executable"]:
                self.assertEqual(row["execution"]["verdict"], "blocked")
                self.assertEqual(row["execution"]["reason"],
                                 "segment did not pass")

    def test_no_role_runner_blocks_a_synthetic_executable_chain(self):
        def tree(tree_id, **ports):
            item = PathTree(family=tree_id, id=tree_id)
            item.insert(Pathway(
                family=tree_id, source=f"unit-test:{tree_id}",
                steps=[Step(role="response-surface", transport="query",
                            mechanism="header-presence",
                            oracle=Oracle("vocabulary-read", "same-response"),
                            **ports)]))
            return item.lint()

        producer = tree("unit-producer", produces=("api-schema",))
        consumer = tree("unit-consumer", consumes=("api-schema",))
        chain = discover([producer, consumer])[0]
        self.assertTrue(chain.executable)
        result = execute(chain, shadow._no_role_runner)
        self.assertEqual(result.verdict, "blocked")
        self.assertEqual(result.reason, "segment did not pass")

    def test_collector_off_returns_nothing(self):
        with mock.patch.dict(os.environ, {collector.ENV: "off"}):
            with tempfile.TemporaryDirectory() as tmp:
                self.assertEqual(collector.run(None, Path(tmp)), [])
                self.assertFalse((Path(tmp) / shadow.REPORT_NAME).exists())

    def test_collector_shadow_writes_report_and_no_findings(self):
        with mock.patch.dict(os.environ, {collector.ENV: "shadow"}):
            with tempfile.TemporaryDirectory() as tmp:
                self.assertEqual(collector.run(None, Path(tmp)), [])
                data = json.loads((Path(tmp) / shadow.REPORT_NAME)
                                  .read_text(encoding="utf-8"))
                self.assertEqual(data["trees"], 90)
                self.assertEqual(data["live_requests"], 0)
                self.assertFalse(data["findings_changed"])


if __name__ == "__main__":
    unittest.main(verbosity=2)
