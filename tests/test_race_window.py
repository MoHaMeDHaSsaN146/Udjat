"""Race runner: real sockets, real timing, and a control that can fail.

The lab sleeps 50 ms between reading and incrementing a counter, so a correct
single-packet / last-byte-sync batch makes several requests read the same
value.  The sequential baseline uses the same endpoint in the same run and must
*not* duplicate a read — that is what stops "it was fast" from becoming a
finding.
"""
from __future__ import annotations

import importlib.util
import tempfile
import unittest
import urllib.parse
import urllib.request
from pathlib import Path

from app import race_window as race, runtime, scope
from app.models import Project

ROOT = Path(__file__).resolve().parents[1]
LAB = ROOT / "labs" / "race" / "app.py"


def _load_lab():
    spec = importlib.util.spec_from_file_location("race_lab", LAB)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


class RaceRunnerTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.lab = _load_lab()
        cls.server, cls.thread, cls.port = cls.lab.serve(0)
        cls.base = f"http://127.0.0.1:{cls.port}"

    @classmethod
    def tearDownClass(cls):
        cls.server.close()

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        directory = Path(self.tmp.name) / "race"
        directory.mkdir(parents=True)
        scope.write_scope(directory, ["127.0.0.1"])
        self.project = Project(
            name="race", root_target="127.0.0.1", project_dir=directory,
            db_path=directory / "project.db",
            scope_path=directory / ".scope")
        self.token = runtime.current.set(
            {"project": self.project, "scan_id": 1, "request_cap": 70,
             "request_count": 0,
             "scope": scope.load_scope_lines(directory)})

    def tearDown(self):
        runtime.current.reset(self.token)
        self.tmp.cleanup()

    def _run(self, mode: str, count: int = 10) -> dict:
        inputs = {"url": self.base + "/udjat-race/", "mode": mode,
                  "count": count, "isolated": "on"}
        prepared = race.plan(self.project, inputs)
        inputs["confirm"] = "on"
        inputs["preview_digest"] = prepared["digest"]
        return race.execute(self.project, inputs)

    def test_single_packet_finds_the_window(self):
        report = self._run("single-packet")
        self.assertEqual(report["verdict"], "confirmed", report["summary"])
        baseline = report["evidence"]["observations"][:10]
        self.assertEqual(len({row["read"] for row in baseline}), 10)

    def test_last_byte_sync_finds_the_window(self):
        report = self._run("last-byte-sync")
        self.assertEqual(report["verdict"], "confirmed", report["summary"])

    def test_the_plan_requires_an_isolated_acknowledgement(self):
        with self.assertRaises(PermissionError):
            race.plan(self.project, {"url": self.base + "/udjat-race/",
                                     "mode": "single-packet", "count": 5})

    def test_the_endpoint_must_be_the_isolated_fixture(self):
        with self.assertRaises(ValueError):
            race.plan(self.project, {"url": self.base + "/health",
                                     "mode": "single-packet", "count": 5,
                                     "isolated": "on"})

    def test_execute_needs_the_exact_confirmed_digest(self):
        inputs = {"url": self.base + "/udjat-race/", "mode": "single-packet",
                  "count": 4, "isolated": "on"}
        race.plan(self.project, inputs)
        with self.assertRaises(PermissionError):
            race.execute(self.project, inputs)

    def test_an_unknown_mode_is_refused(self):
        with self.assertRaises(ValueError):
            race.plan(self.project, {"url": self.base + "/udjat-race/",
                                     "mode": "threaded", "count": 4,
                                     "isolated": "on"})

    def test_the_lab_reports_its_contract(self):
        with urllib.request.urlopen(self.base + "/udjat-race/0",
                                    timeout=5) as resp:
            self.assertEqual(resp.status, 200)
            body = resp.read().decode()
        self.assertIn("udjat-race-v1", body)


if __name__ == "__main__":
    unittest.main()
