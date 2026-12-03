"""Client-side desync: a victim request cut by a declared Content-Length."""
from __future__ import annotations

import importlib.util
import tempfile
import unittest
from pathlib import Path

from app import client_desync, runtime, scope
from app.models import Project

ROOT = Path(__file__).resolve().parents[1]
LAB = ROOT / "labs" / "queue" / "app.py"


def _load_lab():
    spec = importlib.util.spec_from_file_location("queue_lab", LAB)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


class ClientDesyncTests(unittest.TestCase):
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
        directory = Path(self.tmp.name) / "queue"
        directory.mkdir(parents=True)
        scope.write_scope(directory, ["127.0.0.1"])
        self.project = Project(
            name="queue", root_target="127.0.0.1", project_dir=directory,
            db_path=directory / "project.db", scope_path=directory / ".scope")
        self.token = runtime.current.set(
            {"project": self.project, "scan_id": 1, "request_cap": 10,
             "request_count": 0,
             "scope": scope.load_scope_lines(directory)})

    def tearDown(self):
        runtime.current.reset(self.token)
        self.tmp.cleanup()

    def _run(self, mode: str) -> dict:
        inputs = {"url": self.base + "/udjat-queue/", "mode": mode,
                  "isolated": "on"}
        prepared = client_desync.plan(self.project, inputs)
        inputs["confirm"] = "on"
        inputs["preview_digest"] = prepared["digest"]
        return client_desync.execute(self.project, inputs)

    def test_a_cut_victim_request_is_confirmed_on_the_fixture(self):
        report = self._run("client-side-desync")
        self.assertEqual(report["verdict"], "confirmed", report["summary"])
        self.assertTrue(report["evidence"]["poison"]["poisoned"])
        self.assertTrue(report["evidence"]["poison"]["victim_cut"])

    def test_the_baseline_victim_answers_on_its_own(self):
        report = self._run("queue-poison")
        self.assertEqual(report["evidence"]["baseline"]["status"], 200)

    def test_the_plan_needs_the_isolated_acknowledgement(self):
        with self.assertRaises(PermissionError):
            client_desync.plan(self.project,
                               {"url": self.base + "/udjat-queue/",
                                "mode": "client-side-desync"})

    def test_the_endpoint_must_be_the_isolated_fixture(self):
        with self.assertRaises(ValueError):
            client_desync.plan(self.project,
                               {"url": self.base + "/elsewhere",
                                "mode": "client-side-desync", "isolated": "on"})


if __name__ == "__main__":
    unittest.main()
