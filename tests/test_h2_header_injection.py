"""HTTP/2 header injection: the naive converter propagates, the strict one does not."""
from __future__ import annotations

import importlib.util
import tempfile
import unittest
from pathlib import Path

from app import h2_header, runtime, scope
from app.models import Project

ROOT = Path(__file__).resolve().parents[1]
LAB = ROOT / "labs" / "h2-inject" / "server.py"


def _load_lab():
    spec = importlib.util.spec_from_file_location("h2_lab", LAB)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


class H2HeaderInjectionTests(unittest.TestCase):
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
        directory = Path(self.tmp.name) / "h2"
        directory.mkdir(parents=True)
        scope.write_scope(directory, ["127.0.0.1"])
        self.project = Project(
            name="h2", root_target="127.0.0.1", project_dir=directory,
            db_path=directory / "project.db", scope_path=directory / ".scope")
        self.token = runtime.current.set(
            {"project": self.project, "scan_id": 1, "request_cap": 10,
             "request_count": 0,
             "scope": scope.load_scope_lines(directory)})

    def tearDown(self):
        runtime.current.reset(self.token)
        self.tmp.cleanup()

    def _run(self, mode: str) -> dict:
        inputs = {"url": self.base + "/udjat-h2/", "mode": mode,
                  "isolated": "on"}
        prepared = h2_header.plan(self.project, inputs)
        inputs["confirm"] = "on"
        inputs["preview_digest"] = prepared["digest"]
        return h2_header.execute(self.project, inputs)

    def test_the_naive_converter_propagates_the_injected_header(self):
        report = self._run("naive")
        self.assertEqual(report["verdict"], "confirmed", report["summary"])
        self.assertIn("x-udjat-injected",
                      report["evidence"]["injected"]["received"])
        self.assertNotIn("x-udjat-injected",
                         report["evidence"]["baseline"]["received"])

    def test_the_strict_converter_is_the_control(self):
        report = self._run("strict")
        self.assertEqual(report["verdict"], "not_found", report["summary"])
        self.assertNotIn("x-udjat-injected",
                         report["evidence"]["injected"]["received"])

    def test_a_bad_mode_is_refused(self):
        with self.assertRaises(ValueError):
            h2_header.plan(self.project, {"url": self.base + "/udjat-h2/",
                                          "mode": "auto", "isolated": "on"})

    def test_the_isolated_acknowledgement_is_required(self):
        with self.assertRaises(PermissionError):
            h2_header.plan(self.project, {"url": self.base + "/udjat-h2/",
                                          "mode": "naive"})


if __name__ == "__main__":
    unittest.main()
