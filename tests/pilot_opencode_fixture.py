"""Shared mocked-HTTP fixture for the opencode pilot tests (plus scope setup).

No network anywhere: every test patches app.checks._http. The scope file is
written in a temp project dir so scope.check_or_raise sees example.test.
"""
import importlib.util
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace

from app import scope

WORKSPACE = Path(__file__).resolve().parents[1] / ".test-work"
PILOT_DIR = Path(__file__).resolve().parents[1] / "app" / "checks_pilot"


def load_pilot(name: str):
    """Load one opencode pilot module by file path.

    The shared package __init__ is being populated by parallel agents and may
    reference modules that do not exist yet; file-path loading keeps these
    tests independent of that staging churn.
    """
    spec = importlib.util.spec_from_file_location(f"opencode_pilot.{name}",
                                                  PILOT_DIR / f"{name}.py")
    module = importlib.util.module_from_spec(spec)
    import sys
    sys.modules[f"opencode_pilot.{name}"] = module
    spec.loader.exec_module(module)
    return module


class PilotCase(unittest.TestCase):
    def setUp(self):
        WORKSPACE.mkdir(exist_ok=True)
        self.temp = tempfile.TemporaryDirectory(dir=WORKSPACE)
        self.root = Path(self.temp.name)
        self.project = SimpleNamespace(project_dir=self.root)
        scope.write_scope(self.root, ["https://example.test"])

    def tearDown(self):
        import os
        root = self.root.resolve()
        parent = WORKSPACE.resolve()
        assert root.parent == parent, "pilot temp dir must stay under .test-work"
        os.unlink(self.root / ".scope")
        self.temp.cleanup()
