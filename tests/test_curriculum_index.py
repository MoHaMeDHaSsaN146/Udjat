"""Curriculum census/card regression tests (A1).

The census is generated from live code + YAML. These tests fail when the
committed index drifts from those inputs, or when a pack manifest points at
a playbook that no longer loads.
"""
import subprocess
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
INDEX = ROOT / "curriculum" / "CURRICULUM_INDEX.md"
SCRIPT = ROOT / "scripts" / "build_curriculum_index.py"


class TestCurriculumIndex(unittest.TestCase):
    def test_index_is_current(self):
        result = subprocess.run(
            [sys.executable, str(SCRIPT), "--check"],
            cwd=ROOT, capture_output=True, text=True, timeout=120)
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)

    def test_cards_cover_every_shipped_playbook(self):
        from app import playbook_engine
        from app.config import PLAYBOOKS_DIR
        text = INDEX.read_text(encoding="utf-8")
        for pb in playbook_engine.load_playbooks(PLAYBOOKS_DIR):
            start = text.index(f"### `{pb.id}`")
            self.assertIn("**Operator contract (`INPUT_SPECS`):**",
                          text[start:start + 4000])

    def test_zero_input_class_is_explicit(self):
        text = INDEX.read_text(encoding="utf-8")
        start = text.index("### `http-methods-xst`")
        self.assertIn("Zero-input template class", text[start:])

    def test_pack_members_load(self):
        from app import playbook_engine
        from app.config import PLAYBOOKS_DIR
        import yaml
        loaded = {pb.id for pb in playbook_engine.load_playbooks(PLAYBOOKS_DIR)}
        for manifest in (ROOT / "curriculum").glob("*/pack.yaml"):
            data = yaml.safe_load(manifest.read_text(encoding="utf-8")) or {}
            for member in data.get("members") or []:
                self.assertIn(member, loaded, f"{manifest}: {member}")


if __name__ == "__main__":
    unittest.main()
