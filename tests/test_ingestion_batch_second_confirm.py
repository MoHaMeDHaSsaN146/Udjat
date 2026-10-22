"""Batch lane consent rule: AUTHN/SESS drafts must demand a second confirmation.

Regression test for the gap where `app.ingestion.batch` stamped
tier/auto_try/source but left `requires_second_confirmation` at its `False`
default — a promoted AUTHN draft would have loaded approval-gate-less while the
proposal lane (`propose.SECOND_CONFIRM_CATEGORIES`) and the review form both
require it. The batch lane now applies the same shared rule in both lanes
(offline heuristics and LLM).
"""
from __future__ import annotations

import io
import tempfile
import unittest
from contextlib import redirect_stdout
from pathlib import Path

import yaml

from app.ingestion import batch
from app.playbook_engine import Playbook

WORKSPACE = Path(__file__).resolve().parents[1] / ".test-work"

AUTHN_DOC = (
    "# Widget authentication probe\n\n"
    "## How to Test\n"
    "- Send a login request with a wrong credential and compare the response text.\n"
)
TRAV_DOC = (
    "# Widget path traversal probe\n\n"
    "## How to Test\n"
    "- Request the file route with a traversal sequence and compare the status code.\n"
)


class BatchSecondConfirmTest(unittest.TestCase):
    def setUp(self):
        WORKSPACE.mkdir(exist_ok=True)
        self.temp = tempfile.TemporaryDirectory(dir=WORKSPACE)
        self.root = Path(self.temp.name)
        self.inbox = self.root / "in"
        self.out = self.root / "out"
        self.inbox.mkdir()

    def tearDown(self):
        self.temp.cleanup()

    def _run(self, *args):
        buf = io.StringIO()
        with redirect_stdout(buf):
            rc = batch.main(["--dir", str(self.inbox), "--out", str(self.out), *args])
        return rc, buf.getvalue()

    def _draft(self, name: str) -> dict:
        return yaml.safe_load((self.out / name).read_text(encoding="utf-8"))

    def test_offline_authn_draft_demands_second_confirmation(self):
        (self.inbox / "authn.md").write_text(AUTHN_DOC, encoding="utf-8")
        rc, _ = self._run("--offline")
        self.assertEqual(rc, 0)
        saved = self._draft("widget-authentication-probe.yaml")
        self.assertEqual(saved["category"], "AUTHN")
        self.assertTrue(saved["requires_second_confirmation"])
        # the drafts-only contract is untouched by the fix
        self.assertEqual(saved["tier"], "draft")
        self.assertFalse(saved["auto_try"])

    def test_offline_non_authn_draft_keeps_the_default(self):
        (self.inbox / "trav.md").write_text(TRAV_DOC, encoding="utf-8")
        rc, _ = self._run("--offline")
        self.assertEqual(rc, 0)
        saved = self._draft("widget-path-traversal-probe.yaml")
        self.assertEqual(saved["category"], "INPVAL")
        self.assertFalse(saved["requires_second_confirmation"])

    def test_llm_lane_uses_the_same_rule(self):
        (self.inbox / "authn.md").write_text(AUTHN_DOC, encoding="utf-8")
        fake = [Playbook.model_validate({
            "id": "llm-authn-item",
            "category": "AUTHN",
            "trigger": {"indicator": "login response differs for a wrong credential"},
            "steps": ["send a login request with a wrong credential"],
        })]
        from app.ingestion import extractor
        original = extractor.extract_many
        extractor.extract_many = lambda text: fake
        try:
            rc, _ = self._run("--llm")
        finally:
            extractor.extract_many = original
        self.assertEqual(rc, 0)
        saved = self._draft("llm-authn-item.yaml")
        self.assertTrue(saved["requires_second_confirmation"])
        self.assertEqual(saved["tier"], "draft")
        self.assertFalse(saved["auto_try"])

    def test_existing_true_flag_is_never_cleared(self):
        """The rule only adds consent; it must not override an explicit true."""
        from app.ingestion import batch as batch_mod
        pb = Playbook.model_validate({
            "id": "consent-kept",
            "category": "INFO",
            "trigger": {"indicator": "some signal"},
            "steps": ["a benign verification step"],
            "requires_second_confirmation": True,
        })
        path = self.inbox / "kept.md"
        path.write_text("# Consent kept\n", encoding="utf-8")
        stamped = batch_mod._stamp_draft(pb, path, "offline")
        self.assertTrue(stamped.requires_second_confirmation)
        self.assertEqual(stamped.tier, "draft")
        self.assertIn("extraction=offline", stamped.notes or "")


if __name__ == "__main__":
    unittest.main()
