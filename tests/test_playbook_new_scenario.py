"""The UI path for adding one scenario by hand: no write-up, no model call."""
from pathlib import Path
from unittest.mock import patch

import yaml
from fastapi.testclient import TestClient

from app import web
from app.ingestion import extractor
from test_regressions import ProjectCase


class NewScenarioFormTests(ProjectCase):
    def _client(self):
        return TestClient(web.app, base_url="http://localhost",
                          client=("127.0.0.1", 50002))

    def _form(self):
        return {"id": "manual-one-scenario", "category": "AUTHZ",
                "indicator": "an object read by another tenant",
                "context": "tenant-scoped API",
                "technique": "read one object as a second tenant",
                "steps": "", "verify_tp": "", "verify_fp": "",
                "applies_tech": "", "applies_kind": "",
                "exclude": "", "references": "",
                "tool_hint": "manual request", "confidence": "medium",
                "severity": "medium", "requires_second_confirmation": "",
                "source": "manual", "notes": "", "tier": "draft"}

    def test_the_form_offers_one_blank_scenario(self):
        response = self._client().get("/playbooks/new")
        self.assertEqual(response.status_code, 200)
        body = response.text
        self.assertIn("Add one scenario", body)
        self.assertIn('name="id"', body)
        self.assertIn('action="/playbooks/save-form"', body)

    def test_saving_writes_exactly_one_draft_file(self):
        with patch.object(extractor, "PLAYBOOKS_DIR", self.root):
            response = self._client().post("/playbooks/save-form",
                                           data=self._form(),
                                           follow_redirects=False)
        self.assertEqual(response.status_code, 302)
        files = sorted(Path(self.root).glob("*.yaml"))
        self.assertEqual([p.name for p in files], ["manual-one-scenario.yaml"])
        saved = yaml.safe_load(files[0].read_text(encoding="utf-8"))
        self.assertFalse(saved["auto_try"])
        self.assertEqual(saved["tier"], "draft")
        self.assertEqual(saved["trigger"]["indicator"],
                         "an object read by another tenant")
