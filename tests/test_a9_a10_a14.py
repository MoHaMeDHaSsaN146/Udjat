"""A-9 (reproduction draft), A-10 (render/export redaction boundary),
A-14 (_redact encoding variants).

A-11 (sqlmap request-file) is covered by the updated sqlmap cookie tests in
test_phase14.py; A-12 blocked-surfacing rides the A-42 tests there.
"""

import json
import unittest
from unittest.mock import patch

from fastapi.testclient import TestClient

from app import checks, db, web
from test_regressions import ProjectCase


class RedactEncodingTests(unittest.TestCase):
    SECRET = "SessSecret-42"

    def test_literal_and_percent_variants(self):
        from app import encoder

        raw = f"cookie sid={self.SECRET}"
        encoded = "sid=" + encoder.url_encode(self.SECRET)
        for text in (raw, encoded,
                     "sid=" + self.SECRET.replace("S", "%53")):
            self.assertNotIn(self.SECRET, checks._redact(text, [self.SECRET]))

    def test_html_unicode_and_base64_variants(self):
        from app import encoder

        for transform in (encoder.html_encode, encoder.unicode_encode,
                          encoder.base64_encode, encoder.base64url_encode):
            text = f"echo={transform(self.SECRET)}"
            self.assertNotIn(transform(self.SECRET),
                             checks._redact(text, [self.SECRET]),
                             f"variant from {transform.__name__} leaked")

    def test_short_values_and_empty_secret_list(self):
        self.assertEqual(checks._redact("abc", ["abc"]), "abc")
        self.assertEqual(checks._redact("payload", []), "payload")


class RenderBoundaryTests(ProjectCase):
    def _seed_finding(self, value):
        scan_id = db.create_scan(self.project.db_path)
        host_id = db.upsert_host(self.project.db_path, "example.test",
                                 "example.test", scan_id)
        finding_id = db.add_finding(
            self.project.db_path, scan_id, host_id, None, "INFO",
            "endpoint", value, json.dumps({"url": value}))
        return scan_id, finding_id

    def _client(self):
        return TestClient(web.app, base_url="http://localhost",
                          client=("127.0.0.1", 50002))

    def test_finding_page_masks_credential_shaped_values(self):
        _, finding_id = self._seed_finding(
            "example.test/reset?token=SUPERSECRET123&next=/home")
        client = self._client()
        with patch.object(web, "get_project_or_404", return_value=self.project):
            page = client.get(f"/projects/x/findings/{finding_id}")
        self.assertEqual(page.status_code, 200)
        self.assertNotIn("SUPERSECRET123", page.text)
        self.assertIn("[REDACTED]", page.text)

    def test_live_findings_api_redacts_values(self):
        scan_id, _ = self._seed_finding(
            "example.test/cb?session=ABCDEF123456")
        client = self._client()
        with patch.object(web, "get_project_or_404", return_value=self.project):
            api = client.get(f"/api/projects/x/scans/{scan_id}/findings")
        self.assertEqual(api.status_code, 200)
        self.assertNotIn("ABCDEF123456", api.text)

    def test_report_export_stays_redacted(self):
        from app import report

        self._seed_finding("example.test/cb?token=EXPORTSECRET99")
        rep = report.build_report(self.project)
        markdown = report.to_markdown(rep)
        csv_text = report.export_csv(rep)
        self.assertNotIn("EXPORTSECRET99", markdown)
        self.assertNotIn("EXPORTSECRET99", csv_text)


class ReproductionDraftTests(ProjectCase):
    def _seed(self):
        scan_id = db.create_scan(self.project.db_path)
        host_id = db.upsert_host(self.project.db_path, "example.test",
                                 "example.test", scan_id)
        finding_id = db.add_finding(
            self.project.db_path, scan_id, host_id, None, "INFO",
            "endpoint", "example.test/upload", "{}")
        db.add_match(
            self.project.db_path, finding_id, "file-upload-probe",
            status="executed",
            result=("[2026-10-18T00:00:00] target=example.test "
                    "playbook=file-upload-probe verdict=not_found "
                    "approved_by=tester :: upload rejected with 403 || "
                    "POST /upload -> HTTP 403 (marker absent)"))
        return finding_id

    def test_draft_rendered_as_editable_textarea(self):
        finding_id = self._seed()
        client = TestClient(web.app, base_url="http://localhost",
                            client=("127.0.0.1", 50002))
        with patch.object(web, "get_project_or_404", return_value=self.project):
            page = client.get(f"/projects/x/findings/{finding_id}")
        self.assertEqual(page.status_code, 200)
        self.assertIn("Draft from the last automated check", page.text)
        self.assertIn("upload rejected with 403", page.text)
        self.assertIn('name="reproduction"', page.text)
        self.assertIn("<textarea", page.text)

    def test_saved_assessment_wins_over_the_draft(self):
        finding_id = self._seed()
        db.save_assessment(self.project.db_path, finding_id,
                           {"reproduction": "Operator-authored repro steps."},
                           "tester")
        client = TestClient(web.app, base_url="http://localhost",
                            client=("127.0.0.1", 50002))
        with patch.object(web, "get_project_or_404", return_value=self.project):
            page = client.get(f"/projects/x/findings/{finding_id}")
        self.assertIn("Operator-authored repro steps.", page.text)
        self.assertNotIn("Draft from the last automated check", page.text)


if __name__ == "__main__":
    unittest.main()
