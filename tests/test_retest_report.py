"""Phase 17 decision 10 — retest lifecycle and report templates.

Acceptance under test: fixed/failed/inconclusive/reopened flows; a service
source that changes during retest is recorded; a login page never closes a
finding; reports regenerate identically without secrets and with valid
evidence links; CSV exports are formula-injection safe; Jira export is local
and never fabricates scores.
"""

import csv
import io
import json
import unittest
from datetime import datetime, timezone
from unittest.mock import patch

from app import checks, db, report, retest, services, web
from test_regressions import ProjectCase

STUB = "retest-stub"


def _stub(verdict, summary="stub summary", evidence="stub evidence"):
    def fn(finding, inputs, project):
        return checks.CheckResult(
            verdict, summary, evidence, finding.get("hostname", ""),
            datetime.now(timezone.utc).isoformat())
    return fn


class RetestCase(ProjectCase):
    def setUp(self):
        super().setUp()
        self.scan_id = db.create_scan(self.project.db_path)
        self.host_id = db.upsert_host(self.project.db_path, "example.test",
                                      "example.test", self.scan_id)
        self.finding_id = db.add_finding(
            self.project.db_path, self.scan_id, self.host_id, None,
            "WSTG-INPV", "sqli", "' OR 1=1", "{}")

    STUB_FIELDS = [checks.InputField("token", "Stub token", "text"),
                   checks.InputField("cookie", "Stub cookie", "text")]

    def _run(self, verdict, inputs=None, evidence="stub evidence", finding_id=None):
        fid = finding_id if finding_id is not None else self.finding_id
        with patch.dict(checks.CHECK_FUNCS, {STUB: _stub(verdict, evidence=evidence)}), \
                patch.dict(checks.INPUT_SPECS, {STUB: self.STUB_FIELDS}):
            plan = retest.plan_retest(self.project, fid, STUB, inputs or {}, "operator")
            return retest.run_retest(self.project, plan, "operator")

    @staticmethod
    def _rows(rep):
        out = [f for rows in rep["by_category"].values() for f in rows]
        out.extend(rep["uncategorized"])
        return out

    def _passed_then_close(self):
        retest.claim_fixed(self.project, self.finding_id, "patched", "operator")
        payload = self._run("not_found")
        rid = payload["retest_id"]
        retest.close(self.project, self.finding_id, rid, True,
                     "control request without the payload returned the normal page",
                     "operator")
        return rid


class LifecycleTests(RetestCase):
    def test_open_claim_and_history_append_only(self):
        self.assertEqual(retest.state_of(self.project, self.finding_id), "open")
        retest.claim_fixed(self.project, self.finding_id, "waf rule added", "op")
        self.assertEqual(retest.state_of(self.project, self.finding_id), "claimed-fixed")
        retest.claim_fixed(self.project, self.finding_id, "second note", "op")
        states = [h["state"] for h in retest.history(self.project, self.finding_id)]
        self.assertEqual(states, ["claimed-fixed", "claimed-fixed"])
        self.assertEqual(retest.history(self.project, self.finding_id)[0]["note"],
                         "waf rule added")

    def test_failed_retest_reopens_and_never_closes(self):
        retest.claim_fixed(self.project, self.finding_id, "patched", "op")
        payload = self._run("confirmed")
        self.assertEqual(payload["status"], "failed")
        self.assertEqual(retest.state_of(self.project, self.finding_id), "reopened")
        with self.assertRaises(retest.RetestError):
            retest.close(self.project, self.finding_id, payload["retest_id"],
                         True, "control note long enough", "op")

    def test_error_and_inconclusive_never_close(self):
        for verdict, expected in (("error", "error"), ("inconclusive", "inconclusive")):
            fid = db.add_finding(
                self.project.db_path, self.scan_id, self.host_id, None,
                "WSTG-INPV", "sqli", f"payload-{verdict}", "{}")
            retest.claim_fixed(self.project, fid, "patched", "op")
            payload = self._run(verdict, finding_id=fid)
            self.assertEqual(payload["status"], expected)
            with self.assertRaises(retest.RetestError):
                retest.close(self.project, fid, payload["retest_id"],
                             True, "control note long enough", "op")
            self.assertEqual(retest.state_of(self.project, fid), "retest-pending")

    def test_close_requires_baseline_and_control_note(self):
        retest.claim_fixed(self.project, self.finding_id, "patched", "op")
        payload = self._run("not_found")
        rid = payload["retest_id"]
        with self.assertRaises(retest.RetestError):
            retest.close(self.project, self.finding_id, rid, False,
                         "control note long enough", "op")
        with self.assertRaises(retest.RetestError):
            retest.close(self.project, self.finding_id, rid, True, "short", "op")
        retest.close(self.project, self.finding_id, rid, True,
                     "control request without payload returned 200 normal page", "op")
        self.assertEqual(retest.state_of(self.project, self.finding_id), "verified-closed")
        last = retest.history(self.project, self.finding_id)[-1]
        self.assertIn("negative control", last["note"])
        self.assertEqual(last["actor"], "op")

    def test_claim_after_closure_requires_reopen(self):
        self._passed_then_close()
        with self.assertRaises(retest.RetestError):
            retest.claim_fixed(self.project, self.finding_id, "again", "op")
        retest.reopen(self.project, self.finding_id, "vulnerability returned in prod", "op")
        self.assertEqual(retest.state_of(self.project, self.finding_id), "reopened")
        retest.claim_fixed(self.project, self.finding_id, "new fix", "op")
        self.assertEqual(retest.state_of(self.project, self.finding_id), "claimed-fixed")

    def test_reopen_needs_a_note(self):
        with self.assertRaises(retest.RetestError):
            retest.reopen(self.project, self.finding_id, "x", "op")

    def test_login_page_never_closes(self):
        retest.claim_fixed(self.project, self.finding_id, "patched", "op")
        payload = self._run("not_found", inputs={"cookie": "sid=abcdefgh1234"},
                            evidence='<form><input type="password" name="password"></form>')
        self.assertEqual(payload["status"], "inconclusive")
        self.assertTrue(payload["login_page"])
        with self.assertRaises(retest.RetestError):
            retest.close(self.project, self.finding_id, payload["retest_id"],
                         True, "control note long enough", "op")

    def test_login_marker_without_supplied_session_is_ordinary_evidence(self):
        retest.claim_fixed(self.project, self.finding_id, "patched", "op")
        payload = self._run("not_found", evidence="redirected to /login for guests")
        self.assertEqual(payload["status"], "passed")
        self.assertTrue(payload["login_page"])
        self.assertFalse(payload["has_auth"])
        retest.close(self.project, self.finding_id, payload["retest_id"], True,
                     "anonymous control still gets redirected to login", "op")
        self.assertEqual(retest.state_of(self.project, self.finding_id), "verified-closed")

    def test_plan_requires_same_service_and_playbook(self):
        service_id = services.ensure_service(
            self.project.db_path, self.host_id, "http://example.test:80")
        fid = db.add_finding(
            self.project.db_path, self.scan_id, self.host_id, None,
            "WSTG-INPV", "sqli", "service-bound", "{}", service_id=service_id)
        with self.assertRaises(retest.RetestError):
            retest.plan_retest(self.project, fid, "", {}, "op")
        with self.assertRaises(retest.RetestError):
            retest.plan_retest(self.project, fid, STUB, {}, "op",
                               service_id=service_id + 1000)
        rid = retest.plan_retest(self.project, fid, STUB, {}, "op")
        row = db.get_retest(self.project.db_path, rid)
        self.assertEqual(row["service_id"], service_id)
        self.assertIn("example.test", row["service_url"] or "")

    def test_service_source_change_during_retest_is_recorded(self):
        service_id = services.ensure_service(
            self.project.db_path, self.host_id, "http://example.test:80")
        fid = db.add_finding(
            self.project.db_path, self.scan_id, self.host_id, None,
            "WSTG-INPV", "sqli", "moved-service", "{}", service_id=service_id)
        retest.claim_fixed(self.project, fid, "patched", "op")
        rid = retest.plan_retest(self.project, fid, STUB, {}, "op")
        conn = db.get_conn(self.project.db_path)
        try:
            conn.execute("UPDATE services SET scheme='https', port=443 WHERE id=?",
                         (service_id,))
            conn.commit()
        finally:
            conn.close()
        with patch.dict(checks.CHECK_FUNCS, {STUB: _stub("not_found")}):
            payload = retest.run_retest(self.project, rid, "op")
        self.assertTrue(payload["service_changed"])
        self.assertIn(":80", payload["service_before"])
        self.assertIn(":443", payload["service_after"])
        notes = [h["note"] for h in retest.history(self.project, fid)]
        self.assertTrue(any("service source changed" in n for n in notes))
        retest.close(self.project, fid, rid, True,
                     "baseline reached the moved https source, control clean", "op")
        self.assertEqual(retest.state_of(self.project, fid), "verified-closed")

    def test_retest_bypasses_suggestion_dedup(self):
        db.add_match(self.project.db_path, self.finding_id, STUB, "executed",
                     "prior verdict on unchanged tech")
        retest.claim_fixed(self.project, self.finding_id, "patched", "op")
        payload = self._run("not_found")
        self.assertEqual(payload["status"], "passed")

    def test_one_run_per_plan_no_double_stats(self):
        retest.claim_fixed(self.project, self.finding_id, "patched", "op")
        payload = self._run("not_found")
        with patch.dict(checks.CHECK_FUNCS, {STUB: _stub("not_found")}):
            with self.assertRaises(retest.RetestError):
                retest.run_retest(self.project, payload["retest_id"], "op")
        conn = db.get_conn(self.project.db_path)
        try:
            n = conn.execute("SELECT COUNT(*) FROM execution_events WHERE playbook_id=?",
                             (STUB,)).fetchone()[0]
        finally:
            conn.close()
        self.assertEqual(n, 1)

    def test_retest_evidence_is_redacted(self):
        retest.claim_fixed(self.project, self.finding_id, "patched", "op")
        payload = self._run("not_found",
                            inputs={"token": "SUPERSECRETTOKEN1234"},
                            evidence="sent token=SUPERSECRETTOKEN1234 header")
        self.assertNotIn("SUPERSECRETTOKEN1234", payload["evidence"])
        self.assertIn("***", payload["evidence"])


class ReportTests(RetestCase):
    def _report(self):
        return report.build_report(self.project)

    def test_report_merges_state_assessment_and_retest_diff(self):
        self._passed_then_close()
        db.save_assessment(self.project.db_path, self.finding_id, {
            "cvss_version": "3.1", "cvss_vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
            "cvss_score": "9.8", "cvss_justification": "network reachable, no auth",
            "wstg_id": "WSTG-INPV-05", "wstg_version": "4.2",
            "impact": "proven: unauthenticated read of the users table",
            "reproduction": "GET /search?q=' OR 1=1", "constraints": "lab only",
        }, "operator")
        rep = self._report()
        rows = self._rows(rep)
        self.assertEqual(rows[0]["state"], "verified-closed")
        self.assertEqual(rows[0]["cvss_score"], "9.8")
        self.assertEqual(rep["lifecycle_counts"]["verified-closed"], 1)
        self.assertEqual(len(rep["retest_findings"]), 1)
        self.assertEqual(rep["retest_findings"][0]["retests"][0]["status"], "passed")

    def test_markdown_retest_diff_and_evidence_link(self):
        self._passed_then_close()
        text = report.to_markdown(self._report())
        self.assertIn("## Retest lifecycle", text)
        self.assertIn(f"finding #{self.finding_id}", text)
        self.assertIn(f"scan #{self.scan_id}", text)
        self.assertIn("verified-closed", text)

    def test_csv_formula_injection_guard(self):
        fid = db.add_finding(
            self.project.db_path, self.scan_id, self.host_id, None,
            "WSTG-INPV", "sqli", "=cmd|'/c calc'!A0", "{}")
        db.save_assessment(self.project.db_path, fid, {
            "impact": "+HYPERLINK(evil)", "cvss_score": "5.0"}, "op")
        text = report.export_csv(self._report())
        rows = list(csv.reader(io.StringIO(text)))
        header = rows[0]
        self.assertIn("finding_id", header)
        values = {row[0]: row for row in rows[1:]}
        cell = values[str(fid)][header.index("value")]
        self.assertTrue(cell.startswith("'="))
        impact = values[str(fid)][header.index("impact")]
        self.assertTrue(impact.startswith("'+"))
        self.assertFalse(any(c.startswith("=") or c.startswith("+")
                             for c in values[str(fid)]))

    def test_csv_and_jira_redact_secrets(self):
        db.save_assessment(self.project.db_path, self.finding_id, {
            "impact": "leaked token=SUPERSECRETVALUE and more",
            "cvss_score": "7.5"}, "op")
        rep = self._report()
        plain = report.export_csv(rep)
        jira = report.export_jira_csv(rep)
        for text in (plain, jira):
            self.assertNotIn("SUPERSECRETVALUE", text)
            self.assertIn("REDACTED", text)

    def test_jira_export_local_formula_safe_and_honest_priority(self):
        fid = db.add_finding(
            self.project.db_path, self.scan_id, self.host_id, None,
            "WSTG-INPV", "sqli", "=cmd", "{}")
        rep = self._report()
        jira = report.export_jira_csv(rep)
        rows = list(csv.reader(io.StringIO(jira)))
        self.assertEqual(rows[0], ["Summary", "Description", "Issue Type",
                                   "Priority", "Labels"])
        by_summary = {r[0]: r for r in rows[1:]}
        unassessed = [r for r in rows[1:] if "unassessed" in r[4]]
        self.assertTrue(unassessed)
        self.assertEqual(unassessed[0][3], "")  # never a fabricated score
        db.save_assessment(self.project.db_path, fid, {"cvss_score": "9.8"}, "op")
        rows2 = list(csv.reader(io.StringIO(report.export_jira_csv(self._report()))))
        assessed = [r for r in rows2[1:] if "=cmd" in r[0]]
        self.assertEqual(assessed[0][3], "Critical")

    def test_exports_regenerate_identically(self):
        self._passed_then_close()
        rep_a = self._report()
        rep_b = self._report()
        self.assertEqual(report.export_csv(rep_a), report.export_csv(rep_b))
        rep_a["generated_at"] = "T"
        rep_b["generated_at"] = "T"
        self.assertEqual(report.to_markdown(rep_a), report.to_markdown(rep_b))


class RetestWebTests(RetestCase):
    def _client(self):
        from fastapi.testclient import TestClient
        return TestClient(web.app, base_url="http://localhost",
                          client=("127.0.0.1", 50000))

    def test_finding_page_shows_lifecycle(self):
        retest.claim_fixed(self.project, self.finding_id, "patched", "op")
        with patch.object(web, "get_project_or_404", return_value=self.project):
            page = self._client().get(f"/projects/fixture/findings/{self.finding_id}")
        self.assertEqual(page.status_code, 200)
        self.assertIn("claimed-fixed", page.text)

    def test_web_claim_run_close_flow_and_csv(self):
        with patch.object(web, "get_project_or_404", return_value=self.project):
            client = self._client()
            claimed = client.post(
                f"/projects/fixture/findings/{self.finding_id}/lifecycle",
                data={"action": "claim", "note": "patched upstream"})
            self.assertEqual(claimed.status_code, 200)
            with patch.dict(checks.CHECK_FUNCS, {STUB: _stub("not_found")}):
                planned = client.post(
                    f"/projects/fixture/findings/{self.finding_id}/lifecycle",
                    data={"action": "plan", "playbook_id": STUB})
                self.assertIn("planned", planned.text)
                rid = db.list_retests(self.project.db_path, self.finding_id)[0]["id"]
                ran = client.post(
                    f"/projects/fixture/findings/{self.finding_id}/lifecycle",
                    data={"action": "run", "retest_id": str(rid)})
                self.assertIn("passed", ran.text)
            closed = client.post(
                f"/projects/fixture/findings/{self.finding_id}/lifecycle",
                data={"action": "close", "retest_id": str(rid), "baseline_ok": "on",
                      "control_note": "control page returned the benign baseline"})
            self.assertEqual(closed.status_code, 200)
            self.assertEqual(retest.state_of(self.project, self.finding_id),
                             "verified-closed")
            csv_page = client.get("/projects/fixture/report.csv")
            self.assertEqual(csv_page.status_code, 200)
            self.assertIn("text/csv", csv_page.headers["content-type"])
            self.assertIn("finding_id", csv_page.text)
            jira_page = client.get("/projects/fixture/report-jira.csv")
            self.assertEqual(jira_page.status_code, 200)
            self.assertIn("Summary", jira_page.text)

    def test_web_close_refuses_without_control(self):
        retest.claim_fixed(self.project, self.finding_id, "patched", "op")
        payload = self._run("not_found")
        with patch.object(web, "get_project_or_404", return_value=self.project):
            page = self._client().post(
                f"/projects/fixture/findings/{self.finding_id}/lifecycle",
                data={"action": "close", "retest_id": str(payload["retest_id"]),
                      "baseline_ok": "on", "control_note": "short"})
        self.assertEqual(page.status_code, 400)
        self.assertIn("negative-control", page.text)

    def test_web_assessment_saves_and_page_shows_it(self):
        with patch.object(web, "get_project_or_404", return_value=self.project):
            response = self._client().post(
                f"/projects/fixture/findings/{self.finding_id}/lifecycle",
                data={"action": "assess", "cvss_version": "3.1",
                      "cvss_vector": "CVSS:3.1/AV:N", "cvss_score": "7.5",
                      "cvss_justification": "network vector",
                      "wstg_id": "WSTG-INPV-05", "wstg_version": "4.2",
                      "impact": "proven read", "reproduction": "curl ...",
                      "constraints": "lab"})
        self.assertEqual(response.status_code, 200)
        self.assertIn("7.5", response.text)
        stored = db.get_assessment(self.project.db_path, self.finding_id)
        self.assertEqual(stored["wstg_id"], "WSTG-INPV-05")

    def test_web_assessment_rejects_fake_score(self):
        with patch.object(web, "get_project_or_404", return_value=self.project):
            response = self._client().post(
                f"/projects/fixture/findings/{self.finding_id}/lifecycle",
                data={"action": "assess", "cvss_score": "eleven"})
        self.assertEqual(response.status_code, 400)
        self.assertIn("score", response.text.lower())


if __name__ == "__main__":
    unittest.main()
