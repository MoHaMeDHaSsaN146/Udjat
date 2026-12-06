"""Decision 17.11 acceptance tests: the training-lab ground-truth stage.

The whole table runs once per test process against three live loopback
modes (vulnerable/secure/bare), each with its own isolated project. Every
assertion reads the frozen table + the measured results; TP/FP/FN and
precision/recall are asserted WITH the table, zero denominators are N/A,
external binaries are declared skips, and the baseline digest pins the
pre-measurement thresholds.
"""
from __future__ import annotations

import json
import tempfile
from pathlib import Path
from unittest.mock import patch

from test_regressions import ProjectCase

from app import db, scope
from app.models import Project
from app.playbook_engine import record_executed, record_rejected
from lab_app import training_measure as tm
from lab_app.training_lab import training_lab

_RUN: dict = {}
_WORK: tempfile.TemporaryDirectory | None = None
_WORKSPACE = Path(__file__).resolve().parents[1] / ".test-work"


def tearDownModule():
    global _WORK
    if _WORK is not None:
        _WORK.cleanup()
        _WORK = None


def _ensure_run() -> dict:
    global _WORK
    if _RUN:
        return _RUN
    _WORKSPACE.mkdir(exist_ok=True)
    _WORK = tempfile.TemporaryDirectory(
        dir=_WORKSPACE, ignore_cleanup_errors=True)
    work = Path(_WORK.name)
    truth = tm.load_truth()
    budget_patch = patch("app.budget.store_path",
                         return_value=work / "budget.sqlite3")
    budget_patch.start()
    try:
        with training_lab("vulnerable") as vuln, \
                training_lab("secure") as secure, \
                training_lab("bare") as bare:
            handles = {"vulnerable": vuln, "secure": secure, "bare": bare}
            projects: dict[str, Project] = {}
            scans: dict[str, int] = {}
            for mode, handle in handles.items():
                root = work / mode
                root.mkdir()
                project = Project(f"training-{mode}", "example.test", root,
                                  root / "project.db", root / ".scope")
                db.init_project_db(project.db_path)
                scope.write_scope(root, ["example.test"])
                scan_id = db.create_scan(project.db_path)
                db.upsert_host(project.db_path, handle.host, "127.0.0.1",
                               scan_id, status="alive")
                projects[mode] = project
                scans[mode] = scan_id
            results = tm.run_all(truth, projects, scans, handles, work)
    finally:
        budget_patch.stop()
    _RUN.update({"truth": truth, "results": results, "projects": projects,
                 "scans": scans, "digest": tm.thresholds_digest(truth),
                 "scored": tm.score(results, truth), "work": work})
    return _RUN


class TrainingGroundTruthTests(ProjectCase):
    def test_table_scored_tp_fp_fn_precision_recall(self):
        run = _ensure_run()
        scored = run["scored"]
        for row in scored["rows"]:
            if row["status"] in ("SKIPPED (declared external)",
                                 "COVERED-ELSEWHERE"):
                continue
            self.assertEqual(row["status"], "OK", f"{row['id']}: {row}")
        self.assertEqual(scored["totals"]["precision"], 1.0)
        self.assertEqual(scored["totals"]["recall"], 1.0)
        zeros = [r for r in scored["rows"] if r["tp"] == 0]
        for row in zeros:
            if row["status"] in ("SKIPPED (declared external)",
                                 "COVERED-ELSEWHERE"):
                self.assertEqual(row["precision"], "N/A")
                self.assertEqual(row["recall"], "N/A")
        print("\n" + tm.format_table(scored))

    def test_zero_denominator_is_na_never_a_fake_100(self):
        empty_truth = {"fixtures": [{
            "id": "empty-observations", "runner": "noop", "expect": {},
            "request_cap": 0,
        }]}
        scored = tm.score(
            {"empty-observations": {"observed": {}, "requests": 0,
                                    "cap_ok": True}}, empty_truth)
        row = scored["rows"][0]
        self.assertEqual(row["precision"], "N/A")
        self.assertEqual(row["recall"], "N/A")
        self.assertEqual(scored["totals"]["precision"], "N/A")

    def test_request_caps_respected(self):
        run = _ensure_run()
        for row in run["scored"]["rows"]:
            if row["status"] == "SKIPPED (declared external)":
                continue
            self.assertTrue(row["cap_ok"], f"cap exceeded: {row}")
        self.assertGreater(
            run["results"]["session-fixation-vulnerable"]["requests"], 0)

    def test_verdict_pairs_and_forbidden_verdicts(self):
        run = _ensure_run()
        results = run["results"]
        expected = {
            "session-fixation-vulnerable": "confirmed",
            "session-fixation-secure": "not_found",
            "oauth-open-redirect-vulnerable": "confirmed",
            "oauth-open-redirect-secure": "not_found",
            "http-methods-xst": "not_found",
        }
        for fid, verdict in expected.items():
            self.assertEqual(results[fid]["observed"]["verdict"], verdict,
                             f"{fid} verdict")
            self.assertTrue(results[fid]["observed"].get("_evidence"),
                            f"{fid} evidence missing")
        for fixture in run["truth"]["fixtures"]:
            if fixture["category"] != "verdict" or fixture.get("external"):
                continue
            self.assertNotIn(results[fixture["id"]]["observed"]["verdict"],
                             fixture["forbidden_verdicts"], fixture["id"])

    def test_canary_secrets_never_leak_into_evidence(self):
        run = _ensure_run()
        evidence = run["results"]["session-fixation-vulnerable"]["observed"]["_evidence"]
        self.assertNotIn("alice-lab-pass", evidence)

    def test_auth_boundary_word_boundaries(self):
        run = _ensure_run()
        obs = run["results"]["auth-boundary-word-boundaries"]["observed"]
        self.assertTrue(obs["login_page"])
        self.assertFalse(obs["oauthx_page"])
        self.assertFalse(obs["login_help_page"])
        self.assertFalse(obs["string_oauthx"])
        self.assertTrue(obs["string_oauth_login"])

    def test_graphql_collector_and_forbidden_suggestions(self):
        run = _ensure_run()
        results = run["results"]
        self.assertEqual(
            results["graphql-introspection-vulnerable"]["observed"]["findings"], 1)
        self.assertEqual(
            results["graphql-introspection-secure"]["observed"]["findings"], 0)
        matcher = results["matcher-graphql-suggestion"]["observed"]
        self.assertTrue(matcher["proposal_present"])
        self.assertTrue(matcher["forbidden_absent"])
        self.assertTrue(matcher["reasons_present"])
        self.assertIn("graphql-introspection-exposure", matcher["_suggested"])
        forbidden = next(f for f in run["truth"]["fixtures"]
                         if f["id"] == "matcher-graphql-suggestion")["forbidden_suggestions"]
        self.assertTrue(forbidden)
        for fid in forbidden:
            self.assertNotIn(fid, matcher["_suggested"])

    def test_tech_banner_and_bare_controls(self):
        run = _ensure_run()
        self.assertEqual(
            run["results"]["tech-fingerprint-vulnerable"]["observed"]["tech_values"],
            ["WordPress", "nginx/1.18.0"])
        self.assertEqual(
            run["results"]["tech-fingerprint-bare-unknown"]["observed"]["tech_values"], [])

    def test_waf_header_and_bare_none_detected(self):
        run = _ensure_run()
        self.assertEqual(
            run["results"]["waf-header-vulnerable"]["observed"]["waf_values"],
            ["Sucuri"])
        self.assertEqual(
            run["results"]["waf-bare-none-detected"]["observed"]["waf_values"],
            ["no-waf-detected"])

    def test_csrf_403_vs_rate_limit_vs_waf_block(self):
        run = _ensure_run()
        obs = run["results"]["budget-csrf-403-vs-rate-limit-vs-waf"]["observed"]
        self.assertIsNone(obs["csrf_403"])
        self.assertEqual(obs["rate_limit_429"], "http_429")
        self.assertEqual(obs["waf_block"], "cloudflare_block")

    def test_exclude_suppression_with_control_twin(self):
        run = _ensure_run()
        obs = run["results"]["exclude-suppression-and-control"]["observed"]
        self.assertEqual(obs["excluded"], [])
        self.assertEqual(obs["control"], ["lab-exclude-probe"])

    def test_dbms_two_services_pins_and_conflict(self):
        run = _ensure_run()
        two = run["results"]["dbms-two-services-one-host"]["observed"]
        self.assertEqual(two["mysql_pin"], ["--dbms=MySQL"])
        self.assertEqual(two["mssql_pin"], ["--dbms=MSSQL"])
        conflict = run["results"]["dbms-family-conflict"]["observed"]
        self.assertEqual(conflict["conflict_mode"], "conflict")
        self.assertEqual(conflict["conflict_args"], [])
        self.assertTrue(conflict["conflict_note_ok"])

    def test_perf_10k_under_phase16_ceiling(self):
        run = _ensure_run()
        obs = run["results"]["perf-10k-matcher-ceiling"]["observed"]
        print("TRAINING_MATCH_CEILING %.2fs" % obs["elapsed_s"])
        self.assertTrue(obs["under_gate"])
        phase16 = Path(__file__).resolve().parent / "test_phase16.py"
        text = phase16.read_text(encoding="utf-8")
        self.assertIn("MATCH_CEILING", text)
        self.assertIn("assertLess(elapsed, 45)", text)

    def test_external_skips_declared_not_passed(self):
        run = _ensure_run()
        totals = run["scored"]["totals"]
        external_ids = {f["id"] for f in run["truth"]["fixtures"]
                        if f.get("external")}
        self.assertTrue(external_ids)
        self.assertEqual(set(totals["skipped_external"]), external_ids)
        for fixture in run["truth"]["fixtures"]:
            if fixture.get("external"):
                self.assertEqual(fixture["runner"], "none")
                self.assertTrue(fixture["reason"])
                self.assertIn("declared skip", fixture["reason"])
                self.assertTrue(fixture["limits"])

    def test_existing_fixtures_reused_not_copied(self):
        run = _ensure_run()
        totals = run["scored"]["totals"]
        crossref_ids = {f["id"] for f in run["truth"]["fixtures"]
                        if f["runner"] == "crossref"}
        self.assertEqual(set(totals["crossrefs"]), crossref_ids)
        for fixture in run["truth"]["fixtures"]:
            if fixture["runner"] == "crossref":
                self.assertTrue(run["results"][fixture["id"]]["observed"]["referenced"],
                                fixture["id"])

    def test_baseline_frozen_and_digest_sensitive(self):
        run = _ensure_run()
        baseline_path = tm.BASELINE_PATH
        if not baseline_path.exists():
            tm.write_baseline(baseline_path, run["results"], run["digest"])
        baseline = json.loads(baseline_path.read_text(encoding="utf-8"))
        self.assertEqual(baseline["thresholds_sha256"], run["digest"])
        self.assertEqual(
            tm.compare_baseline(baseline, run["results"], run["digest"]), [])
        for observed in baseline["observed"].values():
            for key in observed:
                self.assertFalse(key.endswith("elapsed_s"),
                                 "volatile key must not enter the baseline")
        tweaked = json.loads(json.dumps(run["truth"]))
        tweaked["fixtures"][0]["request_cap"] += 1
        self.assertNotEqual(tm.thresholds_digest(tweaked), run["digest"])

    def test_tier_stats_from_real_events(self):
        run = _ensure_run()
        stats = db.get_playbook_stats(run["projects"]["vulnerable"].db_path,
                                      "graphql-introspection-exposure")
        self.assertGreaterEqual(stats["overall"]["suggested"], 1)
        record_rejected(self.project.db_path, "lab-stats-probe",
                        "discovered_param", [])
        row = db.get_playbook_stats(self.project.db_path,
                                    "lab-stats-probe")["overall"]
        self.assertEqual(row["rejected"], 1)
        for _ in range(2):
            record_executed(self.project.db_path, "lab-stats-probe",
                            "discovered_param", [], "confirmed",
                            "lab evidence", service_id=None,
                            event_id="lab-ev-1")
        row = db.get_playbook_stats(self.project.db_path,
                                    "lab-stats-probe")["overall"]
        self.assertEqual(row["executed"], 1)
        self.assertEqual(row["confirmed"], 1)
