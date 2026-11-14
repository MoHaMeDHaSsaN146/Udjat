"""A-23 / A-24 / A-28 / A-29 engine batch.

A-23: the force-list (previously operator-approved playbook+kind pairs) and
the 2-execution prior gate; A-24: declared short keywords; A-28: KEV/EPSS
ordering-only boost; A-29: dismissal downweight on ordering only.
"""

import unittest

from app import db, playbook_engine as pe
from app.watchlist import store as wl
from test_regressions import ProjectCase


def _pb(**over):
    from app.playbook_engine import Playbook
    base = {"id": "t-engine", "category": "INFO",
            "trigger": {"indicator": "widget panel",
                        "context": "x-widget-header present"},
            "technique": "look at the widget panel",
            "confidence": "low", "severity": "info", "source": "test"}
    if "trigger" in over:
        trig = dict(over["trigger"])
        trig.setdefault("context", "x-widget-header present")
        over = dict(over, trigger=trig)
    base.update(over)
    return Playbook.model_validate(base)


def _finding(value="widget panel on host", kind="endpoint"):
    return {"id": 1, "hostname": "example.test", "kind": kind,
            "value": value + " x-widget-header: on", "endpoint_path": None,
            "category": "INFO", "raw_json": "{}"}


class DeclaredKeywordTests(unittest.TestCase):
    def test_short_declared_keyword_matches(self):
        pb = _pb(keywords=["s3"], trigger={"indicator": "bucket listing"})
        score, matched = pe.match_score(pb, _finding("s3 bucket exposed"))
        self.assertGreaterEqual(score, pe.SUGGEST_THRESHOLD)
        self.assertTrue(any(m.startswith("s3") for m in matched), matched)

    def test_short_token_without_declaration_never_matches(self):
        pb = _pb(trigger={"indicator": "s3", "context": None})
        self.assertEqual(pe.match_score(pb, _finding("s3 bucket exposed")), (0.0, []))

    def test_declared_keyword_shape_is_enforced(self):
        with self.assertRaises(ValueError):
            _pb(keywords=["bad token!"])
        with self.assertRaises(ValueError):
            _pb(keywords=["x" * 41])

    def test_declared_keywords_are_lowercased_and_deduped(self):
        pb = _pb(keywords=["S3", "s3", "IP"])
        self.assertEqual(pb.keywords, ["s3", "ip"])


class PriorGateTests(ProjectCase):
    def test_force_pair_bypasses_the_keyword_gate(self):
        pb = _pb(id="forced-x")  # indicator absent from the finding
        got = pe.match_all([pb], [_finding("unrelated observation")],
                           forced={("forced-x", "endpoint")})
        self.assertEqual([s.playbook_id for s in got], ["forced-x"])
        self.assertIn("force-listed", got[0].reason)

    def test_force_pair_still_respects_applies_to(self):
        pb = _pb(id="forced-y", applies_to={"kind": ["live_host"]})
        self.assertEqual(pe.match_all([pb], [_finding("x")],
                                      forced={("forced-y", "endpoint")}), [])

    def test_force_pair_bypasses_the_prior_filter(self):
        pb = _pb(id="forced-z")
        stats = {("forced-z", "overall"): {"suggested": 0, "executed": 5,
                                           "confirmed": 0, "rejected": 0}}
        self.assertEqual(pe.match_all([pb], [_finding()], None, stats), [])
        got = pe.match_all([pb], [_finding()], None, stats,
                           forced={("forced-z", "endpoint")})
        self.assertEqual([s.playbook_id for s in got], ["forced-z"])

    def test_approved_playbook_kinds_reads_approvals(self):
        scan_id = db.create_scan(self.project.db_path)
        host_id = db.upsert_host(self.project.db_path, "example.test",
                                 "example.test", scan_id)
        fid = db.add_finding(self.project.db_path, scan_id, host_id, None,
                             "INFO", "endpoint", "example.test/x", "{}")
        mid = db.add_match(self.project.db_path, fid, "widget-probe",
                           status="suggested")
        self.assertEqual(db.approved_playbook_kinds(self.project.db_path), set())
        db.set_match_approved(self.project.db_path, mid, "tester")
        self.assertEqual(db.approved_playbook_kinds(self.project.db_path),
                         {("widget-probe", "endpoint")})

    def test_match_and_record_applies_the_force_list(self):
        scan_id = db.create_scan(self.project.db_path)
        host_id = db.upsert_host(self.project.db_path, "example.test",
                                 "example.test", scan_id)
        fid = db.add_finding(self.project.db_path, scan_id, host_id, None,
                             "INFO", "endpoint", "example.test/zzz", "{}")
        prior_mid = db.add_match(self.project.db_path, fid, "lfi-traversal-probe",
                                 status="suggested")
        db.set_match_approved(self.project.db_path, prior_mid, "tester")
        fid2 = db.add_finding(self.project.db_path, scan_id, host_id, None,
                              "INFO", "endpoint", "example.test/unrelated", "{}")
        with unittest.mock.patch.object(pe, "exploit_ordering_boost",
                                        return_value=(1.0, "")):
            kept = pe.match_and_record(self.project, scan_id)
        self.assertTrue(any(s.finding_id == fid2 and
                            s.playbook_id == "lfi-traversal-probe" for s in kept))


class ExploitBoostTests(ProjectCase):
    def _seed(self, project_name, software, kev=0, epss=None, acknowledged=0):
        conn = wl.get_conn(self.root / "watchlist.db")
        try:
            cur = conn.execute(
                "INSERT INTO tech_watchlist(project_name, host, software_name,"
                " first_seen) VALUES(?,?,?,?)",
                (project_name, "example.test", software, "2026-01-01"))
            conn.execute(
                "INSERT INTO alerts(tech_watchlist_id, source, identifier,"
                " severity, is_kev, epss, found_at, acknowledged)"
                " VALUES(?,?,?,?,?,?,?,?)",
                (cur.lastrowid, "osv", "CVE-2026-0001", "high", kev, epss,
                 "2026-01-01", acknowledged))
            conn.commit()
        finally:
            conn.close()
        return self.root / "watchlist.db"

    def test_kev_hits_the_cap(self):
        path = self._seed("fixture", "widget-server", kev=1, epss=0.9)
        boost, note = pe.exploit_ordering_boost("fixture", ["Widget-Server"],
                                                watchlist_path=path)
        self.assertEqual(boost, pe.EXPLOIT_BOOST_MAX)
        self.assertIn("KEV", note)

    def test_epss_scales_below_the_cap(self):
        path = self._seed("fixture", "widget-server", epss=0.4)
        boost, _ = pe.exploit_ordering_boost("fixture", ["widget-server"],
                                             watchlist_path=path)
        self.assertAlmostEqual(boost, 1.2)

    def test_acknowledged_kev_is_not_a_signal(self):
        path = self._seed("fixture", "widget-server", kev=1, acknowledged=1)
        self.assertEqual(pe.exploit_ordering_boost("fixture", ["widget-server"],
                                                   watchlist_path=path)[0], 1.0)

    def test_other_project_or_unknown_software_is_neutral(self):
        path = self._seed("fixture", "widget-server", kev=1)
        self.assertEqual(pe.exploit_ordering_boost("other", ["widget-server"],
                                                   watchlist_path=path)[0], 1.0)
        self.assertEqual(pe.exploit_ordering_boost("fixture", ["nope"],
                                                   watchlist_path=path)[0], 1.0)

    def test_boost_orders_but_never_admits(self):
        strong = _pb(id="strong", trigger={"indicator": "widget panel"})
        weak = _pb(id="weak", trigger={"indicator": "panel gadget"})
        findings = [_finding()]  # matches "widget" fully, half of the weak one
        got = pe.match_all([strong, weak], findings,
                           boosts={"example.test": (1.5, " [KEV]")})
        self.assertEqual([s.playbook_id for s in got], ["strong", "weak"])
        # v2 scores accumulated evidence, not the fraction of trigger words
        # seen: one distinctive anchor is enough. So the "rejected by the gate"
        # case must share NO evidence with the finding — and the boost still
        # must not admit it.
        marginal = _pb(id="marginal", trigger={
            "indicator": "alpha beta gamma delta epsilon zeta eta theta "
                         "iota kappa", "context": None})
        self.assertEqual(pe.match_all([marginal], findings,
                                      boosts={"example.test": (1.5, "")}), [])

    def test_boost_moves_equal_scores_only(self):
        # Equal scores by construction: same evidence, different ids.
        pb_a = _pb(id="tie-a", trigger={"indicator": "widget gadget"})
        pb_b = _pb(id="tie-b", trigger={"indicator": "widget gadget"})
        findings = [_finding()]
        plain = pe.match_all([pb_a, pb_b], findings)
        self.assertEqual([s.playbook_id for s in plain], ["tie-a", "tie-b"])
        boosted = pe.match_all([pb_a, pb_b], findings,
                               boosts={"example.test": (1.5, "")})
        self.assertEqual(boosted[0].playbook_id, "tie-a")
        self.assertEqual({s.score for s in boosted}, {s.score for s in plain})


class DismissDownweightTests(ProjectCase):
    def test_dismissals_order_but_do_not_change_scores_or_filter(self):
        pb_a = _pb(id="dismiss-a", trigger={"indicator": "widget panel sprocket"})
        pb_b = _pb(id="dismiss-b", trigger={"indicator": "widget panel sprocket"})
        stats = {
            ("dismiss-a", "overall"): {"suggested": 0, "executed": 2,
                                       "confirmed": 2, "rejected": 3},
            ("dismiss-b", "overall"): {"suggested": 0, "executed": 2,
                                       "confirmed": 2, "rejected": 0},
        }
        # Three shared tokens keep the evidence score above the threshold after
        # the 0.75 prior (v2 sets are bounded by EVIDENCE_MAX per token).
        got = pe.match_all([pb_a, pb_b],
                           [_finding("widget panel sprocket on host")],
                           None, stats)
        self.assertEqual([s.playbook_id for s in got], ["dismiss-b", "dismiss-a"])
        self.assertEqual(got[0].score, got[1].score)


if __name__ == "__main__":
    unittest.main()
