"""A verdict belongs to the input it ran against, not just to the route.

Regression for the 2026-11-10 measurement: sqlmap confirmed `title` on
/sqli_1.php (match 373) and a later run on the empty `login` field of the same
page capped out at 300s (match 543). Keying the standing verdict on
(route, playbook) let the capped run erase the confirmation, so the route lost
its only automated finding. The same refutation must still win when it is the
*newest run of that same input*.
"""
from __future__ import annotations

import importlib.util
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


def _load(module_name: str, relative: str):
    spec = importlib.util.spec_from_file_location(module_name, ROOT / relative)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def _row(match_id, playbook, param, verdict, path="/sqli_1.php"):
    return {
        "match_id": match_id,
        "playbook_id": playbook,
        "status": "executed",
        "result": f"[2026-11-10] verdict={verdict} :: evidence",
        "path": path,
        "raw_json": '{"path": "%s", "param": "%s"}' % (path, param),
        "value": f"127.0.0.1{path} ? {param}",
    }


class CoverageVerdictKeyTest(unittest.TestCase):
    def setUp(self):
        self.module = _load("bwapp_cov_regression", ".bench/gen_bwapp_coverage.py")

    def test_another_input_cannot_erase_a_confirmed_verdict(self):
        latest = self.module._fold_latest([
            _row(373, "sqlmap-injection-probe", "title", "confirmed"),
            _row(543, "sqlmap-injection-probe", "login", "inconclusive"),
        ])
        verdicts = {entry["param"]: entry["verdict"] for entry in latest.values()}
        self.assertEqual(verdicts, {"title": "confirmed", "login": "inconclusive"})

    def test_a_capped_rerun_cannot_erase_a_log_backed_confirmation(self):
        with tempfile.TemporaryDirectory() as tmp:
            logs = Path(tmp) / "tool_logs"
            logs.mkdir()
            (logs / "sqlmap-good.log").write_text(
                "[INFO] GET parameter 'title' is 'MySQL >= 5.1 AND error-based' injectable"
                "\nsqlmap identified the following injection point(s)\n", encoding="utf-8")
            good = _row(373, "sqlmap-injection-probe", "title", "confirmed")
            good["result"] += " tool_logs/sqlmap-good.log"
            latest = self.module._fold_latest([
                good, _row(600, "sqlmap-injection-probe", "title", "inconclusive")], tmp)
        self.assertEqual([entry["verdict"] for entry in latest.values()], ["confirmed"])

    def test_a_heuristic_only_confirmation_does_not_survive_the_cap(self):
        with tempfile.TemporaryDirectory() as tmp:
            logs = Path(tmp) / "tool_logs"
            logs.mkdir()
            (logs / "sqlmap-bad.log").write_text(
                "[WARNING] heuristic (basic) test shows that POST parameter 'login' "
                "might not be injectable\n", encoding="utf-8")
            bogus = _row(15, "sqlmap-injection-probe", "login", "confirmed")
            bogus["result"] += " tool_logs/sqlmap-bad.log"
            latest = self.module._fold_latest([
                bogus, _row(600, "sqlmap-injection-probe", "login", "inconclusive")], tmp)
        self.assertEqual([entry["verdict"] for entry in latest.values()], ["inconclusive"])

    def test_an_in_house_confirmation_needs_no_tool_log(self):
        latest = self.module._fold_latest([
            _row(525, "open-redirect-probe", "url", "confirmed"),
            _row(600, "open-redirect-probe", "url", "inconclusive"),
        ])
        self.assertEqual([entry["verdict"] for entry in latest.values()], ["confirmed"])

    def test_a_clean_negative_rerun_does_erase_it(self):
        latest = self.module._fold_latest([
            _row(373, "sqlmap-injection-probe", "title", "confirmed"),
            _row(600, "sqlmap-injection-probe", "title", "not_found"),
        ])
        self.assertEqual([entry["verdict"] for entry in latest.values()], ["not_found"])

    def test_a_newer_confirmation_wins_over_the_older_one(self):
        latest = self.module._fold_latest([
            _row(373, "sqlmap-injection-probe", "title", "confirmed"),
            _row(600, "sqlmap-injection-probe", "title", "confirmed"),
        ])
        self.assertEqual([entry["match_id"] for entry in latest.values()], [600])

    def test_param_falls_back_to_the_finding_value(self):
        row = _row(7, "dalfox-xss-probe", "name", "confirmed")
        row["raw_json"] = '{"path": "/xss.php"}'
        latest = self.module._fold_latest([row])
        self.assertEqual([entry["param"] for entry in latest.values()], ["name"])


class BugStatusVerdictKeyTest(unittest.TestCase):
    def setUp(self):
        self.module = _load("bwapp_bug_status_regression", ".bench/gen_bwapp_bug_status.py")

    def _rows(self):
        source = {
            373: ("title", "confirmed"),
            543: ("login", "inconclusive"),
        }
        rows = []
        for match_id, (param, verdict) in source.items():
            rows.append({
                "path": "/sqli_1.php", "id": match_id, "status": "executed",
                "playbook": "sqlmap-injection-probe", "param": param,
                "verdict": verdict,
            })
        return rows

    def test_other_input_keeps_the_confirmed_row(self):
        kept = self.module._fold_newest(self._rows())
        verdicts = {item["param"]: item["verdict"] for item in kept}
        self.assertEqual(verdicts, {"title": "confirmed", "login": "inconclusive"})

    def test_capped_rerun_keeps_the_confirmation(self):
        rows = self._rows() + [{
            "path": "/sqli_1.php", "id": 700, "status": "executed",
            "playbook": "sqlmap-injection-probe", "param": "title",
            "verdict": "inconclusive"}]
        kept = self.module._fold_newest(rows)
        title = [item for item in kept if item["param"] == "title"]
        self.assertEqual(len(title), 1)
        self.assertEqual(title[0]["verdict"], "confirmed")

    def test_clean_negative_rerun_replaces_it(self):
        rows = self._rows() + [{
            "path": "/sqli_1.php", "id": 700, "status": "executed",
            "playbook": "sqlmap-injection-probe", "param": "title",
            "verdict": "not_found"}]
        kept = self.module._fold_newest(rows)
        title = [item for item in kept if item["param"] == "title"]
        self.assertEqual([item["verdict"] for item in title], ["not_found"])


class ProbeStatusTest(unittest.TestCase):
    """A cap is not a clean negative: only `not_found` proves absence."""

    def setUp(self):
        self.module = _load("bwapp_bug_status_probe", ".bench/gen_bwapp_bug_status.py")

    def test_clean_not_found_is_the_only_negative(self):
        self.assertEqual(
            self.module._probe_status([{"verdict": "not_found"}]),
            "probe_negative")

    def test_a_cap_or_heuristic_pass_is_inconclusive(self):
        self.assertEqual(
            self.module._probe_status([{"verdict": "inconclusive"}]),
            "probe_inconclusive")

    def test_a_mixed_route_is_not_reported_as_clean(self):
        self.assertEqual(
            self.module._probe_status([{"verdict": "not_found"},
                                       {"verdict": "inconclusive"}]),
            "probe_inconclusive")


class BugStatusRouteTest(unittest.TestCase):
    def setUp(self):
        self.module = _load("bwapp_bug_status_route", ".bench/gen_bwapp_bug_status.py")

    def test_payload_path_wins_over_the_endpoint_join(self):
        self.assertEqual(
            self.module._route("/xss_href-1.php", '{"path": "/xss_href-2.php"}'),
            "/xss_href-2.php")

    def test_join_is_only_the_fallback(self):
        self.assertEqual(
            self.module._route("/xss_href-1.php", '{"param": "name"}'),
            "/xss_href-1.php")


class DalfoxPocRouteTest(unittest.TestCase):
    """The verdict belongs to the route the POC request actually hit."""

    def test_poc_path_is_read_from_the_poc_line(self):
        from app import checks

        out = ('[POC][V][GET][inHTML] http://127.0.0.1:8081/hpp-2.php?name=%22%20x%3D%22')
        self.assertEqual(checks._dalfox_poc_route(out), "/hpp-2.php")

    def test_no_poc_line_means_no_claim(self):
        from app import checks

        self.assertEqual(checks._dalfox_poc_route("XSS found 0 XSS"), "")

    def test_a_different_route_is_named_in_the_result(self):
        from app import checks

        note = checks._poc_route_note("/hpp-1.php", "/hpp-2.php")
        self.assertIn("belongs to /hpp-2.php", note)
        self.assertIn("not on the requested /hpp-1.php", note)

    def test_same_route_keeps_a_plain_note(self):
        from app import checks

        self.assertEqual(checks._poc_route_note("/x.php", "/x.php"), " on /x.php")

    def test_generator_follows_the_owner_token(self):
        module = _load("bwapp_cov_poc", ".bench/gen_bwapp_coverage.py")
        result = "verdict=confirmed ... the verdict belongs to /hpp-2.php"
        self.assertEqual(module._route_from_result(result, "/hpp-1.php"), "/hpp-2.php")
        self.assertEqual(module._route_from_result("verdict=confirmed", "/hpp-1.php"),
                         "/hpp-1.php")

    def test_bug_status_follows_the_owner_token(self):
        module = _load("bwapp_bug_poc", ".bench/gen_bwapp_bug_status.py")
        result = "verdict=confirmed ... the verdict belongs to /hpp-2.php"
        self.assertEqual(
            module._route("/hpp-1.php", '{"path": "/hpp-1.php"}', result),
            "/hpp-2.php")


class GroundTruthSourceTest(unittest.TestCase):
    """One source of truth: the menu file, parsed once, counted the same way.

    `coverage.json` carried a hand-typed 127 while the table showed 130 of the
    133 rows: `parse_bugs` tested `.endswith('.php')` on a field that can carry
    an inline default (`xss_eval.php?date=Date()`), dropping three rows. The
    totals are now derived from the same parse, and the distinct-page count is
    reported beside the row count instead of being guessed.
    """

    def setUp(self):
        self.bugs = _load("bwapp_gt_bugs", ".bench/gen_bwapp_bug_status.py")
        self.coverage = _load("bwapp_gt_coverage", ".bench/gen_bwapp_coverage.py")

    def test_inline_default_keeps_the_row_and_names_the_route(self):
        text = (
            "/A1 - Injection/\n"
            "XSS - Reflected (Eval), xss_eval.php?date=Date()\n"
            "Directory Traversal - Files, directory_traversal_1.php?page=message.txt\n"
            "Portal, portal.php\n"
        )
        rows = self.bugs.parse_bugs(text)
        self.assertEqual([row[2] for row in rows],
                         ["xss_eval.php", "directory_traversal_1.php"])

    def test_totals_are_derived_from_the_menu_file(self):
        rows = self.bugs.parse_bugs(
            (ROOT / "labs" / "bwapp" / "bugs.txt").read_text(encoding="utf-8"))
        self.assertEqual(self.coverage.GROUND_TRUTH_TOTAL, len(rows))
        self.assertEqual(self.coverage.GROUND_TRUTH_ROUTES,
                         len({row[2] for row in rows}))

    def test_the_two_counters_are_different_numbers_on_purpose(self):
        self.assertGreater(self.coverage.GROUND_TRUTH_TOTAL,
                           self.coverage.GROUND_TRUTH_ROUTES)


if __name__ == "__main__":
    unittest.main()
