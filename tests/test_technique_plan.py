"""Schema v2 machine expectations, target facts, planner and the run policy."""

from __future__ import annotations

import sqlite3
import tempfile
import unittest
from pathlib import Path

from fastapi.testclient import TestClient

from app import db, web
from app.technique_runner import TargetContext, TechniqueRunner
from app.techniques import loader, planner, run, target_model
from app.techniques.extract import extract
from app.techniques.schema import PackError, parse_pack
from app.techniques.target_model import EndpointFacts
from test_regressions import ProjectCase


def _pack(**overrides):
    data = {
        "id": "security-headers-policy",
        "title": "Missing hardening headers",
        "category": "CONFIG",
        "severity": "low",
        "safety_class": "read_only",
        "preconditions": ["page_reachable"],
        "endpoint_archetype": "html_document",
        "probe": {"type": "http", "method": "GET", "mutate": {}},
        "oracle": {"type": "header_delta", "expect": "header absent",
                   "control": "a hardened page carries it",
                   "header": "X-Frame-Options", "header_expected": "absent"},
        "controls": ["a hardened page carries it"],
        "references": ["https://owasp.org/www-project-secure-headers/"],
        "false_positive_notes": "",
        "lab_fixture": None,
        "tier": "draft",
    }
    data.update(overrides)
    return data


class _Response:
    def __init__(self, status=200, headers=None, body=b"ok", url="http://t/"):
        self.status = status
        self.headers = headers or {}
        self.body = body
        self.url = url
        self.elapsed_ms = 1.0


class SchemaV2Tests(unittest.TestCase):

    def test_header_policy_round_trips(self):
        pack = parse_pack(_pack())
        self.assertEqual(pack.oracle["header"], "X-Frame-Options")
        self.assertEqual(pack.oracle["header_expected"], "absent")

    def test_header_delta_without_a_declared_header_is_a_control_gap(self):
        from app.techniques import classify

        pack = parse_pack(_pack(oracle={"type": "header_delta",
                                        "expect": "x", "control": "y"}))
        verdict = classify.classify(pack)
        self.assertEqual(verdict.output_kind, classify.CONTROL_GAP)
        self.assertIn("prose only", verdict.reason)

    def test_header_on_a_non_header_oracle_is_refused(self):
        with self.assertRaises(PackError):
            parse_pack(_pack(oracle={
                "type": "status_delta", "expect": "x", "control": "y",
                "header": "X-Frame-Options", "header_expected": "absent"}))

    def test_status_sets_are_validated(self):
        pack = parse_pack(_pack(oracle={
            "type": "status_delta", "expect": "200", "control": "403",
            "expect_status": [200], "control_status": [401, 403]}))
        self.assertEqual(pack.oracle["expect_status"], [200])
        with self.assertRaises(PackError):
            parse_pack(_pack(oracle={"type": "status_delta", "expect": "x",
                                     "control": "y", "expect_status": [99]}))


class HeaderOracleTests(unittest.TestCase):

    def _run(self, headers):
        from app.technique_runner import ControlSpec

        pack = parse_pack(_pack())
        context = TargetContext(
            target="lab", endpoint="http://lab/", lab=True,
            facts={"page_reachable": True},
            controls=(ControlSpec(identity="default", object_id="http://lab/",
                                  expected="allow"),))
        def fetch(request):
            return _Response(headers=headers)
        return TechniqueRunner(pack, context, fetch).run()

    def test_declared_policy_is_a_candidate_not_a_confirmation(self):
        result = self._run({})
        self.assertEqual(result.verdict, "candidate")
        details = " ".join(row.get("detail", "")
                           for row in (result.decision or {}).get("oracles", []))
        self.assertIn("single observation", details)

    def test_present_header_is_negative_against_an_absent_expectation(self):
        result = self._run({"X-Frame-Options": "DENY"})
        self.assertEqual(result.verdict, "negative")


class TargetModelTests(unittest.TestCase):

    def test_archetypes_are_inferred_from_shape(self):
        self.assertEqual(target_model.infer_archetype("/api/orders/42"),
                         "object_read")
        self.assertEqual(target_model.infer_archetype("/login"), "login_endpoint")
        self.assertEqual(target_model.infer_archetype("/app.js"), "static_file")
        self.assertEqual(target_model.infer_archetype("/search?q=x"),
                         "search_endpoint")
        self.assertEqual(target_model.infer_archetype("/graphql"),
                         "graphql_endpoint")

    def test_facts_never_assume_an_unknown_precondition(self):
        endpoint = EndpointFacts(url="http://t/a?id=1", path="/a", method="GET",
                                 archetype="parameterised_get", params=("id",))
        facts = target_model.facts(
            endpoint, ("page_reachable", "query_parameter",
                       "two_identities_available"))
        self.assertTrue(facts["page_reachable"])
        self.assertTrue(facts["query_parameter"])
        self.assertFalse(facts["two_identities_available"])


class PlannerTests(ProjectCase):

    def _project_with_routes(self):
        root = Path(self.root) / "projects" / "plan-demo"
        (root).mkdir(parents=True, exist_ok=True)
        db_path = root / "project.db"
        db.init_project_db(db_path)
        db.set_meta(db_path, "root_target", "http://127.0.0.1:9")
        conn = sqlite3.connect(db_path)
        try:
            conn.execute("INSERT INTO hosts (hostname, parent_domain, is_root) "
                         "VALUES ('127.0.0.1', '127.0.0.1', 1)")
            for path in ("/", "/login", "/api/orders/42"):
                conn.execute("INSERT INTO endpoints (host_id, path, method, source)"
                             " VALUES (1, ?, 'GET', 'test')", (path,))
            conn.commit()
        finally:
            conn.close()
        return type("P", (), {"name": "plan-demo", "root_target":
                              "http://127.0.0.1:9", "project_dir": root,
                              "db_path": db_path, "scope_path": root / ".scope"})()

    def test_plan_matches_shipped_cards_to_routes(self):
        project = self._project_with_routes()
        result = planner.plan(project)
        self.assertGreater(len(result.hypotheses), 0)
        self.assertTrue(all(h.pack_id for h in result.hypotheses))
        self.assertEqual(sum(result.counts().values()), len(result.hypotheses))

    def test_policy_defaults_to_gated_and_round_trips(self):
        project = self._project_with_routes()
        self.assertEqual(run.policy(project), "gated")
        run.set_policy(project, "auto")
        self.assertEqual(run.policy(project), "auto")
        with self.assertRaises(ValueError):
            run.set_policy(project, "everything")

    def test_off_policy_sends_nothing(self):
        project = self._project_with_routes()
        run.set_policy(project, "off")
        pack = parse_pack(_pack())
        endpoint = EndpointFacts(url="http://127.0.0.1:9/", path="/",
                                 method="GET", archetype="html_document")
        result = run.execute(project, pack, endpoint)
        self.assertEqual(result["verdict"], "skipped")
        self.assertIn("off", result["reason"])

    def test_policy_page_template_renders_the_run_button(self):
        from jinja2 import Environment, FileSystemLoader

        env = Environment(loader=FileSystemLoader("templates"))
        html = env.get_template("techniques_project.html").render(
            plan=planner.plan(self._project_with_routes()),
            policy="gated", policies=run.POLICIES, recent=[], ran="")
        self.assertIn("Run policy", html)
        self.assertIn("gated", html)


class ExtractTests(unittest.TestCase):

    def test_a_raw_request_and_a_heading_fill_the_form(self):
        text = ("## CORS reflects any origin\n\n"
                "GET /api/data HTTP/1.1\nHost: shop.test\n"
                "Origin: https://evil.invalid\n\n"
                "Expected: Access-Control-Allow-Origin echoes the origin\n"
                "Control: the site's own origin is allowed\n")
        result = extract(text)
        values = result["values"]
        self.assertEqual(values["title"], "CORS reflects any origin")
        self.assertEqual(values["probe_method"], "GET")
        self.assertIn({"key": "header.Origin", "value": ""}, values["mutates"])
        self.assertIn("echoes", values["oracle_expect"])
        self.assertTrue(result["warnings"])

    def test_empty_text_is_a_warning_not_a_crash(self):
        result = extract("")
        self.assertEqual(result["values"]["tier"], "draft")
        self.assertTrue(result["warnings"])


if __name__ == "__main__":
    unittest.main()
