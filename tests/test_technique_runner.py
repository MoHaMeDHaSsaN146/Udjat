"""Tests for the technique runner (Track D1).

The only target is the local JSON fixture in ``labs/omni`` reached through an
injected fetcher; no socket, no external host.  The cases prove the gates that
make a pack runnable: preconditions, a chain of passing controls, the
auth/state-change dossier path, and a coverage cell that never upgrades a
candidate into a finding.
"""

from __future__ import annotations

import ast
import json
import unittest
from datetime import datetime, timezone
from pathlib import Path

from app.differential import Response
from app.technique_runner import (
    DOSSIER_NOTICE,
    ControlSpec,
    TargetContext,
    TechniqueRunner,
)
from app.techniques import load_packs, parse_pack

ROOT = Path(__file__).resolve().parents[1]
FIXTURE = json.loads(
    (ROOT / "labs" / "omni" / "technique_fixture.json").read_text(
        encoding="utf-8"))


def _now() -> datetime:
    return datetime(2026, 11, 22, 12, 0, tzinfo=timezone.utc)


def _packs():
    result = load_packs()
    if result.errors:
        raise AssertionError(result.errors)
    return result.by_id()


def _fixture_fetch(calls: list):
    def fetch(request):
        calls.append(request)
        endpoint = FIXTURE["endpoints"].get(request.endpoint)
        if endpoint is None:
            return None
        spec = endpoint["objects"].get(request.object_id or "default", {})
        row = spec.get(request.identity)
        if row is None:
            return None
        return Response(
            status=row["status"],
            headers=row.get("headers", {}),
            body=row.get("body", ""),
            url="http://omni.lab" + request.endpoint,
        )

    return fetch


def _facts(pack) -> dict[str, bool]:
    return {name: True for name in pack.preconditions}


class SeedPackRunnerTests(unittest.TestCase):

    def test_idor_pack_is_a_candidate_with_evidence(self):
        pack = _packs()["idor-numeric-neighbour"]
        calls: list = []
        context = TargetContext(
            target="omni", endpoint="/invoices/1001",
            facts=_facts(pack),
            object_ids={
                "{id-1}": "1000", "{id}": "1001", "{id+1}": "1002",
                "id": "1001", "missing": "999",
            },
            controls=(
                ControlSpec("a", "id", "allow", "owner reads own object"),
                ControlSpec("a", "missing", "deny", "random id is denied"),
            ),
            owner_identity="a", lab=True, run_id="test-idor", now=_now)
        result = TechniqueRunner(pack, context, _fixture_fetch(calls)).run()

        self.assertEqual(result.verdict, "candidate")
        self.assertTrue(all(row["passed"] for row in result.controls))
        leaked = [row for row in result.requests
                  if row["status"] == 200 and row["identity"] == "b"]
        self.assertTrue(leaked)
        self.assertEqual(len(result.requests), len(calls))
        self.assertEqual(
            sum(row["phase"] == "control" for row in result.requests), 2)
        self.assertEqual(result.evidence_id,
                         "test-idor:idor-numeric-neighbour")
        self.assertEqual(result.last_run, "2026-11-22T12:00:00+00:00")
        self.assertEqual(result.to_coverage_cell().status, "bounded_probe")
        json.dumps(result.to_dict())

    def test_owner_baseline_is_fetched_before_a_non_owner_cell(self):
        pack = _packs()["idor-numeric-neighbour"]
        calls: list = []
        context = TargetContext(
            target="omni", endpoint="/invoices/1001", facts=_facts(pack),
            object_ids={"{id-1}": "1000", "{id}": "1001",
                        "{id+1}": "1002", "id": "1001", "missing": "999"},
            controls=(
                ControlSpec("b", "id", "allow", "owner reads own object"),
                ControlSpec("b", "missing", "deny", "random id is denied"),
            ),
            owner_identity="b", lab=True, run_id="test-owner-order", now=_now)
        result = TechniqueRunner(pack, context, _fixture_fetch(calls)).run()

        self.assertEqual(result.verdict, "candidate")
        first_probe = next(row for row in result.requests
                           if row["phase"] == "probe")
        self.assertEqual(first_probe["identity"], "b")
        self.assertTrue(any(row["identity"] == "a"
                            and row["status"] == 200
                            for row in result.requests))

    def test_graphql_pack_is_a_candidate(self):
        pack = _packs()["graphql-field-authz"]
        calls: list = []
        context = TargetContext(
            target="omni", endpoint="/graphql", facts=_facts(pack),
            object_ids={
                "{node_id}": "node-1", "node": "node-1",
                "missing_node": "node-404",
            },
            controls=(
                ControlSpec("a", "node", "allow", "owner reads own node"),
                ControlSpec("a", "missing_node", "deny",
                            "missing node is denied"),
            ),
            owner_identity="a", lab=True, run_id="test-gql", now=_now)
        result = TechniqueRunner(pack, context, _fixture_fetch(calls)).run()

        self.assertEqual(result.verdict, "candidate")
        self.assertTrue(all(row["passed"] for row in result.controls))
        self.assertTrue(any(row["identity"] == "b"
                            and row["status"] == 200
                            for row in result.requests))
        self.assertEqual(result.to_coverage_cell().status, "bounded_probe")

    def test_jwt_pack_requires_approval_and_sends_nothing(self):
        pack = _packs()["jwt-jwk-header-injection"]
        calls: list = []
        context = TargetContext(
            target="omni", endpoint="/api/me", facts=_facts(pack),
            lab=True, run_id="test-jwt", now=_now)
        result = TechniqueRunner(pack, context, _fixture_fetch(calls)).run()

        self.assertEqual(result.verdict, "requires_approval")
        self.assertEqual(calls, [])
        self.assertEqual(result.dossier["notice"], DOSSIER_NOTICE)
        self.assertEqual(result.dossier["method"], "GET")
        self.assertEqual(result.to_coverage_cell().status, "manual")
        self.assertIn("approval", result.reason)


class GateTests(unittest.TestCase):

    def test_unmet_precondition_skips_without_a_request(self):
        pack = _packs()["idor-numeric-neighbour"]
        calls: list = []
        facts = _facts(pack)
        facts["identity_a_owns_object"] = False
        context = TargetContext(
            target="omni", endpoint="/invoices/1001", facts=facts,
            object_ids={"{id-1}": "1000", "{id}": "1001",
                        "{id+1}": "1002", "id": "1001", "missing": "999"},
            controls=(ControlSpec("a", "id", "allow"),),
            owner_identity="a", lab=True, run_id="test-skip", now=_now)
        result = TechniqueRunner(pack, context, _fixture_fetch(calls)).run()

        self.assertEqual(result.verdict, "skipped")
        self.assertIn("preconditions not met", result.reason)
        self.assertEqual(calls, [])
        self.assertEqual(result.to_coverage_cell().status, "blocked_gate")

    def test_draft_outside_a_lab_is_skipped(self):
        # A synthetic draft: a promoted card must not be used here, or the
        # test would start passing for the wrong reason when it is promoted.
        pack = parse_pack({
            "id": "draft-lab-only", "title": "Draft lab only",
            "category": "CONFIG", "severity": "low",
            "safety_class": "read_only",
            "preconditions": ["endpoint_reachable"],
            "endpoint_archetype": "html_document",
            "probe": {"type": "http", "method": "GET", "mutate": {}},
            "oracle": {"type": "status_delta", "expect": "200",
                       "control": "401"},
            "controls": ["a plain request is the baseline"],
            "references": ["https://owasp.org/"],
            "lab_fixture": None, "tier": "draft",
        })
        calls: list = []
        context = TargetContext(
            target="omni", endpoint="/",
            facts={"endpoint_reachable": True},
            controls=(ControlSpec("a", "default", "allow"),),
            lab=False, run_id="test-lab", now=_now)
        result = TechniqueRunner(pack, context, _fixture_fetch(calls)).run()

        self.assertEqual(result.verdict, "skipped")
        self.assertIn("lab", result.reason)
        self.assertEqual(calls, [])

    def test_failed_control_invalidates_before_any_probe(self):
        pack = _packs()["idor-numeric-neighbour"]
        calls: list = []
        context = TargetContext(
            target="omni", endpoint="/invoices/1001", facts=_facts(pack),
            object_ids={"{id-1}": "1000", "{id}": "1001",
                        "{id+1}": "1002", "id": "1001", "missing": "999"},
            controls=(ControlSpec("a", "missing", "allow",
                                  "impossible allow control"),),
            owner_identity="a", lab=True, run_id="test-control", now=_now)
        result = TechniqueRunner(pack, context, _fixture_fetch(calls)).run()

        self.assertEqual(result.verdict, "inconclusive")
        self.assertEqual(len(calls), 1)
        self.assertFalse(result.controls[0]["passed"])
        self.assertIn("control", result.reason)

    def test_no_executable_control_is_inconclusive(self):
        pack = _packs()["idor-numeric-neighbour"]
        calls: list = []
        context = TargetContext(
            target="omni", endpoint="/invoices/1001", facts=_facts(pack),
            object_ids={"{id-1}": "1000", "{id}": "1001",
                        "{id+1}": "1002"},
            controls=(), owner_identity="a", lab=True,
            run_id="test-no-control", now=_now)
        result = TechniqueRunner(pack, context, _fixture_fetch(calls)).run()

        self.assertEqual(result.verdict, "inconclusive")
        self.assertIn("control", result.reason)
        self.assertEqual(calls, [])
        self.assertEqual(result.requests, ())
        self.assertEqual(result.to_coverage_cell().status, "blocked_gate")


class SafetyAndHttpTests(unittest.TestCase):

    def _pack(self, **overrides):
        data = {
            "id": "technique-http-test",
            "title": "Technique HTTP test",
            "category": "AUTHZ",
            "severity": "medium",
            "safety_class": "read_only",
            "preconditions": ["endpoint_reachable"],
            "endpoint_archetype": "object_read",
            "probe": {
                "type": "http", "method": "GET",
                "mutate": {"header.X-Test": "yes"},
            },
            "oracle": {
                "type": "status_delta",
                "expect": "200",
                "control": "401",
            },
            "controls": ["owner reads its own object"],
            "references": ["https://owasp.org/"],
            "lab_fixture": None,
            "tier": "draft",
        }
        data.update(overrides)
        return parse_pack(data)

    def _context(self, pack, **overrides):
        values = {
            "target": "omni",
            "endpoint": "/api/me",
            "facts": _facts(pack),
            "controls": (ControlSpec("a", "default", "allow"),),
            "owner_identity": "a",
            "lab": True,
            "run_id": "test-http",
            "now": _now,
        }
        values.update(overrides)
        return TargetContext(**values)

    def test_state_change_is_a_dossier_and_sends_nothing(self):
        pack = self._pack(
            category="CONFIG", safety_class="state_change",
            probe={"type": "http", "method": "DELETE", "mutate": {}})
        calls: list = []
        result = TechniqueRunner(
            pack, self._context(pack), _fixture_fetch(calls)).run()

        self.assertEqual(result.verdict, "requires_approval")
        self.assertEqual(calls, [])
        self.assertEqual(result.dossier["notice"], DOSSIER_NOTICE)
        self.assertEqual(result.dossier["method"], "DELETE")

    def test_http_read_only_uses_a_control_and_the_mutate_header(self):
        pack = self._pack()
        calls: list = []

        def fetch(request):
            calls.append(request)
            return Response(200, body="<html><h1>OK</h1></html>",
                            url="http://omni.lab" + request.endpoint)

        result = TechniqueRunner(pack, self._context(pack), fetch).run()

        self.assertEqual(result.verdict, "candidate")
        control = next(call for call in calls if call.phase == "control")
        probe = next(call for call in calls if call.phase == "probe")
        self.assertNotIn("X-Test", control.headers)
        self.assertEqual(probe.headers.get("X-Test"), "yes")
        self.assertTrue(result.controls[0]["passed"])
        self.assertEqual(result.to_coverage_cell().status, "bounded_probe")

    def test_http_control_does_not_reuse_the_probe_authorization(self):
        pack = self._pack(probe={
            "type": "http", "method": "GET",
            "mutate": {"header.Authorization": "Bearer forged"},
        })
        calls: list = []

        def fetch(request):
            calls.append(request)
            return Response(200, body="<html><h1>OK</h1></html>",
                            url="http://omni.lab" + request.endpoint)

        result = TechniqueRunner(pack, self._context(pack), fetch).run()

        control = next(call for call in calls if call.phase == "control")
        probe = next(call for call in calls if call.phase == "probe")
        self.assertNotIn("Authorization", control.headers)
        self.assertEqual(probe.headers.get("Authorization"), "Bearer forged")
        self.assertEqual(result.verdict, "candidate")

    def test_dossier_redacts_authorization_cookie_and_body_secret(self):
        pack = self._pack(
            category="CONFIG", safety_class="state_change",
            probe={
                "type": "http", "method": "POST",
                "mutate": {
                    "header.Authorization": "Bearer secret-token",
                    "header.Cookie": "session=secret-cookie",
                    "body.password": "hunter2",
                },
            })
        calls: list = []
        result = TechniqueRunner(
            pack, self._context(pack), _fixture_fetch(calls)).run()

        self.assertEqual(result.verdict, "requires_approval")
        self.assertEqual(calls, [])
        self.assertEqual(result.dossier["headers"]["Authorization"],
                         "<redacted>")
        self.assertEqual(result.dossier["headers"]["Cookie"],
                         "<redacted>")
        rendered = json.dumps(result.dossier)
        self.assertNotIn("secret-token", rendered)
        self.assertNotIn("secret-cookie", rendered)
        self.assertNotIn("hunter2", rendered)
        self.assertIn("<redacted>", result.dossier["body"])

    def test_invalid_owner_baseline_never_confirms_a_non_owner(self):
        pack = self._pack(probe={
            "type": "matrix",
            "identities": ["alice", "bob", "anonymous"],
            "objects": ["{object_id}"],
        })
        calls: list = []
        context = self._context(
            pack,
            object_ids={"{object_id}": "1001", "own": "own",
                        "missing": "missing"},
            controls=(
                ControlSpec("bob", "own", "allow", "bob reads own object"),
                ControlSpec("bob", "missing", "deny", "missing is denied"),
            ),
            owner_identity="alice",
            run_id="test-owner-401",
        )

        def fetch(request):
            calls.append(request)
            if request.identity == "bob" and request.object_id == "own":
                return Response(200, body="<html><h1>OK</h1></html>",
                                url="http://omni.lab/own")
            if request.identity == "bob" and request.object_id == "missing":
                return Response(403, body="denied",
                                url="http://omni.lab/missing")
            if request.identity == "bob" and request.object_id == "1001":
                return Response(200, body="<html><h1>LEAK</h1></html>",
                                url="http://omni.lab/1001")
            return Response(401, body="session expired",
                            url="http://omni.lab/1001")

        result = TechniqueRunner(pack, context, fetch).run()

        self.assertEqual(result.verdict, "inconclusive")
        self.assertEqual(result.decision["verdict"], "inconclusive")
        self.assertNotEqual(result.to_coverage_cell().status,
                            "automated_finding")
        self.assertFalse(any(call.identity == "bob"
                             and call.object_id == "1001" for call in calls))

    def test_authn_read_only_still_needs_approval(self):
        pack = self._pack(category="AUTHN")
        calls: list = []
        result = TechniqueRunner(
            pack, self._context(pack), _fixture_fetch(calls)).run()

        self.assertEqual(result.verdict, "requires_approval")
        self.assertEqual(calls, [])

    def test_unsupported_oracle_is_skipped_without_a_request(self):
        pack = self._pack(oracle={
            "type": "length_delta", "expect": "a length change",
            "control": "no change",
        })
        calls: list = []
        result = TechniqueRunner(
            pack, self._context(pack), _fixture_fetch(calls)).run()

        self.assertEqual(result.verdict, "skipped")
        self.assertIn("oracle", result.reason)
        self.assertEqual(calls, [])

    def test_budget_stops_before_a_verdict(self):
        pack = _packs()["idor-numeric-neighbour"]
        calls: list = []
        context = TargetContext(
            target="omni", endpoint="/invoices/1001", facts=_facts(pack),
            object_ids={"{id-1}": "1000", "{id}": "1001",
                        "{id+1}": "1002", "id": "1001", "missing": "999"},
            controls=(ControlSpec("a", "id", "allow"),
                      ControlSpec("a", "missing", "deny")),
            owner_identity="a", lab=True, run_id="test-budget", now=_now)
        result = TechniqueRunner(
            pack, context, _fixture_fetch(calls), max_requests=2).run()

        self.assertEqual(result.verdict, "inconclusive")
        self.assertIn("budget", result.reason)
        self.assertEqual(len(calls), 2)

    def test_no_network_imports(self):
        path = Path(__file__).resolve().parents[1] / "app" / "technique_runner.py"
        tree = ast.parse(path.read_text(encoding="utf-8"))
        banned = {"socket", "urllib", "http", "requests", "httpx", "aiohttp"}
        imported: set[str] = set()
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                imported.update(alias.name.split(".")[0]
                                for alias in node.names)
            elif isinstance(node, ast.ImportFrom) and node.module:
                imported.add(node.module.split(".")[0])
        self.assertFalse(imported & banned, imported & banned)


class HeaderPolicyOnRedirectTests(unittest.TestCase):
    """A redirect is evidence for a header policy, not an empty observation."""

    def _pack(self):
        return parse_pack({
            "id": "location-delta-lab",
            "title": "Location follows the parameter",
            "category": "INPVAL",
            "severity": "medium",
            "safety_class": "read_only",
            "preconditions": ["redirect_route_reachable"],
            "endpoint_archetype": "redirect_endpoint",
            "probe": {"type": "http", "method": "GET",
                      "mutate": {"query.next": "https://canary.invalid/"}},
            "oracle": {"type": "header_delta", "header": "Location",
                       "header_expected": "changed",
                       "expect": "the canary becomes the Location",
                       "control": "the plain route redirects elsewhere"},
            "controls": ["no redirect is followed"],
            "references": ["https://cwe.mitre.org/data/definitions/601.html"],
            "false_positive_notes": "",
            "tier": "draft",
        })

    def _context(self):
        return TargetContext(
            target="lab", endpoint="http://lab.test/go",
            facts={"redirect_route_reachable": True},
            controls=(ControlSpec("default", "http://lab.test/go", "observe"),),
            lab=True, run_id="test-header-302", now=_now)

    def test_a_302_is_compared_instead_of_being_thrown_away(self):
        def fetch(request):
            location = ("https://canary.invalid/" if "next=" in request.endpoint
                        else "/home")
            return Response(302, {"Location": location}, "",
                            request.endpoint)

        result = TechniqueRunner(self._pack(), self._context(), fetch).run()

        self.assertEqual(result.verdict, "candidate")
        self.assertNotIn("redirect", result.reason)

    def test_an_unchanged_location_is_negative(self):
        def fetch(request):
            return Response(302, {"Location": "/home"}, "", request.endpoint)

        result = TechniqueRunner(self._pack(), self._context(), fetch).run()

        self.assertEqual(result.verdict, "negative")


if __name__ == "__main__":
    unittest.main()
