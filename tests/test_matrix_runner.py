"""Tests for the matrix runner.

No network: the fetcher is a dict lookup.  The cases are the ones that decide
whether an authorization matrix can be trusted — a real deny, a leaked 200, a
login page that must not count as access, a soft-404 that must count as a
denial, a state-changing cell that must never be fetched, and a budget that
stops the run.
"""

from __future__ import annotations

import unittest

from app.differential import Response
from app.identity import Endpoint, Identity, MatrixPlan, ObjectRef, Ownership
from app.matrix_runner import MatrixRunner, evaluate_cell


def _identity(label: str, role: str = "member",
              tenant: str = "tenant-a") -> Identity:
    return Identity(label=label, role=role, tenant=tenant,
                    session_name=f"{label}-session",
                    liveness="GET /me returns 200")


def _plan(method: str = "GET", action: str = "read") -> MatrixPlan:
    ownership = Ownership()
    ownership.add(ObjectRef("invoice", "1001", owner_label="alice",
                            tenant="tenant-a", source="operator",
                            confidence=1.0))
    identities = [
        _identity("alice", role="admin"),
        _identity("bob"),
        Identity("anonymous", role="anonymous", liveness="GET / returns 200"),
    ]
    return MatrixPlan(
        ownership, identities,
        [Endpoint("/invoices/1001", method=method,
                  object_type="invoice", action=action)])


def _fetch(mapping: dict[str, object]):
    calls: list[str] = []

    def fetch(cell):
        calls.append(cell.identity)
        value = mapping.get(cell.identity)
        if isinstance(value, Exception):
            raise value
        return value

    return fetch, calls


def _ok(body: str = "<html><h1>Invoice 1001</h1></html>") -> Response:
    return Response(200, body=body, url="http://target.test/invoices/1001")


def _login() -> Response:
    return Response(
        200,
        body="<html><title>Sign in</title><form>"
             "<input type=password name=password></form></html>",
        url="http://target.test/login")


class EvaluationTests(unittest.TestCase):

    def test_deny_with_403_passes(self):
        plan = _plan()
        cell = [c for c in plan.cells if c.identity == "bob"][0]
        result = evaluate_cell(cell, Response(403, body="Forbidden"))
        self.assertEqual(result.verdict, "pass")
        self.assertEqual(result.observed_status, 403)

    def test_deny_with_content_fails(self):
        plan = _plan()
        cell = [c for c in plan.cells if c.identity == "bob"][0]
        result = evaluate_cell(cell, _ok())
        self.assertEqual(result.verdict, "fail")
        self.assertGreaterEqual(result.confidence, 0.85)

    def test_allow_with_403_fails(self):
        plan = _plan()
        cell = [c for c in plan.cells if c.identity == "alice"][0]
        result = evaluate_cell(cell, Response(403, body="Forbidden"))
        self.assertEqual(result.verdict, "fail")

    def test_login_page_is_invalid_not_pass(self):
        plan = _plan()
        cell = [c for c in plan.cells if c.identity == "anonymous"][0]
        result = evaluate_cell(cell, _login())
        self.assertEqual(result.verdict, "invalid")
        self.assertTrue(result.evidence["login_page"])

    def test_soft_404_is_a_denial(self):
        plan = _plan()
        cell = [c for c in plan.cells if c.identity == "bob"][0]
        result = evaluate_cell(
            cell, Response(200, body="<html><title>Not Found</title>"
                                     "<body>not found</body></html>"))
        self.assertEqual(result.verdict, "pass")
        self.assertTrue(result.evidence["soft_404"])

    def test_server_error_is_invalid(self):
        plan = _plan()
        cell = [c for c in plan.cells if c.identity == "alice"][0]
        self.assertEqual(
            evaluate_cell(cell, Response(500, body="boom")).verdict,
            "invalid")

    def test_redirect_is_invalid(self):
        plan = _plan()
        cell = [c for c in plan.cells if c.identity == "alice"][0]
        result = evaluate_cell(
            cell, Response(302, headers={"Location": "/login"}))
        self.assertEqual(result.verdict, "invalid")


class RunnerTests(unittest.TestCase):

    def test_all_cells_pass_when_expected_matches(self):
        fetch, calls = _fetch({
            "alice": _ok(),
            "bob": Response(403, body="Forbidden"),
            "anonymous": Response(401, body="Unauthorized"),
        })
        report = MatrixRunner(_plan(), fetch).run()
        self.assertEqual(report.summary()["pass"], 3)
        self.assertEqual(report.summary()["fail"], 0)
        self.assertEqual(calls, ["alice", "bob", "anonymous"])

    def test_leaked_object_is_one_finding(self):
        fetch, _ = _fetch({
            "alice": _ok(),
            "bob": _ok(),
            "anonymous": Response(401, body="Unauthorized"),
        })
        report = MatrixRunner(_plan(), fetch).run()
        self.assertEqual(report.summary()["fail"], 1)
        self.assertEqual(report.findings[0].identity, "bob")

    def test_post_cell_is_blocked_without_fetching(self):
        fetch, calls = _fetch({})
        report = MatrixRunner(_plan(method="POST", action="write"), fetch).run()
        self.assertEqual(calls, [])
        self.assertEqual(report.summary()["blocked"], 3)
        self.assertIn("state-changing", report.blocked[0].reason)

    def test_budget_stops_the_run(self):
        fetch, calls = _fetch({
            "alice": _ok(),
            "bob": Response(403, body="Forbidden"),
            "anonymous": Response(401, body="Unauthorized"),
        })
        report = MatrixRunner(_plan(), fetch, max_requests=1).run()
        self.assertEqual(calls, ["alice"])
        self.assertEqual(report.summary()["blocked"], 2)

    def test_fetch_exception_consumes_the_budget(self):
        calls: list[str] = []

        def fetch(cell):
            calls.append(cell.identity)
            raise RuntimeError("boom")

        report = MatrixRunner(_plan(), fetch, max_requests=1).run()
        self.assertEqual(len(calls), 1)
        self.assertEqual(report.summary()["blocked"], 3)

    def test_fetch_exception_is_blocked_and_the_run_continues(self):
        fetch, calls = _fetch({
            "alice": RuntimeError("boom"),
            "bob": Response(403, body="Forbidden"),
            "anonymous": Response(401, body="Unauthorized"),
        })
        report = MatrixRunner(_plan(), fetch).run()
        self.assertEqual(report.summary()["blocked"], 1)
        self.assertEqual(report.summary()["pass"], 2)
        self.assertEqual(len(calls), 3)

    def test_baseline_match_raises_deny_confidence(self):
        baseline = _ok()

        def baseline_fetch(cell):
            return baseline

        fetch, _ = _fetch({
            "alice": _ok(),
            "bob": _ok(),
            "anonymous": Response(401, body="Unauthorized"),
        })
        report = MatrixRunner(_plan(), fetch,
                              baseline_fetch=baseline_fetch).run()
        finding = report.findings[0]
        self.assertEqual(finding.identity, "bob")
        self.assertIn("owner baseline", finding.reason)
        self.assertGreaterEqual(finding.confidence, 0.85)

    def test_baseline_mismatch_makes_allow_invalid(self):
        baseline = Response(200, body="<html><title>Settings</title>"
                                      "<h1>Settings</h1></html>")

        def baseline_fetch(cell):
            return baseline

        fetch, _ = _fetch({
            "alice": _ok(),
            "bob": Response(403, body="Forbidden"),
            "anonymous": Response(401, body="Unauthorized"),
        })
        report = MatrixRunner(_plan(), fetch,
                              baseline_fetch=baseline_fetch).run()
        self.assertEqual(report.summary()["invalid"], 1)
        self.assertEqual(report.invalid[0].identity, "alice")

    def test_baseline_is_fetched_once_per_row(self):
        calls: list[str] = []

        def baseline_fetch(cell):
            calls.append(cell.identity)
            return _ok()

        fetch, _ = _fetch({
            "alice": _ok(),
            "bob": _ok(),
            "anonymous": Response(401, body="Unauthorized"),
        })
        MatrixRunner(_plan(), fetch, baseline_fetch=baseline_fetch).run()
        self.assertEqual(len(calls), 1)

    def test_summary_adds_up(self):
        fetch, _ = _fetch({
            "alice": _ok(),
            "bob": _ok(),
            "anonymous": _login(),
        })
        report = MatrixRunner(_plan(), fetch).run()
        summary = report.summary()
        self.assertEqual(summary["total"],
                         summary["pass"] + summary["fail"]
                         + summary["invalid"] + summary["blocked"])
        self.assertEqual(summary["fail"], 1)
        self.assertEqual(summary["invalid"], 1)


if __name__ == "__main__":
    unittest.main()
