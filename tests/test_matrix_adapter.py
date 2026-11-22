"""Tests for the scope/session matrix adapter (Track D2).

The adapter is the only place that turns a MatrixCell into a real request.
These tests run against a loopback server with two tenants and a deliberate
BOLA, and they prove the four properties that matter:

* every request goes through ``scope.urlopen`` (an out-of-scope base URL is
  refused by the gate, not by the adapter);
* the session is host-bound and a mismatch is an error, not a silent
  anonymous request;
* the budget is consumed before the opener, including a raising fetch;
* a report maps to one coverage cell with an evidence id.

Only 127.0.0.1 is contacted.
"""

from __future__ import annotations

import json
import threading
import unittest
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest import mock

import app.scan as scan
from app import runtime, scope, sessions
from app.coverage import CoverageMatrix
from app.identity import Endpoint, Identity, MatrixPlan, ObjectRef, Ownership
from app.matrix_adapter import (
    AdapterError,
    BudgetExhausted,
    MatrixFetcher,
    coverage_cells,
    evidence,
    record_coverage,
)
from app.matrix_runner import MatrixRunner


class _Handler(BaseHTTPRequestHandler):
    def do_GET(self):  # noqa: N802 - http.server contract
        cookie = self.headers.get("Cookie", "")
        if self.path == "/login":
            self._send(200, "<html><title>Sign in</title><form>"
                            "<input type=password name=password></form></html>")
            return
        if self.path == "/me":
            self._send(200 if ("sid=alice" in cookie or "sid=bob" in cookie)
                       else 401, "ok")
            return
        if self.path == "/invoices/1001":
            if "sid=alice" in cookie:
                self._send(200, "<html><h1>Invoice 1001</h1>"
                                "<p>tenant-a</p></html>")
                return
            if "sid=bob" in cookie:
                # The deliberate BOLA: tenant-b can read tenant-a's invoice.
                self._send(200, "<html><h1>Invoice 1001</h1>"
                                "<p>tenant-a</p></html>")
                return
            self._send(401, "Unauthorized")
            return
        if self.path == "/invoices/2001":
            if "sid=bob" in cookie:
                self._send(200, "<html><h1>Invoice 2001</h1>"
                                "<p>tenant-b</p></html>")
            elif "sid=alice" in cookie:
                self._send(403, "Forbidden")
            else:
                self._send(401, "Unauthorized")
            return
        self._send(404, "not found")

    def _send(self, status: int, body: str) -> None:
        payload = body.encode()
        self.send_response(status)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        self.send_header("Content-Length", str(len(payload)))
        self.end_headers()
        self.wfile.write(payload)

    def log_message(self, *args) -> None:
        return


def _plan(object_type: str | None = "invoice",
          path: str = "/invoices/1001") -> MatrixPlan:
    ownership = Ownership()
    ownership.add(ObjectRef("invoice", "1001", owner_label="alice",
                            tenant="tenant-a", source="operator",
                            confidence=1.0))
    identities = [
        Identity("alice", role="admin", tenant="tenant-a",
                 session_name="alice-session",
                 liveness="GET /me returns 200"),
        Identity("bob", role="member", tenant="tenant-b",
                 session_name="bob-session",
                 liveness="GET /me returns 200"),
        Identity("anonymous", role="anonymous",
                 liveness="GET /invoices/1001 returns 401"),
    ]
    return MatrixPlan(ownership, identities,
                      [Endpoint(path, object_type=object_type)])


class AdapterTests(unittest.TestCase):

    @classmethod
    def setUpClass(cls):
        cls.server = ThreadingHTTPServer(("127.0.0.1", 0), _Handler)
        cls.port = cls.server.server_address[1]
        cls.thread = threading.Thread(target=cls.server.serve_forever,
                                      daemon=True)
        cls.thread.start()

    @classmethod
    def tearDownClass(cls):
        cls.server.shutdown()
        cls.server.server_close()

    def setUp(self):
        self.tmp = TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        patcher = mock.patch.object(scan, "PROJECTS_DIR",
                                    Path(self.tmp.name))
        patcher.start()
        self.addCleanup(patcher.stop)
        self.project = scan.ensure_project(
            f"http://127.0.0.1:{self.port}", "omni-adapter-test")
        sessions.save_session(
            self.project, "alice-session", "admin",
            f"127.0.0.1:{self.port}", "sid=alice")
        sessions.save_session(
            self.project, "bob-session", "member",
            f"127.0.0.1:{self.port}", "sid=bob")
        self.lines = scope.load_scope_lines(self.project.project_dir)
        self.token = runtime.current.set(
            {"project": self.project, "scope": self.lines,
             "scan_id": None})
        self.addCleanup(runtime.current.reset, self.token)
        self.base_url = f"http://127.0.0.1:{self.port}"

    def _fetcher(self, plan: MatrixPlan | None = None, **kwargs) -> MatrixFetcher:
        return MatrixFetcher(self.project, plan or _plan(),
                             base_url=self.base_url, **kwargs)

    def test_real_bola_is_one_finding(self):
        fetcher = self._fetcher(max_requests=10)
        report = MatrixRunner(_plan(), fetcher).run()
        self.assertEqual(report.summary(), {
            "total": 3, "pass": 2, "fail": 1, "invalid": 0, "blocked": 0})
        finding = report.findings[0]
        self.assertEqual(finding.identity, "bob")
        self.assertEqual(finding.observed_status, 200)
        self.assertGreaterEqual(finding.confidence, 0.85)
        bob = [e for e in fetcher.exchanges if e.identity == "bob"][0]
        self.assertEqual(bob.status, 200)
        self.assertIn("Invoice 1001", bob.body_excerpt)

    def test_default_base_url_comes_from_the_project(self):
        fetcher = MatrixFetcher(self.project, _plan(), max_requests=10)
        report = MatrixRunner(_plan(), fetcher).run()
        self.assertEqual(report.summary()["fail"], 1)

    def test_exchange_never_stores_cookie_values(self):
        fetcher = self._fetcher(max_requests=10)
        report = MatrixRunner(_plan(), fetcher).run()
        payload = json.dumps(evidence(report, fetcher))
        self.assertNotIn("sid=alice", payload)
        self.assertNotIn("sid=bob", payload)
        self.assertIn("cookie_names", payload)
        self.assertIn("sid", payload)

    def test_budget_counts_a_raising_fetch(self):
        def boom(request, **kwargs):
            raise RuntimeError("transport down")

        fetcher = self._fetcher(max_requests=1, opener=boom)
        cell = [c for c in _plan().cells if c.identity == "alice"][0]
        with self.assertRaises(RuntimeError):
            fetcher(cell)
        self.assertEqual(fetcher.attempts, 1)
        with self.assertRaises(BudgetExhausted):
            fetcher(cell)
        self.assertEqual(fetcher.attempts, 1)

    def test_state_changing_method_is_refused_before_budget(self):
        plan = _plan()
        fetcher = self._fetcher(plan, max_requests=10)
        cell = plan.cells[0]
        # Build a POST cell without asking the plan to produce one.
        from dataclasses import replace
        post = replace(cell, method="POST")
        with self.assertRaises(AdapterError):
            fetcher(post)
        self.assertEqual(fetcher.attempts, 0)

    def test_host_mismatched_session_is_an_error(self):
        sessions.save_session(self.project, "eve-session", "member",
                              "other.test", "sid=eve")
        ownership = Ownership()
        ownership.add(ObjectRef("invoice", "1001", owner_label="alice",
                                tenant="tenant-a", source="operator",
                                confidence=1.0))
        plan = MatrixPlan(
            ownership,
            [Identity("alice", role="admin", tenant="tenant-a",
                      session_name="alice-session", liveness="ok"),
             Identity("eve", role="member", tenant="tenant-a",
                      session_name="eve-session", liveness="ok"),
             Identity("anonymous", role="anonymous", liveness="ok")],
            [Endpoint("/invoices/1001", object_type="invoice")])
        fetcher = MatrixFetcher(self.project, plan, base_url=self.base_url,
                                max_requests=10)
        eve = [c for c in plan.cells if c.identity == "eve"][0]
        with self.assertRaises(AdapterError) as caught:
            fetcher(eve)
        self.assertIn("not bound", str(caught.exception))

    def test_missing_run_context_is_refused(self):
        fetcher = self._fetcher(max_requests=1)
        cell = _plan().cells[0]
        token = runtime.current.set(None)
        try:
            with self.assertRaises(AdapterError) as caught:
                fetcher(cell)
            self.assertIn("run context", str(caught.exception))
        finally:
            runtime.current.reset(token)

    def test_out_of_scope_base_url_is_refused_by_the_gate(self):
        fetcher = MatrixFetcher(self.project, _plan(),
                                base_url="http://127.0.0.2:9",
                                max_requests=1)
        cell = [c for c in _plan().cells if c.identity == "anonymous"][0]
        with self.assertRaises(PermissionError):
            fetcher(cell)
        self.assertEqual(fetcher.attempts, 1)

    def test_report_maps_to_one_automated_finding_cell(self):
        fetcher = self._fetcher(max_requests=10)
        report = MatrixRunner(_plan(), fetcher).run()
        cells = coverage_cells(report, service_id="omni",
                               technique_id="authorization-matrix",
                               last_run="2026-11-22")
        self.assertEqual(len(cells), 1)
        self.assertEqual(cells[0].status, "automated_finding")
        self.assertTrue(cells[0].evidence_id)
        matrix = CoverageMatrix(["omni"], ["authorization-matrix"])
        record_coverage(matrix, report, service_id="omni",
                        technique_id="authorization-matrix",
                        last_run="2026-11-22")
        self.assertEqual(matrix.summary()["by_status"]["automated_finding"], 1)
        self.assertEqual(matrix.summary()["completion"], 1.0)

    def test_clean_report_maps_to_bounded_probe(self):
        ownership = Ownership()
        ownership.add(ObjectRef("invoice", "1001", owner_label="alice",
                                tenant="tenant-a", source="operator",
                                confidence=1.0))
        plan = MatrixPlan(
            ownership,
            [Identity("alice", role="admin", tenant="tenant-a",
                      session_name="alice-session", liveness="ok"),
             Identity("anonymous", role="anonymous", liveness="ok")],
            [Endpoint("/invoices/1001", object_type="invoice")])
        report = MatrixRunner(plan, MatrixFetcher(
            self.project, plan, base_url=self.base_url,
            max_requests=10)).run()
        cells = coverage_cells(report, service_id="omni",
                               technique_id="authorization-matrix",
                               last_run="2026-11-22")
        self.assertEqual(cells[0].status, "bounded_probe")
        self.assertTrue(cells[0].evidence_id)

    def test_login_page_report_maps_to_manual(self):
        plan = MatrixPlan(
            _plan().ownership,
            [Identity("alice", role="admin", tenant="tenant-a",
                      session_name="alice-session", liveness="ok"),
             Identity("anonymous", role="anonymous", liveness="ok")],
            [Endpoint("/login", object_type=None, allowed_roles=("admin",))])
        report = MatrixRunner(plan, MatrixFetcher(
            self.project, plan, base_url=self.base_url,
            max_requests=10)).run()
        self.assertEqual(report.summary()["invalid"], 2)
        cells = coverage_cells(report, service_id="omni",
                               technique_id="authorization-matrix",
                               last_run="2026-11-22")
        self.assertEqual(cells[0].status, "manual")

    def test_blocked_report_maps_to_blocked_gate(self):
        plan = MatrixPlan(
            _plan().ownership,
            [Identity("alice", role="admin", tenant="tenant-a",
                      session_name="alice-session", liveness="ok"),
             Identity("bob", role="member", tenant="tenant-b",
                      session_name="bob-session", liveness="ok"),
             Identity("anonymous", role="anonymous", liveness="ok")],
            [Endpoint("/invoices/1001", method="POST",
                      object_type="invoice", action="write")])
        calls = []

        def fetch(cell):
            calls.append(cell.identity)
            return None

        report = MatrixRunner(plan, fetch).run()
        self.assertEqual(calls, [])
        self.assertEqual(report.summary()["blocked"], 3)
        cells = coverage_cells(report, service_id="omni",
                               technique_id="authorization-matrix",
                               last_run="2026-11-22")
        self.assertEqual(cells[0].status, "blocked_gate")


if __name__ == "__main__":
    unittest.main()
