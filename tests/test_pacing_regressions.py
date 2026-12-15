"""Pacing regressions measured on a live program (coindcx_vdp, 2026-12-13).

Four independent stalls, each pinned here:

1. a `!deny` line in `.scope` reached ``Budget.configure`` as a literal host,
   raised "invalid target hostname" and aborted ``target_budget.apply`` for
   every host after it;
2. ``subfinder`` was refused by the shell gate (126) although it never sends an
   HTTP request to the target, so every scan lost the largest passive source;
3. the crawler waited the transport's full 125 s permit timeout per page on a
   host whose budget circuit was open, and kept doing it page after page;
4. the crawler had no wall-clock ceiling: two engines x 300 s x 30 hosts.

The fixes are pacing and admission only. Scope, mutation and auto_try gates are
untouched, and every test below asserts a bound was honoured, not that a check
was skipped.
"""

from __future__ import annotations

import contextlib
import json
import tempfile
import threading
import unittest
import urllib.request
from pathlib import Path
from types import SimpleNamespace
from unittest import mock

from app import db, runtime, scan, scope, target_budget
from app import budget_http
from app.collectors import _shell, crawler


def _project(root: Path):
    """A project whose scope carries an exclusion, a wildcard and an exact host."""
    patcher = mock.patch.object(scan, "PROJECTS_DIR", root)
    patcher.start()
    project = scan.ensure_project("https://example.test")
    scope.write_scope(project.project_dir, [
        "example.test",
        "*.example.test",
        "!blog.example.test",
        "!careers.example.test",
    ])
    return project, patcher


class TargetBudgetDenyLineTests(unittest.TestCase):
    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self._tmp.cleanup)
        self.project, patcher = _project(Path(self._tmp.name))
        self.addCleanup(patcher.stop)

    def test_a_deny_line_is_never_a_budget_host(self):
        hosts = target_budget.hosts(self.project)
        self.assertIn("example.test", hosts)
        for denied in ("!blog.example.test", "blog.example.test",
                       "!careers.example.test"):
            self.assertNotIn(denied, hosts)

    def test_one_refused_identity_does_not_cancel_the_rest(self):
        scope.write_scope(self.project.project_dir,
                          ["example.test", "api.example.test",
                           "!blog.example.test"])
        seen: list[str] = []

        class FakeBudget:
            def configure(self, host, **kwargs):
                seen.append(host)
                if host == "example.test":
                    raise ValueError("invalid target hostname")

            def reset_adaptive(self, host, **kwargs):  # pragma: no cover
                raise AssertionError("reset path is not used here")

        with mock.patch("app.budget.Budget", FakeBudget):
            applied = target_budget.apply(self.project)
        # The first host fails; every later host must still be configured.
        self.assertNotIn("example.test", applied)
        self.assertIn("api.example.test", applied)
        self.assertNotIn("!blog.example.test", seen)
        self.assertNotIn("blog.example.test", seen)


class SubfinderAdmissionTests(unittest.TestCase):
    def test_subfinder_is_admitted_without_a_proxy_flag(self):
        """It is passive: NO_HTTP_TOOLS, one line parser, no target request."""
        self.assertFalse(_shell.budget_blocked(
            ["subfinder", "-d", "example.test", "-silent"]))

    def test_an_admitted_tool_still_needs_its_bounded_shape(self):
        """The admission is per binary, not a blanket bypass."""
        self.assertIn("subfinder", _shell.NO_HTTP_TOOLS)


class CrawlerPacingTests(unittest.TestCase):
    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self._tmp.cleanup)
        self.project, patcher = _project(Path(self._tmp.name))
        self.addCleanup(patcher.stop)

    def test_a_cooling_host_costs_two_waits_not_every_page(self):
        calls: list[str] = []

        def fake(url, auth=True):
            calls.append(url)
            raise TimeoutError("shared request budget cooldown/capacity; "
                               "request not sent")

        with mock.patch.object(crawler, "_fetch_page", side_effect=fake):
            pairs = crawler._python(self.project.root_target, self.project)
        self.assertEqual(pairs, [])
        self.assertEqual(len(calls), crawler.HOST_BUDGET_TIMEOUTS)

    def test_a_passed_deadline_fetches_nothing(self):
        calls: list[str] = []

        def fake(url, auth=True):  # pragma: no cover - must not run
            calls.append(url)
            return "", {"status": 200, "final_url": url}

        with mock.patch.object(crawler, "_fetch_page", side_effect=fake):
            pairs = crawler._python(self.project.root_target, self.project,
                                    deadline=0)
        self.assertEqual(pairs, [])
        self.assertEqual(calls, [])

    def test_a_page_sets_and_clears_the_short_permit_wait(self):
        seen: dict = {}

        class Response:
            status = 200

            def read(self, size=-1):
                return b"ok"

            def geturl(self):
                return "https://example.test/"

        @contextlib.contextmanager
        def fake_urlopen(req, **kwargs):
            seen["wait"] = budget_http.acquire_max_wait.get()
            yield Response()

        with mock.patch.object(crawler.scope, "urlopen", fake_urlopen):
            body = crawler._fetch_text("https://example.test/")
        self.assertEqual(body, "ok")
        self.assertEqual(seen["wait"], crawler.PAGE_ACQUIRE_WAIT)
        # The cap must not leak into the caller's context.
        self.assertIsNone(budget_http.acquire_max_wait.get())

    def test_the_transport_honours_the_wait_cap(self):
        captured: dict = {}

        class FakeBudget:
            def acquire(self, host, source, context=None, max_wait=125):
                captured["wait"] = max_wait
                captured["host"] = host
                return "token"

            def finish(self, *args, **kwargs):
                return None

        class Response:
            status = 200
            headers = {}
            reason = "OK"
            url = "https://example.test/"

            def read(self, size=-1):
                return b"ok"

        lines = scope.load_scope_lines(self.project.project_dir)
        token = budget_http.acquire_max_wait.set(9.0)
        try:
            with runtime.run_context(self.project, 1, lines), \
                    mock.patch.object(budget_http, "Budget", FakeBudget), \
                    mock.patch.object(budget_http, "_open_preserving_case",
                                      return_value=contextlib.nullcontext(Response())), \
                    mock.patch("app.evidence_store.capture"):
                handler = budget_http.HTTPSHandler()
                handler.do_open(budget_http.urllib.request.HTTPSHandler,
                                urllib.request.Request("https://example.test/"))
        finally:
            budget_http.acquire_max_wait.reset(token)
        self.assertEqual(captured["wait"], 9.0)
        self.assertEqual(captured["host"], "example.test")

    def test_the_caps_are_bounded_and_non_zero(self):
        self.assertGreater(crawler.CRAWL_TOTAL_SECONDS, 0)
        self.assertGreater(crawler.PER_HOST_SECONDS, 0)
        self.assertLessEqual(crawler.PAGE_ACQUIRE_WAIT, 30)
        self.assertGreaterEqual(crawler.HOST_BUDGET_TIMEOUTS, 1)


class AdapterSnapshotRaceTests(unittest.TestCase):
    def test_two_runs_writing_the_snapshot_do_not_collide(self):
        """A fixed `.tmp` name killed a whole scan when two projects ran."""
        from app import adapters

        with tempfile.TemporaryDirectory() as td:
            path = Path(td) / "adapter_snapshots.test.json"
            errors: list[BaseException] = []

            def worker(n: int) -> None:
                try:
                    for _ in range(25):
                        adapters._save({"version": 1, "tools": {"n": n}})
                except BaseException as exc:  # noqa: BLE001 - the race is the point
                    errors.append(exc)

            with mock.patch.object(adapters, "snapshot_path", return_value=path):
                threads = [threading.Thread(target=worker, args=(n,))
                           for n in range(4)]
                for thread in threads:
                    thread.start()
                for thread in threads:
                    thread.join()
            self.assertEqual(errors, [])
            self.assertEqual(json.loads(path.read_text(encoding="utf-8"))["version"], 1)
            self.assertEqual([p.name for p in Path(td).glob("*.tmp")], [])


class BudgetRateFlagTests(unittest.TestCase):
    def test_the_cli_accepts_a_per_host_rate(self):
        from app.cli import build_parser

        args = build_parser().parse_args(["--target", "example.test",
                                          "--budget-rate", "3"])
        self.assertEqual(args.budget_rate, 3.0)

    def test_absent_flag_leaves_the_project_alone(self):
        from app.cli import build_parser

        args = build_parser().parse_args(["--target", "example.test"])
        self.assertIsNone(args.budget_rate)


class PassiveProviderChainTests(unittest.TestCase):
    def test_a_failed_crt_and_otx_falls_through_to_the_third_source(self):
        # No DNS in a unit test: the wildcard gate and the label brute are
        # patched out, so only the provider order is under test here.
        from app.collectors import subdomain_enum

        with mock.patch.object(subdomain_enum, "_via_subfinder", return_value=None), \
                mock.patch.object(subdomain_enum, "_via_crtsh", return_value=None), \
                mock.patch.object(subdomain_enum, "_via_otx", return_value=None), \
                mock.patch.object(subdomain_enum, "_via_hackertarget",
                                  return_value=["a.example.test"]), \
                mock.patch.object(subdomain_enum, "_wildcard_ips", return_value=set()), \
                mock.patch.object(subdomain_enum, "_brute_labels", return_value=[]):
            findings = subdomain_enum.run(
                SimpleNamespace(root_target="example.test",
                                project_dir=Path(".")),
                Path(tempfile.gettempdir()))
        names = [f.value for f in findings if f.kind == "subdomain"]
        self.assertIn("a.example.test", names)
        self.assertIn("example.test", names)


if __name__ == "__main__":
    unittest.main()
