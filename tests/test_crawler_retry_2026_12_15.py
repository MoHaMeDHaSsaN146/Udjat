"""Regression tests for the crawler defects fixed on 2026-12-15.

Covers: hakrawler re-seed after a host redirect (K4/C3), retry hosts recorded
when the total time budget is reached (C2), and katana timeouts saved with
host + elapsed time for the next run (C4).
"""

from __future__ import annotations

import json
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest import mock

from app import runtime, scan, scope
from app.collectors import _shell, crawler
from app.collectors._shell import ShellResult


def _project(project_dir: Path):
    return SimpleNamespace(project_dir=project_dir, name="p",
                           db_path=project_dir / "project.db",
                           root_target="example.test")


class RedirectHostTests(unittest.TestCase):
    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self._tmp.cleanup)
        self.root = Path(self._tmp.name)
        scope.write_scope(self.root, ["example.test", "*.example.test"])

    def test_in_scope_redirect_target_is_returned(self):
        def fake_fetch(url, auth=True, _info=None):
            _info["final_url"] = "https://www.example.test/"
            return ""

        with mock.patch.object(crawler, "_fetch_text", side_effect=fake_fetch):
            self.assertEqual(
                crawler._redirect_host(["https://example.test/"],
                                       "example.test", _project(self.root)),
                "www.example.test")

    def test_no_redirect_returns_empty(self):
        def fake_fetch(url, auth=True, _info=None):
            _info["final_url"] = "https://example.test/"
            return ""

        with mock.patch.object(crawler, "_fetch_text", side_effect=fake_fetch):
            self.assertEqual(
                crawler._redirect_host(["https://example.test/"],
                                       "example.test", _project(self.root)), "")

    def test_off_scope_redirect_target_is_refused(self):
        def fake_fetch(url, auth=True, _info=None):
            _info["final_url"] = "https://evil.test/"
            return ""

        with mock.patch.object(crawler, "_fetch_text", side_effect=fake_fetch):
            self.assertEqual(
                crawler._redirect_host(["https://example.test/"],
                                       "example.test", _project(self.root)), "")

    def test_project_without_scope_file_is_not_probed(self):
        bare = Path(self._tmp.name) / "no-scope"
        bare.mkdir()
        with mock.patch.object(crawler, "_fetch_text") as fetch:
            self.assertEqual(
                crawler._redirect_host(["https://example.test/"],
                                       "example.test", _project(bare)), "")
        fetch.assert_not_called()

    def test_fetch_failure_returns_empty(self):
        with mock.patch.object(crawler, "_fetch_text", side_effect=OSError("x")):
            self.assertEqual(
                crawler._redirect_host(["https://example.test/"],
                                       "example.test", _project(self.root)), "")


class ReseedTests(unittest.TestCase):
    HELP = "Usage: hakrawler -d -dr -t -h headers"

    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self._tmp.cleanup)
        self.root = Path(self._tmp.name)
        scope.write_scope(self.root, ["example.test", "*.example.test"])
        self.project = _project(self.root)

    def _run(self, crawl_results, redirect_host="www.example.test"):
        token = runtime.outcome.set([])
        calls = []

        def fake_run(cmd, **kwargs):
            calls.append(list(cmd))
            return crawl_results.pop(0)

        def fake_seed(host, project_dir):
            if host == "www.example.test":
                return ["https://www.example.test/"]
            return ["https://example.test/"]

        try:
            with mock.patch.object(_shell, "run", side_effect=fake_run), \
                    mock.patch.object(crawler, "_redirect_host",
                                      return_value=redirect_host), \
                    mock.patch.object(crawler.scope, "seed_urls",
                                      side_effect=fake_seed), \
                    mock.patch.object(crawler, "_pair",
                                      side_effect=lambda url, p: (
                                          ("www.example.test",
                                           "https://www.example.test:443/")
                                          if "www." in url else None)):
                out = crawler._external("hakrawler", "example.test", self.project,
                                        self.root,
                                        proxy="http://127.0.0.1:9000")
            return out, list(runtime.outcome.get()), calls
        finally:
            runtime.outcome.reset(token)

    def test_no_output_with_redirect_reseeds_once_and_reports_note(self):
        results = [
            ShellResult(0, self.HELP, ""),
            ShellResult(0, "", "No URLs were found in the page: it redirects to a subdomain"),
            ShellResult(0, "https://www.example.test/app\n", ""),
        ]
        out, reasons, calls = self._run(results)
        self.assertEqual(out, [("www.example.test", "https://www.example.test:443/")])
        self.assertEqual(len(calls), 3)  # help + first run + one re-seed
        self.assertEqual(calls[2][0], "hakrawler")
        self.assertTrue(any(r[0] == "note" and "re-seeded" in r[1] for r in reasons),
                        reasons)
        self.assertFalse(any(r[0] == "partial" for r in reasons), reasons)

    def test_reseed_that_also_fails_stays_partial(self):
        results = [
            ShellResult(0, self.HELP, ""),
            ShellResult(0, "", "No URLs were found in the page: it redirects to a subdomain"),
            ShellResult(0, "", "still nothing"),
        ]
        out, reasons, calls = self._run(results)
        self.assertEqual(out, [])
        self.assertEqual(len(calls), 3)
        self.assertTrue(any(r[0] == "partial" and "re-seeded" in r[1]
                            for r in reasons), reasons)

    def test_no_redirect_keeps_the_old_partial_message(self):
        results = [
            ShellResult(0, self.HELP, ""),
            ShellResult(0, "", "proxyconnect tcp: dial tcp refused"),
        ]
        out, reasons, calls = self._run(results, redirect_host="")
        self.assertEqual(out, [])
        self.assertEqual(len(calls), 2)
        self.assertTrue(any(r[0] == "partial" and "no output" in r[1]
                            for r in reasons), reasons)


class RetryRecordTests(unittest.TestCase):
    def test_retry_entry_keeps_host_and_elapsed_time(self):
        with tempfile.TemporaryDirectory() as tmp:
            crawler._record_retry(Path(tmp), "katana", "api.example.test", 12.34)
            entries = crawler._retry_entries(Path(tmp))
        self.assertEqual(len(entries), 1)
        self.assertEqual(entries[0]["engine"], "katana")
        self.assertEqual(entries[0]["host"], "api.example.test")
        self.assertEqual(entries[0]["elapsed_s"], 12.3)
        self.assertEqual(entries[0]["reason"], "timeout")

    def test_garbage_files_are_ignored(self):
        with tempfile.TemporaryDirectory() as tmp:
            folder = Path(tmp) / crawler.RETRY_DIR
            folder.mkdir()
            (folder / "bad.json").write_text("{not json", encoding="utf-8")
            (folder / "empty.json").write_text("{}", encoding="utf-8")
            crawler._record_retry(Path(tmp), "katana", "h.test", 1.0)
            entries = crawler._retry_entries(Path(tmp))
        self.assertEqual([e["host"] for e in entries], ["h.test"])

    def test_timeout_in_a_real_project_writes_a_retry_entry(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            scope.write_scope(root, ["example.test"])
            project = _project(root)
            token = runtime.outcome.set([])
            try:
                with mock.patch.object(_shell, "run", side_effect=[
                        ShellResult(0, ReseedTests.HELP, ""),
                        ShellResult(124, "", "", timed_out=True)]), \
                        mock.patch.object(crawler.scope, "seed_urls",
                                          return_value=["https://example.test/"]):
                    out = crawler._external("hakrawler", "example.test", project,
                                            root, proxy="http://127.0.0.1:9000")
            finally:
                runtime.outcome.reset(token)
            self.assertIsNone(out)
            entries = crawler._retry_entries(root)
        self.assertEqual([(e["engine"], e["host"]) for e in entries],
                         [("hakrawler", "example.test")])


class PendingQueueTests(unittest.TestCase):
    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self._tmp.cleanup)
        self.root = Path(self._tmp.name)
        patcher = mock.patch.object(scan, "PROJECTS_DIR", self.root)
        patcher.start()
        self.addCleanup(patcher.stop)
        self.project = scan.ensure_project("http://example.test")

    def test_pending_round_trip(self):
        crawler._save_pending(self.project, ["b.example.test", "a.example.test",
                                             "a.example.test"])
        self.assertEqual(crawler._load_pending(self.project),
                         ["a.example.test", "b.example.test"])

    def test_time_budget_skips_are_recorded_for_the_next_run(self):
        workdir = self.root / "run"
        workdir.mkdir()
        hosts = ["a.example.test", "b.example.test"]
        with mock.patch.object(crawler.db, "list_hostnames", return_value=hosts), \
                mock.patch.object(crawler.scope, "host_is_candidate", return_value=True), \
                mock.patch.object(crawler.scope, "seed_urls",
                                  return_value=["https://a.example.test/"]), \
                mock.patch.object(crawler._shell, "which", return_value=False), \
                mock.patch.object(crawler, "_external", return_value=None), \
                mock.patch.object(crawler, "_python", return_value=[]), \
                mock.patch.object(crawler.time, "monotonic",
                                  side_effect=[0.0, 10_000.0, 20_000.0, 30_000.0]):
            crawler.run(self.project, workdir)
        retry = json.loads((workdir / "crawler-retry.json").read_text(encoding="utf-8"))
        self.assertEqual(retry["skipped_hosts"], hosts)
        self.assertEqual(retry["next_run_hosts"], sorted(hosts))
        self.assertEqual(crawler._load_pending(self.project), sorted(hosts))

    def test_pending_host_is_crawled_first_on_the_next_run(self):
        crawler._save_pending(self.project, ["b.example.test"])
        hosts = ["a.example.test", "b.example.test"]
        (self.root / "run2").mkdir()
        seen = []
        with mock.patch.object(crawler.db, "list_hostnames", return_value=hosts), \
                mock.patch.object(crawler.scope, "host_is_candidate", return_value=True), \
                mock.patch.object(crawler.scope, "seed_urls",
                                  return_value=["https://a.example.test/"]), \
                mock.patch.object(crawler._shell, "which", return_value=False), \
                mock.patch.object(crawler, "_external",
                                  side_effect=lambda *a, **k: seen.append(a[1])), \
                mock.patch.object(crawler, "_python", return_value=[]), \
                mock.patch.object(crawler, "CRAWL_TOTAL_SECONDS", 600.0):
            crawler.run(self.project, self.root / "run2")
        self.assertEqual(seen[0], "b.example.test")
        self.assertEqual(set(seen), set(hosts))


if __name__ == "__main__":
    unittest.main()
