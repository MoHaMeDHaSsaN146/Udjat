"""NVD gateway: the key, the pacing, the floor and the lock.

Every test is offline: the transport is injected, the clock is injected, and
the only files touched are in a temp directory.  The rules under test are the
ones NVD's terms make non-negotiable — a leaked key, a burst, or two
concurrent callers can get the key blocked.
"""
from __future__ import annotations

import json
import os
import tempfile
import unittest
import urllib.error
from pathlib import Path
from unittest import mock

from app import nvd_feed
from tests.test_regressions import ProjectCase


class Clock:
    def __init__(self, start: float = 1000.0) -> None:
        self.t = start
        self.sleeps: list[float] = []

    def now(self) -> float:
        return self.t

    def sleep(self, seconds: float) -> None:
        self.sleeps.append(seconds)
        self.t += seconds


class Fake:
    def __init__(self, pages: list[dict] | None = None) -> None:
        self.pages = list(pages or [])
        self.calls: list[tuple[str, dict]] = []

    def __call__(self, url: str, headers: dict, timeout: int) -> dict:
        self.calls.append((url, dict(headers)))
        if not self.pages:
            return {"totalResults": 0, "vulnerabilities": []}
        return self.pages.pop(0)


class Base(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory()
        self.root = Path(self.tmp.name)
        self.env = mock.patch.dict(os.environ, {
            "UDJAT_NVD_DIR": str(self.root / "nvd"),
            "UDJAT_NVD_KEY_FILE": str(self.root / "nvd_key"),
            "UDJAT_NVD_API_KEY": "",
        })
        self.env.start()
        self.addCleanup(self.env.stop)
        self.addCleanup(self.tmp.cleanup)
        self.clock = Clock()

    def client(self, pages=None, **kw) -> tuple[nvd_feed.NvdClient, Fake]:
        fake = Fake(pages)
        client = nvd_feed.NvdClient(
            key=kw.pop("key", "test-key"), transport=fake,
            sleeper=self.clock.sleep, now=self.clock.now,
            state_path=self.root / "state.json",
            lock_path=self.root / "feed.lock", **kw)
        return client, fake


class KeyTests(Base):
    def test_key_is_sent_as_a_header(self):
        client, fake = self.client([{"totalResults": 1, "vulnerabilities": []}])
        client.get({"cveId": "CVE-2021-44228"})
        self.assertEqual(fake.calls[0][1]["apiKey"], "test-key")

    def test_key_never_reaches_the_state_file_or_a_repr(self):
        client, _ = self.client([{"totalResults": 0, "vulnerabilities": []}])
        client.get({"cveId": "CVE-2021-44228"})
        state = (self.root / "state.json").read_text(encoding="utf-8")
        self.assertNotIn("test-key", state)
        self.assertNotIn("test-key", repr(client))

    def test_missing_key_is_refused_before_any_request(self):
        client, fake = self.client(key="")
        with self.assertRaises(nvd_feed.NvdKeyMissing):
            client.get({"cveId": "CVE-2021-44228"})
        self.assertEqual(fake.calls, [])

    def test_anonymous_request_is_possible_only_when_asked(self):
        client, fake = self.client([{"totalResults": 0, "vulnerabilities": []}],
                                   key="")
        client.get({"cveId": "CVE-2021-44228"}, allow_without_key=True)
        self.assertNotIn("apiKey", fake.calls[0][1])

    def test_key_file_is_read_when_the_env_is_empty(self):
        (self.root / "nvd_key").write_text("file-key\n", encoding="utf-8")
        self.assertEqual(nvd_feed.api_key(), "file-key")


class PacingTests(Base):
    def test_six_seconds_between_requests_even_with_a_key(self):
        client, fake = self.client([{"totalResults": 0, "vulnerabilities": []},
                                    {"totalResults": 0, "vulnerabilities": []}])
        client.get({"cveId": "A"})
        client.get({"cveId": "B"})
        self.assertEqual(len(fake.calls), 2)
        self.assertEqual(len(self.clock.sleeps), 1)
        self.assertAlmostEqual(self.clock.sleeps[0], nvd_feed.MIN_INTERVAL,
                               places=2)

    def test_the_window_caps_a_burst_even_at_zero_interval(self):
        client, fake = self.client(
            [{"totalResults": 0, "vulnerabilities": []}] * (nvd_feed.WINDOW_LIMIT + 1),
            interval=0.0)
        for index in range(nvd_feed.WINDOW_LIMIT):
            client.get({"startIndex": index})
        self.assertEqual(self.clock.sleeps, [])
        client.get({"startIndex": "one-too-many"})
        self.assertEqual(len(fake.calls), nvd_feed.WINDOW_LIMIT + 1)
        self.assertTrue(any(s > 25 for s in self.clock.sleeps))


class FloorTests(Base):
    def test_due_blocks_inside_the_floor(self):
        client, _ = self.client([])
        client.mark_run()
        allowed, nxt = nvd_feed.due(client=client)
        self.assertFalse(allowed)
        self.assertIsNotNone(nxt)

    def test_due_allows_an_old_run(self):
        (self.root / "state.json").write_text(json.dumps({
            "last_run": "2020-01-01T00:00:00+00:00",
            "last_mod_end": None, "last_request": 0.0,
            "window": [], "requests": 0}), encoding="utf-8")
        client, _ = self.client([])
        allowed, nxt = nvd_feed.due(client=client)
        self.assertTrue(allowed)
        self.assertIsNone(nxt)

    def test_legacy_key_name_is_accepted(self):
        with mock.patch.dict(os.environ, {"NVD_API_KEY": "legacy-key"}):
            self.assertEqual(nvd_feed.api_key(), "legacy-key")


class LockTests(Base):
    def test_a_second_holder_gets_busy_instead_of_a_second_request(self):
        client, fake = self.client([{"totalResults": 0, "vulnerabilities": []}])
        held = nvd_feed._FileLock(self.root / "feed.lock")
        self.assertTrue(held.acquire(blocking=False))
        try:
            with self.assertRaises(nvd_feed.NvdBusy):
                client.get({"cveId": "CVE-2021-44228"})
        finally:
            held.release()
        self.assertEqual(fake.calls, [])
        client.get({"cveId": "CVE-2021-44228"})
        self.assertEqual(len(fake.calls), 1)


class IncrementalTests(Base):
    def _cve(self, cve_id: str) -> dict:
        return {"cve": {"id": cve_id, "published": "2021-12-10T00:00:00",
                        "lastModified": "2021-12-11T00:00:00",
                        "descriptions": [{"lang": "en", "value": "log4j"}],
                        "metrics": {"cvssMetricV31": [{"cvssData": {
                            "baseSeverity": "CRITICAL", "baseScore": 10.0}}]}}}

    def test_fetch_window_paginates_and_uses_the_lastmod_parameters(self):
        client, fake = self.client([
            {"totalResults": 3, "vulnerabilities": [self._cve("CVE-1"),
                                                    self._cve("CVE-2")]},
            {"totalResults": 3, "vulnerabilities": [self._cve("CVE-3")]},
        ])
        start = nvd_feed.datetime(2021, 12, 1, tzinfo=nvd_feed.timezone.utc)
        end = nvd_feed.datetime(2021, 12, 31, tzinfo=nvd_feed.timezone.utc)
        items = client.fetch_window("log4j", start, end)
        self.assertEqual(len(items), 3)
        self.assertEqual(len(fake.calls), 2)
        for url, _ in fake.calls:
            self.assertIn("lastModStartDate=2021-12-01", url)
            self.assertIn("lastModEndDate=2021-12-31", url)
        self.assertIn("startIndex=0", fake.calls[0][0])
        self.assertIn("startIndex=2", fake.calls[1][0])

    def test_first_load_stores_cves_and_starts_the_clock(self):
        client, fake = self.client([
            {"totalResults": 2, "vulnerabilities": [self._cve("CVE-1"),
                                                    self._cve("CVE-2")]}])
        summary = nvd_feed.first_load(["log4j"], days=30, client=client)
        self.assertEqual(summary["requests"], 1)
        self.assertEqual(summary["cves"], 2)
        self.assertEqual(nvd_feed.counts()["cves"], 2)
        row = nvd_feed.lookup("CVE-1")
        self.assertEqual(row["severity"], "CRITICAL")
        self.assertEqual(row["score"], 10.0)
        self.assertIsNotNone(client.state()["last_run"])

    def test_first_load_with_zero_days_asks_for_the_full_history(self):
        client, fake = self.client([
            {"totalResults": 1, "vulnerabilities": [self._cve("CVE-1")]}])
        summary = nvd_feed.first_load(["log4j"], days=0, client=client)
        self.assertEqual(summary["window"][0], "full")
        self.assertNotIn("lastModStartDate", fake.calls[0][0])
        self.assertIn("keywordSearch=log4j", fake.calls[0][0])

    def test_first_load_feeds_the_watchlist(self):
        from app.watchlist import sync

        client, _ = self.client([
            {"totalResults": 1, "vulnerabilities": [self._cve("CVE-1")]}])
        with mock.patch.object(sync, "ingest",
                               return_value={"alerts": 1, "rows": 1,
                                             "skipped": 0}) as ingest:
            summary = nvd_feed.first_load(["log4j"], client=client)
        self.assertEqual(summary["alerts"], 1)
        self.assertEqual(len(ingest.call_args[0][0]), 1)

    def test_refresh_inside_the_floor_makes_no_request(self):
        client, fake = self.client([])
        client.mark_run(last_mod_end=nvd_feed.datetime.now(nvd_feed.timezone.utc))
        summary = nvd_feed.refresh(["log4j"], client=client)
        self.assertEqual(summary["skipped"], "two-hour floor")
        self.assertEqual(summary["requests"], 0)
        self.assertEqual(fake.calls, [])

    def test_refresh_after_the_floor_uses_the_incremental_window(self):
        client, fake = self.client([
            {"totalResults": 1, "vulnerabilities": [self._cve("CVE-9")]}])
        recent = (nvd_feed.datetime.now(nvd_feed.timezone.utc)
                  - nvd_feed.timedelta(days=2))
        state = {"last_run": "2020-01-01T00:00:00+00:00",
                 "last_mod_end": recent.isoformat(),
                 "requests": 0, "last_request": 0.0, "window": []}
        (self.root / "state.json").write_text(json.dumps(state), encoding="utf-8")
        summary = nvd_feed.refresh(["log4j"], client=client)
        self.assertEqual(summary["cves"], 1)
        url = fake.calls[0][0]
        self.assertIn("keywordSearch=log4j", url)
        query = nvd_feed.urllib.parse.parse_qs(
            nvd_feed.urllib.parse.urlsplit(url).query)
        start = nvd_feed.datetime.fromisoformat(query["lastModStartDate"][0])
        if start.tzinfo is None:
            start = start.replace(tzinfo=nvd_feed.timezone.utc)
        expected = recent - nvd_feed.OVERLAP
        self.assertLess(abs(start - expected), nvd_feed.timedelta(seconds=2))


class FailureTests(Base):
    def test_429_spends_one_backoff_and_keeps_the_watermark(self):
        def boom(url, headers, timeout):
            raise urllib.error.HTTPError(url, 429, "Too Many", {}, None)

        client = nvd_feed.NvdClient(
            key="test-key", transport=boom, sleeper=self.clock.sleep,
            now=self.clock.now, state_path=self.root / "state.json",
            lock_path=self.root / "feed.lock")
        with self.assertRaises(nvd_feed.NvdError):
            client.get({"cveId": "CVE-1"})
        self.assertIn(nvd_feed.BACKOFF_429, self.clock.sleeps)
        self.assertEqual(client.state()["requests"], 0)
        # A failed attempt still counts for pacing, so a retry cannot hammer.
        self.assertGreater(client.state()["last_request"], 0)

    def test_refresh_failure_keeps_the_watermark(self):
        old = "2026-11-01T00:00:00.000"
        (self.root / "state.json").write_text(json.dumps({
            "last_run": "2020-01-01T00:00:00+00:00",
            "last_mod_end": old, "last_request": 0.0,
            "window": [], "requests": 0}), encoding="utf-8")

        def boom(url, headers, timeout):
            raise nvd_feed.NvdError("simulated failure")

        client = nvd_feed.NvdClient(
            key="test-key", transport=boom, sleeper=self.clock.sleep,
            now=self.clock.now, state_path=self.root / "state.json",
            lock_path=self.root / "feed.lock")
        summary = nvd_feed.refresh(["log4j"], client=client)
        self.assertTrue(summary["errors"])
        self.assertEqual(client.state()["last_mod_end"], old)

    def test_first_load_failure_keeps_the_watermark(self):
        old = "2026-11-01T00:00:00.000"
        (self.root / "state.json").write_text(json.dumps({
            "last_run": None, "last_mod_end": old, "last_request": 0.0,
            "window": [], "requests": 0}), encoding="utf-8")

        def boom(url, headers, timeout):
            raise nvd_feed.NvdError("simulated failure")

        client = nvd_feed.NvdClient(
            key="test-key", transport=boom, sleeper=self.clock.sleep,
            now=self.clock.now, state_path=self.root / "state.json",
            lock_path=self.root / "feed.lock")
        summary = nvd_feed.first_load(["log4j"], client=client)
        self.assertTrue(summary["errors"])
        self.assertEqual(client.state()["last_mod_end"], old)

    def test_403_names_the_key_not_the_value(self):
        def boom(url, headers, timeout):
            raise urllib.error.HTTPError(url, 403, "Forbidden", {}, None)

        client = nvd_feed.NvdClient(
            key="secret-key", transport=boom, sleeper=self.clock.sleep,
            now=self.clock.now, state_path=self.root / "state.json",
            lock_path=self.root / "feed.lock")
        with self.assertRaises(nvd_feed.NvdError) as caught:
            client.get({"cveId": "CVE-1"})
        self.assertIn("key", str(caught.exception))
        self.assertNotIn("secret-key", str(caught.exception))

    def test_attribution_is_the_required_sentence(self):
        self.assertEqual(
            nvd_feed.ATTRIBUTION,
            "This product uses the NVD API but is not endorsed or certified "
            "by the NVD.")

    def test_status_has_no_key_material(self):
        (self.root / "nvd_key").write_text("file-key", encoding="utf-8")
        blob = json.dumps(nvd_feed.status())
        self.assertIn("key_configured", blob)
        self.assertNotIn("file-key", blob)


class SyncDelegation(unittest.TestCase):
    def test_nvd_sleep_is_the_gateway_interval(self):
        from app.watchlist import sync
        self.assertEqual(sync.NVD_SLEEP, nvd_feed.MIN_INTERVAL)

    def test_nvd_get_uses_the_gateway_client(self):
        from app.watchlist import sync
        calls = []

        class FakeClient:
            def get(self, params, **kw):
                calls.append(params)
                return {"ok": True}

        with mock.patch.object(nvd_feed, "client", return_value=FakeClient()):
            self.assertEqual(sync._nvd_get({"keywordSearch": "x"}), {"ok": True})
        self.assertEqual(calls, [{"keywordSearch": "x"}])

    def test_nvd_get_returns_none_when_the_gateway_is_busy(self):
        from app.watchlist import sync

        class Busy:
            def get(self, params, **kw):
                raise nvd_feed.NvdBusy("busy")

        with mock.patch.object(nvd_feed, "client", return_value=Busy()):
            self.assertIsNone(sync._nvd_get({"keywordSearch": "x"}))


class SyncFloor(unittest.TestCase):
    ROW = {"id": 1, "software_name": "widget", "version": "1",
           "last_checked": None}

    class _Conn:
        def execute(self, *args, **kwargs):
            return self

        def fetchall(self):
            return []

        def close(self):
            return None

    def _run(self, allowed):
        from app.watchlist import sync
        shell = mock.Mock(missing_binary=True, returncode=0, stdout="",
                          stderr="")
        with mock.patch.object(sync.store, "init_db"), \
             mock.patch.object(sync.store, "list_tech",
                               return_value=[self.ROW]), \
             mock.patch.object(sync.store, "get_conn",
                               return_value=self._Conn()), \
             mock.patch.object(sync.store, "mark_checked"), \
             mock.patch.object(sync, "_shell") as runner, \
             mock.patch.object(sync, "fetch_kev", return_value=set()), \
             mock.patch.object(sync, "_sync_searchsploit_row",
                               return_value=0), \
             mock.patch.object(sync, "_sync_nvd_row",
                               return_value=(0, [], 0)) as nvd, \
             mock.patch.object(sync, "_sync_osv_row",
                               return_value=(0, [])), \
             mock.patch.object(sync.nvd_feed, "due",
                               return_value=(allowed,
                                             "2026-11-23T14:00:00.000")), \
             mock.patch.object(sync.nvd_feed, "mark_run") as mark, \
             mock.patch.object(sync.time, "sleep"):
            runner.run.return_value = shell
            summary = sync.sync_all()
        return summary, nvd, mark

    def test_closed_floor_skips_the_nvd_branch(self):
        summary, nvd, mark = self._run(False)
        nvd.assert_not_called()
        mark.assert_not_called()
        self.assertIn("two-hour floor", summary["nvd_skipped"])

    def test_open_floor_runs_and_marks_after_success(self):
        summary, nvd, mark = self._run(True)
        nvd.assert_called_once()
        mark.assert_called_once()
        self.assertIsNone(summary["nvd_skipped"])


class ReportAttribution(ProjectCase):
    def test_markdown_ends_with_the_nvd_attribution(self):
        from app import report

        rep = report.build_report(self.project)
        self.assertEqual(rep["nvd_attribution"], nvd_feed.ATTRIBUTION)
        text = report.to_markdown(rep)
        last = [line for line in text.splitlines() if line.strip()][-1]
        self.assertIn(nvd_feed.ATTRIBUTION, last)


class WatchlistFeedTests(unittest.TestCase):
    """The gateway's fetch must become watchlist alerts, not only a cache."""

    def test_ingest_adds_an_alert_for_a_matching_row(self):
        from app.watchlist import store, sync

        row = {"id": 7, "software_name": "log4j", "version": "2.14.1"}
        items = [{"cve": {"id": "CVE-X", "descriptions": [
            {"lang": "en", "value": "log4j"}]}}]
        with mock.patch.object(store, "list_tech", return_value=[row]), \
                mock.patch.object(store, "add_alert", return_value=1) as add, \
                mock.patch.object(sync, "_cpe_products",
                                  return_value={"log4j"}), \
                mock.patch.object(sync, "_cve_matches", return_value=True):
            result = sync.ingest(items)
        self.assertEqual(result, {"rows": 1, "alerts": 1, "skipped": 0})
        add.assert_called_once()

    def test_ingest_skips_items_without_cpe(self):
        from app.watchlist import store, sync

        row = {"id": 7, "software_name": "log4j", "version": None}
        items = [{"cve": {"id": "CVE-X"}}]
        with mock.patch.object(store, "list_tech", return_value=[row]), \
                mock.patch.object(sync, "_cpe_products", return_value=set()):
            result = sync.ingest(items)
        self.assertEqual(result["alerts"], 0)
        self.assertEqual(result["skipped"], 1)


if __name__ == "__main__":
    unittest.main()
