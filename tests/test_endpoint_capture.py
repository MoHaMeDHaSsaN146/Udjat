"""Registration-layer capture: once per endpoint, dual mode, priority backfill.

These pin the 2026-10-25 rule: the trigger lives at endpoint registration, so
every discovery source inherits it; a rediscovery never re-fetches; the
operator session is used for the authenticated observation; and draft-token
routes are backfilled before the long tail.
"""

import json
import time
import unittest
from unittest.mock import patch

from app import db, endpoint_capture, services
from test_regressions import ProjectCase


def _observation(classification="auth-gated"):
    return {
        "host": "example.test:8443",
        "path": "/x",
        "url": "http://example.test:8443/x",
        "anon": {"status": 302, "final_url": "http://example.test:8443/x",
                 "location": "/login.php", "title": "", "length": 0,
                 "content_type": "", "headers": {}, "formats": [],
                 "json_keys": [], "error": None},
        "auth": {"status": 200, "final_url": "http://example.test:8443/x",
                 "location": "", "title": "X", "length": 120,
                 "content_type": "text/html", "formats": ["phpinfo"],
                 "json_keys": [], "headers": {}, "error": None},
        "classification": classification,
        "session_name": "operator",
        "role": "administrator",
    }


class CaptureCase(ProjectCase):
    def setUp(self):
        super().setUp()
        self.scan_id = db.create_scan(self.project.db_path)
        self.host_id = db.upsert_host(
            self.project.db_path, "example.test", "example.test",
            self.scan_id, is_root=True)
        self.service_id = services.ensure_service(
            self.project.db_path, self.host_id, "http://example.test:8443")

    def tearDown(self):
        with endpoint_capture._active_lock:
            endpoint_capture._active.clear()
        super().tearDown()

    def add(self, path, source="crawler"):
        return db.add_endpoint(
            self.project.db_path, self.host_id, path, self.scan_id,
            source=source, url=f"http://example.test:8443{path}")

    @staticmethod
    def _wait(predicate, timeout=5.0):
        deadline = time.time() + timeout
        while time.time() < deadline:
            if predicate():
                return True
            time.sleep(0.02)
        return False


class ExactlyOnceTests(CaptureCase):
    def test_new_endpoint_is_enqueued_and_rediscovery_is_not(self):
        seen = []

        # The real helper also takes scan_id (the capture writes its findings
        # against it); a 4-arg fake made every enqueue die with TypeError and
        # the test could never see the queue.
        def fake_capture(project, session, lines, row, scan_id=None):
            seen.append(row["id"])
            return {"status": "captured", "url": ""}

        run = endpoint_capture.start(
            self.project, self.scan_id, None, lines=["example.test"],
            backfill_priority=False)
        with patch.object(endpoint_capture, "_capture_row", fake_capture):
            eid = self.add("/x", "crawler")
            self.assertTrue(self._wait(lambda: seen == [eid]))
            self.add("/x", "wayback")
            self.add("/x", "js_analysis")
            time.sleep(0.15)
        self.assertEqual(seen, [eid])
        run.close()
        rows = db.endpoint_captures(self.project.db_path, [eid])
        self.assertIn(eid, rows)
        self.assertEqual(rows[eid]["status"], "pending")

    def test_reservation_is_the_exactly_once_guard(self):
        eid = self.add("/once")
        self.assertTrue(db.queue_endpoint_capture(
            self.project.db_path, eid, self.scan_id, "example.test", "/once",
            "http://example.test:8443/once"))
        self.assertFalse(db.queue_endpoint_capture(
            self.project.db_path, eid, self.scan_id, "example.test", "/once",
            "http://example.test:8443/once"))

    def test_without_an_active_scan_nothing_is_reserved(self):
        eid = self.add("/idle")
        self.assertEqual(db.endpoint_captures(self.project.db_path, [eid]), {})


class DualModeCaptureTests(CaptureCase):
    def test_capture_uses_the_operator_session_and_stores_both_modes(self):
        eid = self.add("/admin/")
        row = db.get_endpoint(self.project.db_path, eid)
        session = {"name": "operator", "host": "example.test:8443",
                   "cookies": ["sid=1"], "role": "administrator"}
        with patch.object(endpoint_capture.crawl_modes, "compare_urls",
                          return_value=[_observation()]) as compare:
            result = endpoint_capture._capture_row(
                self.project, session, ["example.test"], row)
        self.assertEqual(result["status"], "captured")
        args, kwargs = compare.call_args
        self.assertIs(kwargs["session"], session)
        self.assertEqual(kwargs["max_body"], endpoint_capture.MAX_CAPTURE_BODY)
        stored = db.endpoint_captures(self.project.db_path, [eid])[eid]
        self.assertEqual(stored["classification"], "auth-gated")
        evidence = endpoint_capture.evidence_map(self.project.db_path, [eid])[eid]
        self.assertEqual(evidence["modes"], "anon+auth")
        self.assertEqual(evidence["classification"], "auth-gated")
        self.assertEqual(evidence["auth"]["formats"], ["phpinfo"])

    def test_capture_is_refused_outside_scope(self):
        eid = self.add("/outside")
        row = db.get_endpoint(self.project.db_path, eid)
        with patch.object(endpoint_capture.crawl_modes, "compare_urls") as compare:
            result = endpoint_capture._capture_row(
                self.project, None, ["other.test"], row)
        compare.assert_not_called()
        self.assertEqual(result["status"], "skipped")

    def test_finding_gets_the_stored_capture_even_when_its_writer_did_not(self):
        eid = self.add("/vulnerabilities/api/openapi.yml")
        row = db.get_endpoint(self.project.db_path, eid)
        with patch.object(endpoint_capture.crawl_modes, "compare_urls",
                          return_value=[_observation("same")]):
            endpoint_capture._capture_row(
                self.project, None, ["example.test"], row)
        fid = db.add_finding(
            self.project.db_path, self.scan_id, self.host_id, eid, "INFO",
            "endpoint", "example.test/vulnerabilities/api/openapi.yml", "{}",
            self.service_id)
        found = [f for f in db.get_scan_findings(self.project.db_path, self.scan_id)
                 if f["id"] == fid][0]
        raw = json.loads(found["raw_json"])
        self.assertEqual(raw["response"]["classification"], "same")
        self.assertEqual(raw["response"]["auth"]["formats"], ["phpinfo"])

    def test_existing_crawl_modes_evidence_is_never_overwritten(self):
        eid = self.add("/x")
        row = db.get_endpoint(self.project.db_path, eid)
        with patch.object(endpoint_capture.crawl_modes, "compare_urls",
                          return_value=[_observation()]):
            endpoint_capture._capture_row(
                self.project, None, ["example.test"], row)
        fid = db.add_finding(
            self.project.db_path, self.scan_id, self.host_id, eid, "INFO",
            "endpoint", "example.test/x",
            json.dumps({"response": {"classification": "crawl-modes-wins"}}),
            self.service_id)
        found = [f for f in db.get_scan_findings(self.project.db_path, self.scan_id)
                 if f["id"] == fid][0]
        self.assertEqual(json.loads(found["raw_json"])["response"]["classification"],
                         "crawl-modes-wins")


class PriorityBackfillTests(CaptureCase):
    def test_draft_tokens_come_before_the_tail(self):
        for path in ("/z", "/plain", "/.git/config", "/metrics"):
            self.add(path)

        def fake_capture(project, session, lines, row, scan_id=None):
            self.order.append(row["path"])
            return {"status": "captured", "url": ""}

        self.order = []
        with patch.object(endpoint_capture, "_capture_row", fake_capture):
            stats = endpoint_capture.backfill(self.project, self.scan_id)
        self.assertEqual(stats["captured"], 4)
        self.assertEqual(set(self.order[:2]), {"/.git/config", "/metrics"})
        self.assertEqual(set(self.order[2:]), {"/z", "/plain"})

    def test_priority_only_leaves_the_tail_pending(self):
        self.add("/.env")
        self.add("/nothing-special")
        stats = endpoint_capture.backfill(
            self.project, self.scan_id, priority_only=True)
        self.assertEqual(stats["candidates"], 1)
        rows = db.list_endpoint_capture_candidates(self.project.db_path)
        self.assertEqual([row["path"] for row in rows], ["/nothing-special"])

    def test_second_backfill_does_not_fetch_again(self):
        self.add("/.git/config")
        calls = []

        def fake_capture(project, session, lines, row, scan_id=None):
            calls.append(row["id"])
            return {"status": "captured", "url": ""}

        with patch.object(endpoint_capture, "_capture_row", fake_capture):
            first = endpoint_capture.backfill(self.project, self.scan_id)
            second = endpoint_capture.backfill(self.project, self.scan_id)
        self.assertEqual(first["captured"], 1)
        self.assertEqual(second["candidates"], 0)
        self.assertEqual(len(calls), 1)


if __name__ == "__main__":
    unittest.main()
