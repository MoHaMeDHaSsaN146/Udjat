"""G-16: a robots.txt is a finding for what it DISALLOWS, not for existing.

Measured on testaspnet.vulnweb.com 2026-10-30: the file is 13 bytes
("User-agent: *") and `robots-sensitive-path-disclosure-scan` fired anyway,
twice, because the only structural token it could offer was the filename. The
draft's own steps say the confirmation is a sensitive path INSIDE the file.

The engine phase is offline by design (no bridge does network I/O), so the
content has to be recorded at capture time. It now is, and the matcher emits
`robots-sensitive:<path>` from it for a closed vocabulary of sensitive names.
"""

import json
import sys
import unittest
from pathlib import Path
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from app import playbook_engine as pe  # noqa: E402
from app.crawl_modes import robots_directives  # noqa: E402
from test_regressions import ProjectCase  # noqa: E402

ROBOTS = "robots-sensitive-path-disclosure-scan"


def finding(fid: int, directives, path="/robots.txt") -> dict:
    return {
        "id": fid, "hostname": "target.test", "kind": "endpoint",
        "value": "target.test" + path, "endpoint_path": path,
        "raw_json": json.dumps({"response": {"anon": {
            "status": 200, "content_type": "text/plain",
            "final_url": "http://target.test" + path,
            "headers": {}, "cookies": [], "forms": [],
            "robots": list(directives),
        }}}),
    }


class DirectiveParsingTests(unittest.TestCase):
    def test_disallow_and_allow_are_collected(self):
        body = b"User-agent: *\nDisallow: /admin\nAllow: /public\nDisallow: /backup\n"
        self.assertEqual(robots_directives(body, "http://t/robots.txt"),
                         ["/admin", "/public", "/backup"])

    def test_a_file_with_no_directives_yields_nothing(self):
        # The exact testaspnet case: 13 bytes, one User-agent line.
        self.assertEqual(robots_directives(b"User-agent: *", "http://t/robots.txt"), [])

    def test_comments_and_blank_lines_are_ignored(self):
        body = b"# a comment\n\nDisallow: /x\n"
        self.assertEqual(robots_directives(body, "http://t/robots.txt"), ["/x"])

    def test_a_non_robots_url_yields_nothing(self):
        self.assertEqual(robots_directives(b"Disallow: /admin", "http://t/other.txt"), [])

    def test_the_list_is_capped(self):
        body = "\n".join(f"Disallow: /p{i}" for i in range(50)).encode()
        self.assertEqual(len(robots_directives(body, "http://t/robots.txt")), 20)


class RobotsEvidenceTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.pbs = {pb.id: pb for pb in pe.load_playbooks()}

    def tokens(self, directives):
        return pe._response_tokens(finding(1, directives))

    def test_a_sensitive_path_emits_a_token(self):
        toks = self.tokens(["/admin"])
        self.assertIn("robots-sensitive:admin", toks)
        self.assertEqual(toks["robots-sensitive:admin"][1], "robots")

    def test_an_ordinary_path_emits_nothing(self):
        self.assertEqual([t for t in self.tokens(["/search", "/cart", "/print"])
                          if t.startswith("robots-sensitive:")], [])

    def test_no_directives_emit_nothing(self):
        self.assertEqual([t for t in self.tokens([])
                          if t.startswith("robots-sensitive:")], [])

    def suggested(self, directives):
        return {s.playbook_id for s in
                pe.match_all(list(self.pbs.values()), [finding(2, directives)])}

    def test_the_draft_fires_on_a_sensitive_disallow(self):
        self.assertIn(ROBOTS, self.suggested(["/admin"]))

    def test_the_draft_stays_quiet_on_an_empty_robots(self):
        self.assertNotIn(ROBOTS, self.suggested([]))

    def test_the_draft_stays_quiet_on_ordinary_paths(self):
        self.assertNotIn(ROBOTS, self.suggested(["/search", "/cart"]))


if __name__ == "__main__":
    unittest.main()


class CacheEvidenceTests(unittest.TestCase):
    """G-21: cache poisoning needs a shared cache, not a reachable page."""

    @classmethod
    def setUpClass(cls):
        cls.pbs = {pb.id: pb for pb in pe.load_playbooks()}

    def finding(self, fid, headers):
        f = finding(fid, [], path="/")
        data = json.loads(f["raw_json"])
        data["response"]["anon"]["headers"] = headers
        f["raw_json"] = json.dumps(data)
        return f

    def test_a_cache_hit_is_evidence(self):
        toks = pe._response_tokens(self.finding(1, {"x-cache": "HIT"}))
        self.assertIn("cache:hit", toks)
        self.assertEqual(toks["cache:hit"][1], "cache")

    def test_a_private_response_without_a_cache_is_not(self):
        # The exact testaspnet shape: Cache-Control: private, no CDN header.
        toks = pe._response_tokens(self.finding(2, {"cache-control": "private"}))
        self.assertNotIn("cache:hit", toks)

    def test_a_public_policy_alone_is_not_enough(self):
        # The draft says so explicitly: "Age or a public/s-maxage policy alone
        # is not sufficient".
        toks = pe._response_tokens(self.finding(
            3, {"cache-control": "public, max-age=60"}))
        self.assertNotIn("cache:hit", toks)

    def suggested(self, headers):
        return {s.playbook_id for s in
                pe.match_all(list(self.pbs.values()), [self.finding(4, headers)])}

    def test_the_draft_does_not_fire_without_a_hit(self):
        self.assertNotIn("cache-poisoning-probe",
                         self.suggested({"cache-control": "private"}))

    def test_the_draft_fires_when_a_cache_served_the_page(self):
        self.assertIn("cache-poisoning-probe", self.suggested({"x-cache": "HIT"}))


if __name__ == "__main__":
    unittest.main()


class AspNetVersionEvidenceTests(unittest.TestCase):
    """G-18: the version a header states is evidence; a neighbour is not."""

    def test_the_header_is_recorded_with_its_source(self):
        from app.collectors import tech_fingerprint
        out = tech_fingerprint._version_header_findings(
            "t.test", {"x-aspnet-version": "2.0.50727"})
        self.assertEqual(len(out), 1)
        self.assertIn("2.0.50727", out[0].value)
        payload = json.loads(out[0].raw_json)
        self.assertEqual(payload["source"], "x-aspnet-version")

    def test_the_mvc_header_is_recorded_separately(self):
        from app.collectors import tech_fingerprint
        out = tech_fingerprint._version_header_findings(
            "t.test", {"x-aspnetmvc-version": "5.2"})
        self.assertEqual(json.loads(out[0].raw_json)["source"], "x-aspnetmvc-version")

    def test_no_header_produces_no_finding(self):
        # The MVC draft must stay quiet when the header is absent, which is the
        # whole point of recording the header rather than the product word.
        from app.collectors import tech_fingerprint
        self.assertEqual(
            tech_fingerprint._version_header_findings("t.test", {"server": "IIS"}), [])


class ParamDiscoveryDeadlineTests(ProjectCase):
    """G-15: the run deadline must fire on ONE host with many paths."""

    def test_the_deadline_is_checked_inside_the_path_loop(self):
        from app import db
        from app.collectors import param_discovery as pd
        scan_id = db.create_scan(self.project.db_path)
        host_id = db.upsert_host(self.project.db_path, "example.test",
                                 "example.test", scan_id, is_root=True)
        for path in ("/a", "/b", "/c"):
            db.add_endpoint(self.project.db_path, host_id, path, scan_id,
                            source="crawler",
                            url=f"http://example.test{path}")
        calls = []

        def fake_arjun(url, workdir, tag, timeout=600):
            calls.append(url)
            return ["q"]

        # monotonic: 0 at start, then far past the deadline on the first path.
        ticks = iter([0.0, 0.0, 5.0, 5.0, 5.0, 5.0, 5.0, 5.0])

        with patch.object(pd, "_arjun", side_effect=fake_arjun), \
                patch.object(pd, "_get", return_value=(200, "", "")), \
                patch.object(pd, "RUN_DEADLINE", 1.0), \
                patch.object(pd.time, "monotonic", side_effect=lambda: next(ticks, 5.0)):
            findings = pd.run(self.project, self.root)
        self.assertEqual(calls, [], "the deadline must stop before probing a path")
        self.assertEqual(findings, [])


    def test_the_same_scenario_probes_when_the_deadline_allows_it(self):
        # Control for the test above: with a generous deadline the loop does
        # reach _arjun, so the assertion there is about the deadline and not
        # about a harness that never runs.
        from app import db
        from app.collectors import param_discovery as pd
        scan_id = db.create_scan(self.project.db_path)
        host_id = db.upsert_host(self.project.db_path, "example.test",
                                 "example.test", scan_id, is_root=True)
        db.add_endpoint(self.project.db_path, host_id, "/a", scan_id,
                        source="crawler", url="http://example.test/a")
        calls = []

        def fake_arjun(url, workdir, tag, timeout=600):
            calls.append(url)
            return ["q"]

        with patch.object(pd, "_arjun", side_effect=fake_arjun), \
                patch.object(pd, "_get", return_value=(200, "", "")), \
                patch.object(pd, "RUN_DEADLINE", 10_000.0):
            pd.run(self.project, self.root)
        self.assertTrue(calls)

    def test_the_arjun_timeout_is_bounded_by_what_is_left(self):
        from app.collectors import param_discovery as pd
        seen = {}

        def fake_run(cmd, timeout=None):
            seen["timeout"] = timeout
            return type("R", (), {"missing_binary": True, "returncode": 1,
                                  "timed_out": False})()

        # The admission gate is a separate property (test_collector_preflight):
        # this test is only about the timeout handed to a call that does run.
        with patch.object(pd._shell, "budget_blocked", return_value=False),                 patch.object(pd._shell, "run", side_effect=fake_run):
            pd._arjun("http://t/x", self.root, "0", timeout=42.0)
        self.assertEqual(seen["timeout"], 42.0)


class WebConfigEvidenceTests(unittest.TestCase):
    """G-12 remainder: a 404 for /web.config is not an exposure."""

    @classmethod
    def setUpClass(cls):
        cls.pbs = {pb.id: pb for pb in pe.load_playbooks()}

    def finding(self, fid, status, formats=(), path="/web.config",
                content_type="text/html"):
        return {
            "id": fid, "hostname": "t.test", "kind": "endpoint",
            "value": "t.test" + path, "endpoint_path": path,
            "raw_json": json.dumps({"response": {"anon": {
                "status": status, "content_type": content_type,
                "final_url": "http://t.test" + path,
                "headers": {}, "cookies": [], "forms": [],
                "formats": list(formats),
            }}}),
        }

    def suggested(self, status, formats=(), content_type="text/html"):
        return {s.playbook_id for s in
                pe.match_all(list(self.pbs.values()),
                             [self.finding(1, status, formats,
                                           content_type=content_type)])}

    def test_a_404_is_not_an_exposure(self):
        self.assertNotIn("iis-web-config-file-exposure", self.suggested(404))

    def test_a_200_without_the_web_config_grammar_is_not_an_exposure(self):
        self.assertNotIn("iis-web-config-file-exposure",
                         self.suggested(200, ["html-page"]))

    def test_a_served_web_config_is_an_exposure(self):
        # The iis draft and broad-web-config-served claim the same thing; with
        # the format required, the broader draft is the one that fires on a
        # real exposure. Asserting the capability, not the id, is what matters
        # here: the operator still gets a web.config suggestion.
        # A served .config is a machine document: IIS sends it as text/plain
        # (or XML), never as an HTML page. The non-HTML guard rejects the
        # format on text/html because that is the signature of a copied sample.
        fired = self.suggested(200, ["web-config"], content_type="text/plain")
        self.assertTrue(fired & {"iis-web-config-file-exposure",
                                 "broad-web-config-served"}, fired)


class TechRefusalTests(ProjectCase):
    """A budget refusal must not look like "this host has no tech"."""

    def test_a_refusal_surfaces_instead_of_a_silent_zero(self):
        from app import db
        from app.collectors import tech_fingerprint
        scan_id = db.create_scan(self.project.db_path)
        db.upsert_host(self.project.db_path, "example.test", "example.test",
                       scan_id, is_root=True)
        with patch.object(tech_fingerprint, "_via_httpx_td", return_value=None), \
                patch.object(tech_fingerprint, "_probe",
                             side_effect=PermissionError("per-job request cap")):
            with self.assertRaises(PermissionError):
                tech_fingerprint.run(self.project, self.root)


class CaptureErrorSummaryTests(unittest.TestCase):
    """G-27: the reason a capture failed must reach the summary."""

    def test_the_reason_is_aggregated_not_discarded(self):
        from app import crawl_modes
        rows = [
            {"host": "h", "path": "/a", "classification": "unreachable",
             "anon": {"error": "URLError",
                      "error_detail": "[Errno 111] Connection refused"}},
            {"host": "h", "path": "/b", "classification": "unreachable",
             "anon": {"error": "URLError",
                      "error_detail": "[Errno 111] Connection refused"}},
            {"host": "h", "path": "/c", "classification": "unreachable",
             "anon": {"error": "URLError",
                      "error_detail": "timed out"}},
        ]
        out = crawl_modes.summary(rows)
        self.assertEqual(out["by_error"],
                         {"[Errno 111] Connection refused": 2, "timed out": 1})

    def test_a_clean_run_has_no_error_section(self):
        from app import crawl_modes
        out = crawl_modes.summary([
            {"host": "h", "path": "/a", "classification": "same",
             "anon": {"status": 200}, "auth": {"status": 200}}])
        self.assertNotIn("by_error", out)


class CaptureExactlyOnceTests(ProjectCase):
    """G-29: the capture is reserved once per ENDPOINT, not once per scan.

    That is deliberate (one fetch, not one per rediscovery), and it has a cost
    this test makes explicit: a later scan reuses the first scan's evidence and
    the row keeps its original scan_id. Changing it is a schema decision, so
    the behaviour is pinned here rather than changed quietly.
    """

    def _endpoint(self):
        from app import db
        scan_id = db.create_scan(self.project.db_path)
        host_id = db.upsert_host(self.project.db_path, "example.test",
                                 "example.test", scan_id, is_root=True)
        db.add_endpoint(self.project.db_path, host_id, "/a", scan_id,
                        source="crawler", url="http://example.test/a")
        import sqlite3
        conn = sqlite3.connect(self.project.db_path)
        try:
            endpoint_id = conn.execute(
                "SELECT id FROM endpoints WHERE path='/a'").fetchone()[0]
        finally:
            conn.close()
        return scan_id, endpoint_id

    def test_a_second_scan_does_not_re_reserve_it(self):
        from app import db
        first_scan, endpoint_id = self._endpoint()
        self.assertTrue(db.queue_endpoint_capture(
            self.project.db_path, endpoint_id, first_scan,
            "example.test", "/a", "http://example.test/a"))
        db.finish_endpoint_capture(self.project.db_path, endpoint_id,
                                   "captured", anon={"status": 200})
        second_scan = db.create_scan(self.project.db_path)
        self.assertFalse(db.queue_endpoint_capture(
            self.project.db_path, endpoint_id, second_scan,
            "example.test", "/a", "http://example.test/a"),
            "a rediscovery must not cost a second fetch")
        row = db.endpoint_captures(self.project.db_path, [endpoint_id])[endpoint_id]
        self.assertEqual(row["status"], "captured")
        self.assertEqual(row["scan_id"], first_scan,
                         "the row still points at the scan that captured it")


class CaptureTtlTests(ProjectCase):
    """G-29, decided: a capture older than the TTL is taken again.

    The row keeps its identity (PK on endpoint_id) but moves to the current
    scan with status pending and the previous observation cleared — a fresh
    status next to a stale observation is worse than no observation.
    """

    def _age_capture(self, endpoint_id: int, seconds_ago: float) -> None:
        from datetime import datetime, timedelta, timezone
        import sqlite3
        stamp = (datetime.now(timezone.utc)
                 - timedelta(seconds=seconds_ago)).isoformat()
        conn = sqlite3.connect(self.project.db_path)
        try:
            conn.execute("UPDATE endpoint_captures SET captured_at=? "
                         "WHERE endpoint_id=?", (stamp, endpoint_id))
            conn.commit()
        finally:
            conn.close()

    def _capture(self, scan_id):
        from app import db
        host_id = db.upsert_host(self.project.db_path, "example.test",
                                 "example.test", scan_id, is_root=True)
        db.add_endpoint(self.project.db_path, host_id, "/a", scan_id,
                        source="crawler", url="http://example.test/a")
        import sqlite3
        conn = sqlite3.connect(self.project.db_path)
        try:
            return conn.execute("SELECT id FROM endpoints WHERE path='/a'").fetchone()[0]
        finally:
            conn.close()

    def test_an_expired_capture_is_taken_again(self):
        from app import db
        first = db.create_scan(self.project.db_path)
        endpoint_id = self._capture(first)
        db.queue_endpoint_capture(self.project.db_path, endpoint_id, first,
                                  "example.test", "/a", "http://example.test/a")
        db.finish_endpoint_capture(self.project.db_path, endpoint_id,
                                   "captured", classification="same",
                                   anon={"status": 200}, auth={"status": 200})
        self._age_capture(endpoint_id, 8 * 24 * 3600)      # past the 7-day TTL
        second = db.create_scan(self.project.db_path)
        self.assertTrue(db.queue_endpoint_capture(
            self.project.db_path, endpoint_id, second,
            "example.test", "/a", "http://example.test/a"))
        row = db.endpoint_captures(self.project.db_path, [endpoint_id])[endpoint_id]
        self.assertEqual(row["status"], "pending")
        self.assertEqual(row["scan_id"], second)
        self.assertIsNone(row["anon_json"], "a stale observation must not survive")
        self.assertIsNone(row["classification"])

    def test_a_pending_capture_is_never_re_reserved(self):
        from app import db
        first = db.create_scan(self.project.db_path)
        endpoint_id = self._capture(first)
        self.assertTrue(db.queue_endpoint_capture(
            self.project.db_path, endpoint_id, first,
            "example.test", "/a", "http://example.test/a"))
        self._age_capture(endpoint_id, 30 * 24 * 3600)
        self.assertFalse(db.queue_endpoint_capture(
            self.project.db_path, endpoint_id, first,
            "example.test", "/a", "http://example.test/a", ttl_seconds=0),
            "an in-flight capture must not be handed to a second worker")

    def test_a_zero_ttl_refreshes_a_finished_capture(self):
        from app import db
        first = db.create_scan(self.project.db_path)
        endpoint_id = self._capture(first)
        db.queue_endpoint_capture(self.project.db_path, endpoint_id, first,
                                  "example.test", "/a", "http://example.test/a")
        db.finish_endpoint_capture(self.project.db_path, endpoint_id, "captured")
        self.assertTrue(db.queue_endpoint_capture(
            self.project.db_path, endpoint_id, first,
            "example.test", "/a", "http://example.test/a", ttl_seconds=0))


class CaptureProtocolErrorTests(ProjectCase):
    """A malformed HTTP response is a capture failure, not a collector crash.

    Measured 2026-11-01 on demo.testfire.net: crawl_modes died with
    BadStatusLine and took the whole collector with it, because
    http.client.HTTPException is not an OSError and slipped past capture()'s
    except clause.
    """

    def test_a_bad_status_line_becomes_an_error_row(self):
        import http.client
        from unittest.mock import patch
        from app import crawl_modes, scope
        with patch.object(scope, 'urlopen',
                          side_effect=http.client.BadStatusLine('garbage')):
            row = crawl_modes.capture('http://example.test/a', auth=False,
                                      project=self.project)
        self.assertIn('error', row)
        self.assertEqual(row['error'], 'BadStatusLine')
        self.assertTrue(row.get('error_detail'), row)


class ParamMinerFailureTests(ProjectCase):
    """A probe that got no response is not evidence that a param is absent.

    Measured 2026-11-01: demo.testfire.net returned 0 discovered params on
    three scans and the scan said nothing about why. PermissionError (a budget
    refusal) is an OSError, so it looked exactly like a dead connection, and
    both looked exactly like "not reflected".
    """

    def test_a_refused_probe_is_reported_not_counted_as_absence(self):
        import threading
        from unittest.mock import patch
        from app.collectors import param_discovery as pd
        with patch.object(pd, '_get',
                          return_value=(-1, '', 'refused: per-job request cap')):
            confirmed, failures = pd._miner('http://example.test', '/a',
                                            ['q', 'id'], [10], threading.Lock())
        self.assertEqual(confirmed, [])
        self.assertEqual(len(failures), 2)
        self.assertIn('refused', failures[0])

    def test_a_reflected_marker_is_still_confirmed(self):
        import threading
        from unittest.mock import patch
        from app.collectors import param_discovery as pd
        seen = {}

        def fake_get(url):
            seen['url'] = url
            name = url.rsplit('=', 1)[-1].replace(pd.CANARY + '-', '')
            return 200, f'<p>{pd.CANARY}-{name}</p>', ''

        with patch.object(pd, '_get', side_effect=fake_get):
            confirmed, failures = pd._miner('http://example.test', '/a',
                                            ['q'], [10], threading.Lock())
        self.assertEqual(confirmed, ['q'])
        self.assertEqual(failures, [])
