"""A-18: fuzz-hit class bridge + bounded lfi/path-traversal reflect probe.

Acceptance under test: lfi/xss/sqli fuzz hits reach their playbooks through
the class bridge even though keyword scoring alone leaves them at 0.000 vs
the 0.35 gate; the new lfi playbook's check is a bounded (4-request) dotdot
reflect probe that never requests real files and never echoes response
content, and it never claims confirmation.
"""

import unittest
import urllib.parse
from unittest.mock import patch

from app import checks, db, runtime
from app.fuzzer import runner
from test_regressions import ProjectCase

BLOCKED = "blocked: bad file name"


class _LfiHTTP:
    """Fake _http for the 4-request probe; classifies by decoded param value."""

    def __init__(self, delta_variant=None):
        self.calls = []
        self.delta_variant = delta_variant

    @staticmethod
    def _variant(url):
        value = urllib.parse.parse_qs(
            urllib.parse.urlsplit(url).query).get("file", [""])[0]
        low = value.lower()
        if low.startswith("%2e%2e/"):
            return "dotdot-dotencoded"
        if "%2f" in low or "..%2f" in low:
            return "dotdot-encoded"
        if ".." in value:
            return "dotdot"
        return "plain"

    def __call__(self, method, url, **kwargs):
        self.calls.append(url)
        capture = kwargs.get("capture")
        variant = self._variant(url)
        if capture is not None:
            capture.append(checks.HTTPExchange(
                f"{method} {url}", "HTTP 400\n\n" + BLOCKED))
        if variant == self.delta_variant:
            return 200, {}, "served a different body"
        return 400, {}, BLOCKED


class LfiTraversalProbeTests(ProjectCase):
    """A-18 check: bounded dotdot reflect probe semantics."""

    def _finding(self):
        return {"hostname": "example.test", "endpoint_path": "/download",
                "category": "INPVAL", "kind": "discovered_param",
                "value": "example.test/download ? file",
                "raw_json": "{}",
                "scan_id": db.create_scan(self.project.db_path)}

    def _inputs(self, **kw):
        base = {"url": "http://example.test/download?file=report.txt",
                "param": "file", "confirm": "on"}
        base.update(kw)
        return base

    def _run(self, fake, inputs):
        with patch.object(checks, "_http", side_effect=fake):
            return checks.check_lfi_traversal_probe(self._finding(), inputs,
                                                    self.project)

    def test_marker_only_and_bounded_at_four_requests(self):
        fake = _LfiHTTP()
        result = self._run(fake, self._inputs())
        self.assertEqual(len(fake.calls), 4)
        self.assertEqual(result.verdict, "not_found")
        self.assertIn("4 requests", result.evidence)
        self.assertIn("no traversal reflect signal", result.summary)
        self.assertNotIn(BLOCKED, result.evidence)  # bodies never echoed
        import re
        for url in fake.calls:
            value = urllib.parse.parse_qs(
                urllib.parse.urlsplit(url).query).get("file", [""])[0]
            self.assertIsNotNone(
                re.search(r"udjat-lfi-[0-9a-f]{8}\.marker", value), value)
            self.assertNotIn("passwd", url)  # never a real file

    def test_variant_delta_is_inconclusive_approximation_only(self):
        fake = _LfiHTTP(delta_variant="dotdot-encoded")
        result = self._run(fake, self._inputs())
        self.assertEqual(result.verdict, "inconclusive")
        self.assertIn("dotdot-encoded: status 200 vs 400", result.evidence)
        self.assertIn("approximate", result.summary)
        self.assertIn("no file content", result.summary)
        self.assertNotIn("served a different body", result.evidence)

    def test_confirm_is_mandatory(self):
        fake = _LfiHTTP()
        result = self._run(fake, self._inputs(confirm=""))
        self.assertEqual(result.verdict, "error")
        self.assertIn("second confirmation", result.summary)
        self.assertEqual(fake.calls, [])

    def test_out_of_scope_url_is_refused(self):
        fake = _LfiHTTP()
        result = self._run(fake, self._inputs(
            url="http://foreign.test/download?file=report.txt"))
        self.assertEqual(result.verdict, "error")
        self.assertIn("scope refusal", result.summary)

    def test_registry_whitelist_and_playbook(self):
        from app import playbook_engine
        self.assertTrue(checks.is_automated("lfi-traversal-probe"))
        fields = {f.name: f for f in checks.needs_input("lfi-traversal-probe")}
        self.assertTrue(fields["confirm"].required)
        self.assertEqual(fields["confirm"].kind, "checkbox")
        self.assertIsNone(checks._validate_inputs(
            "lfi-traversal-probe",
            {"url": "http://example.test/d?file=x", "param": "file",
             "confirm": "on"}))
        err = checks._validate_inputs(
            "lfi-traversal-probe",
            {"url": "http://example.test/d?file=x", "param": "file"})
        self.assertIn("second confirmation", err or "")
        ids = {pb.id for pb in playbook_engine.load_playbooks()}
        self.assertIn("lfi-traversal-probe", ids)


class FuzzClassBridgeTests(ProjectCase):
    """A-18 bridge: every vuln-class fuzz hit reaches its playbook."""

    def _bridge(self, target, lists, hits):
        with runtime.run_context(self.project):
            jid = runner.start_job(self.project, target, "single", lists,
                                   None, 20, "tester")
            job = db.get_fuzz_job(self.project.db_path, jid)
            n = runner._record_hits(self.project, job, hits, "python-fallback")
        return n

    def _playbook_ids(self):
        return [m["playbook_id"] for m in db.list_matches(self.project.db_path)]

    def test_lfi_hit_reaches_the_new_playbook(self):
        n = self._bridge(
            "http://example.test/download?file=FUZZ", ["lfi/lfi.txt"],
            [{"url": "http://example.test/download?file=../../etc/passwd",
              "status": 200, "length": 40, "payload": "../../etc/passwd",
              "evidence": "root:x:0:0:"}])
        self.assertGreaterEqual(n, 1)
        self.assertIn("lfi-traversal-probe", self._playbook_ids())
        rows = db.list_matches(self.project.db_path)
        row = next(m for m in rows
                   if m["playbook_id"] == "lfi-traversal-probe")
        self.assertEqual(row["status"], "suggested")  # never auto-executed
        # A content-signature hit is now admitted by the deterministic
        # signal-override rule (the live-signal replacement for the class
        # bridge when an anomaly is stored) — still suggestion-only.
        self.assertIn("[signal-override: fuzz-class-anomaly:lfi:content-signature]",
                      row["result"])

    def test_unshaped_payload_in_single_class_job_still_bridges(self):
        n = self._bridge(
            "http://example.test/download?file=FUZZ", ["lfi/lfi.txt"],
            [{"url": "http://example.test/download?file=customword",
              "status": 200, "length": 12, "payload": "customword"}])
        self.assertGreaterEqual(n, 1)
        self.assertIn("lfi-traversal-probe", self._playbook_ids())

    def test_xss_and_sqli_hits_map_to_their_playbooks(self):
        self._bridge(
            "http://example.test/search?q=FUZZ", ["xss/xss.txt"],
            [{"url": "http://example.test/search?q=<script>alert(1)",
              "status": 200, "length": 30,
              "payload": "<script>alert(1)</script>"}])
        self._bridge(
            "http://example.test/item?id=FUZZ", ["sqli/sqli.txt"],
            [{"url": "http://example.test/item?id=1%27%20or%201=1--",
              "status": 500, "length": 20, "payload": "1' or 1=1--"}])
        ids = self._playbook_ids()
        self.assertIn("dalfox-xss-probe", ids)
        self.assertIn("sqlmap-injection-probe", ids)

    def test_mixed_class_job_with_unshaped_payload_does_not_bridge(self):
        n = self._bridge(
            "http://example.test/s?p=FUZZ", ["xss/xss.txt", "sqli/sqli.txt"],
            [{"url": "http://example.test/s?p=plainword", "status": 200,
              "length": 10, "payload": "plainword"}])
        self.assertEqual(n, 0)
        for pid in runner.CLASS_PLAYBOOKS.values():
            self.assertNotIn(pid, self._playbook_ids())

    def test_dirs_hits_never_bridge(self):
        self._bridge(
            "http://example.test/FUZZ", ["dirs/dirs.txt"],
            [{"url": "http://example.test/admin", "status": 200,
              "length": 10, "payload": "admin"}])
        # A discovered /admin path may keyword-match an operator draft (that is
        # the review queue working). The bridge contract is narrower: a dirs
        # wordlist never maps a hit onto a fuzz-class (LFI/XSS/SQLi) playbook.
        for pid in runner.CLASS_PLAYBOOKS.values():
            self.assertNotIn(pid, self._playbook_ids())


if __name__ == "__main__":
    unittest.main()
