"""A-17: SSRF/XXE OAST-assisted probes.

Acceptance under test: the SSRF basic path is a reflection approximation on a
reserved .invalid canary (zero external traffic); cloud-metadata ranges are
default-DENY behind an explicit opt-in; the OOB paths are double-gated
(approval + in-check oob_confirm with an active OAST session) and confirm
ONLY via a correlated oast_events row; XXE is external-DTD OOB only and
never sends file-read payloads.
"""

import unittest
import urllib.parse
from contextlib import closing
from unittest.mock import patch

from app import checks, db, oast
from test_regressions import ProjectCase

TOKEN = "a" * 33
CALLBACK = f"{TOKEN}.oast.test"


def _exchange(method, url):
    return checks.HTTPExchange(f"{method} {url}", f"HTTP 200\n\nok")


class _FakeHTTP:
    """URL-classified fake for checks._http; records every URL it was asked."""

    def __init__(self, probe_body="hello", probe_error=None,
                 metadata_body="ok", callback_body="ok"):
        self.calls = []
        self.probe_body = probe_body
        self.probe_error = probe_error
        self.metadata_body = metadata_body
        self.callback_body = callback_body

    def __call__(self, method, url, **kwargs):
        self.calls.append(url)
        capture = kwargs.get("capture")
        if capture is not None:
            capture.append(_exchange(method, url))
        if ".invalid" in url:
            if self.probe_error is not None:
                raise self.probe_error
            qs = urllib.parse.parse_qs(urllib.parse.urlsplit(url).query)
            injected = (qs.get("url") or [""])[0]
            canary = urllib.parse.urlsplit(injected).hostname or ""
            return 200, {}, self.probe_body.replace("CANARY", canary)
        if "oast.test" in url:
            return 200, {}, self.callback_body
        if "169.254" in url or "metadata.google" in url:
            return 200, {}, self.metadata_body
        return 200, {}, "hello"

    def hit_metadata(self):
        return any("169.254" in u or "metadata.google" in u for u in self.calls)

    def xml_bodies(self):
        return [c for c in self.calls if c]


class SSRFProbeTests(ProjectCase):
    """A-17 ssrf-oob-probe: reflection gate, metadata opt-in, OOB double-gate."""

    def setUp(self):
        super().setUp()
        self.scan_id = db.create_scan(self.project.db_path)

    def _finding(self, scan_id="auto"):
        return {
            "hostname": "example.test", "endpoint_path": "/proxy",
            "category": "INPVAL", "kind": "discovered_param",
            "value": "example.test/proxy ? url",
            "raw_json": '{"host": "example.test", "path": "/proxy", "param": "url"}',
            "scan_id": self.scan_id if scan_id == "auto" else scan_id,
        }

    def _inputs(self, **kw):
        base = {"url": "http://example.test/proxy?url=x", "param": "url"}
        base.update(kw)
        return base

    def _run(self, fake, inputs, finding=None):
        with patch.object(checks, "_http", side_effect=fake):
            return checks.check_ssrf_probe(finding or self._finding(), inputs,
                                           self.project)

    def test_no_signal_is_not_found_and_metadata_stays_default_deny(self):
        fake = _FakeHTTP()
        result = self._run(fake, self._inputs())
        self.assertEqual(result.verdict, "not_found")
        self.assertIn("default-DENY", result.evidence)
        self.assertFalse(fake.hit_metadata())

    def test_canary_reflection_signal_is_inconclusive_and_flags_oast(self):
        fake = _FakeHTTP(probe_body="upstream fetch of CANARY failed")
        result = self._run(fake, self._inputs())
        self.assertEqual(result.verdict, "inconclusive")
        self.assertIn("udjat-ssrf-", result.evidence)
        self.assertIn("OAST", result.summary)

    def test_probe_transport_failure_after_clean_baseline_is_signal(self):
        fake = _FakeHTTP(probe_error=OSError("connection reset"))
        result = self._run(fake, self._inputs())
        self.assertEqual(result.verdict, "inconclusive")
        self.assertIn("probe request failed", result.evidence)

    def test_metadata_marker_confirms_only_after_explicit_opt_in(self):
        fake = _FakeHTTP(metadata_body="ami-id\ninstance-id\n")
        result = self._run(fake, self._inputs(allow_metadata="on"))
        self.assertEqual(result.verdict, "confirmed")
        self.assertIn("ami-id", result.summary)
        self.assertIn("opt-in", result.summary)
        self.assertTrue(fake.hit_metadata())

    def test_oob_confirm_without_session_is_an_error(self):
        fake = _FakeHTTP()
        result = self._run(fake, self._inputs(oob_confirm="on"))
        self.assertEqual(result.verdict, "error")
        self.assertIn("OAST session", result.summary)

    def test_oob_confirms_only_on_a_correlated_event(self):
        with closing(oast.connection(self.project)) as con, con:
            con.execute("INSERT INTO oast_events(id, token, protocol, timestamp, "
                        "status) VALUES('ev-1', ?, 'dns', "
                        "'2026-01-01T00:00:00Z', 'received')", (TOKEN,))
        fake = _FakeHTTP()
        probe = {"token": TOKEN, "callback": CALLBACK, "expires": 0.0}
        with patch("app.oast.new_probe", return_value=probe), \
                patch("app.oast.poll", return_value=None):
            result = self._run(
                fake, self._inputs(oob_confirm="on", oast_session="sess-1"))
        self.assertEqual(result.verdict, "confirmed")
        self.assertIn("correlated OAST callback", result.summary)
        self.assertIn(TOKEN, result.evidence)
        self.assertTrue(any("oast.test" in u for u in fake.calls))

    def test_oob_without_event_is_not_found_and_suggests_repolling(self):
        fake = _FakeHTTP()
        probe = {"token": TOKEN, "callback": CALLBACK, "expires": 0.0}
        with patch("app.oast.new_probe", return_value=probe), \
                patch("app.oast.poll", return_value=None), \
                patch.object(checks, "SSRF_OAST_DELAY", 0):
            result = self._run(
                fake, self._inputs(oob_confirm="on", oast_session="sess-1"))
        self.assertEqual(result.verdict, "not_found")
        self.assertIn("re-poll", result.summary)

    def test_oob_poll_failure_is_inconclusive_not_a_guess(self):
        fake = _FakeHTTP()
        probe = {"token": TOKEN, "callback": CALLBACK, "expires": 0.0}
        with patch("app.oast.new_probe", return_value=probe), \
                patch("app.oast.poll", side_effect=OSError("oast down")):
            result = self._run(
                fake, self._inputs(oob_confirm="on", oast_session="sess-1"))
        self.assertEqual(result.verdict, "inconclusive")
        self.assertIn("poll failed", result.summary)

    def test_oob_needs_a_scan_bound_match(self):
        fake = _FakeHTTP()
        probe = {"token": TOKEN, "callback": CALLBACK, "expires": 0.0}
        with patch("app.oast.new_probe", return_value=probe):
            result = self._run(
                fake, self._inputs(oob_confirm="on", oast_session="sess-1"),
                finding=self._finding(scan_id=None))
        self.assertEqual(result.verdict, "error")
        self.assertIn("scan-bound", result.summary)

    def test_out_of_scope_url_is_refused(self):
        fake = _FakeHTTP()
        result = self._run(
            fake, self._inputs(url="http://foreign.test/proxy?url=x"))
        self.assertEqual(result.verdict, "error")
        self.assertIn("scope refusal", result.summary)


class XXEProbeTests(ProjectCase):
    """A-17 xxe-oob-probe: fully double-gated, external-DTD marker only."""

    def _finding(self):
        return {"hostname": "example.test", "endpoint_path": "/xml",
                "category": "INPVAL", "kind": "endpoint",
                "value": "example.test/xml",
                "raw_json": "{}", "scan_id": db.create_scan(self.project.db_path)}

    def _run(self, fake, inputs):
        with patch.object(checks, "_http", side_effect=fake):
            return checks.check_xxe_probe(self._finding(), inputs,
                                          self.project)

    def test_double_gate_is_mandatory(self):
        fake = _FakeHTTP()
        result = self._run(fake, {"url": "http://example.test/xml",
                                  "oast_session": "sess-1"})
        self.assertEqual(result.verdict, "error")
        self.assertIn("OOB-only", result.summary)

    def test_confirms_on_event_and_sends_marker_dtd_only(self):
        with closing(oast.connection(self.project)) as con, con:
            con.execute("INSERT INTO oast_events(id, token, protocol, timestamp, "
                        "status) VALUES('ev-1', ?, 'dns', "
                        "'2026-01-01T00:00:00Z', 'received')", (TOKEN,))
        fake = _FakeHTTP()
        sent = {}

        def spy_http(method, url, **kwargs):
            if "oast.test" not in url:
                sent["body"] = kwargs.get("body", b"").decode()
                sent["headers"] = kwargs.get("headers", {})
                sent["method"] = method
            return fake(method, url, **kwargs)

        probe = {"token": TOKEN, "callback": CALLBACK, "expires": 0.0}
        with patch("app.oast.new_probe", return_value=probe), \
                patch("app.oast.poll", return_value=None), \
                patch.object(checks, "_http", side_effect=spy_http):
            result = checks.check_xxe_probe(
                self._finding(),
                {"url": "http://example.test/xml", "oast_session": "sess-1",
                 "oob_confirm": "on"},
                self.project)
        self.assertEqual(result.verdict, "confirmed")
        self.assertIn("correlated OAST callback", result.summary)
        self.assertEqual(sent["method"], "POST")
        self.assertIn("application/xml", sent["headers"].get("Content-Type", ""))
        self.assertIn("<!DOCTYPE", sent["body"])
        self.assertIn(CALLBACK, sent["body"])
        self.assertNotIn("file:", sent["body"])

    def test_no_event_is_not_found(self):
        fake = _FakeHTTP()
        probe = {"token": TOKEN, "callback": CALLBACK, "expires": 0.0}
        with patch("app.oast.new_probe", return_value=probe), \
                patch("app.oast.poll", return_value=None), \
                patch.object(checks, "SSRF_OAST_DELAY", 0):
            result = self._run(
                fake, {"url": "http://example.test/xml",
                       "oast_session": "sess-1", "oob_confirm": "on"})
        self.assertEqual(result.verdict, "not_found")
        self.assertIn("re-poll", result.summary)


class SSRFXXEWiringTests(ProjectCase):
    """A-17: registry, whitelist and playbook-library wiring."""

    def test_registry_and_input_specs(self):
        for playbook_id in ("ssrf-oob-probe", "xxe-oob-probe"):
            self.assertTrue(checks.is_automated(playbook_id))
            self.assertFalse(checks.needs_second_confirmation(playbook_id))
            self.assertTrue(checks.needs_input(playbook_id))

    def test_whitelist_accepts_the_new_carriers(self):
        self.assertIsNone(checks._validate_inputs(
            "ssrf-oob-probe",
            {"url": "http://example.test/p?url=x", "param": "url",
             "oob_confirm": "on", "oast_session": "s-1",
             "allow_metadata": "on", "approved_by": "operator"}))
        # XXE's required double-gate checkbox is enforced by the whitelist.
        err = checks._validate_inputs(
            "xxe-oob-probe",
            {"url": "http://example.test/xml", "oast_session": "s-1"})
        self.assertIsNotNone(err)
        self.assertIn("second confirmation", err or "")
        self.assertIsNone(checks._validate_inputs(
            "xxe-oob-probe",
            {"url": "http://example.test/xml", "oast_session": "s-1",
             "oob_confirm": "on"}))

    def test_playbooks_ship_in_the_library(self):
        from app import playbook_engine
        ids = {pb.id for pb in playbook_engine.load_playbooks()}
        self.assertIn("ssrf-oob-probe", ids)
        self.assertIn("xxe-oob-probe", ids)

    def test_approve_form_renders_the_new_gates(self):
        import json as _json
        from fastapi.testclient import TestClient
        from app import web
        sid = db.create_scan(self.project.db_path)
        hid = db.upsert_host(self.project.db_path, "example.test",
                             "example.test", sid)
        raw = _json.dumps({"host": "example.test", "path": "/proxy",
                           "param": "url"})
        fid = db.add_finding(self.project.db_path, sid, hid, None, "INFO",
                             "discovered_param", "example.test/proxy ? url", raw)
        mid = db.add_match(self.project.db_path, fid, "ssrf-oob-probe",
                           "suggested")
        client = TestClient(web.app, base_url="http://localhost",
                            client=("127.0.0.1", 50009), follow_redirects=False)
        with patch.object(web, "get_project_or_404", return_value=self.project):
            page = client.get(f"/projects/x/suggestions/{mid}/approve")
        self.assertEqual(page.status_code, 200)
        self.assertIn('name="oob_confirm"', page.text)
        self.assertIn('name="allow_metadata"', page.text)
        self.assertIn('value="url"', page.text)  # A-26 prefill from raw_json


if __name__ == "__main__":
    unittest.main()


class SsrfTransportFailureTests(ProjectCase):
    """A failure on our side is not a fact about the target.

    The verdict was already `inconclusive`, but its sentence said "the target
    appears to consume the parameter as a URL" — an assertion about the target
    derived from a transport error in this process. A retry would have said
    nothing at all.
    """

    def setUp(self):
        super().setUp()
        self.scan_id = db.create_scan(self.project.db_path)

    def _run(self, fake):
        finding = {
            "id": 1, "hostname": "example.test", "kind": "discovered_param",
            "value": "example.test/proxy ? url",
            "raw_json": '{"host": "example.test", "path": "/proxy", "param": "url"}',
            "scan_id": self.scan_id,
        }
        inputs = {"url": "http://example.test/proxy?url=x", "param": "url"}
        with patch.object(checks, "_http", side_effect=fake):
            return checks.check_ssrf_probe(finding, inputs, self.project)

    def test_a_transport_failure_claims_nothing_about_the_target(self):
        result = self._run(_FakeHTTP(probe_error=OSError("connection reset")))
        self.assertEqual(result.verdict, "inconclusive")
        self.assertNotIn("appears to consume", result.summary)
        self.assertIn("transport level", result.summary)
        self.assertIn("probe request failed", result.evidence)

    def test_a_reflection_signal_keeps_its_own_explanation(self):
        result = self._run(_FakeHTTP(probe_body="fetched CANARY"))
        self.assertEqual(result.verdict, "inconclusive")
        self.assertIn("appears to consume", result.summary)
