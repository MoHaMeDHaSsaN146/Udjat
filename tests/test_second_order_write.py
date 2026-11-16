"""Second-order canary write: one bounded POST, then read-only sink GETs.

The fake transport below records the generated canary from the POST body and
returns it from a DIFFERENT discovered endpoint. That is the whole contract:
the value is not in any sink request URL, so a hit proves storage (or an
application-side log) rather than a reflected echo.
"""

import json
import urllib.parse
import unittest
from unittest.mock import patch

from app import checks, db
from test_regressions import ProjectCase


class _Flow:
    def __init__(self, sink_body="<p>nothing here</p>", post_code=302):
        self.sink_body = sink_body
        self.post_code = post_code
        self.calls = []
        self.post_data = None
        self.canary = None

    def __call__(self, method, url, **kw):
        self.calls.append((method, url))
        capture = kw.get("capture")
        if capture is not None:
            capture.append(checks.HTTPExchange(f"{method} {url}", "HTTP 200\n\n"))
        if method == "GET" and urllib.parse.urlsplit(url).path == "/profile":
            return (200, {"content-type": "text/html"},
                    "<html><form method='post' action='/profile'>"
                    "<input name='bio'>"
                    "<input type='hidden' name='csrf' value='token-1'>"
                    "<button name='save' value='1'>Save</button>"
                    "</form></html>")
        if method == "POST":
            body = kw.get("body") or b""
            self.post_data = dict(urllib.parse.parse_qsl(body.decode()))
            self.canary = self.post_data.get("bio", "")
            return (self.post_code, {"location": "/profile"}, "")
        if method == "GET":
            if self.canary:
                return (200, {"content-type": "text/html"},
                        self.sink_body.replace("{{canary}}", self.canary))
            return (200, {"content-type": "text/html"}, self.sink_body)
        return (404, {}, "")


class SecondOrderWriteTests(ProjectCase):
    def setUp(self):
        super().setUp()
        self.scan_id = db.create_scan(self.project.db_path)
        self.host_id = db.upsert_host(
            self.project.db_path, "example.test", "example.test",
            self.scan_id, is_root=True)
        db.add_endpoint(
            self.project.db_path, self.host_id, "/display", self.scan_id,
            source="crawler", method="GET",
            url="http://example.test/display")
        self.finding = {
            "hostname": "example.test",
            "endpoint_path": "/profile",
            "raw_json": json.dumps({"host": "example.test",
                                    "path": "/profile",
                                    "param": "bio"}),
            "scan_id": self.scan_id,
        }

    def _run(self, flow, **over):
        inputs = {"mode": "write", "url": "http://example.test/profile",
                  "field": "bio", "confirm": "on"}
        inputs.update(over)
        with patch.object(checks, "_http", side_effect=flow), \
                patch.object(checks, "_bound_session_cookie",
                             return_value="SID=active"):
            return checks.check_second_order_sink(self.finding, inputs,
                                                  self.project)

    def test_one_write_is_followed_by_a_raw_hit_on_a_different_sink(self):
        flow = _Flow(sink_body="<p>{{canary}}</p>")
        result = self._run(flow)
        self.assertEqual(result.verdict, "confirmed")
        self.assertIn("discovered sink", result.summary)
        self.assertEqual([method for method, _ in flow.calls].count("POST"), 1)
        self.assertRegex(flow.canary, r"^udjat-so-[0-9a-f]{12}$")
        self.assertEqual(flow.post_data["csrf"], "token-1")
        self.assertEqual(flow.post_data["save"], "1")
        self.assertIn("/display", [urllib.parse.urlsplit(url).path
                                   for method, url in flow.calls
                                   if method == "GET"])
        self.assertNotIn(flow.canary, " ".join(
            url for method, url in flow.calls if method == "GET"))
        self.assertNotIn(flow.canary, result.evidence)

    def test_the_observed_email_type_shapes_the_canary(self):
        flow = _Flow(sink_body="<p>{{canary}}</p>")
        def email_form(method, url, **kw):
            if method == "GET" and urllib.parse.urlsplit(url).path == "/profile":
                flow.calls.append((method, url))
                return (200, {"content-type": "text/html"},
                        "<form method='post' action='/profile'>"
                        "<input type='email' name='bio'></form>")
            return flow(method, url, **kw)
        result = self._run(email_form)
        self.assertEqual(result.verdict, "confirmed")
        self.assertTrue(flow.canary.startswith("udjat-so-"))
        self.assertTrue(flow.canary.endswith("@example.invalid"))

    def test_an_accepted_write_with_no_sink_hit_is_inconclusive(self):
        result = self._run(_Flow(sink_body="<p>no stored value</p>"))
        self.assertEqual(result.verdict, "inconclusive")
        self.assertIn("did not reappear", result.summary)

    def test_a_rejected_write_never_scans_sinks(self):
        flow = _Flow(post_code=403)
        result = self._run(flow)
        self.assertEqual(result.verdict, "inconclusive")
        self.assertIn("not accepted", result.summary)
        self.assertEqual([method for method, _ in flow.calls].count("GET"), 1)

    def test_an_application_failure_envelope_never_scans_sinks(self):
        for body in ('{"success":false}', '{"lessonCompleted":false, '
                     '"feedback":"JsonParseException"}'):
            flow = _Flow()
            def failed(method, url, **kw):
                if method == "POST":
                    flow.calls.append((method, url))
                    return (200, {"content-type": "application/json"}, body)
                return flow(method, url, **kw)
            result = self._run(failed)
            self.assertEqual(result.verdict, "inconclusive", body)
            self.assertIn("rejected by the application", result.summary)
            self.assertIn("app_rejected=true", result.evidence)
            self.assertEqual([m for m, _ in flow.calls], ["GET", "POST"])

    def test_a_mutation_gate_refusal_is_an_error(self):
        flow = _Flow()
        def gated(method, url, **kw):
            if method == "POST":
                raise PermissionError("policy ask")
            return flow(method, url, **kw)
        result = self._run(gated)
        self.assertEqual(result.verdict, "error")
        self.assertIn("mutation gate refused", result.summary)

    def test_confirm_is_mandatory(self):
        flow = _Flow()
        result = self._run(flow, confirm="")
        self.assertEqual(result.verdict, "error")
        self.assertIn("second confirmation", result.summary)
        self.assertEqual(flow.calls, [])

    def test_a_credential_or_token_field_is_refused(self):
        for field in ("password", "api_token", "csrf_token", "user_secret"):
            flow = _Flow()
            result = self._run(flow, field=field)
            self.assertEqual(result.verdict, "error", field)
            self.assertIn("credential/token field", result.summary)
            self.assertEqual(flow.calls, [])

    def test_an_auth_question_field_is_refused_before_any_request(self):
        for field in ("secQuestion0", "security_answer", "otp_code"):
            flow = _Flow()
            result = self._run(flow, field=field)
            self.assertEqual(result.verdict, "error", field)
            self.assertIn("authentication question", result.summary)
            self.assertEqual(flow.calls, [], field)

    def test_progress_and_non_content_fields_are_refused(self):
        for field in ("flag", "successMessage", "confirmFlagVal", "number",
                      "stars", "secretText"):
            flow = _Flow()
            result = self._run(flow, field=field)
            self.assertEqual(result.verdict, "error", field)
            self.assertEqual(flow.calls, [], field)

    def test_a_validation_action_is_refused_before_the_form_get(self):
        flow = _Flow()
        result = self._run(
            flow, url="http://example.test/BypassRestrictions/frontendValidation",
            field="message")
        self.assertEqual(result.verdict, "error")
        self.assertIn("auth/validation", result.summary)
        self.assertEqual(flow.calls, [])

    def test_an_auth_form_action_is_refused_before_the_post(self):
        flow = _Flow()
        def auth_form(method, url, **kw):
            if method == "GET":
                flow.calls.append((method, url))
                return (200, {"content-type": "text/html"},
                        "<form method='post' action='/auth/verify-account'>"
                        "<input name='bio'></form>")
            return flow(method, url, **kw)
        result = self._run(auth_form)
        self.assertEqual(result.verdict, "error")
        self.assertIn("auth/validation", result.summary)
        self.assertEqual([method for method, _ in flow.calls], ["GET"])

    def test_an_explicit_sink_on_another_service_is_refused_after_the_write(self):
        flow = _Flow(sink_body="<p>{{canary}}</p>")
        result = self._run(flow, sinks="http://foreign.test/display")
        self.assertEqual(result.verdict, "inconclusive")
        self.assertIn("sink selection failed", result.summary)

    def test_auto_checks_cannot_invent_the_required_mode(self):
        from app import auto_checks
        match = {"finding_value": "http://example.test/profile",
                 "hostname": "example.test", "endpoint_path": "/profile",
                 "raw_json": json.dumps({"host": "example.test",
                                         "path": "/profile",
                                         "param": "bio"})}
        inputs, why = auto_checks.inputs_for(
            "second-order-injection-candidate", match, None)
        self.assertIsNone(inputs)
        self.assertIn("missing required input", why)


if __name__ == "__main__":
    unittest.main()