"""Offline regression tests for the WebGoat read-only probe harness.

These tests use a fake client and never contact a target. They prove that each
confirmed verdict requires the behavior evidence, not merely a marker or a
status code, and that the lab client refuses non-loopback targets and
state-changing methods.
"""
from __future__ import annotations

import json
import os
import tempfile
import unittest

from probe_readonly import (
    Client,
    load_cookie_header,
    probe_frame_protection,
    probe_idor,
    probe_java_deserialization,
    probe_sqli,
    probe_xss,
    redact_headers,
)


def response(body: str, status: int = 200, headers=None, method="GET",
             path="/WebGoat/test") -> dict:
    raw = body.encode()
    return {
        "method": method,
        "path": path,
        "status": status,
        "headers": headers or {},
        "body": body,
        "bytes": len(raw),
        "truncated": False,
        "sha256": "test-sha",
        "request_line": f"{method} {path}",
    }


class FakeClient:
    def __init__(self, responses):
        self.responses = list(responses)

    def _next(self):
        if not self.responses:
            raise AssertionError("unexpected request: fake response queue empty")
        return self.responses.pop(0)

    def get(self, path, headers=None):
        result = self._next()
        result["method"] = "GET"
        result["path"] = path
        return result

    def post_form(self, path, fields):
        result = self._next()
        result["method"] = "POST"
        result["path"] = path
        return result


class XssTests(unittest.TestCase):
    def test_confirmed_needs_raw_reflection_and_accepted_assignment(self):
        safe = response(
            json.dumps({"lessonCompleted": False,
                        "feedback": "safe",
                        "output": "card UDFSAFE42"}))
        attack = response(
            json.dumps({"lessonCompleted": True,
                        "feedback": "Congratulations",
                        "output": "card <script>alert(42)</script>4128"}))
        result = probe_xss(FakeClient([safe, attack]))
        self.assertEqual(result["status"], "confirmed")
        self.assertTrue(result["payload_reflected_raw"])

    def test_no_confirmation_without_the_alert_payload(self):
        safe = response(
            json.dumps({"lessonCompleted": False, "output": "UDFSAFE42"}))
        attack = response(
            json.dumps({"lessonCompleted": False, "output": "no marker"}))
        result = probe_xss(FakeClient([safe, attack]))
        self.assertEqual(result["status"], "not_found")


class SqliTests(unittest.TestCase):
    def test_confirmed_needs_more_rows_and_the_injected_query(self):
        baseline = response(
            json.dumps({"lessonCompleted": False, "output": "no rows"}),
            method="POST")
        attack = response(
            json.dumps({"lessonCompleted": True,
                        "feedback": "You have succeeded",
                        "output": "0 OR 1=1<br>101<br>102<br>103<br>"}),
            method="POST")
        result = probe_sqli(FakeClient([baseline, attack]))
        self.assertEqual(result["status"], "confirmed")
        self.assertGreater(result["attack_rows"], result["baseline_rows"])
        self.assertNotIn("CC_NUMBER", result["feedback"])

    def test_no_confirmation_when_the_field_does_not_change_rows(self):
        baseline = response(
            json.dumps({"lessonCompleted": False, "output": "no rows"}),
            method="POST")
        attack = response(
            json.dumps({"lessonCompleted": False, "output": "no rows"}),
            method="POST")
        result = probe_sqli(FakeClient([baseline, attack]))
        self.assertEqual(result["status"], "not_found")


class IdorTests(unittest.TestCase):
    def _client(self):
        login = response(json.dumps({"lessonCompleted": True}),
                         method="POST", path="/WebGoat/IDOR/login")
        own = response(json.dumps({"name": "Tom Cat", "userId": "2342384"}))
        other = response(json.dumps({
            "lessonCompleted": True,
            "output": "{role=3, color=brown, size=large, name=Buffalo Bill}",
        }))
        return FakeClient([login, own, other])

    def test_confirmed_when_a_distinct_profile_is_read(self):
        row, _ = probe_idor("cookie", client_factory=lambda _cookie: self._client())
        self.assertEqual(row["status"], "confirmed")
        self.assertEqual(row["target_name"], "Buffalo Bill")

    def test_not_confirmed_when_the_target_is_the_same_profile(self):
        login = response(json.dumps({"lessonCompleted": True}), method="POST")
        own = response(json.dumps({"name": "Tom Cat", "userId": "2342384"}))
        other = response(json.dumps({
            "lessonCompleted": False,
            "output": "{name=Tom Cat}",
        }))
        row, _ = probe_idor(
            "cookie",
            client_factory=lambda _cookie: FakeClient([login, own, other]))
        self.assertEqual(row["status"], "not_found")


class HeaderTests(unittest.TestCase):
    def test_frame_protection_requires_both_headers_absent(self):
        result = probe_frame_protection(
            FakeClient([response("<html>login</html>")]))
        self.assertEqual(result["status"], "confirmed")
        result = probe_frame_protection(FakeClient([response(
            "<html>login</html>", headers={"x-frame-options": "DENY"})]))
        self.assertEqual(result["status"], "not_found")

    def test_csp_frame_ancestors_is_not_claimed_missing(self):
        result = probe_frame_protection(FakeClient([response(
            "<html>login</html>",
            headers={"content-security-policy": "frame-ancestors 'none'"})]))
        self.assertEqual(result["status"], "not_found")


class JavaMarkerTests(unittest.TestCase):
    def test_java_marker_is_decoded_without_submitting_it(self):
        token = "rO0ABXQAVklmIHlvdSBkZXNlcmlhbGl6ZSBtZSBkb3du"
        result = probe_java_deserialization(
            FakeClient([response(f"<pre>{token}</pre>")]))
        self.assertEqual(result["status"], "observation")
        self.assertEqual(result["decoded"][0]["magic"], "aced")

    def test_random_base64_is_not_a_java_marker(self):
        result = probe_java_deserialization(
            FakeClient([response("<pre>SGVsbG8gd29ybGQ=</pre>")]))
        self.assertEqual(result["status"], "not_found")


class GuardTests(unittest.TestCase):
    def test_non_loopback_client_is_refused(self):
        with self.assertRaises(ValueError):
            Client("a=b", host="example.org")

    def test_state_changing_method_is_refused_before_any_request(self):
        client = Client("a=b")
        with self.assertRaises(ValueError):
            client.request("DELETE", "/WebGoat/")

    def test_cookie_loader_reads_httponly_lines(self):
        content = (
            "# Netscape HTTP Cookie File\n"
            "#HttpOnly_127.0.0.1\tFALSE\t/WebGoat\tFALSE\t0\tJSESSIONID\tabc\n")
        with tempfile.NamedTemporaryFile("w", delete=False) as handle:
            handle.write(content)
            path = handle.name
        try:
            self.assertEqual(load_cookie_header(path), "JSESSIONID=abc")
        finally:
            os.unlink(path)

    def test_set_cookie_values_are_redacted(self):
        self.assertEqual(
            redact_headers({"Set-Cookie": "JSESSIONID=secret",
                            "Content-Type": "text/html"})["set-cookie"],
            "<redacted>")


if __name__ == "__main__":
    unittest.main()
