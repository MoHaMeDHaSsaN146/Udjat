"""Request model coverage for query, form and JSON carriers."""
from __future__ import annotations

import json
import tempfile
import unittest
from pathlib import Path

from app import auto_checks, checks
from app.request_model import RequestModelError, RequestSpec


class RequestSpecTests(unittest.TestCase):
    def test_query_carrier_preserves_other_parameters(self):
        spec = RequestSpec.from_inputs({
            "url": "https://example.test/search?q=apple&lang=en",
            "param": "q",
        })
        self.assertEqual(spec.value, "apple")
        url, body, headers = spec.with_value("apple'")
        self.assertIn("q=apple%27", url)
        self.assertIn("lang=en", url)
        self.assertIsNone(body)
        self.assertEqual(headers, ())

    def test_form_post_replaces_only_the_tested_value(self):
        spec = RequestSpec.from_inputs({
            "url": "https://example.test/login",
            "param": "user",
            "data": "user=alice&password=secret",
        })
        self.assertEqual(spec.method, "POST")
        self.assertEqual(spec.body_format, "form")
        _, body, headers = spec.with_value("alice'")
        self.assertEqual(body, b"user=alice%27&password=secret")
        self.assertIn(("Content-Type", "application/x-www-form-urlencoded"), headers)

    def test_json_post_reads_and_replaces_a_top_level_value(self):
        raw = json.dumps({"email": "alice@example.test", "password": "secret"})
        spec = RequestSpec.from_inputs({
            "url": "https://example.test/rest/user/login",
            "param": "email",
            "method": "POST",
            "data": raw,
            "content_type": "application/json",
        })
        self.assertEqual(spec.value, "alice@example.test")
        _, body, headers = spec.with_value("alice'@example.test")
        self.assertEqual(json.loads(body)["password"], "secret")
        self.assertEqual(json.loads(body)["email"], "alice'@example.test")
        self.assertIn(("Content-Type", "application/json"), headers)

    def test_json_body_is_detected_without_explicit_content_type(self):
        spec = RequestSpec.from_inputs({
            "url": "https://example.test/api/login",
            "param": "username",
            "data": '{"username":"alice"}',
        })
        self.assertEqual(spec.body_format, "json")
        self.assertEqual(spec.content_type, "application/json")
        request = spec.raw_request()
        self.assertTrue(request.startswith("POST /api/login HTTP/1.1\r\n"))
        self.assertIn("Content-Type: application/json\r\n", request)
        self.assertTrue(request.endswith('{"username":"alice"}'))

    def test_raw_request_keeps_cookie_off_the_request_line(self):
        spec = RequestSpec.from_inputs({
            "url": "https://example.test/search?q=apple",
            "param": "q",
        })
        request = spec.raw_request(cookie_header="session=abc123")
        self.assertIn("Cookie: session=abc123\r\n", request)
        self.assertNotIn("session=abc123 HTTP", request)

    def test_authorization_header_reaches_the_request_but_not_evidence(self):
        spec = RequestSpec.from_inputs({
            "url": "https://example.test/api/me",
            "param": "id",
            "headers": '{"Authorization": "Bearer test-token"}',
        })
        self.assertIn("Authorization: Bearer test-token\r\n", spec.raw_request())
        self.assertNotIn("test-token", spec.with_value("1")[0])

    def test_connection_headers_cannot_override_host(self):
        spec = RequestSpec.from_inputs({
            "url": "https://example.test/api/me",
            "param": "id",
            "headers": '{"Host": "evil.test", "Content-Length": "999"}',
        })
        request = spec.raw_request()
        self.assertIn("Host: example.test\r\n", request)
        self.assertNotIn("evil.test", request)
        self.assertNotIn("Content-Length: 999", request)

    def test_header_newline_is_rejected(self):
        with self.assertRaises(RequestModelError):
            RequestSpec.from_inputs({
                "url": "https://example.test/",
                "param": "q",
                "headers": '{"X-Test": "ok\\r\\nInjected: yes"}',
            })

    def test_get_with_body_is_rejected(self):
        with self.assertRaises(RequestModelError):
            RequestSpec.from_inputs({
                "url": "https://example.test/",
                "param": "q",
                "method": "GET",
                "data": "q=apple",
            })


class PrefillJsonTests(unittest.TestCase):
    def test_json_request_body_prefills_method_content_type_and_data(self):
        finding = {
            "hostname": "example.test",
            "endpoint_path": "/rest/user/login",
            "raw_json": json.dumps({
                "host": "example.test",
                "path": "/rest/user/login",
                "url": "https://example.test/rest/user/login",
                "method": "POST",
                "content_type": "application/json",
                "body": '{"email":"alice@example.test","password":"secret"}',
                "param": "email",
            }),
        }
        fields = checks.prefill_fields(
            finding, checks.needs_input("sqlmap-injection-probe"))
        defaults = {field.name: field.default for field in fields}
        self.assertEqual(defaults["method"], "POST")
        self.assertEqual(defaults["content_type"], "application/json")
        self.assertEqual(defaults["data"],
                         '{"email":"alice@example.test","password":"secret"}')
        self.assertEqual(defaults["url"], "https://example.test/rest/user/login")
        self.assertEqual(defaults["param"], "email")

    def test_form_post_prefill_still_builds_urlencoded_names(self):
        finding = {
            "hostname": "example.test",
            "endpoint_path": "/exec",
            "raw_json": json.dumps({
                "host": "example.test",
                "path": "/exec",
                "form_method": "post",
                "post_fields": ["ip", "Submit"],
            }),
        }
        fields = checks.prefill_fields(
            finding, checks.needs_input("sqlmap-injection-probe"))
        defaults = {field.name: field.default for field in fields}
        self.assertEqual(defaults["method"], "POST")
        self.assertEqual(defaults["data"], "ip=&Submit=")


class AutoJsonInputTests(unittest.TestCase):
    def test_json_finding_produces_complete_auto_check_inputs(self):
        match = {
            "hostname": "example.test",
            "endpoint_path": "/rest/user/login",
            "raw_json": json.dumps({
                "host": "example.test",
                "path": "/rest/user/login",
                "url": "https://example.test/rest/user/login",
                "method": "POST",
                "content_type": "application/json",
                "body": '{"email":"alice@example.test","password":"secret"}',
                "param": "email",
            }),
        }
        inputs, why = auto_checks.inputs_for("sqlmap-injection-probe", match)
        self.assertEqual(why, "")
        self.assertEqual(inputs["method"], "POST")
        self.assertEqual(inputs["content_type"], "application/json")
        self.assertEqual(inputs["data"],
                         '{"email":"alice@example.test","password":"secret"}')
        self.assertEqual(inputs["param"], "email")


class SqlmapRequestFileTests(unittest.TestCase):
    def test_json_request_file_has_json_content_type_and_body(self):
        path = checks._sqlmap_request_file(
            "https://example.test/rest/user/login", "", 
            '{"email":"alice@example.test","password":"secret"}',
            method="POST", content_type="application/json")
        try:
            text = Path(path).read_bytes().decode("utf-8")
        finally:
            Path(path).unlink(missing_ok=True)
        self.assertTrue(text.startswith("POST /rest/user/login HTTP/1.1\r\n"))
        self.assertIn("Content-Type: application/json\r\n", text)
        self.assertIn('"email":"alice@example.test"', text)

    def test_auth_header_rides_the_request_file(self):
        path = checks._sqlmap_request_file(
            "https://example.test/api/me", "", "",
            method="GET", headers='{"Authorization": "Bearer test-token"}')
        try:
            text = Path(path).read_bytes().decode("utf-8")
        finally:
            Path(path).unlink(missing_ok=True)
        self.assertIn("Authorization: Bearer test-token\r\n", text)

    def test_header_values_are_included_in_secret_masking(self):
        secrets = checks._input_secrets({
            "headers": '{"Authorization": "Bearer test-token"}'})
        self.assertIn("Bearer test-token", secrets)


if __name__ == "__main__":
    unittest.main()
