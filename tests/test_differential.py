"""Regression tests for app.differential: labels, masking, bounds, secrets."""
from __future__ import annotations

import json
import unittest

from app.differential import (
    MAX_BODY_BYTES,
    Response,
    canonical_text,
    compare,
    fingerprint,
)


def html(body: str, status: int = 200, headers=None) -> Response:
    merged = {"Content-Type": "text/html; charset=utf-8"}
    merged.update(headers or {})
    return Response(status=status, headers=merged, body=body)


def js(payload, status: int = 200) -> Response:
    raw = payload if isinstance(payload, str) else json.dumps(payload)
    return Response(
        status=status,
        headers={"Content-Type": "application/json; charset=utf-8"},
        body=raw,
    )


class PageShapeTests(unittest.TestCase):
    def test_token_churn_is_not_a_difference(self):
        first = (
            '<html><head><title>Account</title></head><body>'
            '<form action="/profile" method="post">'
            '<input type="hidden" name="csrf" value="'
            'A1b2C3d4E5f6G7h8I9j0K1l2M3n4O5p6Q7r8">'
            '<input name="q" value="hello"></form>'
            '<p>Hello user 1042</p></body></html>'
        )
        second = first.replace("A1b2C3d4E5f6G7h8I9j0K1l2M3n4O5p6Q7r8",
                               "Z9y8X7w6V5u4T3s2R1q0P9o8N7m6L5k4J3i2")
        second = second.replace("1042", "2087")
        result = compare(fingerprint(html(first)), fingerprint(html(second)))
        self.assertIn(result.label, ("identical", "same_shape"), result.detail)

    def test_uuid_and_timestamp_are_masked(self):
        first = html("<p>id 123e4567-e89b-42d3-a456-426614174000 "
                     "at 2026-11-22T18:30:00Z</p>")
        second = html("<p>id 987e6543-e21b-42d3-b456-426614174999 "
                      "at 2026-11-22T19:31:00Z</p>")
        result = compare(fingerprint(first), fingerprint(second))
        self.assertIn(result.label, ("identical", "same_shape"), result.detail)

    def test_marker_creates_a_controlled_content_delta(self):
        baseline = html("<html><body><h1>Search</h1><p>no results</p></body></html>")
        probe = html("<html><body><h1>Search</h1><p>no results</p>"
                     "<p>UDJAT_CANARY_9f2</p></body></html>")
        result = compare(
            fingerprint(baseline), fingerprint(probe),
            markers=["UDJAT_CANARY_9f2"],
            baseline_body=str(baseline.body), probe_body=str(probe.body))
        self.assertEqual(result.label, "content_delta", result.detail)
        self.assertTrue(result.marker_seen)

    def test_login_redirect_is_not_a_similar_page(self):
        baseline = html("<html><body>dashboard</body></html>")
        probe = html("<html><body>redirecting</body></html>", status=302,
                     headers={"Location": "/login?next=/admin"})
        result = compare(fingerprint(baseline), fingerprint(probe))
        self.assertEqual(result.label, "auth_redirect", result.detail)

    def test_403_is_reported_as_denied(self):
        result = compare(
            fingerprint(html("<html><body>account</body></html>")),
            fingerprint(html("<html><body>forbidden</body></html>", status=403)))
        self.assertEqual(result.label, "denied", result.detail)

    def test_new_sql_error_wins_over_similarity(self):
        baseline = html("<html><body>ok</body></html>")
        probe = html("<html><body>You have an error in your SQL syntax "
                     "near 'x'</body></html>", status=500)
        result = compare(fingerprint(baseline), fingerprint(probe))
        self.assertEqual(result.label, "error", result.detail)
        self.assertEqual(result.new_error, "sql")

    def test_unrelated_page_is_never_same_shape(self):
        baseline = html("<html><title>Shop</title><h1>Welcome to the shop"
                        "</h1><p>Products and prices</p></html>")
        probe = html("<html><title>Admin</title><h1>Sign in</h1>"
                     "<form action='/admin' method='post'></form></html>")
        result = compare(fingerprint(baseline), fingerprint(probe))
        self.assertNotIn(result.label, ("identical", "same_shape"), result.detail)

    def test_status_change_alone_is_unrelated(self):
        result = compare(
            fingerprint(html("<html><body>ok</body></html>")),
            fingerprint(html("<html><body>oops</body></html>", status=500)))
        self.assertEqual(result.label, "unrelated", result.detail)

    def test_hamming_is_symmetric(self):
        left = fingerprint(html("<html><body>alpha beta gamma</body></html>"))
        right = fingerprint(html("<html><body>alpha delta gamma</body></html>"))
        self.assertEqual(compare(left, right).hamming,
                         compare(right, left).hamming)


class JsonShapeTests(unittest.TestCase):
    def test_scalar_values_do_not_change_the_shape(self):
        left = js({"id": 1042, "name": "alice", "roles": ["user"]})
        right = js({"id": 2087, "name": "bob", "roles": ["admin"]})
        result = compare(fingerprint(left), fingerprint(right))
        self.assertEqual(result.label, "identical", result.detail)

    def test_new_field_changes_the_shape(self):
        result = compare(fingerprint(js({"a": 1})),
                         fingerprint(js({"a": 1, "b": 2})))
        self.assertEqual(result.label, "different_shape", result.detail)
        self.assertFalse(result.same_schema)

    def test_malformed_json_falls_back_without_raising(self):
        response = Response(
            status=200,
            headers={"Content-Type": "application/json"},
            body="{not json",
        )
        result = fingerprint(response)
        self.assertIsNone(result.json_schema)
        self.assertGreaterEqual(result.length, 0)

    def test_json_top_level_keys_are_structural_tokens(self):
        result = fingerprint(js({"invoice": {"id": 1, "owner": "a"}}))
        self.assertIn("json:invoice", result.tokens)
        self.assertIn("json:invoice.id", result.tokens)


class RobustnessTests(unittest.TestCase):
    def test_secret_header_values_are_never_stored(self):
        response = Response(
            status=200,
            headers={
                "Content-Type": "text/html",
                "Set-Cookie": "sid=SUPERSECRET; HttpOnly",
                "Authorization": "Bearer SUPERSECRET",
                "Cookie": "session=SUPERSECRET",
                "X-Powered-By": "test",
            },
            body="<html><title>ok</title></html>",
        )
        rendered = json.dumps(fingerprint(response).to_dict())
        self.assertNotIn("SUPERSECRET", rendered)
        self.assertIn("set-cookie-names", rendered)
        self.assertIn("sid", rendered)
        self.assertIn("x-powered-by", rendered)

    def test_body_is_capped(self):
        result = fingerprint(html("a" * (MAX_BODY_BYTES * 2)))
        self.assertLessEqual(result.length, MAX_BODY_BYTES)

    def test_non_utf8_body_does_not_raise(self):
        response = Response(
            status=200,
            headers={"Content-Type": "text/html"},
            body=b"\xff\xfe<html><title>x</title></html>",
        )
        self.assertIsInstance(fingerprint(response).simhash, int)

    def test_fingerprint_is_deterministic(self):
        response = html("<html><title>Same</title><p>value 1234</p></html>")
        self.assertEqual(fingerprint(response).to_dict(),
                         fingerprint(response).to_dict())

    def test_timing_is_recorded_as_an_integer(self):
        response = html("<html></html>")
        response = Response(status=response.status, headers=response.headers,
                            body=response.body, elapsed_ms=123.9)
        self.assertEqual(fingerprint(response).timing_ms, 123)

    def test_canonical_text_masks_a_token_value(self):
        text = canonical_text(html("<p>token=ABCDEF123456</p>"))
        self.assertNotIn("ABCDEF123456", text)
        self.assertIn("*", text)

    def test_title_is_normalised(self):
        result = fingerprint(html("<html><title>  My   Account </title></html>"))
        self.assertEqual(result.title, "my account")

    def test_body_password_and_access_token_are_masked(self):
        response = Response(
            status=200,
            headers={"Content-Type": "application/x-www-form-urlencoded"},
            body="user=alice&password=hunter2&access_token=abc123XYZ",
        )
        rendered = json.dumps(fingerprint(response).to_dict())
        self.assertNotIn("hunter2", rendered)
        self.assertNotIn("abc123XYZ", rendered)

    def test_password_input_value_is_masked(self):
        response = html('<html><form><input type="password" name="p" '
                        'value="hunter2"></form></html>')
        rendered = json.dumps(fingerprint(response).to_dict())
        self.assertNotIn("hunter2", rendered)

    def test_location_token_is_masked(self):
        response = Response(
            status=302,
            headers={"Location": "/reset?token=SECRET123&next=/home"},
            body="",
        )
        result = fingerprint(response)
        rendered = json.dumps(result.to_dict())
        self.assertNotIn("SECRET123", rendered)
        self.assertIn("/reset", result.redirect)

    def test_200_login_page_is_not_content(self):
        baseline = html("<html><title>Invoices</title>"
                        "<h1>Your invoices</h1></html>")
        login = Response(
            status=200,
            headers={"Content-Type": "text/html"},
            body="<html><title>Sign in</title><form action='/login' "
                 "method='post'><input type='password' name='password'>"
                 "</form></html>",
            url="http://target.test/login",
        )
        result = fingerprint(login)
        self.assertTrue(result.login_page)
        self.assertEqual(compare(fingerprint(baseline), result).label,
                         "login_page")


class ParserErrorFamilyTests(unittest.TestCase):
    """Graph, ORM and XML parsers name their own engine."""

    def test_each_parser_family_is_recognised(self):
        cases = (
            ("Neo.ClientError.Statement.SyntaxError: Invalid input", "neo4j"),
            ("org.hibernate.hql.internal.ast.QuerySyntaxException", "orm"),
            ("SAXParseException: content must be well-formed", "xml"),
        )
        for body, family in cases:
            with self.subTest(family=family):
                self.assertEqual(
                    fingerprint(html(body, 500)).error_signature, family)

    def test_a_plain_page_has_no_parser_family(self):
        self.assertIsNone(fingerprint(html("<p>hello</p>")).error_signature)


if __name__ == "__main__":
    unittest.main()
