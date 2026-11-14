"""An object served with no session is a finding; a login page is not.

The shapes here are the measured ones: /order/details answered 200 with the
order body to a cookieless request, and the same endpoint answers a login page
when the object genuinely needs a session.
"""
import unittest
from types import SimpleNamespace
from unittest import mock

from app import checks
from app.checks_pilot_batch3.Opencode3_idor_anonymous_read import (
    check_idor_anonymous_read,
)

PROJECT = SimpleNamespace(name="idor", db_path=None)
ORDER = "<h1>Order details</h1>Order no: 0254809 Product: Sloe Gin Timer Kit"
LOGIN = "<h1>Login</h1><form action=/login method=POST></form>"
URL = "https://shop.test/order/details?orderId=0254809"


def _call(anon, session=None, **overrides):
    """anon/session are lists of (status, body) or an exception instance."""
    inputs = {"url": URL}
    inputs.update(overrides)
    calls = []

    def fake(method, url, headers=None, follow_redirects=True):
        authed = bool((headers or {}).get("Cookie"))
        calls.append((url, authed))
        seq = session if authed else anon
        if isinstance(seq, Exception):
            raise seq
        item = seq[len([c for c in calls if c[1] == authed]) - 1]
        if isinstance(item, Exception):
            raise item
        return item[0], {}, item[1]

    with mock.patch.object(checks, "_http", side_effect=fake):
        result = check_idor_anonymous_read({"hostname": "shop.test"}, inputs,
                                           PROJECT)
    return result, calls


class AnonymousReadTests(unittest.TestCase):
    def test_an_object_without_a_session_is_confirmed(self):
        result, calls = _call([(200, ORDER), (200, ORDER)])
        self.assertEqual(result.verdict, "confirmed")
        self.assertEqual(len(calls), 2)  # two runs, never less

    def test_a_missing_marker_is_not_a_finding(self):
        result, _ = _call([(200, "<h1>Order details</h1>")] * 2)
        self.assertEqual(result.verdict, "not_found")

    def test_401_is_a_held_gate(self):
        result, _ = _call([(401, "unauthorized")] * 2)
        self.assertEqual(result.verdict, "not_found")

    def test_a_redirect_to_login_is_a_held_gate(self):
        result, _ = _call([(302, "")] * 2)
        self.assertEqual(result.verdict, "not_found")
        self.assertIn("redirected", result.summary)

    def test_a_login_page_that_echoes_the_marker_is_not_a_read(self):
        result, _ = _call([(200, LOGIN + "orderId=0254809")] * 2)
        self.assertEqual(result.verdict, "not_found")

    def test_an_unstable_body_is_inconclusive(self):
        result, _ = _call([(200, ORDER + "a"), (200, ORDER + "bb")])
        self.assertEqual(result.verdict, "inconclusive")

    def test_a_network_failure_is_inconclusive(self):
        result, _ = _call(OSError("connection reset"))
        self.assertEqual(result.verdict, "inconclusive")

    def test_a_policy_refusal_is_inconclusive(self):
        result, _ = _call(PermissionError("denied"))
        self.assertEqual(result.verdict, "inconclusive")

    def test_no_marker_and_no_query_value_makes_no_request(self):
        result, calls = _call([], url="https://shop.test/order/details")
        self.assertEqual(result.verdict, "inconclusive")
        self.assertEqual(calls, [])

    def test_marker_can_be_supplied_explicitly(self):
        result, _ = _call([(200, "Sloe Gin Timer Kit")] * 2,
                          marker="Sloe Gin Timer Kit",
                          url="https://shop.test/order/details?ref=abc")
        self.assertEqual(result.verdict, "confirmed")

    def test_identical_session_view_is_reported(self):
        result, calls = _call([(200, ORDER)] * 2, session=[(200, ORDER)] * 2,
                              cookie="session=SECRET123")
        self.assertEqual(result.verdict, "confirmed")
        self.assertIn("byte-identical", result.summary)
        self.assertEqual(len(calls), 4)
        self.assertNotIn("SECRET123", result.evidence)
        self.assertNotIn("SECRET123", result.response_excerpt,
                         "excerpt may not carry the cookie")

    def test_different_session_view_still_confirms_on_the_anonymous_read(self):
        result, _ = _call([(200, ORDER)] * 2, session=[(200, "<h1>Your order</h1>0254809")] * 2,
                          cookie="session=abc")
        self.assertEqual(result.verdict, "confirmed")
        self.assertIn("differs", result.summary)

    def test_session_view_failure_does_not_confirm(self):
        result, _ = _call([(200, ORDER)] * 2, session=OSError("boom"),
                          cookie="session=abc")
        self.assertEqual(result.verdict, "inconclusive")


if __name__ == "__main__":
    unittest.main()
