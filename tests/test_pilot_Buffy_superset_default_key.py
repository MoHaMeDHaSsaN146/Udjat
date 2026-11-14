"""Mocked-response tests for the CVE-2023-27524 pilot check. No network."""
import base64
import hashlib
import hmac
import unittest

from pilot_buffy_fixture import PilotCase, load_pilot

DEFAULT_KEY = b"\x02\x01thisismyscretkey\x01\x02\\e\\y\\y\\h"
PAYLOAD = "eyJfdXNlcl9pZCI6IjEifQ"
STAMP = "1700000000"


def flask_cookie(key: bytes, payload: str = PAYLOAD, stamp: str = STAMP) -> str:
    digest = hmac.new(key, f"{payload}.{stamp}".encode(), hashlib.sha1).digest()
    sig = base64.urlsafe_b64encode(digest).rstrip(b"=").decode()
    return f"{payload}.{stamp}.{sig}"


class SupersetDefaultKeyTest(PilotCase):
    def setUp(self):
        super().setUp()
        self.mod = load_pilot("Buffy_superset_default_key")

    def test_confirmed_when_cookie_verifies_with_default_key(self):
        cookie = flask_cookie(DEFAULT_KEY)
        result, fake = self.run_check(self.mod, "check_superset_default_key", {
            "/login/": (200, {"set-cookie": f"session={cookie}; HttpOnly; Path=/"},
                        "<html>login</html>"),
        })
        self.assertEqual(result.verdict, "confirmed")
        self.assertIn("built-in default", result.summary)
        # boundary: one GET, no forged cookie and no authenticated route
        self.assertEqual(len(fake.calls), 1)
        self.assertEqual(fake.calls[0]["method"], "GET")
        # the key material itself never appears in the evidence
        self.assertNotIn("thisismyscretkey", result.evidence + result.summary)

    def test_not_found_when_cookie_uses_a_custom_key(self):
        cookie = flask_cookie(b"a-custom-unique-deployment-secret")
        result, _ = self.run_check(self.mod, "check_superset_default_key", {
            "/login/": (200, {"set-cookie": f"session={cookie}; Path=/"}, ""),
        })
        self.assertEqual(result.verdict, "not_found")

    def test_inconclusive_without_a_session_cookie(self):
        result, _ = self.run_check(self.mod, "check_superset_default_key", {
            "/login/": (200, {"set-cookie": "csrftoken=abc; Path=/"}, ""),
        })
        self.assertEqual(result.verdict, "inconclusive")

    def test_inconclusive_when_cookie_format_is_not_itsdangerous(self):
        result, _ = self.run_check(self.mod, "check_superset_default_key", {
            "/login/": (200, {"set-cookie": "session=not-a-signed-value; Path=/"}, ""),
        })
        self.assertEqual(result.verdict, "inconclusive")


if __name__ == "__main__":
    unittest.main()
