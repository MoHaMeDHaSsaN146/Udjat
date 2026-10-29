"""Pilot acceptance: login username enumeration differential.

Two GETs with the same canary password and two distinct invalid
usernames; normalized error bodies (usernames, hex tokens, long
numbers stripped) are compared. Different → confirmed, identical →
not_found. Bodies are never quoted — evidence carries status codes and
sha256 prefixes only. Unavailable endpoints → inconclusive.
"""
import hashlib
import unittest
import urllib.parse
from unittest.mock import patch

from app import checks, db
from app.checks_pilot import opencode_username_enumeration as mod
from test_regressions import ProjectCase


class _Fake:
    def __init__(self, responder):
        self.responder = responder
        self.calls = []

    def __call__(self, method, url, **kwargs):
        self.calls.append(url)
        code, hdrs, body = self.responder(url)
        capture = kwargs.get("capture")
        if capture is not None:
            capture.append(checks.HTTPExchange(f"{method} {url}",
                                               f"HTTP {code}\n\n"))
        return code, hdrs, body


class UsernameEnumerationTests(ProjectCase):
    def _finding(self):
        return {"hostname": "example.test", "category": "AUTHN",
                "kind": "authn", "value": "example.test/login",
                "raw_json": "{}",
                "scan_id": db.create_scan(self.project.db_path)}

    def _inputs(self):
        return {"url": "http://example.test/login",
                "user_param": "username", "pass_param": "password",
                "user_a": "udjat_enum_a1", "user_b": "udjat_enum_b2"}

    def _run(self, fake):
        with patch.object(checks, "_http", side_effect=fake):
            return mod.check_username_enumeration(self._finding(),
                                                  self._inputs(),
                                                  self.project)

    def _user_of(self, url):
        return urllib.parse.parse_qs(
            urllib.parse.urlsplit(url).query)["username"][0]

    def test_confirmed_when_errors_differ_after_normalization(self):
        def responder(url):
            if self._user_of(url) == "udjat_enum_a1":
                return 200, {}, "Error: no account with that username"
            return 200, {}, "Error: invalid credentials, try again"
        fake = _Fake(responder)
        result = self._run(fake)
        self.assertEqual(result.verdict, "confirmed")
        self.assertEqual(len(fake.calls), 2)
        self.assertNotIn("no account with that username", result.evidence)
        self.assertIn("norm_sha_a=", result.evidence)

    def test_not_found_when_errors_identical(self):
        body = "Error: invalid login (ref 9f3a2b1c)"
        fake = _Fake(lambda url: (200, {}, body))
        result = self._run(fake)
        self.assertEqual(result.verdict, "not_found")
        self.assertEqual(len(fake.calls), 2)

    def test_username_and_token_differences_normalize_away(self):
        def responder(url):
            user = self._user_of(url)
            return 200, {}, f"Error for {user}: invalid login (ref a1b2c3d4e5)"
        result = self._run(_Fake(responder))
        self.assertEqual(result.verdict, "not_found")

    def test_unavailable_endpoint_is_inconclusive(self):
        result = self._run(_Fake(lambda url: (403, {}, "forbidden")))
        self.assertEqual(result.verdict, "inconclusive")

    def test_same_username_is_error(self):
        inputs = self._inputs()
        inputs["user_b"] = inputs["user_a"]
        with patch.object(checks, "_http", side_effect=_Fake(
                lambda url: (200, {}, ""))):
            result = mod.check_username_enumeration(self._finding(), inputs,
                                                    self.project)
        self.assertEqual(result.verdict, "error")

    def test_missing_params_is_error(self):
        with patch.object(checks, "_http", side_effect=_Fake(
                lambda url: (200, {}, ""))):
            result = mod.check_username_enumeration(self._finding(), {},
                                                    self.project)
        self.assertEqual(result.verdict, "error")
        self.assertIn("user_param", result.summary)


if __name__ == "__main__":
    unittest.main()
