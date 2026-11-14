"""Mocked tests for the opencode unauth-protected-reachability pilot (H1 #992618).

One anonymous GET; guard verdict from status/redirect/login-form booleans.
Response bodies never stored. No network - app.checks._http is patched.
"""
import os
import sys
import unittest
from unittest.mock import patch

sys.path.insert(0, os.path.dirname(__file__))

from app import checks

from pilot_opencode_fixture import PilotCase, load_pilot
opencode_unauth_protected = load_pilot("opencode_unauth_protected")

PROTECTED = "https://example.test/internal/tickets/latest"


class UnauthProtectedTests(PilotCase):
    def _finding(self):
        return {"hostname": "example.test"}

    def _run(self, http, inputs=None):
        inputs = inputs or {"url": PROTECTED}
        with patch("app.checks._http", side_effect=http):
            return opencode_unauth_protected.check_unauth_protected_reachable(
                self._finding(), inputs, self.project)

    def test_anonymous_200_with_content_confirms(self):
        def http(method, url, **kwargs):
            self.assertFalse(kwargs.get("follow_redirects", True))
            captures = kwargs.get("capture")
            if captures is not None:
                captures.append(checks.HTTPExchange("GET " + url, "HTTP 200 page"))
            return 200, {}, "<html>real app content, no login form</html>"
        result = self._run(http)
        self.assertEqual(result.verdict, "confirmed")
        self.assertIn("data_harvested=none", result.evidence)

    def test_403_guard_is_not_found(self):
        def http(method, url, **kwargs):
            return 403, {}, ""
        result = self._run(http)
        self.assertEqual(result.verdict, "not_found")

    def test_login_redirect_is_not_found(self):
        def http(method, url, **kwargs):
            return 302, {"location": "https://example.test/login"}, ""
        result = self._run(http)
        self.assertEqual(result.verdict, "not_found")
        self.assertIn("auth_redirect=True", result.evidence)

    def test_login_form_is_not_found(self):
        def http(method, url, **kwargs):
            return 200, {}, '<html><input type="password" name="password"></html>'
        result = self._run(http)
        self.assertEqual(result.verdict, "not_found")
        self.assertIn("login_form=True", result.evidence)

    def test_404_shape_is_inconclusive(self):
        def http(method, url, **kwargs):
            return 404, {}, "plain gone page"
        result = self._run(http)
        self.assertEqual(result.verdict, "inconclusive")

    def test_transport_failure_is_inconclusive(self):
        def http(method, url, **kwargs):
            raise OSError("refused")
        result = self._run(http)
        self.assertEqual(result.verdict, "inconclusive")

    def test_out_of_scope_refuses(self):
        def http(method, url, **kwargs):
            raise AssertionError("must not be called")
        result = self._run(http, {"url": "https://foreign.test/x"})
        self.assertEqual(result.verdict, "error")
        self.assertIn("scope refusal", result.summary)


if __name__ == "__main__":
    unittest.main()
