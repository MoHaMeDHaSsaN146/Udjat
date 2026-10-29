"""Mocked tests for the opencode oauth-state pilot (H1 #2688).
No network anywhere - app.checks._http is patched."""
import os
import sys
import unittest
from unittest.mock import patch

sys.path.insert(0, os.path.dirname(__file__))

from pilot_opencode_fixture import PilotCase, load_pilot
opencode_oauth_state = load_pilot("opencode_oauth_state")

AUTH = "https://example.test/oauth2/authorize"
NO_STATE = ("https://accounts.provider.test/auth?client_id=app123"
            "&redirect_uri=https%3A%2F%2Fexample.test%2Fcb")
WITH_STATE = NO_STATE + "&state=sess-123&nonce=n-9"


class OauthStateTests(PilotCase):
    def _run(self, http, inputs=None):
        inputs = inputs or {"url": AUTH}
        with patch("app.checks._http", side_effect=http):
            return opencode_oauth_state.check_oauth_state_parameter_missing(
                {"hostname": "example.test"}, inputs, self.project)

    def test_missing_state_confirms(self):
        def http(method, url, **kwargs):
            self.assertEqual((method, url), ("GET", AUTH))
            return 302, {"Location": NO_STATE}, ""
        result = self._run(http)
        self.assertEqual(result.verdict, "confirmed")
        self.assertIn("no-state", result.evidence)

    def test_state_present_is_not_found(self):
        result = self._run(lambda m, u, **k: (302, {"Location": WITH_STATE}, ""))
        self.assertEqual(result.verdict, "not_found")

    def test_inline_render_is_not_found(self):
        result = self._run(lambda m, u, **k: (200, {}, "<html>login</html>"))
        self.assertEqual(result.verdict, "not_found")

    def test_transport_failure_is_inconclusive(self):
        result = self._run(OSError("refused"))
        self.assertEqual(result.verdict, "inconclusive")


if __name__ == "__main__":
    unittest.main()
