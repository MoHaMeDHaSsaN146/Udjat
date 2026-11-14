"""Pilot batch 4 unit tests: Admin static-extension bypass (mocked HTTP only)."""
import unittest
from unittest.mock import patch

from app import checks
from app.checks_pilot_batch4._fixtures import responses
from app.checks_pilot_batch4._specs import BY_ID
from app.checks_pilot_batch4.Opencode4_admin_static_extension_bypass import check_admin_static_extension_bypass

SPEC = BY_ID["opencode4-admin-static-extension-bypass"]


class AdminStaticExtensionBypassTests(unittest.TestCase):
    def _run(self, confirmed):
        queue = list(responses(SPEC, confirmed))
        calls = []

        def fake(method, url, **kw):
            calls.append((method, url, kw))
            return queue.pop(0)

        inputs = {"url": "https://example.test"}
        for key in SPEC.get("requires", []):
            inputs[key] = "session=pilot"
        with patch.object(checks, "_http", side_effect=fake):
            result = check_admin_static_extension_bypass({"hostname": "example.test"}, inputs, None)
        return result, calls

    def test_confirmed_marker(self):
        result, calls = self._run(True)
        self.assertEqual(result.verdict, "confirmed")
        self.assertTrue(calls)

    def test_not_found_marker(self):
        result, calls = self._run(False)
        self.assertEqual(result.verdict, "not_found")
        self.assertTrue(calls)


if __name__ == "__main__":
    unittest.main()
