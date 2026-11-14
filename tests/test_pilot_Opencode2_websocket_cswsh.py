"""Pilot batch 2 unit tests: CSWSH handshake (mocked HTTP only)."""
import unittest
from unittest.mock import patch

from app import checks
from app.checks_pilot_batch2.Opencode2_websocket_cswsh import (
    check_websocket_cswsh,
)


class CswshPilotTests(unittest.TestCase):
    def _run(self, fake, path="/chat"):
        calls = []

        def wrapped(method, url, **kw):
            calls.append((method, url, kw.get("headers") or {}))
            return fake(method, url, **kw)

        with patch.object(checks, "_http", side_effect=wrapped):
            result = check_websocket_cswsh(
                {"hostname": "example.test"},
                {"url": "https://example.test", "path": path}, None)
        return result, calls

    def test_foreign_origin_upgrade_confirms(self):
        result, calls = self._run(
            lambda method, url, **kw: (
                101, {"sec-websocket-accept": "pilot-accept"}, ""))
        self.assertEqual(result.verdict, "confirmed")
        self.assertEqual(len(calls), 1)
        headers = calls[0][2]
        self.assertEqual(headers.get("Upgrade"), "websocket")
        self.assertEqual(headers.get("Origin"), "https://evil.example")
        self.assertNotIn("pilot-accept", result.evidence)

    def test_rejected_upgrade_is_not_found(self):
        result, _ = self._run(lambda method, url, **kw: (403, {}, "forbidden"))
        self.assertEqual(result.verdict, "not_found")

    def test_csrf_token_in_url_is_not_confirmed(self):
        result, _ = self._run(
            lambda method, url, **kw: (
                101, {"sec-websocket-accept": "pilot-accept"}, ""),
            path="/chat?csrf=unpredictable")
        self.assertEqual(result.verdict, "not_found")


if __name__ == "__main__":
    unittest.main()
