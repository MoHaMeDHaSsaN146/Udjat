"""Pilot unit tests: web cache deception (mocked cache headers only)."""
import unittest
from unittest.mock import patch

from app import checks
from app.checks_pilot.Opencode_web_cache_deception import (
    check_web_cache_deception,
)


class WebCacheDeceptionPilotTests(unittest.TestCase):
    def _run(self, responses):
        calls = []

        def fake(method, url, **kw):
            calls.append((method, url, kw))
            return responses[len(calls) - 1]

        with patch.object(checks, "_http", side_effect=fake):
            result = check_web_cache_deception(
                {"hostname": "example.test"},
                {"url": "https://example.test/my-account",
                 "cookie": "session=operator-owned"}, None)
        return result, calls

    def test_miss_then_hit_confirms_without_body(self):
        result, calls = self._run([
            (200, {"x-cache": "miss", "cache-control": "max-age=30"}, "secret-body"),
            (200, {"x-cache": "hit", "cache-control": "max-age=30"}, "secret-body"),
        ])
        self.assertEqual(result.verdict, "confirmed")
        self.assertEqual(len(calls), 2)
        self.assertNotIn("secret-body", result.evidence)
        self.assertNotIn("session=operator-owned", result.evidence)
        self.assertIn(".js", calls[1][1])

    def test_miss_then_miss_is_not_found(self):
        result, calls = self._run([
            (200, {"x-cache": "miss", "cache-control": "max-age=30"}, "body"),
            (200, {"x-cache": "miss", "cache-control": "max-age=30"}, "body"),
        ])
        self.assertEqual(result.verdict, "not_found")
        self.assertEqual(len(calls), 2)


if __name__ == "__main__":
    unittest.main()
