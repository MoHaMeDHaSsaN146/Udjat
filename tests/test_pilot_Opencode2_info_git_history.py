"""Pilot batch 2 unit tests: Git history disclosure (mocked HTTP only)."""
import unittest
from unittest.mock import patch

from app import checks
from app.checks_pilot_batch2.Opencode2_info_git_history import (
    check_info_git_history,
)


class GitHistoryPilotTests(unittest.TestCase):
    def _run(self, fake):
        calls = []

        def wrapped(method, url, **kw):
            calls.append(url)
            return fake(method, url, **kw)

        with patch.object(checks, "_http", side_effect=wrapped):
            result = check_info_git_history(
                {"hostname": "example.test"},
                {"url": "https://example.test"}, None)
        return result, calls

    def test_readable_head_and_log_confirms(self):
        def fake(method, url, **kw):
            if url.endswith("/.git/HEAD"):
                return 200, {}, "ref: refs/heads/main\n"
            return 200, {}, (
                "0000000 0000000 Bot <bot@example.test> 1700000000 +0000\t"
                "commit: initial\n" + "a" * 40 + "\n")

        result, calls = self._run(fake)
        self.assertEqual(result.verdict, "confirmed")
        self.assertEqual(len(calls), 2)
        self.assertTrue(calls[0].endswith("/.git/HEAD"))
        self.assertTrue(calls[1].endswith("/.git/logs/HEAD"))
        self.assertNotIn("a" * 40, result.evidence)

    def test_missing_head_is_not_found(self):
        def fake(method, url, **kw):
            if url.endswith("/.git/HEAD"):
                return 404, {}, "not found"
            return 200, {}, "a" * 40

        result, _ = self._run(fake)
        self.assertEqual(result.verdict, "not_found")

    def test_log_without_commit_hash_is_not_found(self):
        def fake(method, url, **kw):
            if url.endswith("/.git/HEAD"):
                return 200, {}, "ref: refs/heads/main\n"
            return 200, {}, "no hashes here"

        result, _ = self._run(fake)
        self.assertEqual(result.verdict, "not_found")


if __name__ == "__main__":
    unittest.main()
