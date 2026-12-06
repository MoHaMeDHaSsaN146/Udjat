"""Scheduled watchlist sync: due rule and meta bookkeeping (no network)."""

from __future__ import annotations

import time
import unittest
from unittest.mock import patch

from app import scheduler


class DueTests(unittest.TestCase):

    def test_no_fingerprints_is_never_due(self):
        with patch("app.watchlist.store.list_tech", return_value=[]), \
             patch("app.watchlist.store.get_meta") as meta:
            self.assertFalse(scheduler.watchlist_sync_due())
            meta.assert_not_called()

    def test_missing_or_bad_meta_is_due(self):
        for value in (None, "not-a-date"):
            with self.subTest(value=value), \
                 patch("app.watchlist.store.list_tech", return_value=[{"id": 1}]), \
                 patch("app.watchlist.store.get_meta", return_value=value):
                self.assertTrue(scheduler.watchlist_sync_due())

    def test_recent_sync_is_not_due_and_stale_is(self):
        now = time.time()
        recent = time.strftime("%Y-%m-%dT%H:%M:%S+00:00", time.gmtime(now - 60))
        stale = time.strftime("%Y-%m-%dT%H:%M:%S+00:00",
                              time.gmtime(now - scheduler.WATCHLIST_SYNC_INTERVAL - 60))
        for value, expected in ((recent, False), (stale, True)):
            with self.subTest(value=value), \
                 patch("app.watchlist.store.list_tech", return_value=[{"id": 1}]), \
                 patch("app.watchlist.store.get_meta", return_value=value):
                self.assertIs(scheduler.watchlist_sync_due(now), expected)


if __name__ == "__main__":
    unittest.main()
