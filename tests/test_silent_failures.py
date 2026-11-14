"""Infrastructure failures must be loud, not an empty result (2026-10-28).

Both cases were measured on the live ginandjuice.shop run:

* the shared request-budget store was corrupt, every request died at the permit
  INSERT, and the crawl returned **0 endpoints** that looked like a healthy
  host with no links;
* a scope refusal raises PermissionError, which subclasses OSError, so the
  crawler's per-URL `except (OSError, ...)` swallowed it and produced the same
  empty result.

Neither may be retried or swallowed silently again.
"""
import sqlite3
import unittest
from unittest.mock import patch

from app import budget, runtime
from app.collectors import crawler
from test_regressions import ProjectCase


class BudgetStoreErrorTests(ProjectCase):
    def test_malformed_store_names_the_file_and_the_way_out(self):
        store = self.root / "budget.sqlite3"
        b = budget.Budget(path=store)
        with patch.object(b, "try_acquire",
                          side_effect=sqlite3.DatabaseError(
                              "database disk image is malformed")):
            with self.assertRaises(sqlite3.DatabaseError) as caught:
                b.acquire("example.test", "test")
        message = str(caught.exception)
        self.assertIn(str(store), message)
        self.assertIn("UDJAT_BUDGET_DB", message)
        self.assertIn("malformed", message)

    def test_locked_store_is_left_to_the_retry_loop(self):
        b = budget.Budget(path=self.root / "budget.sqlite3")
        with patch.object(b, "try_acquire",
                          side_effect=sqlite3.OperationalError(
                              "database is locked")):
            with self.assertRaises(sqlite3.OperationalError) as caught:
                b.acquire("example.test", "test")
        # The contention path keeps its original message (callers retry it);
        # only real damage gets the explainer.
        self.assertNotIn("UDJAT_BUDGET_DB", str(caught.exception))


class CrawlerScopeSignalTests(ProjectCase):
    def test_scope_refusal_is_not_an_empty_crawl(self):
        with runtime.run_context(self.project):
            with patch.object(crawler, "_fetch_text",
                              side_effect=PermissionError("out of scope")):
                with self.assertRaises(PermissionError):
                    crawler._python("example.test", self.project, auth=False)

    def test_transport_failure_is_still_per_url(self):
        with runtime.run_context(self.project):
            with patch.object(crawler, "_fetch_text",
                              side_effect=OSError("connection reset")):
                self.assertEqual(
                    crawler._python("example.test", self.project, auth=False), [])


if __name__ == "__main__":
    unittest.main()
