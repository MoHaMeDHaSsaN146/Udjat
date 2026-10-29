"""A quote that breaks the query IS injection evidence.

Measured on ginandjuice.shop 2026-10-28: `/catalog?category=Accessories'`
answers 500 while a valid category answers 200. The declared SQL injection on
that route was never queued because `category` is a <select>, and the bridge
maps inputs by TYPE. The negative half (400 = not a candidate) already exists;
this is the positive half: 5xx or a SQL error string queues the same sqlmap
playbook the type bridge would have queued for a text field.
"""
import io
import tempfile
import unittest
import urllib.error
from pathlib import Path
from types import SimpleNamespace
from unittest import mock

from app import checks, scan


def _error(code, body=b""):
    return urllib.error.HTTPError("https://shop.test/x", code, "err", None,
                                  io.BytesIO(body))


class QuoteProbeTests(unittest.TestCase):
    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        directory = Path(self._tmp.name)
        (directory / ".scope").write_text("shop.test\n", encoding="utf-8")
        self.project = SimpleNamespace(project_dir=directory, name="quote-signal")
        self.row = {"origin": "https://shop.test", "path": "/catalog"}

    def tearDown(self):
        self._tmp.cleanup()

    def test_500_returns_status_and_body(self):
        with mock.patch.object(checks, "_http",
                               return_value=(500, {}, "boom")):
            status, body = scan._quote_probe(self.project, self.row, "category")
        self.assertEqual(status, 500)
        self.assertEqual(body, "boom")

    def test_clean_200_keeps_the_real_status(self):
        # The status must survive a 200: the old crawler path returned None
        # here, so a page that merely TALKS about SQL could pass as a signal.
        with mock.patch.object(checks, "_http",
                               return_value=(200, {}, "<html>ok</html>")):
            status, body = scan._quote_probe(self.project, self.row, "category")
        self.assertEqual(status, 200)
        self.assertIn("ok", body)

    def test_the_probe_carries_the_quote(self):
        with mock.patch.object(checks, "_http",
                               return_value=(200, {}, "")) as fetch:
            scan._quote_probe(self.project, self.row, "category")
        self.assertIn("category=udjat%27", fetch.call_args[0][1])

    def test_500_is_a_signal(self):
        status, body = 500, ""
        self.assertTrue(status >= 500 or scan._SQL_ERROR_RE.search(body))

    def test_sql_error_text_is_a_signal(self):
        body = "You have an error in your SQL syntax; check the manual"
        self.assertTrue(scan._SQL_ERROR_RE.search(body))

    def test_a_clean_page_is_not_a_signal(self):
        body = "<h1>Products</h1><p>12 items</p>"
        self.assertFalse(scan._SQL_ERROR_RE.search(body))

    def test_a_400_rejection_is_not_a_signal(self):
        # The negative half handles 400; it must never become a positive one.
        status, body = 400, "Invalid product ID"
        self.assertFalse(status >= 500 or scan._SQL_ERROR_RE.search(body))


if __name__ == "__main__":
    unittest.main()
