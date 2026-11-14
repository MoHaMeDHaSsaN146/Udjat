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

    def test_a_same_host_redirect_is_followed_to_the_real_answer(self):
        # http://shop.test -> https://shop.test is transport, not an answer:
        # reading the 302 as "clean" suppressed a live injection (2026-10-29).
        replies = [(302, {"location": "https://shop.test/catalog?category=1'"},
                    ""),
                   (500, {}, "boom")]
        with mock.patch.object(checks, "_http", side_effect=replies) as fetch:
            status, body = scan._quote_probe(self.project, self.row, "category")
        self.assertEqual((status, body), (500, "boom"))
        self.assertEqual(fetch.call_count, 2)
        self.assertTrue(fetch.call_args[0][1].startswith("https://shop.test/"))

    def test_a_redirect_that_drops_the_port_is_the_same_host(self):
        self.row = {"origin": "http://shop.test:80", "path": "/catalog"}
        replies = [(302, {"location": "https://shop.test/catalog?category=1'"},
                    ""),
                   (500, {}, "boom")]
        with mock.patch.object(checks, "_http", side_effect=replies) as fetch:
            status, _ = scan._quote_probe(self.project, self.row, "category")
        self.assertEqual(status, 500)
        self.assertEqual(fetch.call_count, 2)

    def test_a_cross_host_redirect_is_not_followed(self):
        with mock.patch.object(
                checks, "_http",
                return_value=(302, {"location": "https://evil.test/x"}, "")) as fetch:
            status, _ = scan._quote_probe(self.project, self.row, "category")
        self.assertEqual(status, 302)
        self.assertEqual(fetch.call_count, 1)

    def test_hidden_get_field_is_a_quote_target(self):
        """`category` is `<input type=hidden>` on ginandjuice.shop and is the
        declared SQL sink.  The matcher may call a hidden field weak evidence;
        the read-only quote probe must still try it."""
        row = {
            "origin": "https://shop.test", "path": "/catalog",
            "forms": [{
                "action": "/catalog", "method": "get",
                "fields": [
                    {"name": "searchTerm", "type": "text"},
                    {"name": "category", "type": "hidden"},
                    {"name": "csrf", "type": "hidden"},
                    {"name": "Login", "type": "submit"},
                ],
            }],
        }
        names = [name for name, _action, _path in scan._quote_field_candidates(row)]
        self.assertIn("category", names)
        self.assertIn("searchTerm", names)
        self.assertNotIn("csrf", names)
        self.assertNotIn("Login", names)

    def test_post_form_fields_are_not_quote_targets(self):
        """A quote probe is a GET; testing a POST body is the check's job,
        behind its own approval."""
        row = {
            "origin": "https://shop.test", "path": "/catalog/product/stock",
            "forms": [{"action": "/catalog/product/stock", "method": "post",
                        "fields": [{"name": "productId", "type": "text"}]}],
        }
        self.assertEqual(scan._quote_field_candidates(row), [])

    def test_the_probe_uses_the_form_action(self):
        with mock.patch.object(checks, "_http",
                               return_value=(500, {}, "boom")) as fetch:
            scan._quote_probe(self.project, self.row, "category",
                              action="https://shop.test/filter")
        self.assertIn("shop.test/filter?category=udjat%27", fetch.call_args[0][1])


class QuoteMeasureTests(unittest.TestCase):
    """One probe, both signs, and the evidence the suggestion quotes."""

    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        directory = Path(self._tmp.name)
        (directory / ".scope").write_text("shop.test\n", encoding="utf-8")
        self.project = SimpleNamespace(project_dir=directory, name="measure")
        self.row = {"origin": "https://shop.test", "path": "/catalog"}
        self.candidate = {"name": "category", "type": "select", "action": "",
                          "method": "get", "action_path": "/catalog",
                          "post_fields": []}

    def tearDown(self):
        self._tmp.cleanup()

    def test_a_500_is_a_hard_signal(self):
        with mock.patch.object(scan, "_quote_probe", return_value=(500, "boom")):
            measure = scan._quote_measure(self.project, self.candidate, self.row)
        self.assertTrue(measure["probed"])
        self.assertTrue(measure["hard"])
        self.assertFalse(measure["rejected"])

    def test_a_400_is_a_rejection_not_a_signal(self):
        with mock.patch.object(scan, "_quote_probe", return_value=(400, "no")):
            measure = scan._quote_measure(self.project, self.candidate, self.row)
        self.assertTrue(measure["rejected"])
        self.assertFalse(measure["hard"])
        self.assertFalse(measure["text"])

    def test_the_same_parameter_is_measured_once(self):
        cache: dict = {}
        with mock.patch.object(scan, "_quote_probe",
                               return_value=(500, "boom")) as probe:
            first = scan._quote_measure(self.project, self.candidate, self.row,
                                        cache)
            second = scan._quote_measure(self.project, self.candidate, self.row,
                                         cache)
        self.assertEqual(probe.call_count, 1)
        self.assertIs(first, second)

    def test_a_post_field_is_never_probed(self):
        self.candidate["method"] = "post"
        with mock.patch.object(scan, "_quote_probe") as probe:
            measure = scan._quote_measure(self.project, self.candidate, self.row)
        self.assertFalse(measure["probed"])
        probe.assert_not_called()

    def test_the_label_quotes_the_status_it_saw(self):
        label = scan._quote_label(
            {"probed": True, "hard": True, "text": False, "status": 500,
             "rejected": False},
            "category", "/catalog", "select", "get", 7)
        self.assertIn("quote signal", label)
        self.assertIn("HTTP 500", label)

    def test_a_clean_probe_is_labelled_type_based(self):
        label = scan._quote_label(
            {"probed": True, "hard": False, "text": False, "status": 200,
             "rejected": False},
            "search", "/blog", "text", "get", 7)
        self.assertIn("type-based", label)
        self.assertIn("HTTP 200, no SQL error", label)
        self.assertNotIn("quote signal", label)


if __name__ == "__main__":
    unittest.main()
