"""Fake-page contracts for generic DOM route navigation.

The JavaScript itself is exercised by the live collector; these tests pin the
Python filter, click policy and bounded re-reading loop without a browser.
"""

from __future__ import annotations

import unittest

from app.browser.discovery import (
    CLICK_JS, LINKS_JS, DiscoveryNavigator, parse_links,
)


class _Page:
    def __init__(self, links=None):
        self.routes = list(links or [])
        self.clicks = []
        self.waits = 0
        self.evaluate_error = None

    def evaluate(self, script, arg=None):
        if self.evaluate_error:
            raise RuntimeError(self.evaluate_error)
        if script == LINKS_JS:
            return list(self.routes)
        if script == CLICK_JS:
            self.clicks.append(arg)
            return bool(arg and (arg.startswith("#") or arg.startswith("/")))
        raise AssertionError("unexpected script")

    def wait_for_timeout(self, milliseconds):
        self.waits += 1


class ParseLinksTests(unittest.TestCase):
    ORIGIN = "http://app.test:8080"

    def test_only_safe_same_origin_navigation_links_survive(self):
        raw = [
            {"href": "#/one", "url": "http://app.test:8080/#/one", "text": "One"},
            {"href": "#/one", "url": "http://app.test:8080/#/one", "text": "dup"},
            {"href": "/plain", "url": "http://app.test:8080/plain", "text": "path"},
            {"href": "#", "url": "http://app.test:8080/#", "text": "empty"},
            {"href": "javascript:alert(1)", "url": "http://app.test:8080/x",
             "text": "script"},
            {"href": "/logout", "url": "http://app.test:8080/logout",
             "text": "logout"},
            {"href": "#/away", "url": "http://other.test/#/away", "text": "away"},
        ]
        links = parse_links(raw, self.ORIGIN)
        self.assertEqual([item.href for item in links], ["#/one", "/plain"])

    def test_missing_url_is_resolved_against_the_origin(self):
        links = parse_links([{"href": "#/two", "text": "Two"}], self.ORIGIN)
        self.assertEqual(links[0].url, "http://app.test:8080/#/two")

    def test_malformed_input_is_ignored(self):
        self.assertEqual(parse_links(None, self.ORIGIN), [])
        self.assertEqual(parse_links([None, "x", {}], self.ORIGIN), [])


class NavigatorTests(unittest.TestCase):
    ORIGIN = "http://app.test"

    def test_opens_each_dom_link_and_settles_between_them(self):
        page = _Page([
            {"href": "#/a", "url": "http://app.test/#/a", "text": "A"},
            {"href": "#/b", "url": "http://app.test/#/b", "text": "B"},
        ])
        nav = DiscoveryNavigator(page, self.ORIGIN, settle_ms=5)
        result = nav.run()
        self.assertEqual(result.opened, 2)
        self.assertEqual(page.clicks, ["#/a", "#/b"])
        self.assertEqual(result.failed, [])
        self.assertTrue(result.settled)

    def test_re_reads_dom_and_adds_new_links_without_duplicates(self):
        page = _Page([{"href": "#/a", "url": "http://app.test/#/a"}])
        original = page.evaluate

        def evaluate(script, arg=None):
            if script == LINKS_JS and page.clicks:
                return [
                    {"href": "#/a", "url": "http://app.test/#/a"},
                    {"href": "#/b", "url": "http://app.test/#/b"},
                ]
            return original(script, arg)

        page.evaluate = evaluate
        nav = DiscoveryNavigator(page, self.ORIGIN, settle_ms=5)
        result = nav.run()
        self.assertEqual(result.opened, 2)
        self.assertEqual(page.clicks, ["#/a", "#/b"])

    def test_failed_click_is_reported_and_other_links_continue(self):
        page = _Page([
            {"href": "#/a", "url": "http://app.test/#/a"},
            {"href": "#/b", "url": "http://app.test/#/b"},
        ])
        nav = DiscoveryNavigator(page, self.ORIGIN, settle_ms=5)
        original_open = nav.open
        nav.open = lambda href: False if href == "#/a" else original_open(href)
        result = nav.run()
        self.assertEqual(result.failed, ["#/a"])
        self.assertEqual(result.opened, 1)

    def test_click_policy_accepts_safe_same_origin_paths_only(self):
        page = _Page([{"href": "#/a", "url": "http://app.test/#/a"}])
        nav = DiscoveryNavigator(page, self.ORIGIN, settle_ms=5)
        self.assertFalse(nav.open("http://other.test/"))
        self.assertFalse(nav.open("#"))
        self.assertFalse(nav.open("javascript:alert(1)"))
        self.assertFalse(nav.open("/logout"))
        self.assertTrue(nav.open("/login"))
        self.assertTrue(nav.open("#/a"))

    def test_evaluate_failure_is_bounded(self):
        page = _Page([{"href": "#/a", "url": "http://app.test/#/a"}])
        page.evaluate_error = "page went away"
        nav = DiscoveryNavigator(page, self.ORIGIN, settle_ms=5)
        self.assertEqual(nav.links(), [])
        result = nav.run()
        self.assertEqual(result.opened, 0)
        self.assertTrue(result.settled)

    def test_max_links_is_a_hard_bound(self):
        page = _Page([
            {"href": f"#/item{i}", "url": f"http://app.test/#/item{i}"}
            for i in range(5)
        ])
        nav = DiscoveryNavigator(page, self.ORIGIN, settle_ms=5, max_links=2)
        result = nav.run()
        self.assertEqual(result.opened, 2)
        self.assertEqual(len(page.clicks), 2)

    def test_path_links_are_opened_too(self):
        page = _Page([
            {"href": "/login", "url": "http://app.test/login"},
            {"href": "/shop", "url": "http://app.test/shop"},
        ])
        nav = DiscoveryNavigator(page, self.ORIGIN, settle_ms=5)
        result = nav.run()
        self.assertEqual(result.opened, 2)
        self.assertEqual(page.clicks, ["/login", "/shop"])


if __name__ == "__main__":
    unittest.main()
