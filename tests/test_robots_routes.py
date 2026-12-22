"""robots_routes: robots.txt and sitemap routes are extracted and GET-tested."""

import json
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from app import runtime, scan, scope
from app.collectors import robots_routes

BITOASIS_ROBOTS = """\
User-agent:*
Allow: /
Disallow: /en/register?*
Disallow: /ar/register?*
Disallow: /en/home?*
Disallow: /ar/home?*

Sitemap:https://bitoasis.net/sitemap.xml
"""

SITEMAP = """<?xml version="1.0" encoding="UTF-8"?>
<urlset xmlns="http://www.sitemaps.org/schemas/sitemap/0.9">
  <url><loc>https://bitoasis.net/map</loc></url>
  <url><loc>https://bitoasis.net/about</loc></url>
  <url><loc>https://evil.test/outside</loc></url>
  <url><loc>https://bitoasis.net/logo.png</loc></url>
</urlset>
"""


class RobotsParsingTests(unittest.TestCase):
    def test_wildcard_and_query_rules_become_concrete_paths(self):
        parsed = robots_routes.parse_robots(BITOASIS_ROBOTS,
                                            "https://bitoasis.net/robots.txt")
        paths = {r["pattern"]: r["path"] for r in parsed["rules"]}
        self.assertEqual(paths["/en/register?*"], "/en/register")
        self.assertEqual(paths["/ar/home?*"], "/ar/home")
        self.assertIsNone(paths["/"])
        self.assertIn("https://bitoasis.net/sitemap.xml", parsed["sitemaps"])

    def test_concrete_path_handles_anchors_and_middle_wildcards(self):
        self.assertEqual(robots_routes.concrete_path("/admin/$"), "/admin/")
        self.assertEqual(robots_routes.concrete_path("/foo/*/bar"), "/foo/")
        self.assertEqual(robots_routes.concrete_path("private"), "/private")
        self.assertIsNone(robots_routes.concrete_path(""))

    def test_parse_sitemap_urlset_and_index(self):
        parsed = robots_routes.parse_sitemap(SITEMAP, "https://bitoasis.net/sitemap.xml")
        self.assertEqual(parsed["kind"], "urlset")
        self.assertEqual(parsed["locs"][:2],
                         ["https://bitoasis.net/map", "https://bitoasis.net/about"])
        index = ('<sitemapindex><sitemap><loc>https://bitoasis.net/s1.xml</loc>'
                 '</sitemap></sitemapindex>')
        parsed_index = robots_routes.parse_sitemap(index, "https://bitoasis.net/s.xml")
        self.assertEqual(parsed_index["kind"], "sitemapindex")
        self.assertEqual(parsed_index["locs"], ["https://bitoasis.net/s1.xml"])

    def test_robots_links_returns_routes_and_sitemaps(self):
        links = robots_routes.robots_links(BITOASIS_ROBOTS)
        self.assertIn("/en/register", links)
        self.assertIn("https://bitoasis.net/sitemap.xml", links)
        self.assertNotIn("/", links)


class RobotsRoutesRunTests(unittest.TestCase):
    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self._tmp.cleanup)
        patcher = mock.patch.object(scan, "PROJECTS_DIR", Path(self._tmp.name))
        patcher.start()
        self.addCleanup(patcher.stop)
        self.project = scan.ensure_project("https://example.test")
        scope.write_scope(self.project.project_dir, ["example.test"])

    def _fake(self, pages, seen):
        def request(url, limit=60_000):
            seen.append((url, limit))
            if url in pages:
                status, body = pages[url]
                return status, {}, body, ""
            return 404, {}, "", ""
        return request

    def test_routes_are_requested_and_reachable_ones_recorded(self):
        seen = []
        pages = {
            "https://example.test/robots.txt": (200, BITOASIS_ROBOTS.replace(
                "https://bitoasis.net", "https://example.test")),
            "https://example.test/sitemap.xml": (200, SITEMAP.replace(
                "https://bitoasis.net", "https://example.test")),
            "https://example.test/en/register": (200, "<html>register</html>"),
            "https://example.test/ar/register": (404, "not found"),
            "https://example.test/map": (200, "<html>map</html>"),
            "https://example.test/about": (403, "forbidden"),
        }
        with runtime.run_context(self.project), \
                mock.patch.object(robots_routes, "_request", self._fake(pages, seen)), \
                mock.patch.object(robots_routes.time, "sleep"):
            found = robots_routes.run(self.project, self.project.project_dir)

        urls = [url for url, _limit in seen]
        self.assertIn("https://example.test/en/register", urls)
        self.assertIn("https://example.test/ar/home", urls)
        self.assertIn("https://example.test/map", urls)
        self.assertNotIn("https://example.test/logo.png", urls)
        self.assertNotIn("https://evil.test/outside", urls)

        endpoints = {f.endpoint_path: f for f in found if f.kind == "endpoint"}
        self.assertEqual(set(endpoints), {"/en/register", "/map", "/about"})
        self.assertEqual(endpoints["/en/register"].endpoint_source, "robots.txt")
        self.assertEqual(endpoints["/map"].endpoint_source, "sitemap.xml")
        self.assertEqual(endpoints["/en/register"].endpoint_method, "GET")
        observation = json.loads(endpoints["/en/register"].raw_json)
        self.assertEqual(observation["status"], 200)
        self.assertEqual(observation["robots_rule"], "disallow")
        self.assertEqual(observation["robots_pattern"], "/en/register?*")
        self.assertTrue(endpoints["/en/register"].service_url.endswith("/en/register"))

        summaries = [f for f in found if f.kind == "robots_routes"]
        self.assertEqual(len(summaries), 1)
        summary = json.loads(summaries[0].raw_json)
        self.assertTrue(summary["robots_read"])
        self.assertEqual(summary["tested_count"], len(urls) - 2)
        self.assertIn("/en/register", summary["reachable"])
        self.assertNotIn("/ar/register", summary["reachable"])

    def test_missing_robots_and_sitemap_yields_nothing_and_no_crash(self):
        seen = []
        with runtime.run_context(self.project), \
                mock.patch.object(robots_routes, "_request", self._fake({}, seen)), \
                mock.patch.object(robots_routes.time, "sleep"):
            found = robots_routes.run(self.project, self.project.project_dir)
        self.assertEqual(found, [])
        self.assertTrue(all(url.endswith(("/robots.txt", "/sitemap.xml"))
                            for url, _limit in seen))

    def test_collector_is_registered_in_the_default_plan(self):
        self.assertIn("robots_routes", scan.COLLECTORS)
        self.assertIn("robots_routes", scan.DEFAULT_ORDER)
        self.assertEqual(scan.COLLECTOR_DEPS["robots_routes"], {"subdomain_enum"})


if __name__ == "__main__":
    unittest.main()
