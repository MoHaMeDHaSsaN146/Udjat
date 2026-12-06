import tempfile
import unittest
from pathlib import Path
from unittest import mock

from app import scan, scope
from app.collectors import crawler


class CrawlerPageSemanticsTests(unittest.TestCase):
    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.root = Path(self._tmp.name)
        self.addCleanup(self._tmp.cleanup)
        patcher = mock.patch.object(scan, "PROJECTS_DIR", self.root)
        patcher.start()
        self.addCleanup(patcher.stop)
        self.project = scan.ensure_project("http://example.test")

    def _crawl(self, pages):
        def fake(url, auth=True):
            # seed_urls canonicalises the default port into the authority.
            key = url.replace(":443", "").replace(":80", "")
            body, page = pages.get(
                url, pages.get(key, ("", {"status": 200, "final_url": url})))
            return body, dict(page)

        with mock.patch.object(crawler, "_fetch_page", side_effect=fake):
            return crawler._python(self.project.root_target, self.project)

    def test_a_context_redirect_resolves_links_from_the_final_url(self):
        scope.write_scope(self.project.project_dir, ["https://example.test/app/*"])
        pages = {
            "https://example.test/app": (
                '<a href="next">n</a>',
                {"status": 200, "final_url": "https://example.test/app/"}),
            "https://example.test/app/next": (
                "", {"status": 404, "final_url": "https://example.test/app/next"}),
        }
        pairs = self._crawl(pages)
        self.assertIn(("example.test", "https://example.test:443/app/"), pairs)
        self.assertNotIn(("example.test", "https://example.test:443/next"), pairs)
        self.assertNotIn(("example.test", "https://example.test:443/app/next"), pairs)

    def test_a_404_seed_is_not_recorded_as_an_endpoint(self):
        scope.write_scope(self.project.project_dir,
                          ["https://example.test/robots.txt"])
        pages = {"https://example.test/robots.txt": (
            "", {"status": 404,
                 "final_url": "https://example.test/robots.txt"})}
        self.assertEqual(self._crawl(pages), [])


class CrawlerSeedBudgetTests(unittest.TestCase):
    def test_default_budget_stays_bounded(self):
        self.assertEqual(crawler._page_budget(0), crawler.MAX_PAGES)

    def test_operator_seeds_extend_the_budget(self):
        # PracticeB baseline: 59 seeds; the fixed 40-page cap dropped 19 of them.
        self.assertEqual(crawler._page_budget(59), crawler.MAX_PAGES + 59)

    def test_hard_ceiling_is_never_exceeded(self):
        self.assertEqual(crawler._page_budget(10000),
                         crawler.MAX_OPERATOR_SEEDS)


if __name__ == "__main__":
    unittest.main()
