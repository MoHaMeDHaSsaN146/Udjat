import unittest

from app.collectors import crawler


class CrawlerSeedBudgetTests(unittest.TestCase):
    def test_default_budget_stays_bounded(self):
        self.assertEqual(crawler._page_budget(0), crawler.MAX_PAGES)

    def test_operator_seeds_extend_the_budget(self):
        # bWAPP baseline: 59 seeds; the fixed 40-page cap dropped 19 of them.
        self.assertEqual(crawler._page_budget(59), crawler.MAX_PAGES + 59)

    def test_hard_ceiling_is_never_exceeded(self):
        self.assertEqual(crawler._page_budget(10000),
                         crawler.MAX_OPERATOR_SEEDS)


if __name__ == "__main__":
    unittest.main()
