"""A cache-status HIT is the last gate before "confirmed cache poisoning".

`_cache_signal` decided it with `"hit" in f"{x_cache} {cf}".lower()`. A
substring, not a token: `x-cache: WHITELIST` contains "hit" (w-HIT-elist) and
was read as a shared-cache hit. With a reflected header, a replay and a control
key all in place, that is a confirmed critical finding produced by the spelling
of a word.

The values below are the ones real caches emit. Age and a public/s-maxage
policy are deliberately not hits: they say the response is *cacheable*, not that
it came from a shared cache — the same distinction the probe docstring makes.
"""

import unittest

from app.checks import _cache_signal


def hit(headers):
    return _cache_signal(headers)[0]


class CacheStatusHitTests(unittest.TestCase):
    def test_a_plain_hit(self):
        self.assertTrue(hit({"x-cache": "HIT"}))

    def test_fastly_style_tcp_hit(self):
        self.assertTrue(hit({"x-cache": "TCP_HIT"}))

    def test_hit_with_a_trailing_origin(self):
        self.assertTrue(hit({"x-cache": "HIT from cloudfront"}))

    def test_first_token_of_a_list(self):
        self.assertTrue(hit({"x-cache": "HIT, HIT"}))

    def test_a_word_that_merely_contains_hit_is_not_a_hit(self):
        # The defect: "whitelist" contains "hit". This used to confirm.
        self.assertFalse(hit({"x-cache": "WHITELIST"}))

    def test_a_miss_is_not_a_hit(self):
        self.assertFalse(hit({"x-cache": "MISS"}))
        self.assertFalse(hit({}))

    def test_age_and_public_policy_are_not_a_hit(self):
        # Cacheable is not the same as served from a shared cache.
        self.assertFalse(hit({"age": "42", "cache-control": "public, max-age=60"}))
        self.assertFalse(hit({"cache-control": "s-maxage=300"}))

    def test_cloudflare_hit_is_read(self):
        self.assertTrue(hit({"cf-cache-status": "HIT"}))


if __name__ == "__main__":
    unittest.main()
