"""One endpoint is one suggestion slot, whatever the crawl called it.

Measured on ginandjuice.shop 2026-10-28 (attempt 4): the crawler stored both
`/blog` and `/blog/` as separate endpoints, each carrying the same `search`
parameter, and the form bridge queued the identical sqlmap probe twice (two
matched rows, two suggestions, one real target). `/blog` and `/blog/` are the
same route on every server that redirects between them, so the canonical key
folds the trailing slash while the displayed finding keeps its real path.

The key is deliberately narrow: scheme, host, path-without-query, param. Two
different parameters on one route are two candidates and must stay two slots.
"""
import json
import unittest

from app import playbook_engine as pe


def _finding(path, *, host="shop.test", param="search"):
    return {
        "id": 1,
        "hostname": host,
        "kind": "discovered_param",
        "endpoint_path": path,
        "raw_json": json.dumps({"host": host, "path": path, "param": param,
                                "scheme": "https"}),
    }


class CanonicalEndpointKeyTests(unittest.TestCase):
    def test_trailing_slash_is_the_same_route(self):
        a = pe._suggestion_endpoint_key(_finding("/blog"))
        b = pe._suggestion_endpoint_key(_finding("/blog/"))
        self.assertEqual(a, b)

    def test_query_variants_are_the_same_route(self):
        a = pe._suggestion_endpoint_key(_finding("/blog?page=2"))
        b = pe._suggestion_endpoint_key(_finding("/blog?page=9"))
        self.assertEqual(a, b)

    def test_case_and_host_normalize(self):
        a = pe._suggestion_endpoint_key(_finding("/Blog/", host="Shop.Test"))
        b = pe._suggestion_endpoint_key(_finding("/blog", host="shop.test"))
        self.assertEqual(a, b)

    def test_different_params_are_different_slots(self):
        a = pe._suggestion_endpoint_key(_finding("/blog", param="search"))
        b = pe._suggestion_endpoint_key(_finding("/blog", param="postId"))
        self.assertNotEqual(a, b)

    def test_root_path_is_not_emptied(self):
        key = pe._suggestion_endpoint_key(_finding("/"))
        self.assertEqual(key[2], "/")

    def test_missing_raw_json_does_not_raise(self):
        key = pe._suggestion_endpoint_key({"endpoint_path": "/blog",
                                           "raw_json": None})
        self.assertEqual(key[2], "/blog")


if __name__ == "__main__":
    unittest.main()
