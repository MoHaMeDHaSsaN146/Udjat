"""G-14: an escaped ampersand must not invent a parameter.

Measured on the stored testaspnet data (2026-10-31): three endpoints carry
`?id=3&amp;NewsAd=...`, and the raw split produced a `discovered_param` named
`amp;NewsAd` plus its own dalfox suggestion next to the real `NewsAd`.
"""

import unittest

from app import inputs, scan
from test_regressions import ProjectCase


class EntityParamTests(ProjectCase):
    def _names(self, query, params=()):
        row = {"path": "/ReadNews.aspx", "query": query,
               "params": [{"name": n} for n in params], "forms": []}
        return [c["name"] for c in scan._input_candidates(row)]

    def test_ampersand_entity_does_not_become_a_parameter(self):
        names = self._names("id=3&amp;NewsAd=ads%2fdef.html")
        self.assertIn("id", names)
        self.assertIn("NewsAd", names)
        self.assertNotIn("amp;NewsAd", names)
        self.assertFalse([n for n in names if "amp" in n.lower()])

    def test_numeric_entity_spellings_are_decoded_too(self):
        for query in ("id=3&#38;NewsAd=x", "id=3&#x26;NewsAd=x"):
            names = self._names(query)
            self.assertIn("NewsAd", names)
            self.assertNotIn("amp;NewsAd", names)

    def test_double_encoded_entity_does_not_leak_a_name(self):
        names = self._names("id=3&amp;amp;NewsAd=x")
        self.assertFalse([n for n in names if "amp" in n.lower()])

    def test_clean_query_is_untouched(self):
        self.assertEqual(self._names("id=3&NewsAd=x", params=("id",)),
                         ["id", "NewsAd"])

    def test_query_params_helper_matches_the_scan_path(self):
        # The same decoding the crawler and the scan path share.
        self.assertEqual(inputs.query_params("?id=0&amp;NewsAd=ads%2fdef.html"),
                         ["id", "NewsAd"])


if __name__ == "__main__":
    unittest.main()
