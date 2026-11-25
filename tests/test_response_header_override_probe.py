"""The header-override probe reads one response against another, nothing else.

Three positive shapes (a rewritten content type, an added disposition, an
echoed cache directive), one hardened control, and the two guards that keep it
honest: an HTML baseline cannot prove an override, and a route that ignores
every parameter is negative rather than "inconclusive".
"""
from __future__ import annotations

import unittest
import urllib.request

from app.capabilities import response_header_override_probe as probe
from app.capabilities.base import Context
from lab_app.detector_levels import serve


def _run(base: str, path: str):
    ctx = Context(base,
                  profile={"routes": {"header_override": path}},
                  opener=urllib.request.urlopen)
    return probe.run(ctx)[0]


class ResponseHeaderOverrideTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.server, cls.base = serve()

    @classmethod
    def tearDownClass(cls):
        cls.server.shutdown()
        cls.server.server_close()

    def test_a_rewritten_content_type_is_confirmed(self):
        result = _run(self.base, "/l1/asset.png")
        self.assertEqual(result.verdict, "confirmed")
        self.assertIn("content-type", result.evidence)
        self.assertEqual(result.raw["content_type"], "text/html")

    def test_an_added_content_disposition_is_confirmed(self):
        result = _run(self.base, "/l2/download/report.pdf")
        self.assertEqual(result.verdict, "confirmed")
        self.assertIn("disposition", result.title.lower())
        self.assertTrue(result.raw["disposition"].startswith("attachment"))

    def test_an_echoed_cache_directive_is_only_a_candidate(self):
        result = _run(self.base, "/l3/img/photo.jpg")
        self.assertEqual(result.verdict, "candidate")
        self.assertIn("no-cache", result.evidence)

    def test_an_asset_that_ignores_the_parameters_is_negative(self):
        result = _run(self.base, "/h/asset.png")
        self.assertEqual(result.verdict, "negative")

    def test_an_html_baseline_cannot_prove_an_override(self):
        # The same parameter shapes, but the route serves a document already.
        ctx = Context(self.base,
                      profile={"routes": {"header_override":
                                          "/l3/img/photo.jpg"}},
                      opener=urllib.request.urlopen)
        result = probe.run(ctx)[0]
        self.assertIn(result.verdict, ("candidate", "negative"))
        # And an explicitly HTML route is refused as a baseline.
        html_ctx = Context(self.base,
                           profile={"routes": {"header_override": "/l1/"}},
                           opener=urllib.request.urlopen)
        html_result = probe.run(html_ctx)[0]
        self.assertEqual(html_result.verdict, "negative")
        self.assertIn("already an HTML document", html_result.title)

    def test_no_asset_route_is_blocked_not_guessed(self):
        ctx = Context(self.base, profile={},
                      opener=urllib.request.urlopen)
        self.assertEqual(probe.run(ctx)[0].verdict, "blocked")

    def test_the_probe_stays_inside_four_requests(self):
        ctx = Context(self.base,
                      profile={"routes": {"header_override":
                                          "/l1/asset.png"}},
                      opener=urllib.request.urlopen)
        probe.run(ctx)
        self.assertLessEqual(ctx.requests, 4)


if __name__ == "__main__":
    unittest.main()
