"""header-route-override: class probe for X-Original-URL-style trust.

The probe must confirm ONLY when a path the server hard-404s starts
answering 2xx with an override header, and must refuse a soft 404 or a
redirect flip. No test names a real target: the host is target.test and
every response is a double.
"""
import unittest
from unittest.mock import patch

from app import checks


SENTINEL_404 = (404, {}, "not found")


def _flip(method, url, headers=None, **kwargs):
    if headers and "X-Original-URL" in headers:
        return 200, {}, "<html>root</html>"
    return SENTINEL_404


def _redirect_flip(method, url, headers=None, **kwargs):
    if headers and "X-Original-URL" in headers:
        return 302, {"location": "/login"}, ""
    return SENTINEL_404


def _always_404(method, url, headers=None, **kwargs):
    return SENTINEL_404


def _soft_404(method, url, headers=None, **kwargs):
    return 200, {}, "<html>custom not found</html>"


class RouteOverrideProbeTests(unittest.TestCase):
    def _run(self, http):
        with patch.object(checks, "_http", side_effect=http), \
                patch.object(checks, "_base_url", return_value="https://target.test"):
            return checks.route_override_probe(None, "target.test")

    def test_confirmed_when_header_flips_404_to_200(self):
        verdict, summary, evidence, line, excerpt = self._run(_flip)
        self.assertEqual(verdict, "confirmed")
        self.assertIn("X-Original-URL", evidence)
        self.assertIn("X-Original-URL", line)
        self.assertIn("200", excerpt)

    def test_redirect_is_not_a_hit(self):
        verdict, _, evidence, _, _ = self._run(_redirect_flip)
        self.assertEqual(verdict, "not_found")
        self.assertIn("X-Original-URL -> 302", evidence)

    def test_no_header_trust_is_not_found(self):
        verdict, _, evidence, _, _ = self._run(_always_404)
        self.assertEqual(verdict, "not_found")
        self.assertIn("sentinel 404", evidence)

    def test_soft_404_is_inconclusive(self):
        verdict, summary, _, _, _ = self._run(_soft_404)
        self.assertEqual(verdict, "inconclusive")
        self.assertIn("soft 404", summary)

    def test_transport_error_on_sentinel_is_inconclusive(self):
        def boom(method, url, headers=None, **kwargs):
            raise OSError("down")
        verdict, _, _, _, _ = self._run(boom)
        self.assertEqual(verdict, "inconclusive")

    def test_probe_never_sends_a_body_or_cookie(self):
        seen = []

        def spy(method, url, **kwargs):
            seen.append((method, url, kwargs.get("headers") or {}, kwargs.get("body")))
            return SENTINEL_404

        self._run(spy)
        self.assertTrue(seen)
        for method, url, headers, body in seen:
            self.assertEqual(method, "GET")
            self.assertIsNone(body)
            self.assertTrue(url.endswith(checks._SENTINEL_PATH))
            self.assertNotIn("Cookie", headers)


if __name__ == "__main__":
    unittest.main()
