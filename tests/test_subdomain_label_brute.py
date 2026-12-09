"""Regression tests for the thin-CT label fallback (TrueLayer round, 2026-12-08).

A wildcard certificate made CT return one name; seven live hosts were missed.
The fallback must resolve a bounded label list, and it must not mint
fabricated hosts under wildcard DNS.
"""

from __future__ import annotations

import unittest
from unittest import mock

from app.collectors import subdomain_enum


class LabelBruteTests(unittest.TestCase):
    def test_resolving_labels_are_kept(self):
        def fake(name):
            return {"10.0.0.1"} if name in ("api.example.test",
                                            "app.example.test") else set()

        with mock.patch.object(subdomain_enum, "_resolve_ips", side_effect=fake):
            found = subdomain_enum._brute_labels("example.test")
        self.assertEqual(found, ["api.example.test", "app.example.test"])

    def test_wildcard_only_answers_are_dropped(self):
        with mock.patch.object(subdomain_enum, "_resolve_ips",
                               return_value={"10.0.0.9"}):
            found = subdomain_enum._brute_labels("example.test", {"10.0.0.9"})
        self.assertEqual(found, [])

    def test_distinct_ip_under_wildcard_is_kept(self):
        def fake(name):
            return {"10.0.0.1"} if name == "pay.example.test" else {"10.0.0.9"}

        with mock.patch.object(subdomain_enum, "_resolve_ips", side_effect=fake):
            found = subdomain_enum._brute_labels("example.test", {"10.0.0.9"})
        self.assertEqual(found, ["pay.example.test"])


class CrtRetryTests(unittest.TestCase):
    def test_failed_source_returns_none(self):
        with mock.patch.object(subdomain_enum, "provider_urlopen",
                               side_effect=OSError("timeout")), \
             mock.patch.object(subdomain_enum.time, "sleep", return_value=None):
            self.assertIsNone(subdomain_enum._via_crtsh("example.test"))


class OtxTests(unittest.TestCase):
    def test_only_same_root_names_survive(self):
        payload = (b'{"passive_dns":[{"hostname":"api.example.test"},'
                   b'{"hostname":"evil.other.test"}]}')
        response = mock.MagicMock()
        response.__enter__.return_value = response
        response.read.return_value = payload
        with mock.patch.object(subdomain_enum, "provider_urlopen",
                               return_value=response):
            found = subdomain_enum._via_otx("example.test")
        self.assertEqual(found, ["api.example.test"])


if __name__ == "__main__":
    unittest.main()
