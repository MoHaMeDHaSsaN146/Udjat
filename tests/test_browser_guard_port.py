"""The browser guard's allowlist must be able to name a port.

A scope entry for ``127.0.0.1:8081`` used to allow every other service on the
same loopback host, because ``decide`` compared hostnames only.
"""
from __future__ import annotations

import unittest
from types import SimpleNamespace

from app.browser.guard import NetworkGuard, _split_authority


def _guard(allowlist):
    guard = NetworkGuard.__new__(NetworkGuard)
    guard.config = SimpleNamespace(allowlist=tuple(allowlist),
                                   methods={"GET", "HEAD"})
    return guard


class SplitAuthorityTests(unittest.TestCase):
    def test_bare_host_has_no_port(self):
        self.assertEqual(_split_authority("example.test"), ("example.test", None))

    def test_host_and_port(self):
        self.assertEqual(_split_authority("127.0.0.1:8081"),
                         ("127.0.0.1", 8081))

    def test_wildcard_stays_host_only(self):
        self.assertEqual(_split_authority("*.example.test"),
                         ("*.example.test", None))


class GuardPortTests(unittest.TestCase):
    def test_named_port_is_exact(self):
        guard = _guard(["127.0.0.1:8081"])
        self.assertTrue(guard.decide("http://127.0.0.1:8081/", "GET")[0])
        self.assertFalse(guard.decide("http://127.0.0.1:22/", "GET")[0])

    def test_default_ports_are_compared_as_ports(self):
        guard = _guard(["example.test:443"])
        self.assertTrue(guard.decide("https://example.test/", "GET")[0])
        self.assertFalse(guard.decide("http://example.test/", "GET")[0])

    def test_bare_host_still_means_any_port(self):
        guard = _guard(["example.test"])
        self.assertTrue(guard.decide("http://example.test:8081/", "GET")[0])
        self.assertTrue(guard.decide("https://example.test/", "GET")[0])

    def test_wildcard_entry(self):
        guard = _guard(["*.example.test:8443"])
        self.assertTrue(guard.decide("https://api.example.test:8443/", "GET")[0])
        self.assertFalse(guard.decide("https://api.example.test/", "GET")[0])


if __name__ == "__main__":
    unittest.main()
