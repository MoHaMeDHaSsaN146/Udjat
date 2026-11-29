"""Three trusted-header shapes, a hardened twin and a specificity control."""
from __future__ import annotations

import unittest
import urllib.request

from app.capabilities import trusted_header_bypass as module
from app.capabilities.base import Context
try:  # discover may put tests/ itself on sys.path
    from tests._bypass_fixture import start
except ImportError:  # pragma: no cover - discovery layout
    from _bypass_fixture import start


class TrustedHeaderTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.server, cls.base = start()

    @classmethod
    def tearDownClass(cls):
        cls.server.shutdown()
        cls.server.server_close()

    def verdict(self, path):
        ctx = Context(self.base, routes=[{"method": "GET", "path": path}],
                      opener=urllib.request.urlopen)
        results = module.run(ctx)
        self.assertEqual(len(results), 1)
        return results[0]

    def test_forwarded_for_is_confirmed(self):
        self.assertEqual(self.verdict("/admin").verdict, "confirmed")

    def test_original_url_is_confirmed(self):
        self.assertEqual(self.verdict("/staff/panel").verdict, "confirmed")

    def test_rewrite_url_is_confirmed(self):
        self.assertEqual(self.verdict("/internal/reports").verdict, "confirmed")

    def test_originating_ip_is_offered(self):
        # HackTricks "Special HTTP headers" lists X-Originating-IP among the
        # headers a stack can read as "this request came from loopback".
        offered = dict(module._headers("/admin"))
        self.assertEqual(offered["originating-ip"],
                         {"X-Originating-IP": "127.0.0.1"})

    def test_hardened_twin_stays_negative(self):
        self.assertEqual(self.verdict("/admin/hardened").verdict, "negative")

    def test_any_header_route_is_only_a_candidate(self):
        # The control header also opens it; the module must not confirm.
        self.assertEqual(self.verdict("/admin/anyheader").verdict, "candidate")

    def test_public_route_is_blocked(self):
        self.assertEqual(self.verdict("/public").verdict, "blocked")


if __name__ == "__main__":
    unittest.main()
