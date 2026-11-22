"""Log injection: the sent line is in the view, absent, or has no viewer."""
from __future__ import annotations

import unittest
import urllib.request

from app.capabilities import log_injection_probe as module
from app.capabilities.base import Context
from tests import _bypass_fixture


class LogInjectionTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.server, cls.base = _bypass_fixture.start()

    @classmethod
    def tearDownClass(cls):
        cls.server.shutdown()
        cls.server.server_close()

    def context(self, viewer="/log/view"):
        profile = {"routes": {"log_sink": "/log/sink", "log_viewer": viewer},
                   "methods": ["POST"]}
        return Context(self.base, profile=profile,
                       opener=urllib.request.urlopen)

    def setUp(self):
        _bypass_fixture.Handler._last_log = ""

    def test_the_sent_line_in_the_view_is_a_candidate(self):
        result = module.run(self.context())[0]
        self.assertEqual(result.verdict, "candidate", result.evidence)

    def test_an_empty_view_is_negative(self):
        result = module.run(self.context("/log/empty"))[0]
        self.assertEqual(result.verdict, "negative", result.evidence)

    def test_no_viewer_is_blocked_with_the_reason(self):
        ctx = Context(self.base,
                      profile={"routes": {"log_sink": "/log/sink"}},
                      opener=urllib.request.urlopen)
        result = module.run(ctx)[0]
        self.assertEqual(result.verdict, "blocked")
        self.assertIn("no remote oracle", result.title)

    def test_no_sink_is_blocked(self):
        ctx = Context(self.base, opener=urllib.request.urlopen)
        self.assertEqual(module.run(ctx)[0].verdict, "blocked")


if __name__ == "__main__":
    unittest.main()
